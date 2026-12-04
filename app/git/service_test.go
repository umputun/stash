package git_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gogit "github.com/go-git/go-git/v5"
	"github.com/go-pkgz/lgr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/umputun/stash/app/git"
	"github.com/umputun/stash/app/git/mocks"
)

func TestService_Record(t *testing.T) {
	author := git.Author{Name: "user", Email: "user@test"}
	setReq := git.CommitRequest{Key: "test-key", Value: []byte("v"), Operation: "update", Format: "text", Author: author}
	delReq := git.CommitRequest{Key: "test-key", Operation: "delete", Author: author}

	tests := []struct {
		name       string
		req        git.CommitRequest
		pushSync   bool
		writeErr   error
		commitErr  error
		pullErr    error
		pushErr    error
		wantCommit int
		wantDelete int
		wantPull   int
		wantPush   int
	}{
		{name: "commit no push", req: setReq, wantCommit: 1},
		{name: "commit with push", req: setReq, pushSync: true, wantCommit: 1, wantPull: 1, wantPush: 1},
		{name: "delete routes to store delete", req: delReq, wantDelete: 1},
		{name: "delete with push", req: delReq, pushSync: true, wantDelete: 1, wantPull: 1, wantPush: 1},
		{name: "write fails, nothing committed", req: setReq, pushSync: true, writeErr: errors.New("db error")},
		{name: "commit fails, write still succeeds", req: setReq, pushSync: true, commitErr: errors.New("commit error"), wantCommit: 1},
		{name: "pull fails, no push", req: setReq, pushSync: true, pullErr: errors.New("pull error"), wantCommit: 1, wantPull: 1},
		{name: "push fails, write still succeeds", req: setReq, pushSync: true, pushErr: errors.New("push error"), wantCommit: 1,
			wantPull: 1, wantPush: 1},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			st := &mocks.StorerMock{
				CommitFunc: func(req git.CommitRequest) error { return tc.commitErr },
				DeleteFunc: func(key string, author git.Author) error { return tc.commitErr },
				PullFunc:   func() error { return tc.pullErr },
				PushFunc:   func() error { return tc.pushErr },
			}

			s := git.NewService(st, git.ServiceOpts{PushSync: tc.pushSync})
			err := s.Record(func() (git.CommitRequest, error) { return tc.req, tc.writeErr })
			if tc.writeErr != nil {
				require.ErrorIs(t, err, tc.writeErr)
			} else {
				require.NoError(t, err)
			}

			assert.Len(t, st.CommitCalls(), tc.wantCommit)
			assert.Len(t, st.DeleteCalls(), tc.wantDelete)
			assert.Len(t, st.PullCalls(), tc.wantPull)
			assert.Len(t, st.PushCalls(), tc.wantPush)
			if tc.wantCommit > 0 {
				assert.Equal(t, setReq, st.CommitCalls()[0].Req)
			}
			if tc.wantDelete > 0 {
				assert.Equal(t, "test-key", st.DeleteCalls()[0].Key)
				assert.Equal(t, author, st.DeleteCalls()[0].Author)
			}
		})
	}
}

func TestService_Record_OrdersWriteAndCommit(t *testing.T) {
	// db write and git commit ran under separate locks, so git could record writes out of db order
	var mu sync.Mutex
	var events []string
	add := func(e string) {
		mu.Lock()
		defer mu.Unlock()
		events = append(events, e)
	}

	release := make(chan struct{})
	st := &mocks.StorerMock{CommitFunc: func(req git.CommitRequest) error {
		if req.Key == "a" {
			<-release
		}
		add("commit " + req.Key)
		return nil
	}}
	s := git.NewService(st, git.ServiceOpts{})

	aWrote, bWrote := make(chan struct{}), make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		assert.NoError(t, s.Record(func() (git.CommitRequest, error) {
			add("write a")
			close(aWrote)
			return git.CommitRequest{Key: "a", Operation: "update"}, nil
		}))
	}()
	<-aWrote
	go func() {
		defer wg.Done()
		assert.NoError(t, s.Record(func() (git.CommitRequest, error) {
			add("write b")
			close(bWrote)
			return git.CommitRequest{Key: "b", Operation: "update"}, nil
		}))
	}()

	select {
	case <-bWrote:
		t.Fatal("second write ran while the first commit was in flight")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	wg.Wait()

	assert.Equal(t, []string{"write a", "commit a", "write b", "commit b"}, events)
}

func TestService_Record_PushOutsideLock(t *testing.T) {
	pushing, release := make(chan struct{}), make(chan struct{})
	var pushes atomic.Int32
	st := &mocks.StorerMock{
		CommitFunc: func(req git.CommitRequest) error { return nil },
		PullFunc:   func() error { return nil },
		PushFunc: func() error {
			if pushes.Add(1) == 1 {
				close(pushing)
				<-release
			}
			return nil
		},
	}
	s := git.NewService(st, git.ServiceOpts{PushSync: true})

	done := make(chan struct{})
	go func() {
		defer close(done)
		assert.NoError(t, s.Record(func() (git.CommitRequest, error) { return git.CommitRequest{Key: "a", Operation: "update"}, nil }))
	}()
	<-pushing

	wrote := false
	require.NoError(t, s.Record(func() (git.CommitRequest, error) {
		wrote = true
		return git.CommitRequest{Key: "b", Operation: "update"}, nil
	}))
	assert.True(t, wrote)
	close(release)
	<-done
}

func TestNewService(t *testing.T) {
	st := &mocks.StorerMock{}
	s := git.NewService(st, git.ServiceOpts{PushSync: true})
	assert.NotNil(t, s)
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n, err := b.buf.Write(p)
	if err != nil {
		return n, fmt.Errorf("write: %w", err)
	}
	return n, nil
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestService_Run(t *testing.T) {
	startRun := func(t *testing.T, s *git.Service) (cancel func(), done chan struct{}) {
		t.Helper()
		ctx, cancelCtx := context.WithCancel(t.Context())
		done = make(chan struct{})
		go func() {
			defer close(done)
			s.Run(ctx)
		}()
		return cancelCtx, done
	}
	commitReq := func() (git.CommitRequest, error) { return git.CommitRequest{Key: "k", Operation: "update"}, nil }

	t.Run("zero interval returns at once", func(t *testing.T) {
		st := &mocks.StorerMock{}
		git.NewService(st, git.ServiceOpts{}).Run(t.Context())
		assert.Empty(t, st.PushContextCalls())
	})

	t.Run("initial push at start with a bounded context, no final push when nothing is pending", func(t *testing.T) {
		st := &mocks.StorerMock{PushContextFunc: func(ctx context.Context) error {
			deadline, ok := ctx.Deadline()
			assert.True(t, ok)
			assert.LessOrEqual(t, time.Until(deadline), 10*time.Second)
			return nil
		}}
		s := git.NewService(st, git.ServiceOpts{PushInterval: time.Hour})
		cancel, done := startRun(t, s)
		require.Eventually(t, func() bool { return len(st.PushContextCalls()) == 1 }, time.Second, 5*time.Millisecond)
		cancel()
		<-done
		assert.Len(t, st.PushContextCalls(), 1)
	})

	t.Run("failed startup push is retried on a tick with no writes, idle ticks do not push", func(t *testing.T) {
		var calls atomic.Int32
		st := &mocks.StorerMock{
			PushContextFunc: func(context.Context) error {
				if calls.Add(1) == 1 {
					return errors.New("remote unreachable")
				}
				return nil
			},
			FastForwardFunc: func(context.Context) error { return errors.New("failed to fetch: remote unreachable") },
		}
		s := git.NewService(st, git.ServiceOpts{PushInterval: 20 * time.Millisecond})
		cancel, done := startRun(t, s)
		defer func() { cancel(); <-done }()

		require.Eventually(t, func() bool { return calls.Load() == 2 }, time.Second, 5*time.Millisecond)
		time.Sleep(100 * time.Millisecond)
		assert.Equal(t, int32(2), calls.Load())
		assert.Len(t, st.FastForwardCalls(), 1)
	})

	t.Run("commit triggers a push without inline pull", func(t *testing.T) {
		st := &mocks.StorerMock{
			CommitFunc:      func(req git.CommitRequest) error { return nil },
			FastForwardFunc: func(context.Context) error { return nil },
			PushContextFunc: func(context.Context) error { return nil },
		}
		s := git.NewService(st, git.ServiceOpts{PushSync: true, PushInterval: time.Hour})
		cancel, done := startRun(t, s)
		defer func() { cancel(); <-done }()
		require.Eventually(t, func() bool { return len(st.PushContextCalls()) == 1 }, time.Second, 5*time.Millisecond)

		require.NoError(t, s.Record(commitReq))
		require.Eventually(t, func() bool { return len(st.PushContextCalls()) == 2 }, time.Second, 5*time.Millisecond)
		assert.Empty(t, st.PullCalls())
		assert.Empty(t, st.PushCalls())
	})

	t.Run("rejected push fast-forwards and retries within the round, then stays pending", func(t *testing.T) {
		buf := &syncBuffer{}
		lgr.Setup(lgr.Out(buf), lgr.Err(buf))
		t.Cleanup(func() { lgr.Setup(lgr.Out(os.Stdout), lgr.Err(os.Stderr)) })

		var calls atomic.Int32
		st := &mocks.StorerMock{
			PushContextFunc: func(context.Context) error {
				calls.Add(1)
				return fmt.Errorf("failed to push: %w", errors.New("non-fast-forward update: refs/heads/master"))
			},
			FastForwardFunc: func(context.Context) error { return nil },
		}
		s := git.NewService(st, git.ServiceOpts{PushInterval: time.Hour})
		cancel, done := startRun(t, s)
		require.Eventually(t, func() bool { return calls.Load() == 3 }, time.Second, 5*time.Millisecond)
		time.Sleep(50 * time.Millisecond)
		assert.Equal(t, int32(3), calls.Load())
		assert.Len(t, st.FastForwardCalls(), 2)
		assert.Contains(t, buf.String(), "WARN  git push rejected, remote branch moved, will retry")
		cancel()
		<-done
		assert.Equal(t, int32(6), calls.Load(), "the pending push is retried once more on shutdown")
	})

	t.Run("cancel makes one final push and run returns after it", func(t *testing.T) {
		var calls, ffCalls atomic.Int32
		finalStarted, release := make(chan struct{}), make(chan struct{})
		st := &mocks.StorerMock{
			CommitFunc: func(req git.CommitRequest) error { return nil },
			FastForwardFunc: func(context.Context) error {
				if ffCalls.Add(1) == 1 {
					return nil
				}
				return errors.New("failed to fetch: remote unreachable")
			},
			PushContextFunc: func(ctx context.Context) error {
				switch calls.Add(1) {
				case 1:
					return nil
				case 2:
					return errors.New("remote unreachable")
				default:
					close(finalStarted)
					<-release
					_, ok := ctx.Deadline()
					assert.True(t, ok)
					return nil
				}
			},
		}
		s := git.NewService(st, git.ServiceOpts{PushInterval: time.Hour})
		cancel, done := startRun(t, s)
		require.Eventually(t, func() bool { return calls.Load() == 1 }, time.Second, 5*time.Millisecond)
		require.NoError(t, s.Record(commitReq))
		require.Eventually(t, func() bool { return calls.Load() == 2 }, time.Second, 5*time.Millisecond)

		cancel()
		<-finalStarted
		select {
		case <-done:
			t.Fatal("run returned before the final push finished")
		case <-time.After(100 * time.Millisecond):
		}
		close(release)
		<-done
		assert.Equal(t, int32(3), calls.Load())
	})
}

func TestService_Record_FastForward(t *testing.T) {
	commitReq := func() (git.CommitRequest, error) { return git.CommitRequest{Key: "k", Operation: "update"}, nil }

	t.Run("background push mode fast-forwards after the write, before the commit, with a bounded context", func(t *testing.T) {
		var events []string
		st := &mocks.StorerMock{
			FastForwardFunc: func(ctx context.Context) error {
				deadline, ok := ctx.Deadline()
				assert.True(t, ok)
				assert.LessOrEqual(t, time.Until(deadline), git.FetchTimeout)
				events = append(events, "fast-forward")
				return nil
			},
			CommitFunc: func(git.CommitRequest) error { events = append(events, "commit"); return nil },
		}
		s := git.NewService(st, git.ServiceOpts{PushInterval: time.Hour})
		require.NoError(t, s.Record(func() (git.CommitRequest, error) {
			events = append(events, "write")
			return git.CommitRequest{Key: "k", Operation: "update"}, nil
		}))
		assert.Equal(t, []string{"write", "fast-forward", "commit"}, events)
	})

	t.Run("failed write does not reach the remote", func(t *testing.T) {
		st := &mocks.StorerMock{}
		s := git.NewService(st, git.ServiceOpts{PushInterval: time.Hour})
		err := s.Record(func() (git.CommitRequest, error) { return git.CommitRequest{}, errors.New("db error") })
		require.Error(t, err)
		assert.Empty(t, st.FastForwardCalls())
	})

	t.Run("inline push mode does not fast-forward", func(t *testing.T) {
		st := &mocks.StorerMock{
			CommitFunc: func(git.CommitRequest) error { return nil },
			PullFunc:   func() error { return nil },
			PushFunc:   func() error { return nil },
		}
		require.NoError(t, git.NewService(st, git.ServiceOpts{PushSync: true}).Record(commitReq))
		assert.Empty(t, st.FastForwardCalls())
		assert.Len(t, st.CommitCalls(), 1)
	})

	tests := []struct {
		name    string
		ffErr   error
		wantLog string
	}{
		{name: "diverged branch is logged as an error", ffErr: fmt.Errorf("x: %w", git.ErrDiverged), wantLog: "ERROR git branch diverged"},
		{name: "unreachable remote is logged as a warning", ffErr: errors.New("failed to fetch: no route"), wantLog: "WARN  git fast-forward failed"},
	}
	for _, tc := range tests {
		t.Run(tc.name+" and the commit goes ahead", func(t *testing.T) {
			buf := &syncBuffer{}
			lgr.Setup(lgr.Out(buf), lgr.Err(buf))
			t.Cleanup(func() { lgr.Setup(lgr.Out(os.Stdout), lgr.Err(os.Stderr)) })
			st := &mocks.StorerMock{
				FastForwardFunc: func(context.Context) error { return tc.ffErr },
				CommitFunc:      func(git.CommitRequest) error { return nil },
			}
			require.NoError(t, git.NewService(st, git.ServiceOpts{PushInterval: time.Hour}).Record(commitReq))
			assert.Len(t, st.CommitCalls(), 1)
			assert.Contains(t, buf.String(), tc.wantLog)
		})
	}
}

func TestService_Record_WriterTakeover(t *testing.T) {
	newInstance := func(t *testing.T, bare string) (*git.Store, *git.Service) {
		t.Helper()
		st, err := git.New(git.Config{Path: filepath.Join(t.TempDir(), "history"), URL: bare})
		require.NoError(t, err)
		return st, git.NewService(st, git.ServiceOpts{PushInterval: time.Hour})
	}
	record := func(t *testing.T, s *git.Service, key string) {
		t.Helper()
		require.NoError(t, s.Record(func() (git.CommitRequest, error) {
			return git.CommitRequest{Key: key, Value: []byte("v-" + key), Operation: "set", Author: git.DefaultAuthor()}, nil
		}))
	}
	remoteKeys := func(t *testing.T, bare string) []string {
		t.Helper()
		st, err := git.New(git.Config{Path: filepath.Join(t.TempDir(), "check"), URL: bare})
		require.NoError(t, err)
		all, err := st.ReadAll()
		require.NoError(t, err)
		return slices.Sorted(maps.Keys(all))
	}
	newBare := func(t *testing.T) string {
		t.Helper()
		bare := filepath.Join(t.TempDir(), "remote.git")
		_, err := gogit.PlainInit(bare, true)
		require.NoError(t, err)
		return bare
	}

	t.Run("idle instance catches up before its first write", func(t *testing.T) {
		bare := newBare(t)
		stA, svcA := newInstance(t, bare)
		record(t, svcA, "k1")
		require.NoError(t, stA.PushContext(t.Context()))
		stB, svcB := newInstance(t, bare)
		record(t, svcA, "k2")
		require.NoError(t, stA.PushContext(t.Context()))

		record(t, svcB, "k3")
		require.NoError(t, stB.PushContext(t.Context()))
		assert.Equal(t, []string{"k1", "k2", "k3"}, remoteKeys(t, bare))
	})

	t.Run("local commits ahead of the remote are kept and pushed", func(t *testing.T) {
		bare := newBare(t)
		stA, svcA := newInstance(t, bare)
		record(t, svcA, "k1")
		require.NoError(t, stA.PushContext(t.Context()))
		record(t, svcA, "k2")
		record(t, svcA, "k3")
		require.NoError(t, stA.PushContext(t.Context()))
		assert.Equal(t, []string{"k1", "k2", "k3"}, remoteKeys(t, bare))
	})

	t.Run("diverged branch is replayed on the remote tip before the next commit", func(t *testing.T) {
		bare := newBare(t)
		stA, svcA := newInstance(t, bare)
		record(t, svcA, "k1")
		require.NoError(t, stA.PushContext(t.Context()))
		stB, svcB := newInstance(t, bare)
		record(t, svcB, "b-local")
		record(t, svcA, "k2")
		require.NoError(t, stA.PushContext(t.Context()))

		record(t, svcB, "k3")
		require.NoError(t, stB.PushContext(t.Context()))
		assert.Equal(t, []string{"b-local", "k1", "k2", "k3"}, remoteKeys(t, bare))
	})

	t.Run("rejected push is replayed and retried by the worker", func(t *testing.T) {
		bare := newBare(t)
		stA, svcA := newInstance(t, bare)
		record(t, svcA, "k1")
		require.NoError(t, stA.PushContext(t.Context()))
		_, svcB := newInstance(t, bare)
		record(t, svcA, "k2")
		record(t, svcB, "k3")
		require.NoError(t, stA.PushContext(t.Context()))

		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		svcB.Run(ctx)
		assert.Equal(t, []string{"k1", "k2", "k3"}, remoteKeys(t, bare))
	})
}

func TestService_History(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		entries := []git.HistoryEntry{{Hash: "abc123", Author: "admin", Operation: "set"}}
		st := &mocks.StorerMock{
			HistoryFunc: func(key string, limit int) ([]git.HistoryEntry, error) { return entries, nil },
		}
		s := git.NewService(st, git.ServiceOpts{})
		result, err := s.History("test-key", 10)
		require.NoError(t, err)
		assert.Equal(t, entries, result)
		assert.Len(t, st.HistoryCalls(), 1)
		assert.Equal(t, "test-key", st.HistoryCalls()[0].Key)
		assert.Equal(t, 10, st.HistoryCalls()[0].Limit)
	})

	t.Run("error propagation", func(t *testing.T) {
		st := &mocks.StorerMock{
			HistoryFunc: func(key string, limit int) ([]git.HistoryEntry, error) {
				return nil, errors.New("history error")
			},
		}
		s := git.NewService(st, git.ServiceOpts{})
		_, err := s.History("test-key", 10)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "history:")
		assert.Contains(t, err.Error(), "history error")
	})
}

func TestService_GetRevision(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		st := &mocks.StorerMock{
			GetRevisionFunc: func(key, rev string) ([]byte, string, error) {
				return []byte("value"), "json", nil
			},
		}
		s := git.NewService(st, git.ServiceOpts{})
		value, format, err := s.GetRevision("test-key", "abc123")
		require.NoError(t, err)
		assert.Equal(t, []byte("value"), value)
		assert.Equal(t, "json", format)
		assert.Len(t, st.GetRevisionCalls(), 1)
		assert.Equal(t, "test-key", st.GetRevisionCalls()[0].Key)
		assert.Equal(t, "abc123", st.GetRevisionCalls()[0].Rev)
	})

	t.Run("error propagation", func(t *testing.T) {
		st := &mocks.StorerMock{
			GetRevisionFunc: func(key, rev string) ([]byte, string, error) {
				return nil, "", errors.New("revision error")
			},
		}
		s := git.NewService(st, git.ServiceOpts{})
		_, _, err := s.GetRevision("test-key", "abc123")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "get revision:")
		assert.Contains(t, err.Error(), "revision error")
	})
}
