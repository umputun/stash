package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/umputun/stash/app/enum"
	"github.com/umputun/stash/app/server/auth"
	"github.com/umputun/stash/app/server/mocks"
	"github.com/umputun/stash/app/store"
	"github.com/umputun/stash/app/validator"
)

func TestServer_HandleGet(t *testing.T) {
	st := &mocks.KVStoreMock{
		GetWithFormatFunc: func(_ context.Context, key string) ([]byte, string, error) {
			switch key {
			case "testkey":
				return []byte("testvalue"), "text", nil
			case "path/to/key":
				return []byte("nested value"), "text", nil
			default:
				return nil, "", store.ErrNotFound
			}
		},
		ListFunc: func(_ context.Context, _ enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
	}
	srv := newTestServer(t, st)

	t.Run("get existing key", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/kv/testkey", http.NoBody)
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "testvalue", rec.Body.String())
		assert.Equal(t, "text/plain", rec.Header().Get("Content-Type"))
	})

	t.Run("get nonexistent key returns 404", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/kv/nonexistent", http.NoBody)
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusNotFound, rec.Code)
	})

	t.Run("get key with slashes", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/kv/path/to/key", http.NoBody)
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "nested value", rec.Body.String())
	})
}

func TestServer_HandleGet_ContentType(t *testing.T) {
	tbl := []struct {
		format, contentType string
	}{
		{"json", "application/json"},
		{"yaml", "application/yaml"},
		{"xml", "application/xml"},
		{"toml", "application/toml"},
		{"hcl", "text/plain"},
		{"ini", "text/plain"},
		{"shell", "text/x-shellscript"},
		{"text", "text/plain"},
		{"", "application/octet-stream"},
	}

	for _, tc := range tbl {
		t.Run(tc.format, func(t *testing.T) {
			st := &mocks.KVStoreMock{
				GetWithFormatFunc: func(context.Context, string) ([]byte, string, error) { return []byte("value"), tc.format, nil },
				ListFunc:          func(_ context.Context, _ enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
			}
			srv := newTestServer(t, st)

			req := httptest.NewRequest(http.MethodGet, "/kv/testkey", http.NoBody)
			rec := httptest.NewRecorder()
			srv.routes().ServeHTTP(rec, req)

			assert.Equal(t, http.StatusOK, rec.Code)
			assert.Equal(t, tc.contentType, rec.Header().Get("Content-Type"))
		})
	}
}

func TestServer_HandleSet(t *testing.T) {
	t.Run("set new key", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			SetFunc:  func(context.Context, string, store.Write) (bool, string, error) { return true, "", nil },
			ListFunc: func(_ context.Context, _ enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
		}
		srv := newTestServer(t, st)

		body := bytes.NewBufferString("newvalue")
		req := httptest.NewRequest(http.MethodPut, "/kv/newkey", body)
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusCreated, rec.Code)
		require.Len(t, st.SetCalls(), 1)
		assert.Equal(t, "newkey", st.SetCalls()[0].Key)
		assert.Equal(t, []byte("newvalue"), st.SetCalls()[0].W.Value)
	})

	t.Run("update existing key", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			SetFunc:  func(context.Context, string, store.Write) (bool, string, error) { return false, "", nil },
			ListFunc: func(_ context.Context, _ enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
		}
		srv := newTestServer(t, st)

		body := bytes.NewBufferString("updated")
		req := httptest.NewRequest(http.MethodPut, "/kv/existing", body)
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		require.Len(t, st.SetCalls(), 1)
		assert.Equal(t, "existing", st.SetCalls()[0].Key)
		assert.Equal(t, []byte("updated"), st.SetCalls()[0].W.Value)
	})

	t.Run("set key with slashes", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			SetFunc:  func(context.Context, string, store.Write) (bool, string, error) { return true, "", nil },
			ListFunc: func(_ context.Context, _ enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
		}
		srv := newTestServer(t, st)

		body := bytes.NewBufferString("nested")
		req := httptest.NewRequest(http.MethodPut, "/kv/a/b/c", body)
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusCreated, rec.Code)
		require.Len(t, st.SetCalls(), 1)
		assert.Equal(t, "a/b/c", st.SetCalls()[0].Key)
		assert.Equal(t, []byte("nested"), st.SetCalls()[0].W.Value)
	})

	t.Run("valid format via header", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			SetFunc:  func(context.Context, string, store.Write) (bool, string, error) { return true, "", nil },
			ListFunc: func(_ context.Context, _ enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
		}
		srv := newTestServer(t, st)

		body := bytes.NewBufferString(`{"key": "value"}`)
		req := httptest.NewRequest(http.MethodPut, "/kv/config", body)
		req.Header.Set("X-Stash-Format", "json")
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusCreated, rec.Code)
		require.Len(t, st.SetCalls(), 1)
		assert.Equal(t, "json", st.SetCalls()[0].W.Format)
	})

	t.Run("valid format via query param", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			SetFunc:  func(context.Context, string, store.Write) (bool, string, error) { return true, "", nil },
			ListFunc: func(_ context.Context, _ enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
		}
		srv := newTestServer(t, st)

		body := bytes.NewBufferString("key: value")
		req := httptest.NewRequest(http.MethodPut, "/kv/config?format=yaml", body)
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusCreated, rec.Code)
		require.Len(t, st.SetCalls(), 1)
		assert.Equal(t, "yaml", st.SetCalls()[0].W.Format)
	})

	t.Run("invalid format defaults to text", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			SetFunc:  func(context.Context, string, store.Write) (bool, string, error) { return true, "", nil },
			ListFunc: func(_ context.Context, _ enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
		}
		srv := newTestServer(t, st)

		body := bytes.NewBufferString("value")
		req := httptest.NewRequest(http.MethodPut, "/kv/config", body)
		req.Header.Set("X-Stash-Format", "invalid-format")
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusCreated, rec.Code)
		require.Len(t, st.SetCalls(), 1)
		assert.Equal(t, "text", st.SetCalls()[0].W.Format)
	})

	t.Run("empty format defaults to text", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			SetFunc:  func(context.Context, string, store.Write) (bool, string, error) { return true, "", nil },
			ListFunc: func(_ context.Context, _ enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
		}
		srv := newTestServer(t, st)

		body := bytes.NewBufferString("value")
		req := httptest.NewRequest(http.MethodPut, "/kv/config", body)
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusCreated, rec.Code)
		require.Len(t, st.SetCalls(), 1)
		assert.Equal(t, "text", st.SetCalls()[0].W.Format)
	})
}

func TestServer_HandleDelete(t *testing.T) {
	t.Run("delete existing key", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			DeleteFunc: func(context.Context, string) error { return nil },
			ListFunc:   func(_ context.Context, _ enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
		}
		srv := newTestServer(t, st)

		req := httptest.NewRequest(http.MethodDelete, "/kv/todelete", http.NoBody)
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusNoContent, rec.Code)
		require.Len(t, st.DeleteCalls(), 1)
		assert.Equal(t, "todelete", st.DeleteCalls()[0].Key)
	})

	t.Run("delete nonexistent key returns 404", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			DeleteFunc: func(context.Context, string) error { return store.ErrNotFound },
			ListFunc:   func(_ context.Context, _ enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
		}
		srv := newTestServer(t, st)

		req := httptest.NewRequest(http.MethodDelete, "/kv/nonexistent", http.NoBody)
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusNotFound, rec.Code)
		require.Len(t, st.DeleteCalls(), 1)
		assert.Equal(t, "nonexistent", st.DeleteCalls()[0].Key)
	})
}

func TestServer_Ping(t *testing.T) {
	st := &mocks.KVStoreMock{
		ListFunc: func(_ context.Context, _ enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
	}
	srv := newTestServer(t, st)

	req := httptest.NewRequest(http.MethodGet, "/ping", http.NoBody)
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "pong", rec.Body.String())
	assert.Equal(t, "text/plain", rec.Header().Get("Content-Type"))

	req = httptest.NewRequest(http.MethodHead, "/ping", http.NoBody)
	rec = httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
}

func TestServer_KeyEndingInPingIsReadable(t *testing.T) {
	var gotKey string
	st := &mocks.KVStoreMock{
		GetWithFormatFunc: func(_ context.Context, key string) ([]byte, string, error) {
			gotKey = key
			return []byte("value"), "text", nil
		},
	}
	srv := newTestServer(t, st)

	for _, path := range []string{"/kv/app/ping", "/kv/ping", "/kv/app/PING"} {
		t.Run(path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, path, http.NoBody)
			rec := httptest.NewRecorder()
			srv.routes().ServeHTTP(rec, req)
			require.Equal(t, http.StatusOK, rec.Code)
			assert.Equal(t, "value", rec.Body.String())
			assert.Equal(t, strings.TrimPrefix(path, "/kv/"), gotKey)
		})
	}
}

func TestServer_AuditUsesMatchedRoute(t *testing.T) {
	st := testSessionStore(t)
	srv, err := New(Deps{Store: st, Validator: validator.NewService(), AuditStore: st},
		Config{Address: ":8080", ReadTimeout: 5 * time.Second, Version: "test", AuditEnabled: true})
	require.NoError(t, err)
	h := srv.routes()

	for _, r := range []struct{ method, path string }{{http.MethodPut, "/kv/subscribe/foo"}, {http.MethodGet, "/kv/history/foo"}} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(r.method, r.path, strings.NewReader("v")))
		require.NotEqual(t, http.StatusNotFound, rec.Code, r.path)
	}

	entries, _, err := st.QueryAudit(context.Background(), store.AuditQuery{Limit: 10})
	require.NoError(t, err)
	keys := make([]string, 0, len(entries))
	for _, e := range entries {
		keys = append(keys, e.Key)
	}
	assert.ElementsMatch(t, []string{"subscribe/foo", "foo"}, keys)
}

func TestServer_HandleGet_InternalError(t *testing.T) {
	st := &mocks.KVStoreMock{
		GetWithFormatFunc: func(context.Context, string) ([]byte, string, error) { return nil, "", errors.New("db error") },
		ListFunc:          func(_ context.Context, _ enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
	}
	srv := newTestServer(t, st)

	req := httptest.NewRequest(http.MethodGet, "/kv/testkey", http.NoBody)
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, req)

	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	require.Len(t, st.GetWithFormatCalls(), 1)
	assert.Equal(t, "testkey", st.GetWithFormatCalls()[0].Key)
}

func TestServer_HandleSet_InternalError(t *testing.T) {
	st := &mocks.KVStoreMock{
		SetFunc: func(context.Context, string, store.Write) (bool, string, error) {
			return false, "", errors.New("db error")
		},
		ListFunc: func(_ context.Context, _ enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
	}
	srv := newTestServer(t, st)

	body := bytes.NewBufferString("value")
	req := httptest.NewRequest(http.MethodPut, "/kv/testkey", body)
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, req)

	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	require.Len(t, st.SetCalls(), 1)
	assert.Equal(t, "testkey", st.SetCalls()[0].Key)
}

func TestServer_HandleDelete_InternalError(t *testing.T) {
	st := &mocks.KVStoreMock{
		DeleteFunc: func(context.Context, string) error { return errors.New("db error") },
		ListFunc:   func(_ context.Context, _ enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
	}
	srv := newTestServer(t, st)

	req := httptest.NewRequest(http.MethodDelete, "/kv/testkey", http.NoBody)
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, req)

	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	require.Len(t, st.DeleteCalls(), 1)
	assert.Equal(t, "testkey", st.DeleteCalls()[0].Key)
}

func TestServer_Handler_BaseURL(t *testing.T) {
	st := &mocks.KVStoreMock{
		GetWithFormatFunc: func(_ context.Context, key string) ([]byte, string, error) {
			if key == "testkey" {
				return []byte("testvalue"), "text", nil
			}
			return nil, "", store.ErrNotFound
		},
		SetFunc:  func(context.Context, string, store.Write) (bool, string, error) { return true, "", nil },
		ListFunc: func(_ context.Context, _ enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
	}

	t.Run("without base URL routes work at root", func(t *testing.T) {
		cfg := Config{Address: ":8080", ReadTimeout: 5 * time.Second, Version: "test", BaseURL: ""}
		srv, err := New(Deps{Store: st, Validator: validator.NewService()}, cfg)
		require.NoError(t, err)

		req := httptest.NewRequest(http.MethodGet, "/kv/testkey", http.NoBody)
		rec := httptest.NewRecorder()
		srv.handler().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "testvalue", rec.Body.String())
	})

	t.Run("with base URL routes work under prefix", func(t *testing.T) {
		cfg := Config{Address: ":8080", ReadTimeout: 5 * time.Second, Version: "test", BaseURL: "/stash"}
		srv, err := New(Deps{Store: st, Validator: validator.NewService()}, cfg)
		require.NoError(t, err)

		req := httptest.NewRequest(http.MethodGet, "/stash/kv/testkey", http.NoBody)
		rec := httptest.NewRecorder()
		srv.handler().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "testvalue", rec.Body.String())
	})

	t.Run("base URL redirects to trailing slash", func(t *testing.T) {
		cfg := Config{Address: ":8080", ReadTimeout: 5 * time.Second, Version: "test", BaseURL: "/stash"}
		srv, err := New(Deps{Store: st, Validator: validator.NewService()}, cfg)
		require.NoError(t, err)

		req := httptest.NewRequest(http.MethodGet, "/stash", http.NoBody)
		rec := httptest.NewRecorder()
		srv.handler().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusMovedPermanently, rec.Code)
		assert.Equal(t, "/stash/", rec.Header().Get("Location"))
	})

	t.Run("with base URL root path still accessible via prefix", func(t *testing.T) {
		cfg := Config{Address: ":8080", ReadTimeout: 5 * time.Second, Version: "test", BaseURL: "/stash"}
		srv, err := New(Deps{Store: st, Validator: validator.NewService()}, cfg)
		require.NoError(t, err)

		req := httptest.NewRequest(http.MethodGet, "/stash/ping", http.NoBody)
		rec := httptest.NewRecorder()
		srv.handler().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "pong", rec.Body.String())
	})

	t.Run("with base URL set correctly passes to KV API", func(t *testing.T) {
		cfg := Config{Address: ":8080", ReadTimeout: 5 * time.Second, Version: "test", BaseURL: "/app/stash"}
		srv, err := New(Deps{Store: st, Validator: validator.NewService()}, cfg)
		require.NoError(t, err)

		body := bytes.NewBufferString("newvalue")
		req := httptest.NewRequest(http.MethodPut, "/app/stash/kv/newkey", body)
		rec := httptest.NewRecorder()
		srv.handler().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusCreated, rec.Code)
		require.Len(t, st.SetCalls(), 1)
		assert.Equal(t, "newkey", st.SetCalls()[0].Key)
	})
}

func TestServer_CrossOriginProtection(t *testing.T) {
	st := &mocks.KVStoreMock{
		SetFunc:  func(_ context.Context, _ string, _ store.Write) (bool, string, error) { return true, "", nil },
		ListFunc: func(_ context.Context, _ enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
		GetWithFormatFunc: func(_ context.Context, _ string) ([]byte, string, error) {
			return nil, "", store.ErrNotFound
		},
	}
	srv := newTestServer(t, st)
	router := srv.routes()

	tests := []struct {
		name          string
		method        string
		path          string
		secFetchSite  string
		origin        string
		host          string
		wantForbidden bool
	}{
		{name: "GET allowed without headers", method: "GET", path: "/kv/foo"},
		{name: "PUT same-origin allowed", method: "PUT", path: "/kv/foo", secFetchSite: "same-origin"},
		{name: "PUT none allowed (direct nav)", method: "PUT", path: "/kv/foo", secFetchSite: "none"},
		{name: "PUT cross-site rejected", method: "PUT", path: "/kv/foo",
			secFetchSite: "cross-site", wantForbidden: true},
		{name: "PUT same-site rejected (subdomain)", method: "PUT", path: "/kv/foo",
			secFetchSite: "same-site", wantForbidden: true},
		{name: "PUT origin matches host allowed", method: "PUT", path: "/kv/foo",
			origin: "http://example.com", host: "example.com"},
		{name: "PUT origin mismatch rejected", method: "PUT", path: "/kv/foo",
			origin: "http://evil.com", host: "example.com", wantForbidden: true},
		{name: "PUT no headers (non-browser) allowed", method: "PUT", path: "/kv/foo"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, tt.path, strings.NewReader("value"))
			if tt.secFetchSite != "" {
				req.Header.Set("Sec-Fetch-Site", tt.secFetchSite)
			}
			if tt.origin != "" {
				req.Header.Set("Origin", tt.origin)
			}
			if tt.host != "" {
				req.Host = tt.host
			}
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if tt.wantForbidden {
				assert.Equal(t, http.StatusForbidden, rec.Code, "should be rejected as cross-origin")
				return
			}
			assert.NotEqual(t, http.StatusForbidden, rec.Code, "should not be rejected as cross-origin")
		})
	}
}

func TestServer_Run(t *testing.T) {
	freeAddr := func(t *testing.T) string {
		t.Helper()
		l, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		addr := l.Addr().String()
		require.NoError(t, l.Close())
		return addr
	}

	t.Run("returns only after an in-flight request finishes", func(t *testing.T) {
		entered, release := make(chan struct{}), make(chan struct{})
		st := &mocks.KVStoreMock{
			SetFunc: func(context.Context, string, store.Write) (bool, string, error) {
				close(entered)
				<-release
				return true, "", nil
			},
		}
		addr := freeAddr(t)
		srv, err := New(Deps{Store: st, Validator: validator.NewService()},
			Config{Address: addr, ReadTimeout: 5 * time.Second, ShutdownTimeout: 10 * time.Second, Version: "test"})
		require.NoError(t, err)

		ctx, cancel := context.WithCancel(t.Context())
		runDone := make(chan error, 1)
		go func() { runDone <- srv.Run(ctx) }()
		require.Eventually(t, func() bool {
			resp, getErr := http.Get("http://" + addr + "/ping")
			if getErr != nil {
				return false
			}
			_ = resp.Body.Close()
			return true
		}, 2*time.Second, 10*time.Millisecond)

		reqDone := make(chan int, 1)
		go func() {
			req, _ := http.NewRequest(http.MethodPut, "http://"+addr+"/kv/k", strings.NewReader("v"))
			resp, reqErr := http.DefaultClient.Do(req)
			if reqErr != nil {
				reqDone <- 0
				return
			}
			_ = resp.Body.Close()
			reqDone <- resp.StatusCode
		}()
		<-entered
		cancel()

		select {
		case runErr := <-runDone:
			t.Fatalf("run returned while a request was still in flight: %v", runErr)
		case <-time.After(100 * time.Millisecond):
		}
		close(release)
		require.NoError(t, <-runDone)
		assert.Equal(t, http.StatusCreated, <-reqDone)
	})

	t.Run("returns the bind error promptly", func(t *testing.T) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		defer l.Close()
		srv, err := New(Deps{Store: &mocks.KVStoreMock{}, Validator: validator.NewService()},
			Config{Address: l.Addr().String(), ReadTimeout: 5 * time.Second, ShutdownTimeout: 10 * time.Second, Version: "test"})
		require.NoError(t, err)

		runDone := make(chan error, 1)
		go func() { runDone <- srv.Run(t.Context()) }()
		select {
		case err := <-runDone:
			require.Error(t, err)
		case <-time.After(2 * time.Second):
			t.Fatal("run did not return the bind error")
		}
	})
}

func TestServer_Notes(t *testing.T) {
	newStore := func() *mocks.KVStoreMock {
		return &mocks.KVStoreMock{
			GetInfoFunc: func(_ context.Context, key string) (store.KeyInfo, error) {
				return store.KeyInfo{Key: key, Notes: "rotate monthly"}, nil
			},
			SetNotesFunc: func(context.Context, string, string, time.Time) (store.Entry, error) {
				return store.Entry{Value: []byte("v"), Format: "text"}, nil
			},
		}
	}

	t.Run("get and set without auth", func(t *testing.T) {
		st := newStore()
		srv := newTestServer(t, st)

		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/notes/app/db", http.NoBody))
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "rotate monthly", rec.Body.String())

		rec = httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/notes/app/db", strings.NewReader("new note")))
		assert.Equal(t, http.StatusOK, rec.Code)
		require.Len(t, st.SetNotesCalls(), 1)
		assert.Equal(t, "app/db", st.SetNotesCalls()[0].Key)
		assert.Equal(t, "new note", st.SetNotesCalls()[0].Notes)
	})

	t.Run("token permissions apply to notes", func(t *testing.T) {
		authSvc := testAuthService(t, `tokens:
  - token: "readtoken"
    permissions:
      - prefix: "app/*"
        access: r
`)
		tests := []struct {
			name     string
			method   string
			path     string
			token    string
			wantCode int
		}{
			{name: "read allowed", method: http.MethodGet, path: "/notes/app/db", token: "readtoken", wantCode: http.StatusOK},
			{name: "write denied", method: http.MethodPut, path: "/notes/app/db", token: "readtoken", wantCode: http.StatusForbidden},
			{name: "other prefix denied", method: http.MethodGet, path: "/notes/db/host", token: "readtoken",
				wantCode: http.StatusForbidden},
			{name: "no token", method: http.MethodGet, path: "/notes/app/db", wantCode: http.StatusUnauthorized},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				st := newStore()
				srv, err := New(Deps{Store: st, Validator: validator.NewService(), Auth: authSvc}, Config{
					Address: ":8080", ReadTimeout: 5 * time.Second, Version: "test",
				})
				require.NoError(t, err)

				req := httptest.NewRequest(tc.method, tc.path, strings.NewReader("note"))
				if tc.token != "" {
					req.Header.Set("Authorization", "Bearer "+tc.token)
				}
				rec := httptest.NewRecorder()
				srv.routes().ServeHTTP(rec, req)

				assert.Equal(t, tc.wantCode, rec.Code)
				assert.Empty(t, st.SetNotesCalls())
			})
		}
	})
}

func newTestServer(t *testing.T, st KVStore) *Server {
	t.Helper()
	srv, err := New(Deps{Store: st, Validator: validator.NewService()}, Config{Address: ":8080", ReadTimeout: 5 * time.Second, Version: "test"})
	require.NoError(t, err)
	return srv
}

// testSessionStore creates an in-memory SQLite store for testing session operations.
func testSessionStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.New(":memory:")
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// testAuthService creates an auth service from config string for testing.
func testAuthService(t *testing.T, authConfig string) *auth.Service {
	t.Helper()
	tmpDir := t.TempDir()
	authFile := tmpDir + "/auth.yml"
	require.NoError(t, os.WriteFile(authFile, []byte(authConfig), 0o600))
	svc, err := auth.New(authFile, time.Hour, false, testSessionStore(t), nil)
	require.NoError(t, err)
	return svc
}

func TestServer_HandleList(t *testing.T) {
	now := time.Now()
	testKeys := []store.KeyInfo{
		{Key: "app/config", Size: 100, Format: "json", CreatedAt: now, UpdatedAt: now},
		{Key: "app/secret", Size: 50, Format: "text", CreatedAt: now, UpdatedAt: now},
		{Key: "db/host", Size: 20, Format: "text", CreatedAt: now, UpdatedAt: now},
	}

	t.Run("list all keys without auth", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			ListFunc: func(_ context.Context, _ enum.SecretsFilter) ([]store.KeyInfo, error) { return testKeys, nil },
		}
		srv := newTestServer(t, st)

		req := httptest.NewRequest(http.MethodGet, "/kv/", http.NoBody)
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Body.String(), `"key":"app/config"`)
		assert.Contains(t, rec.Body.String(), `"key":"app/secret"`)
		assert.Contains(t, rec.Body.String(), `"key":"db/host"`)
	})

	t.Run("list keys with prefix filter", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			ListFunc: func(_ context.Context, _ enum.SecretsFilter) ([]store.KeyInfo, error) { return testKeys, nil },
		}
		srv := newTestServer(t, st)

		req := httptest.NewRequest(http.MethodGet, "/kv/?prefix=app/", http.NoBody)
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Body.String(), `"key":"app/config"`)
		assert.Contains(t, rec.Body.String(), `"key":"app/secret"`)
		assert.NotContains(t, rec.Body.String(), `"key":"db/host"`)
	})

	t.Run("list empty keys", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			ListFunc: func(_ context.Context, _ enum.SecretsFilter) ([]store.KeyInfo, error) { return []store.KeyInfo{}, nil },
		}
		srv := newTestServer(t, st)

		req := httptest.NewRequest(http.MethodGet, "/kv/", http.NoBody)
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "[]\n", rec.Body.String())
	})

	t.Run("list returns internal error", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			ListFunc: func(_ context.Context, _ enum.SecretsFilter) ([]store.KeyInfo, error) {
				return nil, errors.New("db error")
			},
		}
		srv := newTestServer(t, st)

		req := httptest.NewRequest(http.MethodGet, "/kv/", http.NoBody)
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusInternalServerError, rec.Code)
	})
}

func TestServer_HandleList_WithAuth(t *testing.T) {
	now := time.Now()
	testKeys := []store.KeyInfo{
		{Key: "app/config", Size: 100, Format: "json", CreatedAt: now, UpdatedAt: now},
		{Key: "app/secret", Size: 50, Format: "text", CreatedAt: now, UpdatedAt: now},
		{Key: "db/host", Size: 20, Format: "text", CreatedAt: now, UpdatedAt: now},
	}

	t.Run("list with token auth filters by permission", func(t *testing.T) {
		authConfig := `tokens:
  - token: "apptoken"
    permissions:
      - prefix: "app/*"
        access: r
`
		authSvc := testAuthService(t, authConfig)
		st := &mocks.KVStoreMock{
			ListFunc: func(_ context.Context, _ enum.SecretsFilter) ([]store.KeyInfo, error) { return testKeys, nil },
		}
		srv, err := New(Deps{Store: st, Validator: validator.NewService(), Auth: authSvc}, Config{
			Address: ":8080", ReadTimeout: 5 * time.Second, Version: "test",
		})
		require.NoError(t, err)

		req := httptest.NewRequest(http.MethodGet, "/kv/", http.NoBody)
		req.Header.Set("Authorization", "Bearer apptoken")
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Body.String(), `"key":"app/config"`)
		assert.Contains(t, rec.Body.String(), `"key":"app/secret"`)
		assert.NotContains(t, rec.Body.String(), `"key":"db/host"`) // no permission
	})

	t.Run("list with invalid token returns 401", func(t *testing.T) {
		authConfig := `tokens:
  - token: "validtoken"
    permissions:
      - prefix: "*"
        access: r
`
		authSvc := testAuthService(t, authConfig)
		st := &mocks.KVStoreMock{
			ListFunc: func(_ context.Context, _ enum.SecretsFilter) ([]store.KeyInfo, error) { return testKeys, nil },
		}
		srv, err := New(Deps{Store: st, Validator: validator.NewService(), Auth: authSvc}, Config{
			Address: ":8080", ReadTimeout: 5 * time.Second, Version: "test",
		})
		require.NoError(t, err)

		req := httptest.NewRequest(http.MethodGet, "/kv/", http.NoBody)
		req.Header.Set("Authorization", "Bearer invalidtoken")
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusUnauthorized, rec.Code)
	})

	t.Run("list with session auth filters by user permission", func(t *testing.T) {
		// bcrypt hash for "password123"
		authConfig := `users:
  - name: "dbadmin"
    password: "$2a$10$C615A0mfUEFBupj9qcqhiuBEyf60EqrsakB90CozUoSON8d2Dc1uS"
    permissions:
      - prefix: "db/*"
        access: rw
`
		authSvc := testAuthService(t, authConfig)
		st := &mocks.KVStoreMock{
			ListFunc: func(_ context.Context, _ enum.SecretsFilter) ([]store.KeyInfo, error) { return testKeys, nil },
		}
		srv, err := New(Deps{Store: st, Validator: validator.NewService(), Auth: authSvc}, Config{
			Address: ":8080", ReadTimeout: 5 * time.Second, Version: "test",
		})
		require.NoError(t, err)

		// create session for user
		sessionToken, err := authSvc.CreateSession(t.Context(), "dbadmin")
		require.NoError(t, err)

		req := httptest.NewRequest(http.MethodGet, "/kv/", http.NoBody)
		req.AddCookie(&http.Cookie{Name: "stash-auth", Value: sessionToken})
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.NotContains(t, rec.Body.String(), `"key":"app/config"`) // no permission
		assert.NotContains(t, rec.Body.String(), `"key":"app/secret"`) // no permission
		assert.Contains(t, rec.Body.String(), `"key":"db/host"`)       // has permission
	})

	t.Run("list with public access returns filtered keys", func(t *testing.T) {
		authConfig := `tokens:
  - token: "*"
    permissions:
      - prefix: "app/*"
        access: r
`
		authSvc := testAuthService(t, authConfig)
		st := &mocks.KVStoreMock{
			ListFunc: func(_ context.Context, _ enum.SecretsFilter) ([]store.KeyInfo, error) { return testKeys, nil },
		}
		srv, err := New(Deps{Store: st, Validator: validator.NewService(), Auth: authSvc}, Config{
			Address: ":8080", ReadTimeout: 5 * time.Second, Version: "test",
		})
		require.NoError(t, err)

		// no auth header - should use public access
		req := httptest.NewRequest(http.MethodGet, "/kv/", http.NoBody)
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Body.String(), `"key":"app/config"`)
		assert.Contains(t, rec.Body.String(), `"key":"app/secret"`)
		assert.NotContains(t, rec.Body.String(), `"key":"db/host"`) // no public permission
	})

	t.Run("admin token sees all keys even with public ACL configured", func(t *testing.T) {
		// both public (limited) and admin (full) tokens configured
		authConfig := `tokens:
  - token: "*"
    permissions:
      - prefix: "app/*"
        access: r
  - token: "admintoken"
    permissions:
      - prefix: "*"
        access: rw
`
		authSvc := testAuthService(t, authConfig)
		st := &mocks.KVStoreMock{
			ListFunc: func(_ context.Context, _ enum.SecretsFilter) ([]store.KeyInfo, error) { return testKeys, nil },
		}
		srv, err := New(Deps{Store: st, Validator: validator.NewService(), Auth: authSvc}, Config{
			Address: ":8080", ReadTimeout: 5 * time.Second, Version: "test",
		})
		require.NoError(t, err)

		// admin token should see ALL keys, not just public subset
		req := httptest.NewRequest(http.MethodGet, "/kv/", http.NoBody)
		req.Header.Set("Authorization", "Bearer admintoken")
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Body.String(), `"key":"app/config"`)
		assert.Contains(t, rec.Body.String(), `"key":"app/secret"`)
		assert.Contains(t, rec.Body.String(), `"key":"db/host"`) // admin sees everything
	})
}

func TestServer_ProxyHeaders(t *testing.T) {
	st := &mocks.KVStoreMock{
		ListFunc: func(_ context.Context, _ enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
	}
	newServer := func(t *testing.T, proxies ...string) *Server {
		t.Helper()
		srv, err := New(Deps{Store: st, Validator: validator.NewService()}, Config{
			Address: ":8080", ReadTimeout: 5 * time.Second, Version: "test", TrustedProxies: proxies,
		})
		require.NoError(t, err)
		return srv
	}
	echo := func(srv *Server) http.Handler {
		return srv.proxyHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(r.Header.Get("X-Forwarded-For") + "|" + r.Header.Get("X-Real-IP") + "|" + r.Header.Get("CF-Connecting-IP")))
		}))
	}

	tests := []struct {
		name    string
		proxies []string
		peer    string
		want    string
	}{
		{"no trusted proxies strips headers", nil, "203.0.113.5:1234", "||"},
		{"untrusted peer strips headers", []string{"10.0.0.0/8"}, "203.0.113.5:1234", "||"},
		{"peer in trusted cidr keeps headers", []string{"10.0.0.0/8"}, "10.1.2.3:1234", "8.8.8.8|9.9.9.9|7.7.7.7"},
		{"peer matching bare ip keeps headers", []string{"127.0.0.1"}, "127.0.0.1:1234", "8.8.8.8|9.9.9.9|7.7.7.7"},
		{"ipv6 peer matching bare ip keeps headers", []string{"::1"}, "[::1]:1234", "8.8.8.8|9.9.9.9|7.7.7.7"},
		{"comma-separated cli value is split", []string{"127.0.0.1,::1,10.0.0.0/8"}, "10.1.2.3:1234", "8.8.8.8|9.9.9.9|7.7.7.7"},
		{"unparsable peer strips headers", []string{"10.0.0.0/8"}, "garbage", "||"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/ping", http.NoBody)
			req.RemoteAddr = tc.peer
			req.Header.Set("X-Forwarded-For", "8.8.8.8")
			req.Header.Set("X-Real-IP", "9.9.9.9")
			req.Header.Set("CF-Connecting-IP", "7.7.7.7")
			rec := httptest.NewRecorder()
			echo(newServer(t, tc.proxies...)).ServeHTTP(rec, req)
			assert.Equal(t, tc.want, rec.Body.String())
		})
	}

	t.Run("invalid entry rejected", func(t *testing.T) {
		_, err := New(Deps{Store: st, Validator: validator.NewService()}, Config{
			Address: ":8080", ReadTimeout: 5 * time.Second, Version: "test", TrustedProxies: []string{"not-an-ip"},
		})
		require.ErrorContains(t, err, "invalid trusted proxy")
	})

	t.Run("spoofed header does not reach the rate limiter", func(t *testing.T) {
		srv, err := New(Deps{Store: st, Validator: validator.NewService()}, Config{
			Address: ":8080", ReadTimeout: 5 * time.Second, Version: "test", RequestsPerSec: 2,
		})
		require.NoError(t, err)
		routes := srv.routes()
		var last int
		for i := range 5 {
			req := httptest.NewRequest(http.MethodGet, "/ping", http.NoBody)
			req.RemoteAddr = "203.0.113.5:1234"
			req.Header.Set("X-Forwarded-For", fmt.Sprintf("8.8.8.%d", i))
			rec := httptest.NewRecorder()
			routes.ServeHTTP(rec, req)
			last = rec.Code
		}
		assert.Equal(t, http.StatusTooManyRequests, last)
	})
}

func TestServer_RateLimiterBelowOne(t *testing.T) {
	st := &mocks.KVStoreMock{
		ListFunc: func(_ context.Context, _ enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
	}
	srv, err := New(Deps{Store: st, Validator: validator.NewService()}, Config{
		Address: ":8080", ReadTimeout: 5 * time.Second, Version: "test", RequestsPerSec: 0.5,
	})
	require.NoError(t, err)
	routes := srv.routes()
	codes := make([]int, 0, 2)
	for range 2 {
		req := httptest.NewRequest(http.MethodGet, "/ping", http.NoBody)
		req.RemoteAddr = "203.0.113.5:1234"
		rec := httptest.NewRecorder()
		routes.ServeHTTP(rec, req)
		codes = append(codes, rec.Code)
	}
	assert.Equal(t, []int{http.StatusOK, http.StatusTooManyRequests}, codes)
}

func TestServer_LimitHelpers(t *testing.T) {
	st := &mocks.KVStoreMock{
		ListFunc: func(_ context.Context, _ enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
	}

	t.Run("defaults when not configured", func(t *testing.T) {
		srv, err := New(Deps{Store: st, Validator: validator.NewService()}, Config{
			Address: ":8080", ReadTimeout: 5 * time.Second, Version: "test",
		})
		require.NoError(t, err)
		assert.Equal(t, int64(1024*1024), srv.bodySizeLimit())
		assert.InDelta(t, 100.0, srv.requestsPerSec(), 0.001)
		assert.Equal(t, int64(1000), srv.maxConcurrent())
		assert.Equal(t, int64(5), srv.loginConcurrency())
	})

	t.Run("uses configured values", func(t *testing.T) {
		srv, err := New(Deps{Store: st, Validator: validator.NewService()}, Config{
			Address:          ":8080",
			ReadTimeout:      5 * time.Second,
			Version:          "test",
			BodySizeLimit:    500,
			RequestsPerSec:   50.5,
			MaxConcurrent:    200,
			LoginConcurrency: 3,
		})
		require.NoError(t, err)
		assert.Equal(t, int64(500), srv.bodySizeLimit())
		assert.InDelta(t, 50.5, srv.requestsPerSec(), 0.001)
		assert.Equal(t, int64(200), srv.maxConcurrent())
		assert.Equal(t, int64(3), srv.loginConcurrency())
	})
}
