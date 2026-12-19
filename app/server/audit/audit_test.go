package audit

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/umputun/stash/app/enum"
	"github.com/umputun/stash/app/server/audit/mocks"
	"github.com/umputun/stash/app/store"
)

func TestResponseCapture(t *testing.T) {
	t.Run("captures status and bytes", func(t *testing.T) {
		rec := httptest.NewRecorder()
		rc := newResponseCapture(rec)

		rc.WriteHeader(http.StatusCreated)
		n, err := rc.Write([]byte("hello world"))

		require.NoError(t, err)
		assert.Equal(t, 11, n)
		assert.Equal(t, http.StatusCreated, rc.status)
		assert.Equal(t, 11, rc.bytesWritten)
		assert.Equal(t, "hello world", rec.Body.String())
	})

	t.Run("default status is 200", func(t *testing.T) {
		rec := httptest.NewRecorder()
		rc := newResponseCapture(rec)

		_, _ = rc.Write([]byte("test"))

		assert.Equal(t, http.StatusOK, rc.status)
	})

	t.Run("unwrap returns underlying writer", func(t *testing.T) {
		rec := httptest.NewRecorder()
		rc := newResponseCapture(rec)

		assert.Equal(t, rec, rc.Unwrap())
	})

	t.Run("flush delegates to underlying flusher", func(t *testing.T) {
		rec := httptest.NewRecorder()
		rc := newResponseCapture(rec)

		// httptest.ResponseRecorder implements http.Flusher, so Flush should work
		rc.Flush() // should not panic
		assert.True(t, rec.Flushed)
	})

	t.Run("hijack returns error for non-hijacker", func(t *testing.T) {
		rec := httptest.NewRecorder() // doesn't implement http.Hijacker
		rc := newResponseCapture(rec)

		conn, rw, err := rc.Hijack()

		assert.Nil(t, conn)
		assert.Nil(t, rw)
		assert.EqualError(t, err, "ResponseWriter does not implement http.Hijacker")
	})

	t.Run("accumulates bytes across multiple writes", func(t *testing.T) {
		rec := httptest.NewRecorder()
		rc := newResponseCapture(rec)

		_, _ = rc.Write([]byte("first"))
		_, _ = rc.Write([]byte("second"))
		_, _ = rc.Write([]byte("third"))

		assert.Equal(t, 16, rc.bytesWritten) // 5 + 6 + 5
	})
}

func TestNoopMiddleware(t *testing.T) {
	t.Run("passes through unchanged", func(t *testing.T) {
		handlerCalled := false
		innerHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			handlerCalled = true
			w.WriteHeader(http.StatusTeapot)
			_, _ = w.Write([]byte("I'm a teapot"))
		})

		handler := NoopMiddleware(innerHandler)

		req := httptest.NewRequest(http.MethodGet, "/kv/test", http.NoBody)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		assert.True(t, handlerCalled)
		assert.Equal(t, http.StatusTeapot, rec.Code)
		assert.Equal(t, "I'm a teapot", rec.Body.String())
	})
}

func TestMiddleware(t *testing.T) {
	t.Run("logs audit entry for kv GET", func(t *testing.T) {
		var capturedEntry store.AuditEntry
		auditStore := &mocks.StoreMock{
			LogAuditFunc: func(_ context.Context, entry store.AuditEntry) error {
				capturedEntry = entry
				return nil
			},
		}

		auth := &mocks.AuthMock{
			GetRequestActorFunc: func(_ *http.Request) (string, string) {
				return "user", "testuser"
			},
			IsRequestAdminFunc: func(_ *http.Request) bool { return false },
		}
		middleware := Middleware(auditStore, auth)

		handler := middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("value data"))
		}))

		req := httptest.NewRequest(http.MethodGet, "/kv/app/config", http.NoBody)
		req.SetPathValue("key", "app/config")
		req.AddCookie(&http.Cookie{Name: "stash-auth", Value: "test-session"})
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		require.Len(t, auditStore.LogAuditCalls(), 1)
		assert.Equal(t, "app/config", capturedEntry.Key)
		assert.Equal(t, enum.AuditActionRead, capturedEntry.Action)
		assert.Equal(t, enum.AuditResultSuccess, capturedEntry.Result)
		assert.Equal(t, "testuser", capturedEntry.Actor)
		assert.Equal(t, enum.ActorTypeUser, capturedEntry.ActorType)
		require.NotNil(t, capturedEntry.ValueSize)
		assert.Equal(t, 10, *capturedEntry.ValueSize)
	})

	t.Run("logs audit entry for kv PUT", func(t *testing.T) {
		var capturedEntry store.AuditEntry
		auditStore := &mocks.StoreMock{
			LogAuditFunc: func(_ context.Context, entry store.AuditEntry) error {
				capturedEntry = entry
				return nil
			},
		}

		auth := &mocks.AuthMock{
			GetRequestActorFunc: func(_ *http.Request) (string, string) {
				return "token", "token:myto****"
			},
			IsRequestAdminFunc: func(_ *http.Request) bool { return false },
		}
		middleware := Middleware(auditStore, auth)

		handler := middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

		req := httptest.NewRequest(http.MethodPut, "/kv/app/config", http.NoBody)
		req.SetPathValue("key", "app/config")
		req.Header.Set("Authorization", "Bearer mytoken12345")
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		require.Len(t, auditStore.LogAuditCalls(), 1)
		assert.Equal(t, "app/config", capturedEntry.Key)
		assert.Equal(t, enum.AuditActionUpdate, capturedEntry.Action)
		assert.Equal(t, enum.AuditResultSuccess, capturedEntry.Result)
		assert.Equal(t, "token:myto****", capturedEntry.Actor)
		assert.Equal(t, enum.ActorTypeToken, capturedEntry.ActorType)
	})

	t.Run("logs notes requests against their key", func(t *testing.T) {
		tests := []struct {
			method     string
			wantAction enum.AuditAction
		}{
			{method: http.MethodGet, wantAction: enum.AuditActionRead},
			{method: http.MethodPut, wantAction: enum.AuditActionUpdate},
		}
		for _, tc := range tests {
			t.Run(tc.method, func(t *testing.T) {
				auditStore := &mocks.StoreMock{LogAuditFunc: func(context.Context, store.AuditEntry) error { return nil }}
				handler := Middleware(auditStore, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte("note text"))
				}))

				req := httptest.NewRequest(tc.method, "/notes/app/config", http.NoBody)
				req.SetPathValue("key", "app/config")
				handler.ServeHTTP(httptest.NewRecorder(), req)

				require.Len(t, auditStore.LogAuditCalls(), 1)
				entry := auditStore.LogAuditCalls()[0].Entry
				assert.Equal(t, "app/config", entry.Key)
				assert.Equal(t, tc.wantAction, entry.Action)
				assert.Equal(t, enum.AuditResultSuccess, entry.Result)
				assert.Nil(t, entry.ValueSize)
			})
		}
	})

	t.Run("logs audit entry for kv DELETE", func(t *testing.T) {
		var capturedEntry store.AuditEntry
		auditStore := &mocks.StoreMock{
			LogAuditFunc: func(_ context.Context, entry store.AuditEntry) error {
				capturedEntry = entry
				return nil
			},
		}

		middleware := Middleware(auditStore, nil)

		handler := middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))

		req := httptest.NewRequest(http.MethodDelete, "/kv/app/config", http.NoBody)
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		require.Len(t, auditStore.LogAuditCalls(), 1)
		assert.Equal(t, enum.AuditActionDelete, capturedEntry.Action)
		assert.Equal(t, enum.AuditResultSuccess, capturedEntry.Result)
		assert.Equal(t, "anonymous", capturedEntry.Actor)
		assert.Equal(t, enum.ActorTypePublic, capturedEntry.ActorType)
		assert.Nil(t, capturedEntry.ValueSize) // no value size for delete
	})

	t.Run("logs audit entry for kv PUT create", func(t *testing.T) {
		var capturedEntry store.AuditEntry
		auditStore := &mocks.StoreMock{
			LogAuditFunc: func(_ context.Context, entry store.AuditEntry) error {
				capturedEntry = entry
				return nil
			},
		}

		middleware := Middleware(auditStore, nil)

		handler := middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusCreated)
		}))

		req := httptest.NewRequest(http.MethodPut, "/kv/new/key", strings.NewReader("new value"))
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		require.Len(t, auditStore.LogAuditCalls(), 1)
		assert.Equal(t, enum.AuditActionCreate, capturedEntry.Action)
		assert.Equal(t, enum.AuditResultSuccess, capturedEntry.Result)
		require.NotNil(t, capturedEntry.ValueSize)
		assert.Equal(t, 9, *capturedEntry.ValueSize)
	})

	t.Run("skips non-kv routes", func(t *testing.T) {
		auditStore := &mocks.StoreMock{
			LogAuditFunc: func(_ context.Context, _ store.AuditEntry) error {
				return nil
			},
		}

		middleware := Middleware(auditStore, nil)

		handler := middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

		req := httptest.NewRequest(http.MethodGet, "/other/path", http.NoBody)
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		assert.Empty(t, auditStore.LogAuditCalls())
	})

	t.Run("skips kv list operation", func(t *testing.T) {
		auditStore := &mocks.StoreMock{
			LogAuditFunc: func(_ context.Context, _ store.AuditEntry) error {
				return nil
			},
		}

		middleware := Middleware(auditStore, nil)

		handler := middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

		// test /kv
		req := httptest.NewRequest(http.MethodGet, "/kv", http.NoBody)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		assert.Empty(t, auditStore.LogAuditCalls())

		// test /kv/
		req = httptest.NewRequest(http.MethodGet, "/kv/", http.NoBody)
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		assert.Empty(t, auditStore.LogAuditCalls())
	})

	t.Run("logs failed requests", func(t *testing.T) {
		var capturedEntry store.AuditEntry
		auditStore := &mocks.StoreMock{
			LogAuditFunc: func(_ context.Context, entry store.AuditEntry) error {
				capturedEntry = entry
				return nil
			},
		}

		middleware := Middleware(auditStore, nil)

		handler := middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		}))

		req := httptest.NewRequest(http.MethodGet, "/kv/missing/key", http.NoBody)
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		require.Len(t, auditStore.LogAuditCalls(), 1)
		assert.Equal(t, enum.AuditActionRead, capturedEntry.Action)
		assert.Equal(t, enum.AuditResultNotFound, capturedEntry.Result)
		assert.Nil(t, capturedEntry.ValueSize)
	})

	t.Run("logs forbidden requests", func(t *testing.T) {
		var capturedEntry store.AuditEntry
		auditStore := &mocks.StoreMock{
			LogAuditFunc: func(_ context.Context, entry store.AuditEntry) error {
				capturedEntry = entry
				return nil
			},
		}

		middleware := Middleware(auditStore, nil)

		handler := middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusForbidden)
		}))

		req := httptest.NewRequest(http.MethodPut, "/kv/restricted/key", http.NoBody)
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		require.Len(t, auditStore.LogAuditCalls(), 1)
		assert.Equal(t, enum.AuditActionUpdate, capturedEntry.Action)
		assert.Equal(t, enum.AuditResultDenied, capturedEntry.Result)
	})

	t.Run("normalizes key path", func(t *testing.T) {
		var capturedEntry store.AuditEntry
		auditStore := &mocks.StoreMock{
			LogAuditFunc: func(_ context.Context, entry store.AuditEntry) error {
				capturedEntry = entry
				return nil
			},
		}

		middleware := Middleware(auditStore, nil)

		handler := middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

		req := httptest.NewRequest(http.MethodGet, "/kv//app///config/", http.NoBody)
		req.SetPathValue("key", "/app///config/")
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		require.Len(t, auditStore.LogAuditCalls(), 1)
		assert.Equal(t, "app///config", capturedEntry.Key) // only leading/trailing slashes trimmed
	})

	t.Run("continues on LogAudit error", func(t *testing.T) {
		auditStore := &mocks.StoreMock{
			LogAuditFunc: func(_ context.Context, _ store.AuditEntry) error {
				return assert.AnError // simulate storage failure
			},
		}

		middleware := Middleware(auditStore, nil)

		handlerCalled := false
		handler := middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			handlerCalled = true
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("response"))
		}))

		req := httptest.NewRequest(http.MethodGet, "/kv/test/key", http.NoBody)
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		// handler should still execute and return response
		assert.True(t, handlerCalled)
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "response", rec.Body.String())
		// LogAudit should have been called
		require.Len(t, auditStore.LogAuditCalls(), 1)
	})

	t.Run("captures user agent and request id", func(t *testing.T) {
		var capturedEntry store.AuditEntry
		auditStore := &mocks.StoreMock{
			LogAuditFunc: func(_ context.Context, entry store.AuditEntry) error {
				capturedEntry = entry
				return nil
			},
		}

		middleware := Middleware(auditStore, nil)

		handler := middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

		req := httptest.NewRequest(http.MethodGet, "/kv/test/key", http.NoBody)
		req.Header.Set("User-Agent", "test-agent/1.0")
		req.Header.Set("X-Request-ID", "req-12345")
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		require.Len(t, auditStore.LogAuditCalls(), 1)
		assert.Equal(t, "test-agent/1.0", capturedEntry.UserAgent)
		assert.Equal(t, "req-12345", capturedEntry.RequestID)
		assert.False(t, capturedEntry.Timestamp.IsZero())
	})
}

func TestMiddleware_UsesMatchedRoute(t *testing.T) {
	tbl := []struct {
		name, method, path string
		wantLogged, noSize bool
		wantKey            string
	}{
		{name: "subscription stream skipped", method: http.MethodGet, path: "/kv/subscribe/foo"},
		{name: "write to key under subscribe logged", method: http.MethodPut, path: "/kv/subscribe/foo", wantLogged: true, wantKey: "subscribe/foo"},
		{name: "history write logs the full key", method: http.MethodPut, path: "/kv/history/foo", wantLogged: true, wantKey: "history/foo"},
		{name: "delete of key under subscribe logged", method: http.MethodDelete, path: "/kv/subscribe/foo", wantLogged: true, wantKey: "subscribe/foo", noSize: true},
		{name: "escaped read of key under subscribe logged", method: http.MethodGet, path: "/kv/subscribe%2Ffoo", wantLogged: true, wantKey: "subscribe/foo"},
		{name: "history read logs the key it reads", method: http.MethodGet, path: "/kv/history/foo", wantLogged: true, wantKey: "foo", noSize: true},
		{name: "escaped read of key under history logged", method: http.MethodGet, path: "/kv/history%2Ffoo", wantLogged: true, wantKey: "history/foo"},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			auditStore := &mocks.StoreMock{LogAuditFunc: func(context.Context, store.AuditEntry) error { return nil }}
			mw := Middleware(auditStore, nil)
			ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPut {
					_, _ = io.ReadAll(r.Body)
					return
				}
				_, _ = w.Write([]byte("body"))
			})
			mux := http.NewServeMux()
			for _, p := range []string{"GET /kv/history/{key...}", "GET /kv/subscribe/{key...}", "GET /kv/{key...}", "PUT /kv/{key...}", "DELETE /kv/{key...}"} {
				mux.Handle(p, mw(ok))
			}

			body := io.Reader(http.NoBody)
			if tt.method == http.MethodPut {
				body = strings.NewReader("valu")
			}
			mux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(tt.method, tt.path, body))

			if !tt.wantLogged {
				assert.Empty(t, auditStore.LogAuditCalls())
				return
			}
			require.Len(t, auditStore.LogAuditCalls(), 1)
			entry := auditStore.LogAuditCalls()[0].Entry
			assert.Equal(t, tt.wantKey, entry.Key)
			if tt.noSize {
				assert.Nil(t, entry.ValueSize)
				return
			}
			require.NotNil(t, entry.ValueSize)
			assert.Equal(t, 4, *entry.ValueSize)
		})
	}
}

func TestMiddleware_LogsAfterRequestCanceled(t *testing.T) {
	for _, path := range []string{"/kv/app/config", "/notes/app/config"} {
		t.Run(path, func(t *testing.T) {
			var logCtxErr error
			auditStore := &mocks.StoreMock{LogAuditFunc: func(ctx context.Context, _ store.AuditEntry) error {
				logCtxErr = ctx.Err()
				return nil
			}}
			auth := &mocks.AuthMock{GetRequestActorFunc: func(r *http.Request) (string, string) {
				if r.Context().Err() != nil {
					return "public", ""
				}
				return "user", "alice"
			}}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			handler := Middleware(auditStore, auth)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				cancel()
				w.WriteHeader(http.StatusOK)
			}))

			req := httptest.NewRequestWithContext(ctx, http.MethodPut, path, strings.NewReader("v"))
			req.SetPathValue("key", "app/config")
			handler.ServeHTTP(httptest.NewRecorder(), req)

			require.Len(t, auditStore.LogAuditCalls(), 1)
			require.NoError(t, logCtxErr)
			entry := auditStore.LogAuditCalls()[0].Entry
			assert.Equal(t, "alice", entry.Actor)
			assert.Equal(t, enum.ActorTypeUser, entry.ActorType)
		})
	}
}
