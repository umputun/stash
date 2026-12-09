package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/umputun/stash/app/enum"
	"github.com/umputun/stash/app/git"
	"github.com/umputun/stash/app/server/api/mocks"
	"github.com/umputun/stash/app/store"
)

func TestHandler_HandleList(t *testing.T) {
	t.Run("returns all keys", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			ListFunc: func(_ context.Context, filter enum.SecretsFilter) ([]store.KeyInfo, error) {
				assert.Equal(t, enum.SecretsFilterAll, filter, "filter should be All for no filter")
				return []store.KeyInfo{
					{Key: "alpha", Size: 50},
					{Key: "beta", Size: 100},
				}, nil
			},
		}
		auth := &mocks.AuthProviderMock{
			EnabledFunc: func() bool { return false },
		}
		h := newTestHandler(t, st, auth)

		req := httptest.NewRequest(http.MethodGet, "/kv/", http.NoBody)
		rec := httptest.NewRecorder()
		h.handleList(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Body.String(), "alpha")
		assert.Contains(t, rec.Body.String(), "beta")
	})

	t.Run("filters by prefix", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			ListFunc: func(_ context.Context, filter enum.SecretsFilter) ([]store.KeyInfo, error) {
				return []store.KeyInfo{
					{Key: "app/config", Size: 50},
					{Key: "app/db", Size: 100},
					{Key: "other/key", Size: 30},
				}, nil
			},
		}
		auth := &mocks.AuthProviderMock{
			EnabledFunc: func() bool { return false },
		}
		h := newTestHandler(t, st, auth)

		req := httptest.NewRequest(http.MethodGet, "/kv/?prefix=app/", http.NoBody)
		rec := httptest.NewRecorder()
		h.handleList(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		body := rec.Body.String()
		assert.Contains(t, body, "app/config")
		assert.Contains(t, body, "app/db")
		assert.NotContains(t, body, "other/key")
	})

	t.Run("filters secrets only", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			ListFunc: func(_ context.Context, filter enum.SecretsFilter) ([]store.KeyInfo, error) {
				assert.Equal(t, enum.SecretsFilterSecretsOnly, filter, "filter should be SecretsOnly")
				return []store.KeyInfo{
					{Key: "secrets/db", Size: 50, Secret: true},
				}, nil
			},
		}
		auth := &mocks.AuthProviderMock{
			EnabledFunc: func() bool { return false },
		}
		h := newTestHandler(t, st, auth)

		req := httptest.NewRequest(http.MethodGet, "/kv/?filter=secrets", http.NoBody)
		rec := httptest.NewRecorder()
		h.handleList(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Body.String(), "secrets/db")
	})

	t.Run("filters non-secrets only", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			ListFunc: func(_ context.Context, filter enum.SecretsFilter) ([]store.KeyInfo, error) {
				assert.Equal(t, enum.SecretsFilterKeysOnly, filter, "filter should be KeysOnly")
				return []store.KeyInfo{
					{Key: "app/config", Size: 50, Secret: false},
				}, nil
			},
		}
		auth := &mocks.AuthProviderMock{
			EnabledFunc: func() bool { return false },
		}
		h := newTestHandler(t, st, auth)

		req := httptest.NewRequest(http.MethodGet, "/kv/?filter=keys", http.NoBody)
		rec := httptest.NewRecorder()
		h.handleList(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Body.String(), "app/config")
	})

	t.Run("returns ZKEncrypted field in response", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			ListFunc: func(_ context.Context, filter enum.SecretsFilter) ([]store.KeyInfo, error) {
				return []store.KeyInfo{
					{Key: "regular/key", Size: 50, Secret: false, ZKEncrypted: false},
					{Key: "secrets/zk-key", Size: 100, Secret: true, ZKEncrypted: true},
				}, nil
			},
		}
		auth := &mocks.AuthProviderMock{
			EnabledFunc: func() bool { return false },
		}
		h := newTestHandler(t, st, auth)

		req := httptest.NewRequest(http.MethodGet, "/kv/", http.NoBody)
		rec := httptest.NewRecorder()
		h.handleList(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		body := rec.Body.String()
		assert.Contains(t, body, `"zk_encrypted":false`)
		assert.Contains(t, body, `"zk_encrypted":true`)
	})

	t.Run("invalid filter parameter", func(t *testing.T) {
		st := &mocks.KVStoreMock{}
		auth := noopAuthMock()
		h := newTestHandler(t, st, auth)

		req := httptest.NewRequest(http.MethodGet, "/kv/?filter=invalid", http.NoBody)
		rec := httptest.NewRecorder()
		h.handleList(rec, req)

		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, rec.Body.String(), "invalid filter parameter")
	})

	t.Run("store error", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			ListFunc: func(_ context.Context, filter enum.SecretsFilter) ([]store.KeyInfo, error) {
				return nil, errors.New("db error")
			},
		}
		auth := noopAuthMock()
		h := newTestHandler(t, st, auth)

		req := httptest.NewRequest(http.MethodGet, "/kv/", http.NoBody)
		rec := httptest.NewRecorder()
		h.handleList(rec, req)

		assert.Equal(t, http.StatusInternalServerError, rec.Code)
	})
}

func TestHandler_HandleGet(t *testing.T) {
	t.Run("existing key", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			GetWithFormatFunc: func(_ context.Context, key string) ([]byte, string, error) {
				if key == "testkey" {
					return []byte("testvalue"), "text", nil
				}
				return nil, "", store.ErrNotFound
			},
		}
		auth := noopAuthMock()
		h := newTestHandler(t, st, auth)

		req := httptest.NewRequest(http.MethodGet, "/kv/testkey", http.NoBody)
		req.SetPathValue("key", "testkey")
		rec := httptest.NewRecorder()
		h.handleGet(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "testvalue", rec.Body.String())
		assert.Equal(t, "text/plain", rec.Header().Get("Content-Type"))
		assert.Equal(t, "sandbox", rec.Header().Get("Content-Security-Policy"))
		assert.Equal(t, "nosniff", rec.Header().Get("X-Content-Type-Options"))
	})

	t.Run("json format returns application/json", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			GetWithFormatFunc: func(context.Context, string) ([]byte, string, error) {
				return []byte(`{"key":"value"}`), "json", nil
			},
		}
		auth := noopAuthMock()
		h := newTestHandler(t, st, auth)

		req := httptest.NewRequest(http.MethodGet, "/kv/config", http.NoBody)
		req.SetPathValue("key", "config")
		rec := httptest.NewRecorder()
		h.handleGet(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "application/json", rec.Header().Get("Content-Type"))
	})

	t.Run("not found", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			GetWithFormatFunc: func(context.Context, string) ([]byte, string, error) {
				return nil, "", store.ErrNotFound
			},
		}
		auth := noopAuthMock()
		h := newTestHandler(t, st, auth)

		req := httptest.NewRequest(http.MethodGet, "/kv/missing", http.NoBody)
		req.SetPathValue("key", "missing")
		rec := httptest.NewRecorder()
		h.handleGet(rec, req)

		assert.Equal(t, http.StatusNotFound, rec.Code)
	})

	t.Run("empty key", func(t *testing.T) {
		st := &mocks.KVStoreMock{}
		auth := noopAuthMock()
		h := newTestHandler(t, st, auth)

		req := httptest.NewRequest(http.MethodGet, "/kv/", http.NoBody)
		req.SetPathValue("key", "")
		rec := httptest.NewRecorder()
		h.handleGet(rec, req)

		assert.Equal(t, http.StatusBadRequest, rec.Code)
	})

	t.Run("secrets not configured returns 400", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			GetWithFormatFunc: func(context.Context, string) ([]byte, string, error) {
				return nil, "", store.ErrSecretsNotConfigured
			},
		}
		auth := noopAuthMock()
		h := newTestHandler(t, st, auth)

		req := httptest.NewRequest(http.MethodGet, "/kv/secrets/db", http.NoBody)
		req.SetPathValue("key", "secrets/db")
		rec := httptest.NewRecorder()
		h.handleGet(rec, req)

		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, rec.Body.String(), "secrets not configured")
	})
}

func TestHandler_HandleSet(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			SetFunc: func(context.Context, string, store.Write) (bool, string, error) { return true, "", nil },
		}
		auth := noopAuthMock()
		h := New(Deps{Store: st, Auth: auth, Validator: defaultFormatValidator()})

		req := httptest.NewRequest(http.MethodPut, "/kv/newkey", strings.NewReader("newvalue"))
		req.SetPathValue("key", "newkey")
		rec := httptest.NewRecorder()
		h.handleSet(rec, req)

		assert.Equal(t, http.StatusCreated, rec.Code)
		require.Len(t, st.SetCalls(), 1)
		assert.Equal(t, "newkey", st.SetCalls()[0].Key)
		assert.Equal(t, "newvalue", string(st.SetCalls()[0].W.Value))
		assert.Equal(t, "text", st.SetCalls()[0].W.Format) // default format
	})

	t.Run("with format header", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			SetFunc: func(context.Context, string, store.Write) (bool, string, error) { return true, "", nil },
		}
		auth := noopAuthMock()
		h := New(Deps{Store: st, Auth: auth, Validator: defaultFormatValidator()})

		req := httptest.NewRequest(http.MethodPut, "/kv/config", strings.NewReader(`{"key":"value"}`))
		req.SetPathValue("key", "config")
		req.Header.Set("X-Stash-Format", "json")
		rec := httptest.NewRecorder()
		h.handleSet(rec, req)

		assert.Equal(t, http.StatusCreated, rec.Code)
		require.Len(t, st.SetCalls(), 1)
		assert.Equal(t, "json", st.SetCalls()[0].W.Format)
	})

	t.Run("with format query param", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			SetFunc: func(context.Context, string, store.Write) (bool, string, error) { return true, "", nil },
		}
		auth := noopAuthMock()
		h := New(Deps{Store: st, Auth: auth, Validator: defaultFormatValidator()})

		req := httptest.NewRequest(http.MethodPut, "/kv/config?format=yaml", strings.NewReader("key: value"))
		req.SetPathValue("key", "config")
		rec := httptest.NewRecorder()
		h.handleSet(rec, req)

		assert.Equal(t, http.StatusCreated, rec.Code)
		require.Len(t, st.SetCalls(), 1)
		assert.Equal(t, "yaml", st.SetCalls()[0].W.Format)
	})

	t.Run("invalid format defaults to text", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			SetFunc: func(context.Context, string, store.Write) (bool, string, error) { return true, "", nil },
		}
		auth := noopAuthMock()
		h := New(Deps{Store: st, Auth: auth, Validator: defaultFormatValidator()})

		req := httptest.NewRequest(http.MethodPut, "/kv/key", strings.NewReader("value"))
		req.SetPathValue("key", "key")
		req.Header.Set("X-Stash-Format", "invalid")
		rec := httptest.NewRecorder()
		h.handleSet(rec, req)

		assert.Equal(t, http.StatusCreated, rec.Code)
		require.Len(t, st.SetCalls(), 1)
		assert.Equal(t, "text", st.SetCalls()[0].W.Format)
	})

	t.Run("empty key", func(t *testing.T) {
		st := &mocks.KVStoreMock{}
		auth := noopAuthMock()
		h := New(Deps{Store: st, Auth: auth, Validator: defaultFormatValidator()})

		req := httptest.NewRequest(http.MethodPut, "/kv/", strings.NewReader("value"))
		req.SetPathValue("key", "")
		rec := httptest.NewRecorder()
		h.handleSet(rec, req)

		assert.Equal(t, http.StatusBadRequest, rec.Code)
	})

	t.Run("store error", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			SetFunc: func(context.Context, string, store.Write) (bool, string, error) {
				return false, "", errors.New("db error")
			},
		}
		auth := noopAuthMock()
		h := New(Deps{Store: st, Auth: auth, Validator: defaultFormatValidator()})

		req := httptest.NewRequest(http.MethodPut, "/kv/key", strings.NewReader("value"))
		req.SetPathValue("key", "key")
		rec := httptest.NewRecorder()
		h.handleSet(rec, req)

		assert.Equal(t, http.StatusInternalServerError, rec.Code)
	})

	t.Run("secrets not configured returns 400", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			SetFunc: func(context.Context, string, store.Write) (bool, string, error) {
				return false, "", store.ErrSecretsNotConfigured
			},
		}
		auth := noopAuthMock()
		h := New(Deps{Store: st, Auth: auth, Validator: defaultFormatValidator()})

		req := httptest.NewRequest(http.MethodPut, "/kv/secrets/db", strings.NewReader("secret-value"))
		req.SetPathValue("key", "secrets/db")
		rec := httptest.NewRecorder()
		h.handleSet(rec, req)

		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, rec.Body.String(), "secrets not configured")
	})

	t.Run("invalid ZK payload returns 400", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			SetFunc: func(context.Context, string, store.Write) (bool, string, error) {
				return false, "", store.ErrInvalidZKPayload
			},
		}
		auth := noopAuthMock()
		h := New(Deps{Store: st, Auth: auth, Validator: defaultFormatValidator()})

		req := httptest.NewRequest(http.MethodPut, "/kv/secrets/zk-key", strings.NewReader("$ZK$invalid"))
		req.SetPathValue("key", "secrets/zk-key")
		rec := httptest.NewRecorder()
		h.handleSet(rec, req)

		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, rec.Body.String(), "invalid ZK payload")
	})
}

func TestHandler_HandleDelete(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			DeleteFunc: func(context.Context, string) error { return nil },
		}
		auth := noopAuthMock()
		h := newTestHandler(t, st, auth)

		req := httptest.NewRequest(http.MethodDelete, "/kv/deletekey", http.NoBody)
		req.SetPathValue("key", "deletekey")
		rec := httptest.NewRecorder()
		h.handleDelete(rec, req)

		assert.Equal(t, http.StatusNoContent, rec.Code)
		require.Len(t, st.DeleteCalls(), 1)
		assert.Equal(t, "deletekey", st.DeleteCalls()[0].Key)
	})

	t.Run("not found", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			DeleteFunc: func(context.Context, string) error { return store.ErrNotFound },
		}
		auth := noopAuthMock()
		h := newTestHandler(t, st, auth)

		req := httptest.NewRequest(http.MethodDelete, "/kv/missing", http.NoBody)
		req.SetPathValue("key", "missing")
		rec := httptest.NewRecorder()
		h.handleDelete(rec, req)

		assert.Equal(t, http.StatusNotFound, rec.Code)
	})

	t.Run("store error", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			DeleteFunc: func(context.Context, string) error { return errors.New("db error") },
		}
		auth := noopAuthMock()
		h := newTestHandler(t, st, auth)

		req := httptest.NewRequest(http.MethodDelete, "/kv/errorkey", http.NoBody)
		req.SetPathValue("key", "errorkey")
		rec := httptest.NewRecorder()
		h.handleDelete(rec, req)

		assert.Equal(t, http.StatusInternalServerError, rec.Code)
	})

	t.Run("empty key", func(t *testing.T) {
		st := &mocks.KVStoreMock{}
		auth := noopAuthMock()
		h := newTestHandler(t, st, auth)

		req := httptest.NewRequest(http.MethodDelete, "/kv/", http.NoBody)
		req.SetPathValue("key", "")
		rec := httptest.NewRecorder()
		h.handleDelete(rec, req)

		assert.Equal(t, http.StatusBadRequest, rec.Code)
	})
}

func TestHandler_FormatToContentType(t *testing.T) {
	st := &mocks.KVStoreMock{}
	auth := noopAuthMock()
	h := newTestHandler(t, st, auth)

	tests := []struct {
		format   string
		expected string
	}{
		{format: "json", expected: "application/json"},
		{format: "yaml", expected: "application/yaml"},
		{format: "xml", expected: "application/xml"},
		{format: "toml", expected: "application/toml"},
		{format: "text", expected: "text/plain"},
		{format: "hcl", expected: "text/plain"},
		{format: "ini", expected: "text/plain"},
		{format: "shell", expected: "text/x-shellscript"},
		{format: "unknown", expected: "application/octet-stream"},
	}

	for _, tc := range tests {
		t.Run(tc.format, func(t *testing.T) {
			result := h.formatToContentType(tc.format)
			assert.Equal(t, tc.expected, result)
		})
	}
}

func TestHandler_FilterKeysByAuth(t *testing.T) {
	keys := []string{"app/config", "app/db", "secret/key"}

	t.Run("no auth returns all keys", func(t *testing.T) {
		st := &mocks.KVStoreMock{}
		auth := &mocks.AuthProviderMock{
			EnabledFunc: func() bool { return false },
		}
		h := newTestHandler(t, st, auth)

		req := httptest.NewRequest(http.MethodGet, "/kv/", http.NoBody)
		result := h.filterKeysByAuth(req, keys)
		assert.Equal(t, keys, result)
	})

	t.Run("auth enabled delegates to FilterKeysForRequest", func(t *testing.T) {
		st := &mocks.KVStoreMock{}
		auth := &mocks.AuthProviderMock{
			EnabledFunc: func() bool { return true },
			FilterKeysForRequestFunc: func(_ *http.Request, _ []string) []string {
				return []string{"app/config", "app/db"} // filtered by auth service
			},
		}
		h := newTestHandler(t, st, auth)

		req := httptest.NewRequest(http.MethodGet, "/kv/", http.NoBody)
		result := h.filterKeysByAuth(req, keys)
		assert.Equal(t, []string{"app/config", "app/db"}, result)
	})

	t.Run("auth returns nil for no access", func(t *testing.T) {
		st := &mocks.KVStoreMock{}
		auth := &mocks.AuthProviderMock{
			EnabledFunc:              func() bool { return true },
			FilterKeysForRequestFunc: func(_ *http.Request, _ []string) []string { return nil },
		}
		h := newTestHandler(t, st, auth)

		req := httptest.NewRequest(http.MethodGet, "/kv/", http.NoBody)
		result := h.filterKeysByAuth(req, keys)
		assert.Nil(t, result)
	})
}

func TestHandler_GetIdentity(t *testing.T) {
	t.Run("no auth returns anonymous", func(t *testing.T) {
		h := &Handler{}
		req := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
		id := h.getIdentity(req)
		assert.Equal(t, identityAnonymous, id.typ)
	})

	t.Run("auth disabled returns anonymous", func(t *testing.T) {
		auth := &mocks.AuthProviderMock{
			EnabledFunc: func() bool { return false },
		}
		h := &Handler{Deps: Deps{Auth: auth}}

		req := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
		id := h.getIdentity(req)
		assert.Equal(t, identityAnonymous, id.typ)
	})

	t.Run("user actor returns user identity", func(t *testing.T) {
		auth := &mocks.AuthProviderMock{
			EnabledFunc: func() bool { return true },
			GetRequestActorFunc: func(_ *http.Request) (string, string) {
				return "user", "testuser"
			},
		}
		h := &Handler{Deps: Deps{Auth: auth}}

		req := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
		id := h.getIdentity(req)
		assert.Equal(t, identityUser, id.typ)
		assert.Equal(t, "testuser", id.name)
	})

	t.Run("token actor returns token identity", func(t *testing.T) {
		auth := &mocks.AuthProviderMock{
			EnabledFunc: func() bool { return true },
			GetRequestActorFunc: func(_ *http.Request) (string, string) {
				return "token", "token:api-toke"
			},
		}
		h := &Handler{Deps: Deps{Auth: auth}}

		req := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
		id := h.getIdentity(req)
		assert.Equal(t, identityToken, id.typ)
		assert.Equal(t, "token:api-toke", id.name)
	})

	t.Run("public actor returns anonymous", func(t *testing.T) {
		auth := &mocks.AuthProviderMock{
			EnabledFunc: func() bool { return true },
			GetRequestActorFunc: func(_ *http.Request) (string, string) {
				return "public", ""
			},
		}
		h := &Handler{Deps: Deps{Auth: auth}}

		req := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
		id := h.getIdentity(req)
		assert.Equal(t, identityAnonymous, id.typ)
	})
}

func TestHandler_GetIdentityForLog(t *testing.T) {
	t.Run("user identity", func(t *testing.T) {
		auth := &mocks.AuthProviderMock{
			EnabledFunc: func() bool { return true },
			GetRequestActorFunc: func(_ *http.Request) (string, string) {
				return "user", "admin"
			},
		}
		h := &Handler{Deps: Deps{Auth: auth}}

		req := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
		result := h.getIdentityForLog(req)
		assert.Equal(t, "user:admin", result)
	})

	t.Run("token identity", func(t *testing.T) {
		auth := &mocks.AuthProviderMock{
			EnabledFunc: func() bool { return true },
			GetRequestActorFunc: func(_ *http.Request) (string, string) {
				return "token", "token:api-key"
			},
		}
		h := &Handler{Deps: Deps{Auth: auth}}

		req := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
		result := h.getIdentityForLog(req)
		assert.Equal(t, "token:api-key", result) // already has token: prefix
	})

	t.Run("anonymous identity", func(t *testing.T) {
		h := &Handler{}
		req := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
		result := h.getIdentityForLog(req)
		assert.Equal(t, "anonymous", result)
	})
}

func recordingGit() (*mocks.GitServiceMock, *[]git.CommitRequest) {
	var reqs []git.CommitRequest
	return &mocks.GitServiceMock{RecordFunc: func(write func() (git.CommitRequest, error)) error {
		req, err := write()
		if err == nil {
			reqs = append(reqs, req)
		}
		return err
	}}, &reqs
}

func TestHandler_HandleSet_WithGit(t *testing.T) {
	t.Run("records the write", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			SetFunc: func(context.Context, string, store.Write) (bool, string, error) { return true, "", nil },
		}
		gitMock, reqs := recordingGit()
		h := New(Deps{Store: st, Auth: noopAuthMock(), Validator: defaultFormatValidator(), Git: gitMock})

		req := httptest.NewRequest(http.MethodPut, "/kv/testkey", strings.NewReader("testvalue"))
		req.SetPathValue("key", "testkey")
		rec := httptest.NewRecorder()
		h.handleSet(rec, req)

		assert.Equal(t, http.StatusCreated, rec.Code)
		require.Len(t, *reqs, 1)
		assert.Equal(t, git.CommitRequest{Key: "testkey", Value: []byte("testvalue"), Operation: "create", Format: "text",
			Author: git.DefaultAuthor()}, (*reqs)[0])
	})

	t.Run("commits the stored notes", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			SetFunc: func(context.Context, string, store.Write) (bool, string, error) { return false, "kept note", nil },
		}
		gitMock, reqs := recordingGit()
		h := New(Deps{Store: st, Auth: noopAuthMock(), Validator: defaultFormatValidator(), Git: gitMock})

		req := httptest.NewRequest(http.MethodPut, "/kv/testkey", strings.NewReader("testvalue"))
		req.SetPathValue("key", "testkey")
		rec := httptest.NewRecorder()
		h.handleSet(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		require.Len(t, st.SetCalls(), 1)
		assert.Nil(t, st.SetCalls()[0].W.Notes)
		require.Len(t, *reqs, 1)
		assert.Equal(t, "kept note", (*reqs)[0].Notes)
	})

	t.Run("db error records nothing", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			SetFunc: func(context.Context, string, store.Write) (bool, string, error) {
				return false, "", errors.New("db error")
			},
		}
		gitMock, reqs := recordingGit()
		h := New(Deps{Store: st, Auth: noopAuthMock(), Validator: defaultFormatValidator(), Git: gitMock})

		req := httptest.NewRequest(http.MethodPut, "/kv/testkey", strings.NewReader("testvalue"))
		req.SetPathValue("key", "testkey")
		rec := httptest.NewRecorder()
		h.handleSet(rec, req)

		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Empty(t, *reqs)
	})
}

func TestHandler_HandleDelete_WithGit(t *testing.T) {
	t.Run("records the delete", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			DeleteFunc: func(context.Context, string) error { return nil },
		}
		gitMock, reqs := recordingGit()
		h := New(Deps{Store: st, Auth: noopAuthMock(), Validator: defaultFormatValidator(), Git: gitMock})

		req := httptest.NewRequest(http.MethodDelete, "/kv/testkey", http.NoBody)
		req.SetPathValue("key", "testkey")
		rec := httptest.NewRecorder()
		h.handleDelete(rec, req)

		assert.Equal(t, http.StatusNoContent, rec.Code)
		require.Len(t, *reqs, 1)
		assert.Equal(t, git.CommitRequest{Key: "testkey", Operation: "delete", Author: git.DefaultAuthor()}, (*reqs)[0])
	})

	t.Run("missing key records nothing", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			DeleteFunc: func(context.Context, string) error { return store.ErrNotFound },
		}
		gitMock, reqs := recordingGit()
		h := New(Deps{Store: st, Auth: noopAuthMock(), Validator: defaultFormatValidator(), Git: gitMock})

		req := httptest.NewRequest(http.MethodDelete, "/kv/testkey", http.NoBody)
		req.SetPathValue("key", "testkey")
		rec := httptest.NewRecorder()
		h.handleDelete(rec, req)

		assert.Equal(t, http.StatusNotFound, rec.Code)
		assert.Empty(t, *reqs)
	})
}

func TestHandler_HandleSet_PublishesEvent(t *testing.T) {
	t.Run("create event", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			SetFunc: func(context.Context, string, store.Write) (bool, string, error) { return true, "", nil },
		}
		eventsMock := &mocks.EventPublisherMock{
			PublishFunc: func(key string, action enum.AuditAction) {},
		}
		h := New(Deps{Store: st, Auth: noopAuthMock(), Validator: defaultFormatValidator(), Events: eventsMock})

		req := httptest.NewRequest(http.MethodPut, "/kv/test/key", strings.NewReader("value"))
		req.SetPathValue("key", "test/key")
		rec := httptest.NewRecorder()
		h.handleSet(rec, req)

		assert.Equal(t, http.StatusCreated, rec.Code)
		require.Len(t, eventsMock.PublishCalls(), 1)
		assert.Equal(t, "test/key", eventsMock.PublishCalls()[0].Key)
		assert.Equal(t, enum.AuditActionCreate, eventsMock.PublishCalls()[0].Action)
	})

	t.Run("update event", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			SetFunc: func(context.Context, string, store.Write) (bool, string, error) { return false, "", nil },
		}
		eventsMock := &mocks.EventPublisherMock{
			PublishFunc: func(key string, action enum.AuditAction) {},
		}
		h := New(Deps{Store: st, Auth: noopAuthMock(), Validator: defaultFormatValidator(), Events: eventsMock})

		req := httptest.NewRequest(http.MethodPut, "/kv/test/key", strings.NewReader("updated"))
		req.SetPathValue("key", "test/key")
		rec := httptest.NewRecorder()
		h.handleSet(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		require.Len(t, eventsMock.PublishCalls(), 1)
		assert.Equal(t, "test/key", eventsMock.PublishCalls()[0].Key)
		assert.Equal(t, enum.AuditActionUpdate, eventsMock.PublishCalls()[0].Action)
	})
}

func TestHandler_HandleDelete_PublishesEvent(t *testing.T) {
	st := &mocks.KVStoreMock{
		DeleteFunc: func(context.Context, string) error { return nil },
	}
	eventsMock := &mocks.EventPublisherMock{
		PublishFunc: func(key string, action enum.AuditAction) {},
	}
	h := New(Deps{Store: st, Auth: noopAuthMock(), Validator: defaultFormatValidator(), Events: eventsMock})

	req := httptest.NewRequest(http.MethodDelete, "/kv/test/key", http.NoBody)
	req.SetPathValue("key", "test/key")
	rec := httptest.NewRecorder()
	h.handleDelete(rec, req)

	assert.Equal(t, http.StatusNoContent, rec.Code)
	require.Len(t, eventsMock.PublishCalls(), 1)
	assert.Equal(t, "test/key", eventsMock.PublishCalls()[0].Key)
	assert.Equal(t, enum.AuditActionDelete, eventsMock.PublishCalls()[0].Action)
}

// defaultFormatValidator returns a format validator mock that accepts standard formats.
func defaultFormatValidator() FormatValidator {
	return &mocks.FormatValidatorMock{
		IsValidFormatFunc: func(format string) bool {
			valid := []string{"text", "json", "yaml", "xml", "toml", "ini", "hcl", "shell"}
			return slices.Contains(valid, format)
		},
	}
}

// helper to create test handler with default format validator
func newTestHandler(t *testing.T, st KVStore, auth AuthProvider) *Handler {
	t.Helper()
	return New(Deps{Store: st, Auth: auth, Validator: defaultFormatValidator()})
}

// noopAuthMock returns an auth mock that is disabled (auth not configured)
func noopAuthMock() *mocks.AuthProviderMock {
	return &mocks.AuthProviderMock{
		EnabledFunc: func() bool { return false },
	}
}

func TestHandler_GetAuthorFromRequest(t *testing.T) {
	st := &mocks.KVStoreMock{}

	t.Run("user identity returns author with username", func(t *testing.T) {
		auth := &mocks.AuthProviderMock{
			EnabledFunc: func() bool { return true },
			GetRequestActorFunc: func(_ *http.Request) (string, string) {
				return "user", "testuser"
			},
		}
		h := newTestHandler(t, st, auth)

		req := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
		author := h.getAuthorFromRequest(req)
		assert.Equal(t, "testuser", author.Name)
		assert.Equal(t, "testuser@stash", author.Email)
	})

	t.Run("token identity returns author with token prefix", func(t *testing.T) {
		auth := &mocks.AuthProviderMock{
			EnabledFunc: func() bool { return true },
			GetRequestActorFunc: func(_ *http.Request) (string, string) {
				return "token", "token:my-api-t"
			},
		}
		h := newTestHandler(t, st, auth)

		req := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
		author := h.getAuthorFromRequest(req)
		assert.Equal(t, "token:my-api-t", author.Name)
		assert.Equal(t, "token:my-api-t@stash", author.Email)
	})

	t.Run("anonymous returns default author", func(t *testing.T) {
		auth := &mocks.AuthProviderMock{
			EnabledFunc: func() bool { return true },
			GetRequestActorFunc: func(_ *http.Request) (string, string) {
				return "public", ""
			},
		}
		h := newTestHandler(t, st, auth)

		req := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
		author := h.getAuthorFromRequest(req)
		expected := git.DefaultAuthor()
		assert.Equal(t, expected.Name, author.Name)
		assert.Equal(t, expected.Email, author.Email)
	})
}

func TestHandler_HandleHistory(t *testing.T) {
	t.Run("returns history entries", func(t *testing.T) {
		auth := &mocks.AuthProviderMock{EnabledFunc: func() bool { return false }}
		gitSvc := &mocks.GitServiceMock{
			HistoryFunc: func(key string, limit int) ([]git.HistoryEntry, error) {
				if key == "testkey" {
					return []git.HistoryEntry{
						{Hash: "abc123", Author: "admin", Operation: "set", Format: "json", Notes: "first note", Value: []byte(`{"foo":"bar"}`)},
						{Hash: "def456", Author: "admin", Operation: "set", Format: "json", Value: []byte(`{"foo":"old"}`)},
					}, nil
				}
				return nil, nil
			},
		}
		h := New(Deps{Store: &mocks.KVStoreMock{}, Auth: auth, Validator: defaultFormatValidator(), Git: gitSvc})

		req := httptest.NewRequest(http.MethodGet, "/kv/history/testkey", http.NoBody)
		req.SetPathValue("key", "testkey")
		rec := httptest.NewRecorder()
		h.handleHistory(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Body.String(), "abc123")
		assert.Contains(t, rec.Body.String(), "def456")
		assert.Contains(t, rec.Body.String(), `"operation":"set"`)
		assert.Contains(t, rec.Body.String(), `"notes":"first note"`)
	})

	t.Run("git not enabled returns 503", func(t *testing.T) {
		auth := &mocks.AuthProviderMock{EnabledFunc: func() bool { return false }}
		h := New(Deps{Store: &mocks.KVStoreMock{}, Auth: auth, Validator: defaultFormatValidator()}) // no git

		req := httptest.NewRequest(http.MethodGet, "/kv/history/testkey", http.NoBody)
		req.SetPathValue("key", "testkey")
		rec := httptest.NewRecorder()
		h.handleHistory(rec, req)

		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	})

	t.Run("empty key returns 400", func(t *testing.T) {
		auth := &mocks.AuthProviderMock{EnabledFunc: func() bool { return false }}
		gitSvc := &mocks.GitServiceMock{}
		h := New(Deps{Store: &mocks.KVStoreMock{}, Auth: auth, Validator: defaultFormatValidator(), Git: gitSvc})

		req := httptest.NewRequest(http.MethodGet, "/kv/history/", http.NoBody)
		req.SetPathValue("key", "")
		rec := httptest.NewRecorder()
		h.handleHistory(rec, req)

		assert.Equal(t, http.StatusBadRequest, rec.Code)
	})

	t.Run("access denied when auth enabled", func(t *testing.T) {
		auth := &mocks.AuthProviderMock{
			EnabledFunc: func() bool { return true },
			FilterKeysForRequestFunc: func(_ *http.Request, _ []string) []string {
				return []string{} // no access to any keys
			},
		}
		gitSvc := &mocks.GitServiceMock{}
		h := New(Deps{Store: &mocks.KVStoreMock{}, Auth: auth, Validator: defaultFormatValidator(), Git: gitSvc})

		req := httptest.NewRequest(http.MethodGet, "/kv/history/testkey", http.NoBody)
		req.SetPathValue("key", "testkey")
		rec := httptest.NewRecorder()
		h.handleHistory(rec, req)

		assert.Equal(t, http.StatusForbidden, rec.Code)
	})

	t.Run("returns empty array for key without history", func(t *testing.T) {
		auth := &mocks.AuthProviderMock{EnabledFunc: func() bool { return false }}
		gitSvc := &mocks.GitServiceMock{
			HistoryFunc: func(key string, limit int) ([]git.HistoryEntry, error) { return nil, nil },
		}
		h := New(Deps{Store: &mocks.KVStoreMock{}, Auth: auth, Validator: defaultFormatValidator(), Git: gitSvc})

		req := httptest.NewRequest(http.MethodGet, "/kv/history/newkey", http.NoBody)
		req.SetPathValue("key", "newkey")
		rec := httptest.NewRecorder()
		h.handleHistory(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "[]\n", rec.Body.String())
	})

	t.Run("git error returns 500", func(t *testing.T) {
		auth := &mocks.AuthProviderMock{EnabledFunc: func() bool { return false }}
		gitSvc := &mocks.GitServiceMock{
			HistoryFunc: func(key string, limit int) ([]git.HistoryEntry, error) {
				return nil, errors.New("git error")
			},
		}
		h := New(Deps{Store: &mocks.KVStoreMock{}, Auth: auth, Validator: defaultFormatValidator(), Git: gitSvc})

		req := httptest.NewRequest(http.MethodGet, "/kv/history/testkey", http.NoBody)
		req.SetPathValue("key", "testkey")
		rec := httptest.NewRecorder()
		h.handleHistory(rec, req)

		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Contains(t, rec.Body.String(), "failed to get history")
	})
}

func TestHandler_HandleGetNotes(t *testing.T) {
	tests := []struct {
		name     string
		key      string
		info     store.KeyInfo
		err      error
		wantCode int
		wantBody string
	}{
		{name: "returns notes", key: "app/db", info: store.KeyInfo{Notes: "rotate monthly"}, wantCode: http.StatusOK,
			wantBody: "rotate monthly"},
		{name: "empty notes", key: "app/db", wantCode: http.StatusOK},
		{name: "missing key", key: "app/db", err: store.ErrNotFound, wantCode: http.StatusNotFound},
		{name: "secrets not configured", key: "app/secrets/db", err: store.ErrSecretsNotConfigured, wantCode: http.StatusBadRequest},
		{name: "store error", key: "app/db", err: errors.New("db error"), wantCode: http.StatusInternalServerError},
		{name: "empty key", key: "", wantCode: http.StatusBadRequest},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			st := &mocks.KVStoreMock{
				GetInfoFunc: func(context.Context, string) (store.KeyInfo, error) { return tc.info, tc.err },
			}
			h := New(Deps{Store: st, Auth: noopAuthMock(), Validator: defaultFormatValidator()})

			req := httptest.NewRequest(http.MethodGet, "/notes/"+tc.key, http.NoBody)
			req.SetPathValue("key", tc.key)
			rec := httptest.NewRecorder()
			h.handleGetNotes(rec, req)

			assert.Equal(t, tc.wantCode, rec.Code)
			if tc.wantCode != http.StatusOK {
				return
			}
			assert.Equal(t, tc.wantBody, rec.Body.String())
			assert.Equal(t, "text/plain; charset=utf-8", rec.Header().Get("Content-Type"))
			assert.Equal(t, "sandbox", rec.Header().Get("Content-Security-Policy"))
			assert.Equal(t, "nosniff", rec.Header().Get("X-Content-Type-Options"))
		})
	}
}

func TestHandler_HandleSetNotes(t *testing.T) {
	entry := store.Entry{Value: []byte(`{"a":1}`), Format: "json"}

	t.Run("sets notes and records them in git", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			SetNotesFunc: func(context.Context, string, string, time.Time) (store.Entry, error) { return entry, nil },
		}
		gitMock, reqs := recordingGit()
		events := &mocks.EventPublisherMock{PublishFunc: func(string, enum.AuditAction) {}}
		h := New(Deps{Store: st, Auth: noopAuthMock(), Validator: defaultFormatValidator(), Git: gitMock, Events: events})

		req := httptest.NewRequest(http.MethodPut, "/notes/app/db", strings.NewReader("rotate monthly"))
		req.SetPathValue("key", "app/db")
		rec := httptest.NewRecorder()
		h.handleSetNotes(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		require.Len(t, st.SetNotesCalls(), 1)
		assert.Equal(t, "app/db", st.SetNotesCalls()[0].Key)
		assert.Equal(t, "rotate monthly", st.SetNotesCalls()[0].Notes)
		assert.True(t, st.SetNotesCalls()[0].ExpectedVersion.IsZero())
		require.Len(t, *reqs, 1)
		assert.Equal(t, git.CommitRequest{Key: "app/db", Value: entry.Value, Operation: "update", Format: "json",
			Notes: "rotate monthly", Author: git.DefaultAuthor()}, (*reqs)[0])
		require.Len(t, events.PublishCalls(), 1)
		assert.Equal(t, enum.AuditActionUpdate, events.PublishCalls()[0].Action)
	})

	t.Run("empty body clears notes", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			SetNotesFunc: func(context.Context, string, string, time.Time) (store.Entry, error) { return entry, nil },
		}
		h := New(Deps{Store: st, Auth: noopAuthMock(), Validator: defaultFormatValidator()})

		req := httptest.NewRequest(http.MethodPut, "/notes/app/db", http.NoBody)
		req.SetPathValue("key", "app/db")
		rec := httptest.NewRecorder()
		h.handleSetNotes(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		require.Len(t, st.SetNotesCalls(), 1)
		assert.Empty(t, st.SetNotesCalls()[0].Notes)
	})

	tests := []struct {
		name     string
		key      string
		body     string
		err      error
		wantCode int
	}{
		{name: "missing key", key: "app/db", body: "n", err: store.ErrNotFound, wantCode: http.StatusNotFound},
		{name: "secrets not configured", key: "app/secrets/db", body: "n", err: store.ErrSecretsNotConfigured,
			wantCode: http.StatusBadRequest},
		{name: "store error", key: "app/db", body: "n", err: errors.New("db error"), wantCode: http.StatusInternalServerError},
		{name: "invalid notes", key: "app/db", body: "a\x00b", err: store.ErrInvalidNotes, wantCode: http.StatusBadRequest},
		{name: "empty key", key: "", body: "n", wantCode: http.StatusBadRequest},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			st := &mocks.KVStoreMock{
				SetNotesFunc: func(context.Context, string, string, time.Time) (store.Entry, error) { return store.Entry{}, tc.err },
			}
			gitMock, reqs := recordingGit()
			h := New(Deps{Store: st, Auth: noopAuthMock(), Validator: defaultFormatValidator(), Git: gitMock})

			req := httptest.NewRequest(http.MethodPut, "/notes/"+tc.key, strings.NewReader(tc.body))
			req.SetPathValue("key", tc.key)
			rec := httptest.NewRecorder()
			h.handleSetNotes(rec, req)

			assert.Equal(t, tc.wantCode, rec.Code)
			assert.Empty(t, *reqs)
		})
	}
}
