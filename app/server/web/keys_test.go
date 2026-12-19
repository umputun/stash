package web

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/umputun/stash/app/enum"
	"github.com/umputun/stash/app/git"
	"github.com/umputun/stash/app/server/web/mocks"
	"github.com/umputun/stash/app/store"
)

func TestHandler_HandleKeyList(t *testing.T) {
	st := &mocks.KVStoreMock{
		ListFunc: func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) {
			return []store.KeyInfo{
				{Key: "alpha", Size: 50},
				{Key: "beta", Size: 100},
			}, nil
		},
		SecretsEnabledFunc: func() bool { return false },
	}
	h := newTestHandlerWithStore(t, st)

	t.Run("returns key list", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/web/keys", http.NoBody)
		rec := httptest.NewRecorder()
		h.handleKeyList(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Body.String(), "alpha")
		assert.Contains(t, rec.Body.String(), "beta")
	})

	t.Run("filters with search query param", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/web/keys?search=alpha", http.NoBody)
		rec := httptest.NewRecorder()
		h.handleKeyList(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		body := rec.Body.String()
		assert.Contains(t, body, "alpha")
		assert.NotContains(t, body, ">beta<")
	})
}

func TestHandler_HandleKeyNew(t *testing.T) {
	h := newTestHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/web/keys/new", http.NoBody)
	rec := httptest.NewRecorder()
	h.handleKeyNew(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), "Create Key")
}

func TestHandler_HandleKeyNew_PermissionDenied(t *testing.T) {
	auth := &mocks.AuthProviderMock{
		UserCanWriteFunc: func(username string) bool { return false },
	}
	h := newTestHandlerWithAuth(t, auth)

	req := httptest.NewRequest(http.MethodGet, "/web/keys/new", http.NoBody)
	rec := httptest.NewRecorder()
	h.handleKeyNew(rec, req)

	assert.Equal(t, http.StatusForbidden, rec.Code)
}

func TestHandler_HandleKeyView(t *testing.T) {
	st := &mocks.KVStoreMock{
		GetEntryFunc: func(_ context.Context, key string) (store.Entry, error) {
			if key == "testkey" {
				return store.Entry{Value: []byte("testvalue"), Format: "text"}, nil
			}
			return store.Entry{}, store.ErrNotFound
		},
		ListFunc:           func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
		SecretsEnabledFunc: func() bool { return false },
	}
	auth := &mocks.AuthProviderMock{
		CheckUserPermissionFunc: func(username, key string, write bool) bool { return true },
	}
	h := newTestHandlerWithStoreAndAuth(t, st, auth)

	t.Run("existing key", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/web/keys/view/testkey", http.NoBody)
		req.SetPathValue("key", "testkey")
		rec := httptest.NewRecorder()
		h.handleKeyView(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Body.String(), "testvalue")
		assert.Contains(t, rec.Body.String(), `class="modal-body value-sized" style="--value-cols: 9"`)
	})

	t.Run("not found", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/web/keys/view/missing", http.NoBody)
		req.SetPathValue("key", "missing")
		rec := httptest.NewRecorder()
		h.handleKeyView(rec, req)

		assert.Equal(t, http.StatusNotFound, rec.Code)
	})
}

func TestHandler_HandleKeyView_PermissionDenied(t *testing.T) {
	auth := &mocks.AuthProviderMock{
		CheckUserPermissionFunc: func(username, key string, write bool) bool { return false },
	}
	h := newTestHandlerWithAuth(t, auth)

	req := httptest.NewRequest(http.MethodGet, "/web/keys/view/testkey", http.NoBody)
	req.SetPathValue("key", "testkey")
	rec := httptest.NewRecorder()
	h.handleKeyView(rec, req)

	assert.Equal(t, http.StatusForbidden, rec.Code)
}

func TestHandler_HandleKeyEdit(t *testing.T) {
	st := &mocks.KVStoreMock{
		GetEntryFunc: func(_ context.Context, key string) (store.Entry, error) {
			switch key {
			case "editkey":
				return store.Entry{Value: []byte("editvalue"), Format: "text", UpdatedAt: time.Now()}, nil
			case "newline":
				return store.Entry{Value: []byte("\nfirst line"), Format: "text", UpdatedAt: time.Now()}, nil
			}
			return store.Entry{}, store.ErrNotFound
		},
		ListFunc:           func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
		SecretsEnabledFunc: func() bool { return false },
	}
	auth := &mocks.AuthProviderMock{
		CheckUserPermissionFunc: func(username, key string, write bool) bool { return true },
	}
	h := newTestHandlerWithStoreAndAuth(t, st, auth)

	t.Run("existing key", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/web/keys/edit/editkey", http.NoBody)
		req.SetPathValue("key", "editkey")
		rec := httptest.NewRecorder()
		h.handleKeyEdit(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Body.String(), "editvalue")
		assert.Contains(t, rec.Body.String(), `class="modal-body value-sized" style="--value-cols: 9"`)
	})

	t.Run("value keeps a leading newline", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/web/keys/edit/newline", http.NoBody)
		req.SetPathValue("key", "newline")
		rec := httptest.NewRecorder()
		h.handleKeyEdit(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Body.String(), "required>\n\nfirst line</textarea>")
	})

	t.Run("not found", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/web/keys/edit/missing", http.NoBody)
		req.SetPathValue("key", "missing")
		rec := httptest.NewRecorder()
		h.handleKeyEdit(rec, req)

		assert.Equal(t, http.StatusNotFound, rec.Code)
	})

	t.Run("permission denied", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			GetEntryFunc: func(context.Context, string) (store.Entry, error) {
				return store.Entry{Value: []byte("val"), Format: "text"}, nil
			},
			ListFunc: func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
		}
		auth := &mocks.AuthProviderMock{
			CheckUserPermissionFunc: func(username, key string, write bool) bool { return false },
		}
		h := newTestHandlerWithStoreAndAuth(t, st, auth)

		req := httptest.NewRequest(http.MethodGet, "/web/keys/edit/restricted", http.NoBody)
		req.SetPathValue("key", "restricted")
		rec := httptest.NewRecorder()
		h.handleKeyEdit(rec, req)

		assert.Equal(t, http.StatusForbidden, rec.Code)
	})

	t.Run("store error", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			GetEntryFunc: func(context.Context, string) (store.Entry, error) { return store.Entry{}, errors.New("db error") },
			ListFunc:     func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
		}
		auth := &mocks.AuthProviderMock{
			CheckUserPermissionFunc: func(username, key string, write bool) bool { return true },
		}
		h := newTestHandlerWithStoreAndAuth(t, st, auth)

		req := httptest.NewRequest(http.MethodGet, "/web/keys/edit/error-key", http.NoBody)
		req.SetPathValue("key", "error-key")
		rec := httptest.NewRecorder()
		h.handleKeyEdit(rec, req)

		assert.Equal(t, http.StatusInternalServerError, rec.Code)
	})

	t.Run("ZK-encrypted key blocks edit", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			GetEntryFunc: func(_ context.Context, key string) (store.Entry, error) {
				return store.Entry{Value: []byte("$ZK$dGVzdA=="), Format: "text"}, nil // ZK-encrypted value
			},
			ListFunc:           func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
			SecretsEnabledFunc: func() bool { return false },
		}
		auth := &mocks.AuthProviderMock{
			CheckUserPermissionFunc: func(username, key string, write bool) bool { return true },
		}
		h := newTestHandlerWithStoreAndAuth(t, st, auth)

		req := httptest.NewRequest(http.MethodGet, "/web/keys/edit/zk-key", http.NoBody)
		req.SetPathValue("key", "zk-key")
		rec := httptest.NewRecorder()
		h.handleKeyEdit(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Body.String(), "Cannot edit")
		assert.Contains(t, rec.Body.String(), "zero-knowledge encryption")
	})
}

func TestHandler_HandleKeyView_ZKEncrypted(t *testing.T) {
	st := &mocks.KVStoreMock{
		GetEntryFunc: func(_ context.Context, key string) (store.Entry, error) {
			return store.Entry{Value: []byte("$ZK$dGVzdA=="), Format: "text"}, nil // ZK-encrypted value
		},
		ListFunc:           func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
		SecretsEnabledFunc: func() bool { return false },
	}
	auth := &mocks.AuthProviderMock{
		CheckUserPermissionFunc: func(username, key string, write bool) bool { return true },
	}
	h := newTestHandlerWithStoreAndAuth(t, st, auth)

	req := httptest.NewRequest(http.MethodGet, "/web/keys/view/zk-key", http.NoBody)
	req.SetPathValue("key", "zk-key")
	rec := httptest.NewRecorder()
	h.handleKeyView(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
	// ZK encrypted value should be shown as-is since server can't decrypt
	assert.Contains(t, rec.Body.String(), "$ZK$")
}

func TestHandler_HandleKeyCreate(t *testing.T) {
	st := &mocks.KVStoreMock{
		GetWithFormatFunc:  func(context.Context, string) ([]byte, string, error) { return nil, "", store.ErrNotFound },
		SetFunc:            func(context.Context, string, store.Write) (bool, string, error) { return true, "", nil },
		ListFunc:           func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
		SecretsEnabledFunc: func() bool { return false },
	}
	auth := &mocks.AuthProviderMock{
		CheckUserPermissionFunc: func(username, key string, write bool) bool { return true },
		FilterUserKeysFunc:      func(username string, keys []string) []string { return keys },
		UserCanWriteFunc:        func(username string) bool { return true },
	}
	h := newTestHandlerWithAll(t, st, defaultValidatorMock(), auth)

	req := httptest.NewRequest(http.MethodPost, "/web/keys", http.NoBody)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.PostForm = map[string][]string{
		"key":   {"newkey"},
		"value": {"newvalue"},
	}
	rec := httptest.NewRecorder()
	h.handleKeyCreate(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
	require.Len(t, st.SetCalls(), 1)
	assert.Equal(t, "newkey", st.SetCalls()[0].Key)
	assert.Equal(t, "newvalue", string(st.SetCalls()[0].W.Value))
}

func TestHandler_HandleKeyCreate_Errors(t *testing.T) {
	t.Run("empty key", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			SetFunc:  func(context.Context, string, store.Write) (bool, string, error) { return true, "", nil },
			ListFunc: func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
		}
		h := newTestHandlerWithStore(t, st)

		req := httptest.NewRequest(http.MethodPost, "/web/keys", http.NoBody)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.PostForm = map[string][]string{"key": {""}, "value": {"val"}}
		rec := httptest.NewRecorder()
		h.handleKeyCreate(rec, req)

		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Empty(t, st.SetCalls())
	})

	t.Run("store error", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			GetWithFormatFunc: func(context.Context, string) ([]byte, string, error) { return nil, "", store.ErrNotFound },
			SetFunc: func(context.Context, string, store.Write) (bool, string, error) {
				return false, "", errors.New("db error")
			},
			ListFunc: func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
		}
		auth := &mocks.AuthProviderMock{
			CheckUserPermissionFunc: func(username, key string, write bool) bool { return true },
		}
		h := newTestHandlerWithAll(t, st, defaultValidatorMock(), auth)

		req := httptest.NewRequest(http.MethodPost, "/web/keys", http.NoBody)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.PostForm = map[string][]string{"key": {"testkey"}, "value": {"val"}}
		rec := httptest.NewRecorder()
		h.handleKeyCreate(rec, req)

		assert.Equal(t, http.StatusInternalServerError, rec.Code)
	})

	t.Run("duplicate key", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			GetWithFormatFunc: func(context.Context, string) ([]byte, string, error) { return []byte("existing"), "text", nil },
			SetFunc:           func(context.Context, string, store.Write) (bool, string, error) { return true, "", nil },
			ListFunc:          func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
		}
		auth := &mocks.AuthProviderMock{
			CheckUserPermissionFunc: func(username, key string, write bool) bool { return true },
		}
		h := newTestHandlerWithStoreAndAuth(t, st, auth)

		req := httptest.NewRequest(http.MethodPost, "/web/keys", http.NoBody)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.PostForm = map[string][]string{"key": {"existing-key"}, "value": {"val"}}
		rec := httptest.NewRecorder()
		h.handleKeyCreate(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code) // form re-rendered with error
		body := rec.Body.String()
		assert.Contains(t, body, "already exists")
		assert.Empty(t, st.SetCalls(), "Set should not be called for duplicate key")
	})

	t.Run("permission denied", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			GetWithFormatFunc: func(context.Context, string) ([]byte, string, error) { return nil, "", store.ErrNotFound },
			ListFunc:          func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
		}
		auth := &mocks.AuthProviderMock{
			CheckUserPermissionFunc: func(username, key string, write bool) bool { return false },
		}
		h := newTestHandlerWithStoreAndAuth(t, st, auth)

		req := httptest.NewRequest(http.MethodPost, "/web/keys", http.NoBody)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.PostForm = map[string][]string{"key": {"restricted/key"}, "value": {"val"}, "format": {"json"}}
		rec := httptest.NewRecorder()
		h.handleKeyCreate(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		body := rec.Body.String()
		assert.Contains(t, body, "Access denied")
		// form should still have format dropdown options (bug fix: missing Formats field)
		assert.Contains(t, body, `<option value="text"`)
		assert.Contains(t, body, `<option value="json"`)
	})

	t.Run("store check error", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			GetWithFormatFunc: func(context.Context, string) ([]byte, string, error) {
				return nil, "", errors.New("db connection failed")
			},
			ListFunc: func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
		}
		auth := &mocks.AuthProviderMock{
			CheckUserPermissionFunc: func(username, key string, write bool) bool { return true },
		}
		h := newTestHandlerWithStoreAndAuth(t, st, auth)

		req := httptest.NewRequest(http.MethodPost, "/web/keys", http.NoBody)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.PostForm = map[string][]string{"key": {"newkey"}, "value": {"val"}}
		rec := httptest.NewRecorder()
		h.handleKeyCreate(rec, req)

		assert.Equal(t, http.StatusInternalServerError, rec.Code)
	})

	t.Run("invalid base64 in binary mode", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			GetWithFormatFunc: func(context.Context, string) ([]byte, string, error) { return nil, "", store.ErrNotFound },
			ListFunc:          func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
		}
		auth := &mocks.AuthProviderMock{
			CheckUserPermissionFunc: func(username, key string, write bool) bool { return true },
		}
		h := newTestHandlerWithStoreAndAuth(t, st, auth)

		req := httptest.NewRequest(http.MethodPost, "/web/keys", http.NoBody)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.PostForm = map[string][]string{
			"key":       {"newkey"},
			"value":     {"!!!invalid-base64!!!"},
			"is_binary": {"true"},
		}
		rec := httptest.NewRecorder()
		h.handleKeyCreate(rec, req)

		assert.Equal(t, http.StatusBadRequest, rec.Code)
	})

	t.Run("validation error shows form with error", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			GetWithFormatFunc: func(context.Context, string) ([]byte, string, error) { return nil, "", store.ErrNotFound },
			ListFunc:          func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
		}
		auth := &mocks.AuthProviderMock{
			CheckUserPermissionFunc: func(username, key string, write bool) bool { return true },
		}
		val := &mocks.ValidatorMock{
			IsValidFormatFunc:    func(format string) bool { return true },
			ValidateFunc:         func(format string, value []byte) error { return errors.New("invalid json syntax") },
			SupportedFormatsFunc: func() []string { return []string{"text", "json", "yaml"} },
		}
		h := newTestHandlerWithAll(t, st, val, auth)

		req := httptest.NewRequest(http.MethodPost, "/web/keys", http.NoBody)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.PostForm = map[string][]string{
			"key":    {"newkey"},
			"value":  {`{invalid json`},
			"format": {"json"},
		}
		rec := httptest.NewRecorder()
		h.handleKeyCreate(rec, req)

		// handler re-renders form with validation error (HTMX pattern)
		assert.Equal(t, http.StatusOK, rec.Code)
		body := rec.Body.String()
		assert.Contains(t, body, "invalid json syntax")
		assert.Contains(t, body, "Submit Anyway") // CanForce should be true
	})
}

func TestHandler_HandleKeyUpdate(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			SetWithVersionFunc: func(context.Context, string, store.Write, time.Time) (string, error) { return "", nil },
			ListFunc:           func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
			SecretsEnabledFunc: func() bool { return false },
		}
		auth := &mocks.AuthProviderMock{
			CheckUserPermissionFunc: func(username, key string, write bool) bool { return true },
			FilterUserKeysFunc:      func(username string, keys []string) []string { return keys },
			UserCanWriteFunc:        func(username string) bool { return true },
		}
		h := newTestHandlerWithAll(t, st, defaultValidatorMock(), auth)

		req := httptest.NewRequest(http.MethodPut, "/web/keys/updatekey", http.NoBody)
		req.SetPathValue("key", "updatekey")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.PostForm = map[string][]string{"value": {"updated"}}
		rec := httptest.NewRecorder()
		h.handleKeyUpdate(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		require.Len(t, st.SetWithVersionCalls(), 1)
		assert.Equal(t, "updatekey", st.SetWithVersionCalls()[0].Key)
		assert.Equal(t, "updated", string(st.SetWithVersionCalls()[0].W.Value))
	})

	t.Run("permission denied", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			ListFunc: func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
		}
		auth := &mocks.AuthProviderMock{
			CheckUserPermissionFunc: func(username, key string, write bool) bool { return false },
		}
		h := newTestHandlerWithStoreAndAuth(t, st, auth)

		req := httptest.NewRequest(http.MethodPut, "/web/keys/restricted", http.NoBody)
		req.SetPathValue("key", "restricted")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.PostForm = map[string][]string{"value": {"val"}, "format": {"json"}}
		rec := httptest.NewRecorder()
		h.handleKeyUpdate(rec, req)

		// handler re-renders form with error message (HTMX pattern)
		assert.Equal(t, http.StatusOK, rec.Code)
		body := rec.Body.String()
		assert.Contains(t, body, "Access denied")
		// form should still have format dropdown options (bug fix: missing Formats field)
		assert.Contains(t, body, `<option value="text"`)
		assert.Contains(t, body, `<option value="json"`)
	})

	t.Run("store error", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			SetWithVersionFunc: func(context.Context, string, store.Write, time.Time) (string, error) {
				return "", errors.New("db error")
			},
			ListFunc: func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
		}
		auth := &mocks.AuthProviderMock{
			CheckUserPermissionFunc: func(username, key string, write bool) bool { return true },
		}
		h := newTestHandlerWithStoreAndAuth(t, st, auth)

		req := httptest.NewRequest(http.MethodPut, "/web/keys/testkey", http.NoBody)
		req.SetPathValue("key", "testkey")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.PostForm = map[string][]string{"value": {"val"}}
		rec := httptest.NewRecorder()
		h.handleKeyUpdate(rec, req)

		assert.Equal(t, http.StatusInternalServerError, rec.Code)
	})

	t.Run("validation error", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			ListFunc: func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
		}
		auth := &mocks.AuthProviderMock{
			CheckUserPermissionFunc: func(username, key string, write bool) bool { return true },
		}
		val := &mocks.ValidatorMock{
			IsValidFormatFunc:    func(format string) bool { return true },
			ValidateFunc:         func(format string, value []byte) error { return errors.New("invalid json") },
			SupportedFormatsFunc: func() []string { return []string{"text", "json", "yaml"} },
		}
		h := newTestHandlerWithAll(t, st, val, auth)

		req := httptest.NewRequest(http.MethodPut, "/web/keys/testkey", http.NoBody)
		req.SetPathValue("key", "testkey")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.PostForm = map[string][]string{"value": {`{invalid`}, "format": {"json"}}
		rec := httptest.NewRecorder()
		h.handleKeyUpdate(rec, req)

		// handler re-renders form with validation error (HTMX pattern)
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Body.String(), "invalid json")
	})

	t.Run("invalid base64 in binary mode", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			ListFunc: func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
		}
		auth := &mocks.AuthProviderMock{
			CheckUserPermissionFunc: func(username, key string, write bool) bool { return true },
		}
		h := newTestHandlerWithStoreAndAuth(t, st, auth)

		req := httptest.NewRequest(http.MethodPut, "/web/keys/testkey", http.NoBody)
		req.SetPathValue("key", "testkey")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.PostForm = map[string][]string{
			"value":     {"!!!invalid-base64!!!"},
			"is_binary": {"true"},
		}
		rec := httptest.NewRecorder()
		h.handleKeyUpdate(rec, req)

		assert.Equal(t, http.StatusBadRequest, rec.Code)
	})
}

func TestHandler_HandleKeyDelete(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			DeleteFunc:         func(context.Context, string) error { return nil },
			ListFunc:           func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
			SecretsEnabledFunc: func() bool { return false },
		}
		auth := &mocks.AuthProviderMock{
			CheckUserPermissionFunc: func(username, key string, write bool) bool { return true },
			FilterUserKeysFunc:      func(username string, keys []string) []string { return keys },
			UserCanWriteFunc:        func(username string) bool { return true },
		}
		h := newTestHandlerWithStoreAndAuth(t, st, auth)

		req := httptest.NewRequest(http.MethodDelete, "/web/keys/deletekey", http.NoBody)
		req.SetPathValue("key", "deletekey")
		rec := httptest.NewRecorder()
		h.handleKeyDelete(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		require.Len(t, st.DeleteCalls(), 1)
		assert.Equal(t, "deletekey", st.DeleteCalls()[0].Key)
	})

	t.Run("not found", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			DeleteFunc:         func(context.Context, string) error { return store.ErrNotFound },
			ListFunc:           func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
			SecretsEnabledFunc: func() bool { return false },
		}
		auth := &mocks.AuthProviderMock{
			CheckUserPermissionFunc: func(username, key string, write bool) bool { return true },
		}
		h := newTestHandlerWithStoreAndAuth(t, st, auth)

		req := httptest.NewRequest(http.MethodDelete, "/web/keys/missing", http.NoBody)
		req.SetPathValue("key", "missing")
		rec := httptest.NewRecorder()
		h.handleKeyDelete(rec, req)

		assert.Equal(t, http.StatusNotFound, rec.Code)
	})

	t.Run("internal error", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			DeleteFunc:         func(context.Context, string) error { return errors.New("db error") },
			ListFunc:           func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
			SecretsEnabledFunc: func() bool { return false },
		}
		auth := &mocks.AuthProviderMock{
			CheckUserPermissionFunc: func(username, key string, write bool) bool { return true },
		}
		h := newTestHandlerWithStoreAndAuth(t, st, auth)

		req := httptest.NewRequest(http.MethodDelete, "/web/keys/errorkey", http.NoBody)
		req.SetPathValue("key", "errorkey")
		rec := httptest.NewRecorder()
		h.handleKeyDelete(rec, req)

		assert.Equal(t, http.StatusInternalServerError, rec.Code)
	})

	t.Run("permission denied", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			DeleteFunc:         func(context.Context, string) error { return nil },
			ListFunc:           func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
			SecretsEnabledFunc: func() bool { return false },
		}
		auth := &mocks.AuthProviderMock{
			CheckUserPermissionFunc: func(username, key string, write bool) bool { return false },
		}
		h := newTestHandlerWithStoreAndAuth(t, st, auth)

		req := httptest.NewRequest(http.MethodDelete, "/web/keys/nowrite", http.NoBody)
		req.SetPathValue("key", "nowrite")
		rec := httptest.NewRecorder()
		h.handleKeyDelete(rec, req)

		assert.Equal(t, http.StatusForbidden, rec.Code)
	})
}

func TestHandler_WritesRecordInGit(t *testing.T) {
	auth := &mocks.AuthProviderMock{
		EnabledFunc:             func() bool { return false },
		GetSessionUserFunc:      func(_ context.Context, token string) (string, bool) { return "", false },
		FilterUserKeysFunc:      func(username string, keys []string) []string { return keys },
		CheckUserPermissionFunc: func(username, key string, write bool) bool { return true },
		UserCanWriteFunc:        func(username string) bool { return true },
	}
	newStore := func(dbErr error) *mocks.KVStoreMock {
		return &mocks.KVStoreMock{
			ListFunc:           func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
			SecretsEnabledFunc: func() bool { return false },
			GetWithFormatFunc:  func(context.Context, string) ([]byte, string, error) { return nil, "", store.ErrNotFound },
			SetFunc:            func(context.Context, string, store.Write) (bool, string, error) { return true, "", dbErr },
			SetWithVersionFunc: func(context.Context, string, store.Write, time.Time) (string, error) { return "", dbErr },
			DeleteFunc:         func(context.Context, string) error { return dbErr },
		}
	}
	form := func(method, target string, values url.Values) *http.Request {
		req := httptest.NewRequest(method, target, strings.NewReader(values.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return req
	}

	tests := []struct {
		name   string
		call   func(h *Handler, rec *httptest.ResponseRecorder)
		wantOp string
	}{
		{name: "create", wantOp: "set", call: func(h *Handler, rec *httptest.ResponseRecorder) {
			h.handleKeyCreate(rec, form(http.MethodPost, "/web/keys", url.Values{"key": {"k1"}, "value": {"v"}, "format": {"text"}}))
		}},
		{name: "update", wantOp: "set", call: func(h *Handler, rec *httptest.ResponseRecorder) {
			req := form(http.MethodPut, "/web/keys/k1", url.Values{"value": {"v"}, "format": {"text"}})
			req.SetPathValue("key", "k1")
			h.handleKeyUpdate(rec, req)
		}},
		{name: "delete", wantOp: "delete", call: func(h *Handler, rec *httptest.ResponseRecorder) {
			req := httptest.NewRequest(http.MethodDelete, "/web/keys/k1", http.NoBody)
			req.SetPathValue("key", "k1")
			h.handleKeyDelete(rec, req)
		}},
		{name: "restore", wantOp: "restore", call: func(h *Handler, rec *httptest.ResponseRecorder) {
			req := form(http.MethodPost, "/web/keys/restore/k1", url.Values{"rev": {"abc1234"}})
			req.SetPathValue("key", "k1")
			h.handleKeyRestore(rec, req)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gitSvc, reqs := recordingGit()
			gitSvc.GetRevisionFunc = func(key, rev string) (git.KeyValue, error) {
				return git.KeyValue{Value: []byte("v"), Format: "text"}, nil
			}
			h, err := New(Deps{Store: newStore(nil), Auth: auth, Validator: defaultValidatorMock(), Git: gitSvc}, Config{})
			require.NoError(t, err)

			rec := httptest.NewRecorder()
			tc.call(h, rec)
			assert.Equal(t, http.StatusOK, rec.Code)
			require.Len(t, *reqs, 1)
			assert.Equal(t, "k1", (*reqs)[0].Key)
			assert.Equal(t, tc.wantOp, (*reqs)[0].Operation)
		})

		t.Run(tc.name+" db error records nothing", func(t *testing.T) {
			gitSvc, reqs := recordingGit()
			gitSvc.GetRevisionFunc = func(key, rev string) (git.KeyValue, error) {
				return git.KeyValue{Value: []byte("v"), Format: "text"}, nil
			}
			h, err := New(Deps{Store: newStore(errors.New("db error")), Auth: auth, Validator: defaultValidatorMock(), Git: gitSvc}, Config{})
			require.NoError(t, err)

			rec := httptest.NewRecorder()
			tc.call(h, rec)
			assert.Equal(t, http.StatusInternalServerError, rec.Code)
			assert.Empty(t, *reqs)
		})
	}

	t.Run("update conflict still renders conflict form", func(t *testing.T) {
		gitSvc, reqs := recordingGit()
		st := newStore(nil)
		st.SetWithVersionFunc = func(context.Context, string, store.Write, time.Time) (string, error) {
			return "", &store.ConflictError{Info: store.ConflictInfo{CurrentValue: []byte("server value"), CurrentFormat: "text"}}
		}
		h, err := New(Deps{Store: st, Auth: auth, Validator: defaultValidatorMock(), Git: gitSvc}, Config{})
		require.NoError(t, err)

		req := form(http.MethodPut, "/web/keys/k1", url.Values{"value": {"mine"}, "format": {"text"}, "updated_at": {"1"}})
		req.SetPathValue("key", "k1")
		rec := httptest.NewRecorder()
		h.handleKeyUpdate(rec, req)
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Body.String(), "Conflict detected")
		assert.Empty(t, *reqs)
	})
}

func TestHandler_HandleKeyUpdate_ConflictDetection(t *testing.T) {
	originalTime := time.Date(2024, 1, 1, 12, 0, 0, 0, time.UTC)
	modifiedTime := time.Date(2024, 1, 1, 12, 5, 0, 0, time.UTC) // 5 minutes later

	t.Run("conflict detected when version mismatch", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			SetWithVersionFunc: func(_ context.Context, _ string, _ store.Write, expectedVersion time.Time) (string, error) {
				// return ConflictError with server's current state
				return "", &store.ConflictError{
					Info: store.ConflictInfo{
						CurrentValue:     []byte("server value"),
						CurrentFormat:    "text",
						CurrentVersion:   modifiedTime,
						AttemptedVersion: expectedVersion,
					},
				}
			},
			ListFunc:           func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
			SecretsEnabledFunc: func() bool { return false },
		}
		auth := &mocks.AuthProviderMock{
			CheckUserPermissionFunc: func(username, key string, write bool) bool { return true },
		}
		h := newTestHandlerWithStoreAndAuth(t, st, auth)

		req := httptest.NewRequest(http.MethodPut, "/web/keys/testkey", http.NoBody)
		req.SetPathValue("key", "testkey")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.PostForm = map[string][]string{
			"value":      {"my edited value"},
			"format":     {"text"},
			"updated_at": {strconv.FormatInt(originalTime.Unix(), 10)}, // old timestamp
		}
		rec := httptest.NewRecorder()
		h.handleKeyUpdate(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		require.Len(t, st.SetWithVersionCalls(), 1, "expected SetWithVersion to be called")
		body := rec.Body.String()
		assert.Contains(t, body, "Conflict detected")
		assert.Contains(t, body, "server value")
	})

	t.Run("force_overwrite bypasses conflict check", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			SetWithVersionFunc: func(context.Context, string, store.Write, time.Time) (string, error) {
				return "", nil // success
			},
			ListFunc:           func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
			SecretsEnabledFunc: func() bool { return false },
		}
		auth := &mocks.AuthProviderMock{
			CheckUserPermissionFunc: func(username, key string, write bool) bool { return true },
			FilterUserKeysFunc:      func(username string, keys []string) []string { return keys },
			UserCanWriteFunc:        func(username string) bool { return true },
		}
		h := newTestHandlerWithAll(t, st, defaultValidatorMock(), auth)

		req := httptest.NewRequest(http.MethodPut, "/web/keys/testkey", http.NoBody)
		req.SetPathValue("key", "testkey")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.PostForm = map[string][]string{
			"value":           {"my edited value"},
			"format":          {"text"},
			"updated_at":      {strconv.FormatInt(originalTime.Unix(), 10)},
			"force_overwrite": {"true"},
		}
		rec := httptest.NewRecorder()
		h.handleKeyUpdate(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		require.Len(t, st.SetWithVersionCalls(), 1, "expected SetWithVersion to be called")
		// verify zero time was passed (no version check)
		assert.True(t, st.SetWithVersionCalls()[0].ExpectedVersion.IsZero(), "expected zero time for force_overwrite")
	})
}

func TestHandler_RenderValidationError(t *testing.T) {
	h := newTestHandler(t)

	t.Run("renders form with error message", func(t *testing.T) {
		rec := httptest.NewRecorder()
		params := validationErrorParams{
			Key:       "test/key",
			Value:     `{"invalid": json`,
			Format:    "json",
			IsBinary:  false,
			Username:  "testuser",
			Error:     "invalid json: unexpected end of JSON input",
			UpdatedAt: 1234567890,
		}
		h.renderValidationError(rec, params)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "#modal-content", rec.Header().Get("HX-Retarget"))
		assert.Equal(t, "innerHTML", rec.Header().Get("HX-Reswap"))
		body := rec.Body.String()
		assert.Contains(t, body, "test/key")
		assert.Contains(t, body, "invalid json")
		assert.Contains(t, body, "1234567890")
	})

	t.Run("sets CanForce to true", func(t *testing.T) {
		rec := httptest.NewRecorder()
		params := validationErrorParams{
			Key:    "key",
			Value:  "value",
			Format: "yaml",
			Error:  "validation error",
		}
		h.renderValidationError(rec, params)

		body := rec.Body.String()
		// form should contain force submit button since CanForce is true
		assert.Contains(t, body, "Submit Anyway")
		assert.Contains(t, body, `name="force"`)
	})
}

func TestHandler_HandleKeyHistory(t *testing.T) {
	t.Run("returns 503 when git disabled", func(t *testing.T) {
		h := newTestHandler(t) // git is nil
		req := httptest.NewRequest(http.MethodGet, "/web/keys/history/test-key", http.NoBody)
		req.SetPathValue("key", "test-key")
		rec := httptest.NewRecorder()
		h.handleKeyHistory(rec, req)
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	})

	t.Run("returns history when git enabled", func(t *testing.T) {
		gitSvc := &mocks.GitServiceMock{
			HistoryFunc: func(key string, limit int) ([]git.HistoryEntry, error) {
				return []git.HistoryEntry{
					{Hash: "abc1234", Author: "admin", Operation: "set", Format: "json"},
				}, nil
			},
		}
		h := newTestHandlerWithGit(t, gitSvc)
		req := httptest.NewRequest(http.MethodGet, "/web/keys/history/test-key", http.NoBody)
		req.SetPathValue("key", "test-key")
		rec := httptest.NewRecorder()
		h.handleKeyHistory(rec, req)
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Body.String(), "abc1234")
	})
}

func TestHandler_HandleKeyRevision(t *testing.T) {
	t.Run("returns 503 when git disabled", func(t *testing.T) {
		h := newTestHandler(t)
		req := httptest.NewRequest(http.MethodGet, "/web/keys/revision/test-key?rev=abc1234", http.NoBody)
		req.SetPathValue("key", "test-key")
		rec := httptest.NewRecorder()
		h.handleKeyRevision(rec, req)
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	})

	t.Run("returns 400 when rev missing", func(t *testing.T) {
		gitSvc := &mocks.GitServiceMock{
			GetRevisionFunc: func(key, rev string) (git.KeyValue, error) { return git.KeyValue{}, nil },
		}
		h := newTestHandlerWithGit(t, gitSvc)
		req := httptest.NewRequest(http.MethodGet, "/web/keys/revision/test-key", http.NoBody)
		req.SetPathValue("key", "test-key")
		rec := httptest.NewRecorder()
		h.handleKeyRevision(rec, req)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
	})

	t.Run("returns revision when found", func(t *testing.T) {
		gitSvc := &mocks.GitServiceMock{
			GetRevisionFunc: func(key, rev string) (git.KeyValue, error) {
				return git.KeyValue{Value: []byte(`{"test": "value"}`), Format: "json"}, nil
			},
		}
		h := newTestHandlerWithGit(t, gitSvc)
		req := httptest.NewRequest(http.MethodGet, "/web/keys/revision/test-key?rev=abc1234", http.NoBody)
		req.SetPathValue("key", "test-key")
		rec := httptest.NewRecorder()
		h.handleKeyRevision(rec, req)
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Body.String(), "abc1234")
		assert.Contains(t, rec.Body.String(), `class="modal-body value-sized" style="--value-cols: 17"`)
	})
}

func TestHandler_HandleKeyRestore(t *testing.T) {
	t.Run("returns 503 when git disabled", func(t *testing.T) {
		h := newTestHandler(t)
		req := httptest.NewRequest(http.MethodPost, "/web/keys/restore/test-key", http.NoBody)
		req.SetPathValue("key", "test-key")
		rec := httptest.NewRecorder()
		h.handleKeyRestore(rec, req)
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	})

	t.Run("returns 400 when rev missing", func(t *testing.T) {
		gitSvc := &mocks.GitServiceMock{
			GetRevisionFunc: func(key, rev string) (git.KeyValue, error) { return git.KeyValue{}, nil },
			RecordFunc:      recordThrough,
		}
		h := newTestHandlerWithGit(t, gitSvc)
		req := httptest.NewRequest(http.MethodPost, "/web/keys/restore/test-key", http.NoBody)
		req.SetPathValue("key", "test-key")
		rec := httptest.NewRecorder()
		h.handleKeyRestore(rec, req)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
	})

	t.Run("returns 403 when user lacks write permission", func(t *testing.T) {
		gitSvc := &mocks.GitServiceMock{
			GetRevisionFunc: func(key, rev string) (git.KeyValue, error) {
				return git.KeyValue{Value: []byte("value"), Format: "text"}, nil
			},
			RecordFunc: recordThrough,
		}
		st := &mocks.KVStoreMock{
			ListFunc:          func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
			GetWithFormatFunc: func(_ context.Context, key string) ([]byte, string, error) { return []byte("value"), "text", nil },
			SetFunc:           func(_ context.Context, key string, _ store.Write) (bool, string, error) { return true, "", nil },
		}
		auth := &mocks.AuthProviderMock{
			EnabledFunc:             func() bool { return true },
			GetSessionUserFunc:      func(_ context.Context, token string) (string, bool) { return "readonly", true },
			FilterUserKeysFunc:      func(username string, keys []string) []string { return keys },
			CheckUserPermissionFunc: func(username, key string, write bool) bool { return !write }, // read only
			UserCanWriteFunc:        func(username string) bool { return false },
		}
		h, err := New(Deps{Store: st, Auth: auth, Validator: defaultValidatorMock(), Git: gitSvc}, Config{})
		require.NoError(t, err)

		req := httptest.NewRequest(http.MethodPost, "/web/keys/restore/test-key", strings.NewReader("rev=abc1234"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetPathValue("key", "test-key")
		rec := httptest.NewRecorder()
		h.handleKeyRestore(rec, req)
		assert.Equal(t, http.StatusForbidden, rec.Code)
	})

	t.Run("returns 500 when store set fails", func(t *testing.T) {
		gitSvc := &mocks.GitServiceMock{
			GetRevisionFunc: func(key, rev string) (git.KeyValue, error) {
				return git.KeyValue{Value: []byte("value"), Format: "text"}, nil
			},
			RecordFunc: recordThrough,
		}
		st := &mocks.KVStoreMock{
			ListFunc:          func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
			GetWithFormatFunc: func(_ context.Context, key string) ([]byte, string, error) { return []byte("value"), "text", nil },
			SetFunc: func(_ context.Context, key string, _ store.Write) (bool, string, error) {
				return false, "", errors.New("db error")
			},
		}
		auth := &mocks.AuthProviderMock{
			EnabledFunc:             func() bool { return false },
			GetSessionUserFunc:      func(_ context.Context, token string) (string, bool) { return "", false },
			FilterUserKeysFunc:      func(username string, keys []string) []string { return keys },
			CheckUserPermissionFunc: func(username, key string, write bool) bool { return true },
			UserCanWriteFunc:        func(username string) bool { return true },
		}
		h, err := New(Deps{Store: st, Auth: auth, Validator: defaultValidatorMock(), Git: gitSvc}, Config{})
		require.NoError(t, err)

		req := httptest.NewRequest(http.MethodPost, "/web/keys/restore/test-key", strings.NewReader("rev=abc1234"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetPathValue("key", "test-key")
		rec := httptest.NewRecorder()
		h.handleKeyRestore(rec, req)
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
	})

	t.Run("returns 404 when revision not found", func(t *testing.T) {
		gitSvc := &mocks.GitServiceMock{
			GetRevisionFunc: func(key, rev string) (git.KeyValue, error) { return git.KeyValue{}, errors.New("not found") },
			RecordFunc:      recordThrough,
		}
		h := newTestHandlerWithGit(t, gitSvc)

		req := httptest.NewRequest(http.MethodPost, "/web/keys/restore/test-key", strings.NewReader("rev=invalid"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetPathValue("key", "test-key")
		rec := httptest.NewRecorder()
		h.handleKeyRestore(rec, req)
		assert.Equal(t, http.StatusNotFound, rec.Code)
	})
}

func TestHandler_SecretsNotConfigured(t *testing.T) {
	// tests that handlers render error template when operating on secret paths without secrets configured
	// returns 200 for HTMX compatibility (HTMX doesn't swap content on 4xx responses)

	t.Run("handleKeyView", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			GetEntryFunc: func(context.Context, string) (store.Entry, error) {
				return store.Entry{}, store.ErrSecretsNotConfigured
			},
			ListFunc:           func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
			SecretsEnabledFunc: func() bool { return false },
		}
		auth := &mocks.AuthProviderMock{CheckUserPermissionFunc: func(string, string, bool) bool { return true }}
		h := newTestHandlerWithStoreAndAuth(t, st, auth)

		req := httptest.NewRequest(http.MethodGet, "/web/keys/view/secrets/mykey", http.NoBody)
		req.SetPathValue("key", "secrets/mykey")
		rec := httptest.NewRecorder()
		h.handleKeyView(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, strings.ToLower(rec.Body.String()), "secrets not configured")
	})

	t.Run("handleKeyEdit", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			GetEntryFunc: func(context.Context, string) (store.Entry, error) {
				return store.Entry{}, store.ErrSecretsNotConfigured
			},
			ListFunc:           func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
			SecretsEnabledFunc: func() bool { return false },
		}
		auth := &mocks.AuthProviderMock{CheckUserPermissionFunc: func(string, string, bool) bool { return true }}
		h := newTestHandlerWithStoreAndAuth(t, st, auth)

		req := httptest.NewRequest(http.MethodGet, "/web/keys/edit/secrets/mykey", http.NoBody)
		req.SetPathValue("key", "secrets/mykey")
		rec := httptest.NewRecorder()
		h.handleKeyEdit(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, strings.ToLower(rec.Body.String()), "secrets not configured")
	})

	t.Run("handleKeyCreate", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			GetWithFormatFunc: func(context.Context, string) ([]byte, string, error) { return nil, "", store.ErrNotFound },
			SetFunc: func(context.Context, string, store.Write) (bool, string, error) {
				return false, "", store.ErrSecretsNotConfigured
			},
			ListFunc:           func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
			SecretsEnabledFunc: func() bool { return false },
		}
		auth := &mocks.AuthProviderMock{
			CheckUserPermissionFunc: func(string, string, bool) bool { return true },
			UserCanWriteFunc:        func(string) bool { return true },
		}
		h := newTestHandlerWithStoreAndAuth(t, st, auth)

		body := "key=secrets/mykey&value=secret-value&format=text"
		req := httptest.NewRequest(http.MethodPost, "/web/keys", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		h.handleKeyCreate(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, strings.ToLower(rec.Body.String()), "secrets not configured")
	})

	t.Run("handleKeyUpdate", func(t *testing.T) {
		st := &mocks.KVStoreMock{
			SetWithVersionFunc: func(context.Context, string, store.Write, time.Time) (string, error) {
				return "", store.ErrSecretsNotConfigured
			},
			ListFunc:           func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
			SecretsEnabledFunc: func() bool { return false },
		}
		auth := &mocks.AuthProviderMock{CheckUserPermissionFunc: func(string, string, bool) bool { return true }}
		h := newTestHandlerWithStoreAndAuth(t, st, auth)

		body := "value=new-secret&format=text"
		req := httptest.NewRequest(http.MethodPut, "/web/keys/secrets/mykey", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetPathValue("key", "secrets/mykey")
		rec := httptest.NewRecorder()
		h.handleKeyUpdate(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, strings.ToLower(rec.Body.String()), "secrets not configured")
	})

	t.Run("handleKeyRestore", func(t *testing.T) {
		gitSvc := &mocks.GitServiceMock{
			GetRevisionFunc: func(key, rev string) (git.KeyValue, error) {
				return git.KeyValue{Value: []byte("value"), Format: "text"}, nil
			},
			RecordFunc: recordThrough,
		}
		st := &mocks.KVStoreMock{
			SetFunc: func(context.Context, string, store.Write) (bool, string, error) {
				return false, "", store.ErrSecretsNotConfigured
			},
			ListFunc:           func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
			SecretsEnabledFunc: func() bool { return false },
		}
		auth := &mocks.AuthProviderMock{CheckUserPermissionFunc: func(string, string, bool) bool { return true }}
		h, err := New(Deps{Store: st, Auth: auth, Validator: defaultValidatorMock(), Git: gitSvc}, Config{})
		require.NoError(t, err)

		body := "rev=abc123"
		req := httptest.NewRequest(http.MethodPost, "/web/keys/restore/secrets/mykey", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetPathValue("key", "secrets/mykey")
		rec := httptest.NewRecorder()
		h.handleKeyRestore(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, strings.ToLower(rec.Body.String()), "secrets not configured")
	})
}

// newTestHandlerWithStoreAndAuth creates a test handler with custom store and auth.
func newTestHandlerWithStoreAndAuth(t *testing.T, st KVStore, auth AuthProvider) *Handler {
	t.Helper()
	h, err := New(Deps{Store: st, Auth: auth, Validator: defaultValidatorMock()}, Config{})
	require.NoError(t, err)
	return h
}

// newTestHandlerWithAll creates a test handler with all custom dependencies.
func newTestHandlerWithAll(t *testing.T, st KVStore, val Validator, auth AuthProvider) *Handler {
	t.Helper()
	h, err := New(Deps{Store: st, Auth: auth, Validator: val}, Config{})
	require.NoError(t, err)
	return h
}

func TestHandler_AuditLogAfterRequestCanceled(t *testing.T) {
	var logCtxErr error
	auditLogger := &mocks.AuditLoggerMock{LogAuditFunc: func(ctx context.Context, _ store.AuditEntry) error {
		logCtxErr = ctx.Err()
		return nil
	}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st := &mocks.KVStoreMock{
		SecretsEnabledFunc: func() bool { return false },
		ListFunc:           func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
		GetWithFormatFunc:  func(context.Context, string) ([]byte, string, error) { return nil, "", store.ErrNotFound },
		SetFunc: func(context.Context, string, store.Write) (bool, string, error) {
			cancel()
			return true, "", nil
		},
	}
	auth := &mocks.AuthProviderMock{
		EnabledFunc: func() bool { return true },
		GetSessionUserFunc: func(ctx context.Context, _ string) (string, bool) {
			if ctx.Err() != nil {
				return "", false
			}
			return "alice", true
		},
		CheckUserPermissionFunc: func(string, string, bool) bool { return true },
		UserCanWriteFunc:        func(string) bool { return true },
		FilterUserKeysFunc:      func(_ string, keys []string) []string { return keys },
	}
	h, err := New(Deps{Store: st, Auth: auth, Validator: defaultValidatorMock(), Audit: auditLogger}, Config{})
	require.NoError(t, err)

	body := "key=newkey&value=v&format=text"
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/web/keys", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "stash-auth", Value: "testtoken"})
	h.handleKeyCreate(httptest.NewRecorder(), req)

	require.Len(t, auditLogger.LogAuditCalls(), 1)
	require.NoError(t, logCtxErr)
	assert.Equal(t, "alice", auditLogger.LogAuditCalls()[0].Entry.Actor)
}

func TestHandler_AuditLogging(t *testing.T) {
	var capturedEntries []store.AuditEntry
	auditLogger := &mocks.AuditLoggerMock{
		LogAuditFunc: func(_ context.Context, entry store.AuditEntry) error {
			capturedEntries = append(capturedEntries, entry)
			return nil
		},
	}

	st := &mocks.KVStoreMock{
		ListFunc:           func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
		SecretsEnabledFunc: func() bool { return false },
		GetWithFormatFunc: func(_ context.Context, key string) ([]byte, string, error) {
			if key == "existing" {
				return []byte("value"), "text", nil
			}
			return nil, "", store.ErrNotFound
		},
		GetEntryFunc: func(_ context.Context, key string) (store.Entry, error) {
			if key == "existing" {
				return store.Entry{Value: []byte("value"), Format: "text"}, nil
			}
			return store.Entry{}, store.ErrNotFound
		},
		SetFunc:            func(_ context.Context, key string, _ store.Write) (bool, string, error) { return true, "", nil },
		SetWithVersionFunc: func(_ context.Context, key string, _ store.Write, _ time.Time) (string, error) { return "", nil },
		DeleteFunc:         func(_ context.Context, key string) error { return nil },
	}
	auth := &mocks.AuthProviderMock{
		EnabledFunc:             func() bool { return true },
		GetSessionUserFunc:      func(_ context.Context, token string) (string, bool) { return "testuser", true },
		FilterUserKeysFunc:      func(username string, keys []string) []string { return keys },
		CheckUserPermissionFunc: func(username, key string, write bool) bool { return true },
		UserCanWriteFunc:        func(username string) bool { return true },
	}

	h, err := New(Deps{Store: st, Auth: auth, Validator: defaultValidatorMock(), Audit: auditLogger}, Config{})
	require.NoError(t, err)

	t.Run("create logs audit entry", func(t *testing.T) {
		capturedEntries = nil
		body := "key=newkey&value=newvalue&format=text"
		req := httptest.NewRequest(http.MethodPost, "/web/keys", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: "stash-auth", Value: "testtoken"})
		rec := httptest.NewRecorder()
		h.handleKeyCreate(rec, req)

		require.Len(t, capturedEntries, 1)
		assert.Equal(t, enum.AuditActionCreate, capturedEntries[0].Action)
		assert.Equal(t, "newkey", capturedEntries[0].Key)
		assert.Equal(t, "testuser", capturedEntries[0].Actor)
		assert.Equal(t, enum.ActorTypeUser, capturedEntries[0].ActorType)
		assert.Equal(t, enum.AuditResultSuccess, capturedEntries[0].Result)
		require.NotNil(t, capturedEntries[0].ValueSize)
		assert.Equal(t, len("newvalue"), *capturedEntries[0].ValueSize)
	})

	t.Run("update logs audit entry", func(t *testing.T) {
		capturedEntries = nil
		body := "value=updatedvalue&format=text"
		req := httptest.NewRequest(http.MethodPut, "/web/keys/existing", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetPathValue("key", "existing")
		req.AddCookie(&http.Cookie{Name: "stash-auth", Value: "testtoken"})
		rec := httptest.NewRecorder()
		h.handleKeyUpdate(rec, req)

		require.Len(t, capturedEntries, 1)
		assert.Equal(t, enum.AuditActionUpdate, capturedEntries[0].Action)
		assert.Equal(t, "existing", capturedEntries[0].Key)
		assert.Equal(t, "testuser", capturedEntries[0].Actor)
		assert.Equal(t, enum.AuditResultSuccess, capturedEntries[0].Result)
		require.NotNil(t, capturedEntries[0].ValueSize)
		assert.Equal(t, len("updatedvalue"), *capturedEntries[0].ValueSize)
	})

	t.Run("delete logs audit entry", func(t *testing.T) {
		capturedEntries = nil
		req := httptest.NewRequest(http.MethodDelete, "/web/keys/existing", http.NoBody)
		req.SetPathValue("key", "existing")
		req.AddCookie(&http.Cookie{Name: "stash-auth", Value: "testtoken"})
		rec := httptest.NewRecorder()
		h.handleKeyDelete(rec, req)

		require.Len(t, capturedEntries, 1)
		assert.Equal(t, enum.AuditActionDelete, capturedEntries[0].Action)
		assert.Equal(t, "existing", capturedEntries[0].Key)
		assert.Equal(t, "testuser", capturedEntries[0].Actor)
		assert.Equal(t, enum.AuditResultSuccess, capturedEntries[0].Result)
		assert.Nil(t, capturedEntries[0].ValueSize, "delete should not have value size")
	})

	t.Run("view logs audit entry", func(t *testing.T) {
		capturedEntries = nil
		req := httptest.NewRequest(http.MethodGet, "/web/keys/view/existing", http.NoBody)
		req.SetPathValue("key", "existing")
		req.AddCookie(&http.Cookie{Name: "stash-auth", Value: "testtoken"})
		rec := httptest.NewRecorder()
		h.handleKeyView(rec, req)

		require.Len(t, capturedEntries, 1)
		assert.Equal(t, enum.AuditActionRead, capturedEntries[0].Action)
		assert.Equal(t, "existing", capturedEntries[0].Key)
		assert.Equal(t, "testuser", capturedEntries[0].Actor)
		assert.Equal(t, enum.ActorTypeUser, capturedEntries[0].ActorType)
		assert.Equal(t, enum.AuditResultSuccess, capturedEntries[0].Result)
		require.NotNil(t, capturedEntries[0].ValueSize)
		assert.Equal(t, len("value"), *capturedEntries[0].ValueSize) // "value" from GetWithFormatFunc
	})

	t.Run("no audit when audit logger is nil", func(t *testing.T) {
		// create handler without audit logger
		hNoAudit, err := New(Deps{Store: st, Auth: auth, Validator: defaultValidatorMock()}, Config{})
		require.NoError(t, err)

		capturedEntries = nil
		body := "key=testkey&value=testvalue&format=text"
		req := httptest.NewRequest(http.MethodPost, "/web/keys", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: "stash-auth", Value: "testtoken"})
		rec := httptest.NewRecorder()
		hNoAudit.handleKeyCreate(rec, req)

		assert.Empty(t, capturedEntries, "no audit entries when audit logger is nil")
	})
}

func TestHandler_ListStateQueryAndCanonicalURL(t *testing.T) {
	now := time.Now()
	allKeys := []store.KeyInfo{
		{Key: "app/zeta", Size: 10, Format: "json", CreatedAt: now, UpdatedAt: now},
		{Key: "app/alpha", Size: 50, Format: "yaml", CreatedAt: now.Add(time.Minute), UpdatedAt: now.Add(time.Minute)},
		{Key: "secrets/token", Size: 30, Format: "text", Secret: true, CreatedAt: now.Add(2 * time.Minute), UpdatedAt: now.Add(2 * time.Minute)},
	}
	var gotFilter enum.SecretsFilter
	st := &mocks.KVStoreMock{
		ListFunc: func(_ context.Context, filter enum.SecretsFilter) ([]store.KeyInfo, error) {
			gotFilter = filter
			var res []store.KeyInfo
			for _, k := range allKeys {
				if filter == enum.SecretsFilterSecretsOnly && !k.Secret {
					continue
				}
				if filter == enum.SecretsFilterKeysOnly && k.Secret {
					continue
				}
				res = append(res, k)
			}
			return res, nil
		},
		DeleteFunc: func(_ context.Context, key string) error {
			var kept []store.KeyInfo
			for _, k := range allKeys {
				if k.Key != key {
					kept = append(kept, k)
				}
			}
			allKeys = kept
			return nil
		},
		GetWithFormatFunc:  func(context.Context, string) ([]byte, string, error) { return nil, "", store.ErrNotFound },
		SecretsEnabledFunc: func() bool { return true },
	}
	auth := &mocks.AuthProviderMock{
		EnabledFunc:             func() bool { return false },
		GetSessionUserFunc:      func(_ context.Context, token string) (string, bool) { return "", false },
		FilterUserKeysFunc:      func(username string, keys []string) []string { return keys },
		CheckUserPermissionFunc: func(username, key string, write bool) bool { return true },
		UserCanWriteFunc:        func(username string) bool { return true },
		IsAdminFunc:             func(username string) bool { return false },
	}
	h, err := New(Deps{Store: st, Auth: auth, Validator: defaultValidatorMock()}, Config{BaseURL: "/stash", PageSize: 2})
	require.NoError(t, err)

	t.Run("explicit query filter=all and sort override cookies", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/web/keys?sort=key&dir=desc&filter=all&search=app", http.NoBody)
		req.AddCookie(&http.Cookie{Name: "secrets_filter", Value: "secretsonly"})
		req.AddCookie(&http.Cookie{Name: "sort_mode", Value: "updated"})
		rec := httptest.NewRecorder()
		h.handleKeyList(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, enum.SecretsFilterAll, gotFilter)
		assert.Equal(t, "/stash/?dir=desc&filter=all&search=app&sort=key", rec.Header().Get("HX-Replace-Url"))
		body := rec.Body.String()
		assert.Contains(t, body, `aria-sort="descending"`)
		assert.Less(t, strings.Index(body, "zeta"), strings.Index(body, "alpha"))
	})

	t.Run("deleting final row on page 2 clamps rendered and canonical page", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodDelete, "/web/keys/secrets/token?sort=key&dir=asc&filter=all&page=2", http.NoBody)
		req.SetPathValue("key", "secrets/token")
		rec := httptest.NewRecorder()
		h.handleKeyDelete(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "/stash/?dir=asc&filter=all&sort=key", rec.Header().Get("HX-Replace-Url"))
		body := rec.Body.String()
		assert.Contains(t, body, `name="page" value="1"`)
		assert.Contains(t, body, "2 keys")
	})

	t.Run("validation error retarget keeps list URL untouched", func(t *testing.T) {
		val := &mocks.ValidatorMock{
			IsValidFormatFunc:    func(format string) bool { return true },
			SupportedFormatsFunc: func() []string { return []string{"text", "json"} },
			ValidateFunc:         func(format string, value []byte) error { return errors.New("invalid json") },
		}
		hVal, valErr := New(Deps{Store: st, Auth: auth, Validator: val}, Config{BaseURL: "/stash"})
		require.NoError(t, valErr)

		form := url.Values{"key": {"app/bad"}, "value": {"{bad"}, "format": {"json"}}
		req := httptest.NewRequest(http.MethodPost, "/web/keys", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		hVal.handleKeyCreate(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "#modal-content", rec.Header().Get("HX-Retarget"))
		assert.Empty(t, rec.Header().Get("HX-Replace-Url"))
	})
}

func TestHandler_Notes(t *testing.T) {
	version := time.Unix(0, 1700000000000000000).UTC()
	newStore := func() *mocks.KVStoreMock {
		return &mocks.KVStoreMock{
			ListFunc:           func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
			SecretsEnabledFunc: func() bool { return false },
			GetWithFormatFunc:  func(context.Context, string) ([]byte, string, error) { return nil, "", store.ErrNotFound },
			GetEntryFunc: func(context.Context, string) (store.Entry, error) {
				return store.Entry{Value: []byte("v"), Format: "text", Notes: "stored note", UpdatedAt: version}, nil
			},
			SetFunc:            func(context.Context, string, store.Write) (bool, string, error) { return true, "", nil },
			SetWithVersionFunc: func(context.Context, string, store.Write, time.Time) (string, error) { return "kept note", nil },
			SetNotesFunc: func(_ context.Context, _, notes string, _ time.Time) (store.Entry, error) {
				return store.Entry{Value: []byte("$ZK$dGVzdA=="), Format: "json", Notes: notes, UpdatedAt: version}, nil
			},
		}
	}
	readWrite := func(string, string, bool) bool { return true }
	readOnly := func(_, _ string, write bool) bool { return !write }
	newHandler := func(t *testing.T, st *mocks.KVStoreMock, perm func(string, string, bool) bool) (*Handler, *[]git.CommitRequest) {
		t.Helper()
		gitSvc, reqs := recordingGit()
		gitSvc.GetRevisionFunc = func(key, rev string) (git.KeyValue, error) {
			return git.KeyValue{Value: []byte("old"), Format: "text", Notes: "revision note"}, nil
		}
		gitSvc.HistoryFunc = func(key string, limit int) ([]git.HistoryEntry, error) {
			return []git.HistoryEntry{{Hash: "abc1234567", Operation: "set", Format: "text", Notes: "history note"}}, nil
		}
		auth := &mocks.AuthProviderMock{
			EnabledFunc:             func() bool { return false },
			GetSessionUserFunc:      func(context.Context, string) (string, bool) { return "", false },
			FilterUserKeysFunc:      func(_ string, keys []string) []string { return keys },
			CheckUserPermissionFunc: perm,
			UserCanWriteFunc:        func(string) bool { return true },
		}
		h, err := New(Deps{Store: st, Auth: auth, Validator: defaultValidatorMock(), Git: gitSvc}, Config{})
		require.NoError(t, err)
		return h, reqs
	}
	request := func(method, target, key string, values url.Values) *http.Request {
		var body io.Reader = http.NoBody
		if values != nil {
			body = strings.NewReader(values.Encode())
		}
		req := httptest.NewRequest(method, target, body)
		if values != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if key != "" {
			req.SetPathValue("key", key)
		}
		return req
	}

	t.Run("view shows notes", func(t *testing.T) {
		h, _ := newHandler(t, newStore(), readWrite)
		rec := httptest.NewRecorder()
		h.handleKeyView(rec, request(http.MethodGet, "/web/keys/view/k1", "k1", nil))
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Body.String(), "stored note")
		assert.NotContains(t, rec.Body.String(), "edit-notes-btn")
	})

	t.Run("view of zk key offers notes edit", func(t *testing.T) {
		st := newStore()
		st.GetEntryFunc = func(context.Context, string) (store.Entry, error) {
			return store.Entry{Value: []byte("$ZK$dGVzdA=="), Format: "text", UpdatedAt: version}, nil
		}
		h, _ := newHandler(t, st, readWrite)
		rec := httptest.NewRecorder()
		h.handleKeyView(rec, request(http.MethodGet, "/web/keys/view/k1", "k1", nil))
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Body.String(), `id="edit-notes-btn"`)
		assert.Contains(t, rec.Body.String(), "/web/notes/k1")
	})

	t.Run("edit shows notes field", func(t *testing.T) {
		h, _ := newHandler(t, newStore(), readWrite)
		rec := httptest.NewRecorder()
		h.handleKeyEdit(rec, request(http.MethodGet, "/web/keys/edit/k1", "k1", nil))
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Body.String(), `name="notes"`)
		assert.Contains(t, rec.Body.String(), "stored note")
		assert.Contains(t, rec.Body.String(), strconv.FormatInt(version.UnixNano(), 10))
	})

	t.Run("create stores and commits notes", func(t *testing.T) {
		st := newStore()
		h, reqs := newHandler(t, st, readWrite)
		rec := httptest.NewRecorder()
		values := url.Values{"key": {"k1"}, "value": {"v"}, "format": {"text"}, "notes": {"new note"}}
		h.handleKeyCreate(rec, request(http.MethodPost, "/web/keys", "", values))
		assert.Equal(t, http.StatusOK, rec.Code)
		require.Len(t, st.SetCalls(), 1)
		require.NotNil(t, st.SetCalls()[0].W.Notes)
		assert.Equal(t, "new note", *st.SetCalls()[0].W.Notes)
		require.Len(t, *reqs, 1)
		assert.Equal(t, "new note", (*reqs)[0].Notes)
	})

	t.Run("invalid notes re-render the form", func(t *testing.T) {
		st := newStore()
		st.SetFunc = func(context.Context, string, store.Write) (bool, string, error) {
			return false, "", store.ErrInvalidNotes
		}
		h, reqs := newHandler(t, st, readWrite)
		rec := httptest.NewRecorder()
		values := url.Values{"key": {"k1"}, "value": {"v"}, "format": {"text"}, "notes": {"a\x00b"}}
		h.handleKeyCreate(rec, request(http.MethodPost, "/web/keys", "", values))
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "#modal-content", rec.Header().Get("HX-Retarget"))
		assert.Contains(t, rec.Body.String(), "Notes must be text without NUL characters")
		assert.Empty(t, *reqs)
	})

	t.Run("invalid notes on update keep the form version", func(t *testing.T) {
		// pins the redrawn edit form losing updated_at, which turned the retry into an unconditional write
		st := newStore()
		st.SetWithVersionFunc = func(context.Context, string, store.Write, time.Time) (string, error) {
			return "", store.ErrInvalidNotes
		}
		h, reqs := newHandler(t, st, readWrite)
		rec := httptest.NewRecorder()
		values := url.Values{"value": {"v"}, "format": {"text"}, "notes": {"a\x00b"}, "updated_at": {"7"}}
		h.handleKeyUpdate(rec, request(http.MethodPut, "/web/keys/k1", "k1", values))
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Body.String(), "Notes must be text without NUL characters")
		assert.Contains(t, rec.Body.String(), `name="updated_at" value="7"`)
		assert.Empty(t, *reqs)
	})

	t.Run("update with notes field replaces notes", func(t *testing.T) {
		st := newStore()
		h, reqs := newHandler(t, st, readWrite)
		rec := httptest.NewRecorder()
		values := url.Values{"value": {"v"}, "format": {"text"}, "notes": {""}}
		h.handleKeyUpdate(rec, request(http.MethodPut, "/web/keys/k1", "k1", values))
		assert.Equal(t, http.StatusOK, rec.Code)
		require.Len(t, st.SetWithVersionCalls(), 1)
		require.NotNil(t, st.SetWithVersionCalls()[0].W.Notes)
		assert.Empty(t, *st.SetWithVersionCalls()[0].W.Notes)
		require.Len(t, *reqs, 1)
		assert.Equal(t, "kept note", (*reqs)[0].Notes)
	})

	t.Run("update without notes field keeps notes", func(t *testing.T) {
		st := newStore()
		h, reqs := newHandler(t, st, readWrite)
		rec := httptest.NewRecorder()
		h.handleKeyUpdate(rec, request(http.MethodPut, "/web/keys/k1", "k1", url.Values{"value": {"v"}, "format": {"text"}}))
		assert.Equal(t, http.StatusOK, rec.Code)
		require.Len(t, st.SetWithVersionCalls(), 1)
		assert.Nil(t, st.SetWithVersionCalls()[0].W.Notes)
		require.Len(t, *reqs, 1)
		assert.Equal(t, "kept note", (*reqs)[0].Notes)
	})

	t.Run("update conflict shows server notes", func(t *testing.T) {
		st := newStore()
		st.SetWithVersionFunc = func(context.Context, string, store.Write, time.Time) (string, error) {
			return "", &store.ConflictError{Info: store.ConflictInfo{CurrentValue: []byte("server value"),
				CurrentFormat: "text", CurrentNotes: "server note"}}
		}
		h, _ := newHandler(t, st, readWrite)
		rec := httptest.NewRecorder()
		values := url.Values{"value": {"mine"}, "format": {"text"}, "notes": {"my note"}, "updated_at": {"1"}}
		h.handleKeyUpdate(rec, request(http.MethodPut, "/web/keys/k1", "k1", values))
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Body.String(), "my note")
		assert.Contains(t, rec.Body.String(), "server note")
	})

	t.Run("revision shows notes", func(t *testing.T) {
		h, _ := newHandler(t, newStore(), readWrite)
		rec := httptest.NewRecorder()
		h.handleKeyRevision(rec, request(http.MethodGet, "/web/keys/revision/k1?rev=abc1234", "k1", nil))
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Body.String(), "revision note")
	})

	t.Run("restore writes revision notes", func(t *testing.T) {
		st := newStore()
		h, reqs := newHandler(t, st, readWrite)
		rec := httptest.NewRecorder()
		h.handleKeyRestore(rec, request(http.MethodPost, "/web/keys/restore/k1", "k1", url.Values{"rev": {"abc1234"}}))
		assert.Equal(t, http.StatusOK, rec.Code)
		require.Len(t, st.SetCalls(), 1)
		require.NotNil(t, st.SetCalls()[0].W.Notes)
		assert.Equal(t, "revision note", *st.SetCalls()[0].W.Notes)
		require.Len(t, *reqs, 1)
		assert.Equal(t, "revision note", (*reqs)[0].Notes)
	})

	t.Run("history lists notes", func(t *testing.T) {
		h, _ := newHandler(t, newStore(), readWrite)
		rec := httptest.NewRecorder()
		h.handleKeyHistory(rec, request(http.MethodGet, "/web/keys/history/k1", "k1", nil))
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Body.String(), "history note")
	})

	t.Run("key list marks keys with notes", func(t *testing.T) {
		st := newStore()
		st.ListFunc = func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) {
			return []store.KeyInfo{{Key: "with", HasNotes: true}, {Key: "without"}}, nil
		}
		h, _ := newHandler(t, st, readWrite)
		rec := httptest.NewRecorder()
		h.handleKeyList(rec, request(http.MethodGet, "/web/keys", "", nil))
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, 1, strings.Count(rec.Body.String(), `class="notes-icon"`))
	})

	t.Run("notes form", func(t *testing.T) {
		h, _ := newHandler(t, newStore(), readWrite)
		rec := httptest.NewRecorder()
		h.handleNotesEdit(rec, request(http.MethodGet, "/web/notes/k1", "k1", nil))
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Body.String(), `id="notes-form"`)
		assert.Contains(t, rec.Body.String(), "stored note")
		assert.Contains(t, rec.Body.String(), strconv.FormatInt(version.UnixNano(), 10))
	})

	t.Run("notes field keeps a leading newline", func(t *testing.T) {
		st := newStore()
		st.GetEntryFunc = func(context.Context, string) (store.Entry, error) {
			return store.Entry{Value: []byte("v"), Notes: "\nfirst line", UpdatedAt: version}, nil
		}
		h, _ := newHandler(t, st, readWrite)
		rec := httptest.NewRecorder()
		h.handleNotesEdit(rec, request(http.MethodGet, "/web/notes/k1", "k1", nil))
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Body.String(), "placeholder=\"Optional notes...\">\n\nfirst line</textarea>")
	})

	t.Run("notes form requires write", func(t *testing.T) {
		h, _ := newHandler(t, newStore(), readOnly)
		rec := httptest.NewRecorder()
		h.handleNotesEdit(rec, request(http.MethodGet, "/web/notes/k1", "k1", nil))
		assert.Equal(t, http.StatusForbidden, rec.Code)
	})

	t.Run("notes form missing key", func(t *testing.T) {
		st := newStore()
		st.GetEntryFunc = func(context.Context, string) (store.Entry, error) { return store.Entry{}, store.ErrNotFound }
		h, _ := newHandler(t, st, readWrite)
		rec := httptest.NewRecorder()
		h.handleNotesEdit(rec, request(http.MethodGet, "/web/notes/k1", "k1", nil))
		assert.Equal(t, http.StatusNotFound, rec.Code)
	})

	t.Run("notes update", func(t *testing.T) {
		st := newStore()
		h, reqs := newHandler(t, st, readWrite)
		rec := httptest.NewRecorder()
		values := url.Values{"notes": {"new note"}, "updated_at": {strconv.FormatInt(version.UnixNano(), 10)}}
		h.handleNotesUpdate(rec, request(http.MethodPut, "/web/notes/k1", "k1", values))
		assert.Equal(t, http.StatusOK, rec.Code)
		require.Len(t, st.SetNotesCalls(), 1)
		assert.Equal(t, "new note", st.SetNotesCalls()[0].Notes)
		assert.True(t, version.Equal(st.SetNotesCalls()[0].ExpectedVersion))
		require.Len(t, *reqs, 1)
		assert.Equal(t, git.CommitRequest{Key: "k1", Value: []byte("$ZK$dGVzdA=="), Operation: "set", Format: "json",
			Notes: "new note", Author: (*reqs)[0].Author}, (*reqs)[0])
	})

	t.Run("notes update with force overwrite skips version check", func(t *testing.T) {
		st := newStore()
		h, _ := newHandler(t, st, readWrite)
		rec := httptest.NewRecorder()
		values := url.Values{"notes": {"n"}, "updated_at": {"1"}, "force_overwrite": {"true"}}
		h.handleNotesUpdate(rec, request(http.MethodPut, "/web/notes/k1", "k1", values))
		assert.Equal(t, http.StatusOK, rec.Code)
		require.Len(t, st.SetNotesCalls(), 1)
		assert.True(t, st.SetNotesCalls()[0].ExpectedVersion.IsZero())
	})

	t.Run("notes update conflict", func(t *testing.T) {
		st := newStore()
		st.SetNotesFunc = func(context.Context, string, string, time.Time) (store.Entry, error) {
			return store.Entry{}, &store.ConflictError{Info: store.ConflictInfo{CurrentNotes: "server note", CurrentVersion: version}}
		}
		h, reqs := newHandler(t, st, readWrite)
		rec := httptest.NewRecorder()
		values := url.Values{"notes": {"my note"}, "updated_at": {"1"}}
		h.handleNotesUpdate(rec, request(http.MethodPut, "/web/notes/k1", "k1", values))
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "#modal-content", rec.Header().Get("HX-Retarget"))
		assert.Contains(t, rec.Body.String(), "Conflict detected")
		assert.Contains(t, rec.Body.String(), "my note")
		assert.Contains(t, rec.Body.String(), "server note")
		assert.Empty(t, *reqs)
	})

	t.Run("notes update with invalid notes re-renders the notes form", func(t *testing.T) {
		st := newStore()
		st.SetNotesFunc = func(context.Context, string, string, time.Time) (store.Entry, error) {
			return store.Entry{}, store.ErrInvalidNotes
		}
		h, reqs := newHandler(t, st, readWrite)
		rec := httptest.NewRecorder()
		h.handleNotesUpdate(rec, request(http.MethodPut, "/web/notes/k1", "k1", url.Values{"notes": {"a\x00b"}, "updated_at": {"7"}}))
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "#modal-content", rec.Header().Get("HX-Retarget"))
		assert.Contains(t, rec.Body.String(), `id="notes-form"`)
		assert.Contains(t, rec.Body.String(), "Notes must be text without NUL characters")
		assert.Contains(t, rec.Body.String(), `name="updated_at" value="7"`)
		assert.Empty(t, *reqs)
	})

	t.Run("notes update errors", func(t *testing.T) {
		tests := []struct {
			name     string
			perm     func(string, string, bool) bool
			err      error
			wantCode int
		}{
			{name: "forbidden", perm: func(string, string, bool) bool { return false }, wantCode: http.StatusForbidden},
			{name: "missing key", perm: readWrite, err: store.ErrNotFound, wantCode: http.StatusNotFound},
			{name: "db error", perm: readWrite, err: errors.New("db error"), wantCode: http.StatusInternalServerError},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				st := newStore()
				st.SetNotesFunc = func(context.Context, string, string, time.Time) (store.Entry, error) { return store.Entry{}, tc.err }
				h, reqs := newHandler(t, st, tc.perm)
				rec := httptest.NewRecorder()
				h.handleNotesUpdate(rec, request(http.MethodPut, "/web/notes/k1", "k1", url.Values{"notes": {"n"}}))
				assert.Equal(t, tc.wantCode, rec.Code)
				assert.Empty(t, *reqs)
			})
		}
	})
}
