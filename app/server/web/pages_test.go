package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/umputun/stash/app/enum"
	"github.com/umputun/stash/app/server/web/mocks"
	"github.com/umputun/stash/app/store"
)

func TestHandler_HandleIndex(t *testing.T) {
	st := &mocks.KVStoreMock{
		ListFunc: func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) {
			return []store.KeyInfo{{Key: "test", Size: 100}}, nil
		},
		SecretsEnabledFunc: func() bool { return false },
	}
	h := newTestHandlerWithStore(t, st)

	req := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
	rec := httptest.NewRecorder()
	h.handleIndex(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), "Stash")
	assert.Contains(t, rec.Body.String(), "test")
}

func TestHandler_HandleIndex_StoreError(t *testing.T) {
	st := &mocks.KVStoreMock{
		ListFunc: func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) {
			return nil, assert.AnError
		},
		SecretsEnabledFunc: func() bool { return false },
	}
	h := newTestHandlerWithStore(t, st)

	req := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
	rec := httptest.NewRecorder()
	h.handleIndex(rec, req)

	assert.Equal(t, http.StatusInternalServerError, rec.Code)
}

func TestHandler_HandleIndex_WithPagination(t *testing.T) {
	keys := make([]store.KeyInfo, 10)
	for i := range keys {
		keys[i] = store.KeyInfo{Key: "key" + string(rune('a'+i)), Size: 100}
	}
	st := &mocks.KVStoreMock{
		ListFunc:           func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return keys, nil },
		SecretsEnabledFunc: func() bool { return false },
	}
	auth := &mocks.AuthProviderMock{
		EnabledFunc:             func() bool { return false },
		FilterUserKeysFunc:      func(username string, keys []string) []string { return keys },
		CheckUserPermissionFunc: func(username, key string, write bool) bool { return true },
		UserCanWriteFunc:        func(username string) bool { return true },
		IsAdminFunc:             func(username string) bool { return false },
	}
	h, err := New(Deps{Store: st, Auth: auth, Validator: defaultValidatorMock()}, Config{PageSize: 3})
	require.NoError(t, err)

	t.Run("first page", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
		rec := httptest.NewRecorder()
		h.handleIndex(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		body := rec.Body.String()
		assert.Contains(t, body, "10 keys") // total count
		assert.Contains(t, body, "1 / 4")   // page indicator
	})

	t.Run("page 2 via query param", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/?page=2", http.NoBody)
		rec := httptest.NewRecorder()
		h.handleIndex(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		body := rec.Body.String()
		assert.Contains(t, body, "2 / 4") // page indicator
	})
}

func TestHandler_HandleThemeToggle(t *testing.T) {
	st := &mocks.KVStoreMock{
		ListFunc:           func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
		SecretsEnabledFunc: func() bool { return false },
	}
	h := newTestHandlerWithStore(t, st)

	tests := []struct {
		name     string
		current  string
		expected string
	}{
		{"no theme to dark", "", "dark"},
		{"light to dark", "light", "dark"},
		{"dark to light", "dark", "light"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/web/theme", http.NoBody)
			if tc.current != "" {
				req.AddCookie(&http.Cookie{Name: "theme", Value: tc.current})
			}
			rec := httptest.NewRecorder()
			h.handleThemeToggle(rec, req)

			assert.Equal(t, http.StatusOK, rec.Code)
			var themeCookie *http.Cookie
			for _, c := range rec.Result().Cookies() {
				if c.Name == "theme" {
					themeCookie = c
					break
				}
			}
			require.NotNil(t, themeCookie)
			assert.Equal(t, tc.expected, themeCookie.Value)
		})
	}
}

func TestHandler_HandleViewModeToggle(t *testing.T) {
	st := &mocks.KVStoreMock{
		ListFunc:           func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
		SecretsEnabledFunc: func() bool { return false },
	}
	h := newTestHandlerWithStore(t, st)

	tests := []struct {
		name     string
		current  string
		expected string
	}{
		{"no mode to cards", "", "cards"},
		{"grid to cards", "grid", "cards"},
		{"cards to grid", "cards", "grid"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/web/view-mode", http.NoBody)
			if tc.current != "" {
				req.AddCookie(&http.Cookie{Name: "view_mode", Value: tc.current})
			}
			rec := httptest.NewRecorder()
			h.handleViewModeToggle(rec, req)

			assert.Equal(t, http.StatusOK, rec.Code)
			var viewCookie *http.Cookie
			for _, c := range rec.Result().Cookies() {
				if c.Name == "view_mode" {
					viewCookie = c
					break
				}
			}
			require.NotNil(t, viewCookie)
			assert.Equal(t, tc.expected, viewCookie.Value)
		})
	}
}

func TestHandler_HandleSortToggle(t *testing.T) {
	st := &mocks.KVStoreMock{
		ListFunc:           func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return []store.KeyInfo{}, nil },
		SecretsEnabledFunc: func() bool { return false },
	}
	h := newTestHandlerWithStore(t, st)

	tests := []struct {
		name        string
		currentMode string
		expectedNew string
	}{
		{name: "updated cycles to key", currentMode: "updated", expectedNew: "key"},
		{name: "key cycles to size", currentMode: "key", expectedNew: "size"},
		{name: "size cycles to created", currentMode: "size", expectedNew: "created"},
		{name: "created cycles to updated", currentMode: "created", expectedNew: "updated"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/web/sort", http.NoBody)
			req.AddCookie(&http.Cookie{Name: "sort_mode", Value: tc.currentMode})
			rec := httptest.NewRecorder()
			h.handleSortToggle(rec, req)

			assert.Equal(t, http.StatusOK, rec.Code)
			cookies := rec.Result().Cookies()
			var sortCookie *http.Cookie
			for _, c := range cookies {
				if c.Name == "sort_mode" {
					sortCookie = c
					break
				}
			}
			require.NotNil(t, sortCookie, "sort_mode cookie should be set")
			assert.Equal(t, tc.expectedNew, sortCookie.Value)
		})
	}
}

func TestHandler_HandleSecretsFilterToggle(t *testing.T) {
	st := &mocks.KVStoreMock{
		ListFunc:           func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
		SecretsEnabledFunc: func() bool { return true },
	}
	h := newTestHandlerWithStore(t, st)

	tests := []struct {
		name     string
		current  string
		expected string
	}{
		{name: "all to secrets", current: "all", expected: "secretsonly"},
		{name: "secrets to keys", current: "secretsonly", expected: "keysonly"},
		{name: "keys to all", current: "keysonly", expected: "all"},
		{name: "no cookie to secrets", current: "", expected: "secretsonly"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/web/secrets-filter", http.NoBody)
			if tc.current != "" {
				req.AddCookie(&http.Cookie{Name: "secrets_filter", Value: tc.current})
			}
			rec := httptest.NewRecorder()
			h.handleSecretsFilterToggle(rec, req)

			assert.Equal(t, http.StatusOK, rec.Code)
			var filterCookie *http.Cookie
			for _, c := range rec.Result().Cookies() {
				if c.Name == "secrets_filter" {
					filterCookie = c
					break
				}
			}
			require.NotNil(t, filterCookie, "secrets_filter cookie should be set")
			assert.Equal(t, tc.expected, filterCookie.Value)
		})
	}
}

func TestHandler_HandleIndex_UniqueControlsNoDuplicateOOB(t *testing.T) {
	st := &mocks.KVStoreMock{
		ListFunc: func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) {
			return []store.KeyInfo{{Key: "app/a", Size: 10, Format: "json"}}, nil
		},
		SecretsEnabledFunc: func() bool { return true },
	}
	h := newTestHandlerWithStore(t, st)

	req := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
	rec := httptest.NewRecorder()
	h.handleIndex(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
	body := rec.Body.String()
	assert.NotContains(t, body, "hx-swap-oob")
	for _, id := range []string{
		`id="search-input"`, `id="secrets-filter-group"`, `id="filter-all"`,
		`id="cards-sort-control"`, `id="sort-select"`, `id="sort-dir-btn"`,
		`id="list-filter"`, `id="list-sort"`, `id="list-dir"`,
		`id="current-page"`, `id="pagination"`, `id="key-count"`,
	} {
		assert.Equal(t, 1, strings.Count(body, id), id)
	}
}

func TestHandler_ExplicitPreferencePersistenceAndReadOnlyGET(t *testing.T) {
	st := &mocks.KVStoreMock{
		ListFunc: func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) {
			return []store.KeyInfo{
				{Key: "app/small", Size: 5, Format: "text"},
				{Key: "secrets/big", Size: 50, Format: "json", Secret: true},
			}, nil
		},
		SecretsEnabledFunc: func() bool { return true },
	}
	h := newTestHandlerWithStore(t, st)

	t.Run("explicit POST /web/secrets-filter overrides stale cookie for bare index", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/web/secrets-filter?filter=all", http.NoBody)
		req.AddCookie(&http.Cookie{Name: "secrets_filter", Value: "secretsonly"})
		rec := httptest.NewRecorder()
		h.handleSecretsFilterToggle(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)
		var filterCookie *http.Cookie
		for _, c := range rec.Result().Cookies() {
			if c.Name == "secrets_filter" {
				filterCookie = c
				break
			}
		}
		require.NotNil(t, filterCookie)
		assert.Equal(t, "all", filterCookie.Value)

		indexReq := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
		indexReq.AddCookie(filterCookie)
		indexRec := httptest.NewRecorder()
		h.handleIndex(indexRec, indexReq)
		require.Equal(t, http.StatusOK, indexRec.Code)
		assert.Contains(t, indexRec.Body.String(), `id="list-filter" name="filter" value="all"`)
	})

	t.Run("explicit POST /web/sort from query and form persists sort_mode for bare index", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/web/sort?sort=size&dir=asc", http.NoBody)
		req.AddCookie(&http.Cookie{Name: "sort_mode", Value: "updated"})
		rec := httptest.NewRecorder()
		h.handleSortToggle(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Header().Get("HX-Replace-Url"), "sort=size")
		assert.Contains(t, rec.Header().Get("HX-Replace-Url"), "dir=asc")
		var sortCookie *http.Cookie
		for _, c := range rec.Result().Cookies() {
			if c.Name == "sort_mode" {
				sortCookie = c
				break
			}
		}
		require.NotNil(t, sortCookie)
		assert.Equal(t, "size", sortCookie.Value)

		indexReq := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
		indexReq.AddCookie(sortCookie)
		indexRec := httptest.NewRecorder()
		h.handleIndex(indexRec, indexReq)
		require.Equal(t, http.StatusOK, indexRec.Code)
		assert.Contains(t, indexRec.Body.String(), `id="list-sort" name="sort" value="size"`)

		formReq := httptest.NewRequest(http.MethodPost, "/web/sort", strings.NewReader("sort=key&filter=all"))
		formReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		formRec := httptest.NewRecorder()
		h.handleSortToggle(formRec, formReq)
		require.Equal(t, http.StatusOK, formRec.Code)
		assert.Contains(t, formRec.Header().Get("HX-Replace-Url"), "sort=key")
		assert.Contains(t, formRec.Header().Get("HX-Replace-Url"), "dir=asc")
		var formCookie *http.Cookie
		for _, c := range formRec.Result().Cookies() {
			if c.Name == "sort_mode" {
				formCookie = c
				break
			}
		}
		require.NotNil(t, formCookie)
		assert.Equal(t, "key", formCookie.Value)
	})

	t.Run("search and pagination GET with older state never overwrites newer cookies", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/web/keys?search=app&sort=key&dir=asc&filter=keysonly&page=2", http.NoBody)
		req.AddCookie(&http.Cookie{Name: "sort_mode", Value: "size"})
		req.AddCookie(&http.Cookie{Name: "secrets_filter", Value: "secretsonly"})
		rec := httptest.NewRecorder()
		h.handleKeyList(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)
		assert.Empty(t, rec.Result().Cookies(), "GET /web/keys must not mutate preference cookies")
	})
}
