package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-pkgz/routegroup"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/umputun/stash/app/enum"
	"github.com/umputun/stash/app/git"
	"github.com/umputun/stash/app/server/web/mocks"
	"github.com/umputun/stash/app/store"
)

func TestHandler_GetTheme(t *testing.T) {
	h := newTestHandler(t)

	tests := []struct {
		name     string
		cookie   string
		expected enum.Theme
	}{
		{name: "no cookie", cookie: "", expected: enum.ThemeSystem},
		{name: "light theme", cookie: "light", expected: enum.ThemeLight},
		{name: "dark theme", cookie: "dark", expected: enum.ThemeDark},
		{name: "invalid theme", cookie: "invalid", expected: enum.ThemeSystem},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
			if tc.cookie != "" {
				req.AddCookie(&http.Cookie{Name: "theme", Value: tc.cookie})
			}
			result := h.getTheme(req)
			assert.Equal(t, tc.expected, result)
		})
	}
}

func TestHandler_GetViewMode(t *testing.T) {
	h := newTestHandler(t)

	tests := []struct {
		name     string
		cookie   string
		expected enum.ViewMode
	}{
		{name: "no cookie returns grid", cookie: "", expected: enum.ViewModeGrid},
		{name: "grid", cookie: "grid", expected: enum.ViewModeGrid},
		{name: "cards", cookie: "cards", expected: enum.ViewModeCards},
		{name: "invalid returns grid", cookie: "invalid", expected: enum.ViewModeGrid},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
			if tc.cookie != "" {
				req.AddCookie(&http.Cookie{Name: "view_mode", Value: tc.cookie})
			}
			result := h.getViewMode(req)
			assert.Equal(t, tc.expected, result)
		})
	}
}

func TestHandler_GetSortMode(t *testing.T) {
	h := newTestHandler(t)

	tests := []struct {
		name     string
		cookie   string
		expected enum.SortMode
	}{
		{name: "no cookie returns default", cookie: "", expected: enum.SortModeUpdated},
		{name: "updated cookie", cookie: "updated", expected: enum.SortModeUpdated},
		{name: "key cookie", cookie: "key", expected: enum.SortModeKey},
		{name: "size cookie", cookie: "size", expected: enum.SortModeSize},
		{name: "created cookie", cookie: "created", expected: enum.SortModeCreated},
		{name: "invalid cookie returns default", cookie: "invalid", expected: enum.SortModeUpdated},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
			if tc.cookie != "" {
				req.AddCookie(&http.Cookie{Name: "sort_mode", Value: tc.cookie})
			}
			result := h.getSortMode(req)
			assert.Equal(t, tc.expected, result)
		})
	}
}

func TestHandler_URL(t *testing.T) {
	tests := []struct {
		name    string
		baseURL string
		path    string
		want    string
	}{
		{name: "empty base URL", baseURL: "", path: "/web/keys", want: "/web/keys"},
		{name: "with base URL", baseURL: "/stash", path: "/web/keys", want: "/stash/web/keys"},
		{name: "nested base URL", baseURL: "/app/stash", path: "/kv/test", want: "/app/stash/kv/test"},
		{name: "root path", baseURL: "/stash", path: "/", want: "/stash/"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestHandlerWithBaseURL(t, tc.baseURL)
			assert.Equal(t, tc.want, h.url(tc.path))
		})
	}
}

func TestHandler_CookiePath(t *testing.T) {
	tests := []struct {
		name    string
		baseURL string
		want    string
	}{
		{name: "empty base URL", baseURL: "", want: "/"},
		{name: "with base URL", baseURL: "/stash", want: "/stash/"},
		{name: "nested base URL", baseURL: "/app/stash", want: "/app/stash/"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestHandlerWithBaseURL(t, tc.baseURL)
			assert.Equal(t, tc.want, h.cookiePath())
		})
	}
}

func TestHandler_SortByMode(t *testing.T) {
	h := newTestHandler(t)
	now := time.Now()

	t.Run("sort by updated descending", func(t *testing.T) {
		keys := []keyWithPermission{
			{KeyInfo: store.KeyInfo{Key: "b", UpdatedAt: now.Add(-2 * time.Hour)}},
			{KeyInfo: store.KeyInfo{Key: "a", UpdatedAt: now}},
			{KeyInfo: store.KeyInfo{Key: "c", UpdatedAt: now.Add(-1 * time.Hour)}},
		}
		h.sortKeys(keys, enum.SortModeUpdated, h.defaultSortDir(enum.SortModeUpdated))
		assert.Equal(t, "a", keys[0].Key)
		assert.Equal(t, "c", keys[1].Key)
		assert.Equal(t, "b", keys[2].Key)
	})

	t.Run("sort by key ascending", func(t *testing.T) {
		keys := []keyWithPermission{
			{KeyInfo: store.KeyInfo{Key: "Zulu"}},
			{KeyInfo: store.KeyInfo{Key: "alpha"}},
			{KeyInfo: store.KeyInfo{Key: "Beta"}},
		}
		h.sortKeys(keys, enum.SortModeKey, h.defaultSortDir(enum.SortModeKey))
		assert.Equal(t, "alpha", keys[0].Key)
		assert.Equal(t, "Beta", keys[1].Key)
		assert.Equal(t, "Zulu", keys[2].Key)
	})

	t.Run("sort by size descending", func(t *testing.T) {
		keys := []keyWithPermission{
			{KeyInfo: store.KeyInfo{Key: "small", Size: 10}},
			{KeyInfo: store.KeyInfo{Key: "large", Size: 1000}},
			{KeyInfo: store.KeyInfo{Key: "medium", Size: 100}},
		}
		h.sortKeys(keys, enum.SortModeSize, h.defaultSortDir(enum.SortModeSize))
		assert.Equal(t, "large", keys[0].Key)
		assert.Equal(t, "medium", keys[1].Key)
		assert.Equal(t, "small", keys[2].Key)
	})

	t.Run("sort by created descending", func(t *testing.T) {
		keys := []keyWithPermission{
			{KeyInfo: store.KeyInfo{Key: "old", CreatedAt: now.Add(-2 * time.Hour)}},
			{KeyInfo: store.KeyInfo{Key: "new", CreatedAt: now}},
			{KeyInfo: store.KeyInfo{Key: "mid", CreatedAt: now.Add(-1 * time.Hour)}},
		}
		h.sortKeys(keys, enum.SortModeCreated, h.defaultSortDir(enum.SortModeCreated))
		assert.Equal(t, "new", keys[0].Key)
		assert.Equal(t, "mid", keys[1].Key)
		assert.Equal(t, "old", keys[2].Key)
	})
}

func TestHandler_ValueForDisplay(t *testing.T) {
	h := newTestHandler(t)

	t.Run("utf8 passthrough", func(t *testing.T) {
		value, isBinary := h.valueForDisplay([]byte("hello world"))
		assert.Equal(t, "hello world", value)
		assert.False(t, isBinary)
	})

	t.Run("binary base64 encoding", func(t *testing.T) {
		binary := []byte{0x00, 0xFF, 0x80}
		value, isBinary := h.valueForDisplay(binary)
		assert.Equal(t, "AP+A", value)
		assert.True(t, isBinary)
	})

	t.Run("cyrillic text", func(t *testing.T) {
		value, isBinary := h.valueForDisplay([]byte("привет мир"))
		assert.Equal(t, "привет мир", value)
		assert.False(t, isBinary)
	})
}

func TestValueCols(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  int
	}{
		{name: "empty", value: "", want: 0},
		{name: "single line", value: "hello", want: 5},
		{name: "longest of several lines", value: "ab\nabcdef\nabc", want: 6},
		{name: "crlf line endings", value: "abcd\r\nab\r\n", want: 4},
		{name: "runes not bytes", value: "привет", want: 6},
		{name: "leading tab", value: "\tab", want: 10},
		{name: "tab advances to next stop", value: "abc\td", want: 9},
		{name: "tab at a stop", value: "abcdefgh\tx", want: 17},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, valueCols(tt.value))
		})
	}
}

func TestHandler_ValueFromForm(t *testing.T) {
	h := newTestHandler(t)

	t.Run("text decoding", func(t *testing.T) {
		value, err := h.valueFromForm("hello", false)
		require.NoError(t, err)
		assert.Equal(t, []byte("hello"), value)
	})

	t.Run("binary base64 decoding", func(t *testing.T) {
		value, err := h.valueFromForm("AP+A", true)
		require.NoError(t, err)
		assert.Equal(t, []byte{0x00, 0xFF, 0x80}, value)
	})

	t.Run("invalid base64 returns error", func(t *testing.T) {
		_, err := h.valueFromForm("not-valid-base64!!!", true)
		assert.Error(t, err)
	})
}

func TestHandler_FilterBySearch(t *testing.T) {
	h := newTestHandler(t)

	keys := []keyWithPermission{
		{KeyInfo: store.KeyInfo{Key: "config/db"}},
		{KeyInfo: store.KeyInfo{Key: "config/app"}},
		{KeyInfo: store.KeyInfo{Key: "secrets/api"}},
	}

	t.Run("empty search returns all", func(t *testing.T) {
		result := h.filterBySearch(keys, "")
		assert.Len(t, result, 3)
	})

	t.Run("filters by substring", func(t *testing.T) {
		result := h.filterBySearch(keys, "config")
		assert.Len(t, result, 2)
	})

	t.Run("case insensitive", func(t *testing.T) {
		result := h.filterBySearch(keys, "CONFIG")
		assert.Len(t, result, 2)
	})

	t.Run("no matches returns empty", func(t *testing.T) {
		result := h.filterBySearch(keys, "notfound")
		assert.Empty(t, result)
	})
}

func TestHandler_Paginate(t *testing.T) {
	h := newTestHandler(t)

	makeKeys := func(n int) []keyWithPermission {
		keys := make([]keyWithPermission, n)
		for i := range keys {
			keys[i] = keyWithPermission{KeyInfo: store.KeyInfo{Key: "key" + string(rune('a'+i))}}
		}
		return keys
	}

	tests := []struct {
		name      string
		keys      []keyWithPermission
		page      int
		pageSize  int
		wantLen   int
		wantPage  int
		wantTotal int
		wantPrev  bool
		wantNext  bool
	}{
		{name: "first", keys: makeKeys(10), page: 1, pageSize: 3, wantLen: 3, wantPage: 1, wantTotal: 4, wantPrev: false, wantNext: true},
		{name: "middle", keys: makeKeys(10), page: 2, pageSize: 3, wantLen: 3, wantPage: 2, wantTotal: 4, wantPrev: true, wantNext: true},
		{name: "last partial", keys: makeKeys(10), page: 4, pageSize: 3, wantLen: 1, wantPage: 4, wantTotal: 4, wantPrev: true, wantNext: false},
		{name: "beyond total", keys: makeKeys(10), page: 10, pageSize: 3, wantLen: 1, wantPage: 4, wantTotal: 4, wantPrev: true, wantNext: false},
		{name: "page zero", keys: makeKeys(10), page: 0, pageSize: 3, wantLen: 3, wantPage: 1, wantTotal: 4, wantPrev: false, wantNext: true},
		{name: "negative", keys: makeKeys(10), page: -5, pageSize: 3, wantLen: 3, wantPage: 1, wantTotal: 4, wantPrev: false, wantNext: true},
		{name: "empty keys", keys: nil, page: 1, pageSize: 3, wantLen: 0, wantPage: 1, wantTotal: 1, wantPrev: false, wantNext: false},
		{name: "exact fit", keys: makeKeys(6), page: 2, pageSize: 3, wantLen: 3, wantPage: 2, wantTotal: 2, wantPrev: true, wantNext: false},
		{name: "single", keys: makeKeys(2), page: 1, pageSize: 3, wantLen: 2, wantPage: 1, wantTotal: 1, wantPrev: false, wantNext: false},
		{name: "size zero", keys: makeKeys(5), page: 1, pageSize: 0, wantLen: 5, wantPage: 1, wantTotal: 1, wantPrev: false, wantNext: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pr := h.paginate(tc.keys, tc.page, tc.pageSize)
			assert.Len(t, pr.keys, tc.wantLen, "result length")
			assert.Equal(t, tc.wantPage, pr.page, "page")
			assert.Equal(t, tc.wantTotal, pr.totalPages, "totalPages")
			assert.Equal(t, tc.wantPrev, pr.hasPrev, "hasPrev")
			assert.Equal(t, tc.wantNext, pr.hasNext, "hasNext")
		})
	}
}

func TestHandler_FilterKeysByPermission(t *testing.T) {
	auth := &mocks.AuthProviderMock{
		FilterUserKeysFunc: func(username string, keys []string) []string {
			if username == "admin" {
				return keys // admin sees all
			}
			if username == "scoped" {
				// scoped user sees only app/*
				var filtered []string
				for _, k := range keys {
					if len(k) >= 4 && k[:4] == "app/" {
						filtered = append(filtered, k)
					}
				}
				return filtered
			}
			return nil // unknown user sees nothing
		},
		CheckUserPermissionFunc: func(username, key string, write bool) bool {
			if username == "admin" {
				return true
			}
			if username == "readonly" {
				return !write // can read but not write
			}
			if username == "scoped" {
				return len(key) >= 4 && key[:4] == "app/"
			}
			return false
		},
	}
	h := newTestHandlerWithAuth(t, auth)

	keys := []store.KeyInfo{
		{Key: "app/config", Size: 50},
		{Key: "app/db", Size: 100},
		{Key: "other/secret", Size: 200},
	}

	t.Run("admin sees all keys with write permission", func(t *testing.T) {
		result := h.filterKeysByPermission("admin", keys)
		assert.Len(t, result, 3)
		for _, k := range result {
			assert.True(t, k.CanWrite, "admin should have write permission for %s", k.Key)
		}
	})

	t.Run("scoped sees only allowed prefix with write permission", func(t *testing.T) {
		result := h.filterKeysByPermission("scoped", keys)
		assert.Len(t, result, 2)
		for _, k := range result {
			assert.True(t, k.CanWrite, "scoped should have write permission for %s", k.Key)
			assert.Contains(t, k.Key, "app/")
		}
	})

	t.Run("unknown user sees nothing", func(t *testing.T) {
		result := h.filterKeysByPermission("unknown", keys)
		assert.Empty(t, result)
	})
}

func TestHandler_GetCurrentUser(t *testing.T) {
	auth := &mocks.AuthProviderMock{
		GetSessionUserFunc: func(_ context.Context, token string) (string, bool) {
			if token == "valid-token" {
				return "testuser", true
			}
			return "", false
		},
	}
	h := newTestHandlerWithAuth(t, auth)

	t.Run("returns username from stash-auth cookie", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
		req.AddCookie(&http.Cookie{Name: "stash-auth", Value: "valid-token"})
		username := h.getCurrentUser(req)
		assert.Equal(t, "testuser", username)
	})

	t.Run("returns empty for no cookie", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
		username := h.getCurrentUser(req)
		assert.Empty(t, username)
	})

	t.Run("returns empty for invalid session", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
		req.AddCookie(&http.Cookie{Name: "stash-auth", Value: "invalid-session"})
		username := h.getCurrentUser(req)
		assert.Empty(t, username)
	})
}

func TestHandler_GetIdentityForLog(t *testing.T) {
	auth := &mocks.AuthProviderMock{
		GetSessionUserFunc: func(_ context.Context, token string) (string, bool) {
			if token == "valid-token" {
				return "testuser", true
			}
			return "", false
		},
	}
	h := newTestHandlerWithAuth(t, auth)

	t.Run("returns user:username for authenticated user", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
		req.AddCookie(&http.Cookie{Name: "stash-auth", Value: "valid-token"})
		identity := h.getIdentityForLog(req)
		assert.Equal(t, "user:testuser", identity)
	})

	t.Run("returns anonymous for no session", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
		identity := h.getIdentityForLog(req)
		assert.Equal(t, "anonymous", identity)
	})

	t.Run("returns anonymous for invalid session", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
		req.AddCookie(&http.Cookie{Name: "stash-auth", Value: "invalid-session"})
		identity := h.getIdentityForLog(req)
		assert.Equal(t, "anonymous", identity)
	})
}

// defaultValidatorMock returns a validator mock with all methods implemented.
func defaultValidatorMock() *mocks.ValidatorMock {
	formats := []string{"text", "json", "yaml", "xml", "toml", "ini", "hcl", "shell"}
	return &mocks.ValidatorMock{
		ValidateFunc:         func(format string, value []byte) error { return nil },
		SupportedFormatsFunc: func() []string { return formats },
		IsValidFormatFunc: func(format string) bool {
			return slices.Contains(formats, format)
		},
	}
}

// newTestHandler creates a test handler with minimal mocks.
func newTestHandler(t *testing.T) *Handler {
	t.Helper()
	st := &mocks.KVStoreMock{
		ListFunc:           func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
		SecretsEnabledFunc: func() bool { return false },
	}
	auth := &mocks.AuthProviderMock{
		EnabledFunc:             func() bool { return false },
		GetSessionUserFunc:      func(_ context.Context, token string) (string, bool) { return "", false },
		FilterUserKeysFunc:      func(username string, keys []string) []string { return keys },
		CheckUserPermissionFunc: func(username, key string, write bool) bool { return true },
		UserCanWriteFunc:        func(username string) bool { return true },
	}
	h, err := New(Deps{Store: st, Auth: auth, Validator: defaultValidatorMock()}, Config{})
	require.NoError(t, err)
	return h
}

// newTestHandlerWithBaseURL creates a test handler with a specific base URL.
func newTestHandlerWithBaseURL(t *testing.T, baseURL string) *Handler {
	t.Helper()
	st := &mocks.KVStoreMock{
		ListFunc:           func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
		SecretsEnabledFunc: func() bool { return false },
	}
	auth := &mocks.AuthProviderMock{
		EnabledFunc:             func() bool { return false },
		GetSessionUserFunc:      func(_ context.Context, token string) (string, bool) { return "", false },
		FilterUserKeysFunc:      func(username string, keys []string) []string { return keys },
		CheckUserPermissionFunc: func(username, key string, write bool) bool { return true },
		UserCanWriteFunc:        func(username string) bool { return true },
	}
	h, err := New(Deps{Store: st, Auth: auth, Validator: defaultValidatorMock()}, Config{BaseURL: baseURL})
	require.NoError(t, err)
	return h
}

func TestHandler_GetAuthor(t *testing.T) {
	h := newTestHandler(t)

	t.Run("empty username returns default author", func(t *testing.T) {
		author := h.getAuthor("")
		assert.Equal(t, "stash", author.Name)
		assert.Equal(t, "stash@localhost", author.Email)
	})

	t.Run("username creates author", func(t *testing.T) {
		author := h.getAuthor("testuser")
		assert.Equal(t, "testuser", author.Name)
		assert.Equal(t, "testuser@stash", author.Email)
	})

	t.Run("admin username creates admin author", func(t *testing.T) {
		author := h.getAuthor("admin")
		assert.Equal(t, "admin", author.Name)
		assert.Equal(t, "admin@stash", author.Email)
	})
}

// newTestHandlerWithAuth creates a test handler with a custom auth provider.
func newTestHandlerWithAuth(t *testing.T, auth AuthProvider) *Handler {
	t.Helper()
	st := &mocks.KVStoreMock{
		ListFunc:           func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
		SecretsEnabledFunc: func() bool { return false },
	}
	h, err := New(Deps{Store: st, Auth: auth, Validator: defaultValidatorMock()}, Config{})
	require.NoError(t, err)
	return h
}

func recordThrough(write func() (git.CommitRequest, error)) error {
	_, err := write()
	return err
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

// newTestHandlerWithGit creates a test handler with git service.
func newTestHandlerWithGit(t *testing.T, gitSvc GitService) *Handler {
	t.Helper()
	st := &mocks.KVStoreMock{
		ListFunc:           func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
		GetWithFormatFunc:  func(_ context.Context, key string) ([]byte, string, error) { return []byte("value"), "text", nil },
		SetFunc:            func(_ context.Context, key string, _ store.Write) (bool, string, error) { return true, "", nil },
		SecretsEnabledFunc: func() bool { return false },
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
	return h
}

func TestHandler_SortKeys_DirectionAndTieBreaker(t *testing.T) {
	h := newTestHandler(t)
	now := time.Now()
	base := []keyWithPermission{
		{KeyInfo: store.KeyInfo{Key: "beta", Size: 100, CreatedAt: now, UpdatedAt: now}},
		{KeyInfo: store.KeyInfo{Key: "Alpha", Size: 100, CreatedAt: now, UpdatedAt: now}},
		{KeyInfo: store.KeyInfo{Key: "alpha", Size: 50, CreatedAt: now.Add(-time.Hour), UpdatedAt: now.Add(-time.Hour)}},
		{KeyInfo: store.KeyInfo{Key: "gamma", Size: 200, CreatedAt: now.Add(time.Hour), UpdatedAt: now.Add(time.Hour)}},
	}

	t.Run("key asc case-insensitive with exact tie-breaker", func(t *testing.T) {
		keys := append([]keyWithPermission(nil), base...)
		h.sortKeys(keys, enum.SortModeKey, sortDirAsc)
		assert.Equal(t, []string{"Alpha", "alpha", "beta", "gamma"}, []string{keys[0].Key, keys[1].Key, keys[2].Key, keys[3].Key})
	})

	t.Run("key desc reverses order with deterministic tie-breaker", func(t *testing.T) {
		keys := append([]keyWithPermission(nil), base...)
		h.sortKeys(keys, enum.SortModeKey, sortDirDesc)
		assert.Equal(t, []string{"gamma", "beta", "Alpha", "alpha"}, []string{keys[0].Key, keys[1].Key, keys[2].Key, keys[3].Key})
	})

	t.Run("size desc breaks ties by full key", func(t *testing.T) {
		keys := append([]keyWithPermission(nil), base...)
		h.sortKeys(keys, enum.SortModeSize, sortDirDesc)
		assert.Equal(t, []string{"gamma", "Alpha", "beta", "alpha"}, []string{keys[0].Key, keys[1].Key, keys[2].Key, keys[3].Key})
	})

	t.Run("size asc smallest first with tie-breaker", func(t *testing.T) {
		keys := append([]keyWithPermission(nil), base...)
		h.sortKeys(keys, enum.SortModeSize, sortDirAsc)
		assert.Equal(t, []string{"alpha", "Alpha", "beta", "gamma"}, []string{keys[0].Key, keys[1].Key, keys[2].Key, keys[3].Key})
	})

	t.Run("updated asc oldest first with tie-breaker", func(t *testing.T) {
		keys := append([]keyWithPermission(nil), base...)
		h.sortKeys(keys, enum.SortModeUpdated, sortDirAsc)
		assert.Equal(t, []string{"alpha", "Alpha", "beta", "gamma"}, []string{keys[0].Key, keys[1].Key, keys[2].Key, keys[3].Key})
	})

	t.Run("created asc oldest first with tie-breaker", func(t *testing.T) {
		keys := append([]keyWithPermission(nil), base...)
		h.sortKeys(keys, enum.SortModeCreated, sortDirAsc)
		assert.Equal(t, []string{"alpha", "Alpha", "beta", "gamma"}, []string{keys[0].Key, keys[1].Key, keys[2].Key, keys[3].Key})
	})
}

func TestHandler_Register_KeysNamedNotes(t *testing.T) {
	// pins notes routes shadowing the edit form of keys named "notes" or "notes/..."
	st := &mocks.KVStoreMock{
		ListFunc:           func(context.Context, enum.SecretsFilter) ([]store.KeyInfo, error) { return nil, nil },
		SecretsEnabledFunc: func() bool { return false },
		SetWithVersionFunc: func(context.Context, string, store.Write, time.Time) (string, error) { return "", nil },
		GetEntryFunc:       func(context.Context, string) (store.Entry, error) { return store.Entry{Value: []byte("v")}, nil },
	}
	auth := &mocks.AuthProviderMock{
		EnabledFunc:             func() bool { return false },
		GetSessionUserFunc:      func(context.Context, string) (string, bool) { return "", false },
		FilterUserKeysFunc:      func(_ string, keys []string) []string { return keys },
		CheckUserPermissionFunc: func(string, string, bool) bool { return true },
		UserCanWriteFunc:        func(string) bool { return true },
	}
	h := newTestHandlerWithStoreAndAuth(t, st, auth)
	mux := http.NewServeMux()
	h.Register(routegroup.New(mux))

	for _, key := range []string{"notes", "notes/foo"} {
		req := httptest.NewRequest(http.MethodPut, "/web/keys/"+key, strings.NewReader("value=v&format=text"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusOK, rec.Code, key)
	}
	require.Len(t, st.SetWithVersionCalls(), 2)
	assert.Equal(t, "notes", st.SetWithVersionCalls()[0].Key)
	assert.Equal(t, "notes/foo", st.SetWithVersionCalls()[1].Key)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/web/notes/notes/foo", http.NoBody))
	assert.Equal(t, http.StatusOK, rec.Code)
	require.Len(t, st.GetEntryCalls(), 1)
	assert.Equal(t, "notes/foo", st.GetEntryCalls()[0].Key)
}
