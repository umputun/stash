package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	gogit "github.com/go-git/go-git/v5"
	gitconfig "github.com/go-git/go-git/v5/config"
	"github.com/go-pkgz/lgr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/umputun/stash/app/enum"
	"github.com/umputun/stash/app/git"
	"github.com/umputun/stash/app/store"
	"github.com/umputun/stash/lib/stash"
)

func TestIntegration(t *testing.T) {
	// setup options (ensure auth is disabled for this test)
	tmpDir := t.TempDir()
	opts.DB = filepath.Join(tmpDir, "test.db")
	opts.Server.Address = "127.0.0.1:18484" // use non-standard port to avoid conflicts
	opts.Server.ReadTimeout = 5 * time.Second
	opts.Auth.File = ""

	// start server in background
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- runServer(ctx)
	}()

	// wait for server to start
	waitForServer(t, "http://127.0.0.1:18484/ping")

	client := &http.Client{Timeout: 5 * time.Second}

	t.Run("put and get value", func(t *testing.T) {
		// put value (creates new key)
		req, err := http.NewRequest(http.MethodPut, "http://127.0.0.1:18484/kv/test/key1", bytes.NewBufferString("value1"))
		require.NoError(t, err)
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusCreated, resp.StatusCode)

		// get value
		resp, err = client.Get("http://127.0.0.1:18484/kv/test/key1")
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		assert.Equal(t, "value1", string(body))
	})

	t.Run("get nonexistent key returns 404", func(t *testing.T) {
		resp, err := client.Get("http://127.0.0.1:18484/kv/nonexistent")
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	})

	t.Run("delete key", func(t *testing.T) {
		// put value first
		req, err := http.NewRequest(http.MethodPut, "http://127.0.0.1:18484/kv/todelete", bytes.NewBufferString("temp"))
		require.NoError(t, err)
		resp, err := client.Do(req)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())

		// delete
		req, err = http.NewRequest(http.MethodDelete, "http://127.0.0.1:18484/kv/todelete", http.NoBody)
		require.NoError(t, err)
		resp, err = client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusNoContent, resp.StatusCode)

		// verify deleted
		resp, err = client.Get("http://127.0.0.1:18484/kv/todelete")
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	})

	t.Run("binary data", func(t *testing.T) {
		binary := []byte{0x00, 0x01, 0xFF, 0xFE}
		req, err := http.NewRequest(http.MethodPut, "http://127.0.0.1:18484/kv/binary", bytes.NewBuffer(binary))
		require.NoError(t, err)
		resp, err := client.Do(req)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())

		resp, err = client.Get("http://127.0.0.1:18484/kv/binary")
		require.NoError(t, err)
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		assert.Equal(t, binary, body)
	})

	// shutdown
	cancel()
	select {
	case err := <-errCh:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("server did not shut down in time")
	}
}

func TestIntegration_WithAuth(t *testing.T) {
	// setup options with auth enabled
	tmpDir := t.TempDir()
	opts.DB = filepath.Join(tmpDir, "test.db")
	opts.Server.Address = "127.0.0.1:18485"
	opts.Server.ReadTimeout = 5 * time.Second

	// create auth config file
	authContent := `users:
  - name: admin
    password: "$2a$10$mYptn.gre3pNHlkiErjUkuCqVZgkOjWmSG5JzlKqPESw/TU5dtGB6"
    permissions:
      - prefix: "*"
        access: rw
tokens:
  - token: apikey
    permissions:
      - prefix: "*"
        access: rw
  - token: readonly
    permissions:
      - prefix: "*"
        access: r
  - token: scoped
    permissions:
      - prefix: "app/*"
        access: rw
`
	authFile := filepath.Join(tmpDir, "auth.yml")
	require.NoError(t, os.WriteFile(authFile, []byte(authContent), 0o600))
	opts.Auth.File = authFile
	opts.Auth.LoginTTL = time.Hour

	// start server in background
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- runServer(ctx)
	}()

	// wait for server to start
	waitForServer(t, "http://127.0.0.1:18485/ping")

	client := &http.Client{Timeout: 5 * time.Second}

	t.Run("api without token returns 401", func(t *testing.T) {
		resp, err := client.Get("http://127.0.0.1:18485/kv/test")
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	})

	t.Run("api with invalid token returns 401", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:18485/kv/test", http.NoBody)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer invalid")
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	})

	t.Run("api with valid rw token can read and write", func(t *testing.T) {
		// write (creates new key)
		req, err := http.NewRequest(http.MethodPut, "http://127.0.0.1:18485/kv/authtest", bytes.NewBufferString("authvalue"))
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer apikey")
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusCreated, resp.StatusCode)

		// read
		req, err = http.NewRequest(http.MethodGet, "http://127.0.0.1:18485/kv/authtest", http.NoBody)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer apikey")
		resp, err = client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		assert.Equal(t, "authvalue", string(body))
	})

	t.Run("api with readonly token can read but not write", func(t *testing.T) {
		// read should work
		req, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:18485/kv/authtest", http.NoBody)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer readonly")
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)

		// write should fail
		req, err = http.NewRequest(http.MethodPut, "http://127.0.0.1:18485/kv/readonly-test", bytes.NewBufferString("value"))
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer readonly")
		resp, err = client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	})

	t.Run("api with scoped token respects prefix", func(t *testing.T) {
		// can write to app/*
		req, err := http.NewRequest(http.MethodPut, "http://127.0.0.1:18485/kv/app/config", bytes.NewBufferString("appvalue"))
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer scoped")
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusCreated, resp.StatusCode)

		// cannot write to other/*
		req, err = http.NewRequest(http.MethodPut, "http://127.0.0.1:18485/kv/other/key", bytes.NewBufferString("value"))
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer scoped")
		resp, err = client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	})

	t.Run("web ui redirects to login", func(t *testing.T) {
		// disable redirects to check the redirect response
		noRedirectClient := &http.Client{
			Timeout: 5 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		resp, err := noRedirectClient.Get("http://127.0.0.1:18485/")
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
		assert.Equal(t, "/login", resp.Header.Get("Location"))
	})

	t.Run("login with wrong password fails", func(t *testing.T) {
		loginURL := "http://127.0.0.1:18485/login"
		resp, err := client.PostForm(loginURL, map[string][]string{"username": {"admin"}, "password": {"wrongpass"}})
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	})

	t.Run("login with correct password sets cookie", func(t *testing.T) {
		noRedirectClient := &http.Client{
			Timeout: 5 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		loginURL := "http://127.0.0.1:18485/login"
		resp, err := noRedirectClient.PostForm(loginURL, map[string][]string{"username": {"admin"}, "password": {"testpass"}})
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
		assert.Equal(t, "/", resp.Header.Get("Location"))

		// check for auth cookie
		var authCookie *http.Cookie
		for _, c := range resp.Cookies() {
			if c.Name == "stash-auth" || c.Name == "__Host-stash-auth" {
				authCookie = c
				break
			}
		}
		require.NotNil(t, authCookie, "auth cookie should be set")
		assert.True(t, authCookie.HttpOnly)
	})

	t.Run("session cookie allows api access", func(t *testing.T) {
		// login first
		noRedirectClient := &http.Client{
			Timeout: 5 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		loginURL := "http://127.0.0.1:18485/login"
		resp, err := noRedirectClient.PostForm(loginURL, map[string][]string{"username": {"admin"}, "password": {"testpass"}})
		require.NoError(t, err)
		defer resp.Body.Close()

		// get cookie
		var authCookie *http.Cookie
		for _, c := range resp.Cookies() {
			if c.Name == "stash-auth" || c.Name == "__Host-stash-auth" {
				authCookie = c
				break
			}
		}
		require.NotNil(t, authCookie)

		// use cookie for api call
		req, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:18485/kv/authtest", http.NoBody)
		require.NoError(t, err)
		req.AddCookie(authCookie)
		resp, err = client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
	})

	t.Run("logout clears session", func(t *testing.T) {
		noRedirectClient := &http.Client{
			Timeout: 5 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}

		// login first
		loginURL := "http://127.0.0.1:18485/login"
		resp, err := noRedirectClient.PostForm(loginURL, map[string][]string{"username": {"admin"}, "password": {"testpass"}})
		require.NoError(t, err)
		defer resp.Body.Close()
		require.Equal(t, http.StatusSeeOther, resp.StatusCode)

		var authCookie *http.Cookie
		for _, c := range resp.Cookies() {
			if c.Name == "stash-auth" || c.Name == "__Host-stash-auth" {
				authCookie = c
				break
			}
		}
		require.NotNil(t, authCookie)

		// logout
		req, err := http.NewRequest(http.MethodPost, "http://127.0.0.1:18485/logout", http.NoBody)
		require.NoError(t, err)
		req.AddCookie(authCookie)
		resp, err = noRedirectClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
		assert.Equal(t, "/login", resp.Header.Get("Location"))

		// verify session is invalid - using old cookie should redirect to login
		req, err = http.NewRequest(http.MethodGet, "http://127.0.0.1:18485/", http.NoBody)
		require.NoError(t, err)
		req.AddCookie(authCookie)
		resp, err = noRedirectClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
		assert.Equal(t, "/login", resp.Header.Get("Location"))
	})

	// shutdown
	cancel()
	select {
	case err := <-errCh:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("server did not shut down in time")
	}

	// reset auth opts for other tests
	opts.Auth.File = ""
}

func TestIntegration_WithUserPermissions(t *testing.T) {
	// setup options with auth enabled - multiple users with different permissions
	tmpDir := t.TempDir()
	opts.DB = filepath.Join(tmpDir, "test.db")
	opts.Server.Address = "127.0.0.1:18489"
	opts.Server.ReadTimeout = 5 * time.Second

	// create auth config with scoped and readonly users
	authContent := `users:
  - name: admin
    password: "$2a$10$mYptn.gre3pNHlkiErjUkuCqVZgkOjWmSG5JzlKqPESw/TU5dtGB6"
    permissions:
      - prefix: "*"
        access: rw
  - name: readonly
    password: "$2a$10$mYptn.gre3pNHlkiErjUkuCqVZgkOjWmSG5JzlKqPESw/TU5dtGB6"
    permissions:
      - prefix: "*"
        access: r
  - name: scoped
    password: "$2a$10$mYptn.gre3pNHlkiErjUkuCqVZgkOjWmSG5JzlKqPESw/TU5dtGB6"
    permissions:
      - prefix: "app/*"
        access: rw
tokens:
  - token: setup-token
    permissions:
      - prefix: "*"
        access: rw
`
	authFile := filepath.Join(tmpDir, "auth.yml")
	require.NoError(t, os.WriteFile(authFile, []byte(authContent), 0o600))
	opts.Auth.File = authFile
	opts.Auth.LoginTTL = time.Hour

	// start server
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- runServer(ctx)
	}()

	waitForServer(t, "http://127.0.0.1:18489/ping")

	client := &http.Client{Timeout: 5 * time.Second}
	noRedirectClient := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// setup test data using API token
	setupKeys := []struct {
		key   string
		value string
	}{
		{"app/config", "app-config-value"},
		{"app/db", "app-db-value"},
		{"other/secret", "secret-value"},
	}
	for _, k := range setupKeys {
		req, err := http.NewRequest(http.MethodPut, "http://127.0.0.1:18489/kv/"+k.key, bytes.NewBufferString(k.value))
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer setup-token")
		resp, err := client.Do(req)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		require.Equal(t, http.StatusCreated, resp.StatusCode)
	}

	// helper to login and get cookie
	loginUser := func(username string) *http.Cookie {
		resp, err := noRedirectClient.PostForm("http://127.0.0.1:18489/login",
			map[string][]string{"username": {username}, "password": {"testpass"}})
		require.NoError(t, err)
		defer resp.Body.Close()
		require.Equal(t, http.StatusSeeOther, resp.StatusCode)
		for _, c := range resp.Cookies() {
			if c.Name == "stash-auth" || c.Name == "__Host-stash-auth" {
				return c
			}
		}
		t.Fatalf("no auth cookie for user %s", username)
		return nil
	}

	t.Run("scoped user sees only allowed keys in web UI", func(t *testing.T) {
		cookie := loginUser("scoped")

		// get key list page
		req, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:18489/web/keys", http.NoBody)
		require.NoError(t, err)
		req.AddCookie(cookie)
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)

		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		bodyStr := string(body)

		// should see app/* keys
		assert.Contains(t, bodyStr, "app/config")
		assert.Contains(t, bodyStr, "app/db")
		// should NOT see other/* keys
		assert.NotContains(t, bodyStr, "other/secret")
	})

	t.Run("scoped user cannot view key outside prefix", func(t *testing.T) {
		cookie := loginUser("scoped")

		req, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:18489/web/keys/view/other/secret", http.NoBody)
		require.NoError(t, err)
		req.AddCookie(cookie)
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	})

	t.Run("scoped user cannot create key outside prefix", func(t *testing.T) {
		cookie := loginUser("scoped")

		formData := "key=other/newkey&value=val"
		req, err := http.NewRequest(http.MethodPost, "http://127.0.0.1:18489/web/keys", bytes.NewBufferString(formData))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(cookie)
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode) // returns form with error message
		body, _ := io.ReadAll(resp.Body)
		assert.Contains(t, string(body), "Access denied")
	})

	t.Run("readonly user cannot access new key form", func(t *testing.T) {
		cookie := loginUser("readonly")

		req, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:18489/web/keys/new", http.NoBody)
		require.NoError(t, err)
		req.AddCookie(cookie)
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	})

	t.Run("readonly user cannot edit key", func(t *testing.T) {
		cookie := loginUser("readonly")

		req, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:18489/web/keys/edit/app/config", http.NoBody)
		require.NoError(t, err)
		req.AddCookie(cookie)
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	})

	t.Run("readonly user cannot delete key", func(t *testing.T) {
		cookie := loginUser("readonly")

		req, err := http.NewRequest(http.MethodDelete, "http://127.0.0.1:18489/web/keys/app/config", http.NoBody)
		require.NoError(t, err)
		req.AddCookie(cookie)
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	})

	t.Run("readonly user can view keys", func(t *testing.T) {
		cookie := loginUser("readonly")

		req, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:18489/web/keys/view/app/config", http.NoBody)
		require.NoError(t, err)
		req.AddCookie(cookie)
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)

		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		assert.Contains(t, string(body), "app-config-value")
	})

	t.Run("admin user has full access", func(t *testing.T) {
		cookie := loginUser("admin")

		// can see all keys
		req, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:18489/web/keys", http.NoBody)
		require.NoError(t, err)
		req.AddCookie(cookie)
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		assert.Contains(t, string(body), "app/config")
		assert.Contains(t, string(body), "other/secret")

		// can access new key form
		req, err = http.NewRequest(http.MethodGet, "http://127.0.0.1:18489/web/keys/new", http.NoBody)
		require.NoError(t, err)
		req.AddCookie(cookie)
		resp, err = client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
	})

	// shutdown
	cancel()
	select {
	case err := <-errCh:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("server did not shut down in time")
	}

	// reset auth opts
	opts.Auth.File = ""
}

func waitForServer(t *testing.T, url string) {
	t.Helper()
	client := &http.Client{Timeout: 100 * time.Millisecond}
	require.Eventually(t, func() bool {
		resp, err := client.Get(url)
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}, 10*time.Second, 50*time.Millisecond, "server did not start")
}

func TestSetupLogs(t *testing.T) {
	t.Run("default mode", func(t *testing.T) {
		setupLogs(false) // should not panic
	})

	t.Run("debug mode", func(t *testing.T) {
		setupLogs(true) // should not panic
	})
}

func TestRun_InvalidDB(t *testing.T) {
	opts.DB = "/nonexistent/path/to/db.db"
	opts.Server.Address = "127.0.0.1:18486"
	opts.Server.ReadTimeout = 5 * time.Second
	opts.Auth.File = ""

	err := runServer(t.Context())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to initialize store")
}

func TestRun_InvalidAuthFile(t *testing.T) {
	tmpDir := t.TempDir()
	opts.DB = filepath.Join(tmpDir, "test.db")
	opts.Server.Address = "127.0.0.1:18487"
	opts.Server.ReadTimeout = 5 * time.Second

	// create invalid auth config file (no users or tokens)
	authFile := filepath.Join(tmpDir, "auth.yml")
	require.NoError(t, os.WriteFile(authFile, []byte("users: []\ntokens: []\n"), 0o600))
	opts.Auth.File = authFile

	err := runServer(t.Context())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to initialize auth") // auth created before server

	// reset
	opts.Auth.File = ""
}

func TestRun_InvalidAuthFileSchema(t *testing.T) {
	tmpDir := t.TempDir()
	opts.DB = filepath.Join(tmpDir, "test.db")
	opts.Server.Address = "127.0.0.1:18488"
	opts.Server.ReadTimeout = 5 * time.Second

	// create auth config with invalid access value (schema validation)
	invalidConfig := `users:
  - name: admin
    password: hash
    permissions:
      - prefix: "*"
        access: invalid
`
	authFile := filepath.Join(tmpDir, "auth.yml")
	require.NoError(t, os.WriteFile(authFile, []byte(invalidConfig), 0o600))
	opts.Auth.File = authFile

	err := runServer(t.Context())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "config validation failed")
	assert.Contains(t, err.Error(), "value must be one of")

	// reset
	opts.Auth.File = ""
}

func TestSignals(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	require.NotPanics(t, func() { signals(cancel) })
	require.NoError(t, syscall.Kill(syscall.Getpid(), syscall.SIGTERM))
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("SIGTERM did not cancel the context")
	}
}

func TestInitSecretsEncryptor(t *testing.T) {
	enc, err := initSecretsEncryptor("")
	require.NoError(t, err)
	assert.Nil(t, enc)

	_, err = initSecretsEncryptor("short")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "at least 16 characters")

	enc, err = initSecretsEncryptor("a-secrets-key-of-16+")
	require.NoError(t, err)
	assert.NotNil(t, enc)
}

func TestRunServer_StartupErrors(t *testing.T) {
	tmpDir := t.TempDir()
	notDir := filepath.Join(tmpDir, "file")
	require.NoError(t, os.WriteFile(notDir, nil, 0o600))
	defer func() {
		opts.Server.BaseURL, opts.Secrets.Key, opts.Git.Enabled, opts.Git.Path = "", "", false, ""
	}()

	tests := []struct {
		name    string
		setup   func()
		wantErr string
	}{
		{name: "base url without leading slash", setup: func() { opts.Server.BaseURL = "stash" }, wantErr: "invalid base URL"},
		{name: "short secrets key", setup: func() { opts.Secrets.Key = "short" }, wantErr: "at least 16 characters"},
		{name: "git path that cannot hold a repository", setup: func() { opts.Git.Enabled, opts.Git.Path = true, filepath.Join(notDir, "history") },
			wantErr: "failed to initialize git store"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			opts.DB = filepath.Join(t.TempDir(), "test.db")
			opts.Server.BaseURL, opts.Secrets.Key, opts.Git.Enabled, opts.Git.URL = "", "", false, ""
			tc.setup()
			err := runServer(t.Context())
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func TestStartAuditCleanup(t *testing.T) {
	db, err := store.New(filepath.Join(t.TempDir(), "audit.db"))
	require.NoError(t, err)
	defer db.Close()
	entry := store.AuditEntry{Timestamp: time.Now().Add(-48 * time.Hour), Action: enum.AuditActionRead, Key: "old",
		Actor: "user", ActorType: enum.ActorTypeUser, Result: enum.AuditResultSuccess}
	require.NoError(t, db.LogAudit(t.Context(), entry))
	entry.Timestamp, entry.Key = time.Now(), "recent"
	require.NoError(t, db.LogAudit(t.Context(), entry))

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	startAuditCleanup(ctx, db, 24*time.Hour)
	require.Eventually(t, func() bool {
		entries, _, qErr := db.QueryAudit(t.Context(), store.AuditQuery{})
		return qErr == nil && len(entries) == 1 && entries[0].Key == "recent"
	}, time.Second, 10*time.Millisecond)
}

func TestCleanupAudit_StoreFailureIsLogged(t *testing.T) {
	db, err := store.New(filepath.Join(t.TempDir(), "audit.db"))
	require.NoError(t, err)
	require.NoError(t, db.Close())

	buf := &bytes.Buffer{}
	lgr.Setup(lgr.Out(buf), lgr.Err(buf))
	defer lgr.Setup(lgr.Out(os.Stdout), lgr.Err(os.Stderr))
	cleanupAudit(t.Context(), db, time.Hour)
	assert.Contains(t, buf.String(), "audit cleanup failed")
}

func TestSighupHandler(t *testing.T) {
	var reloadCalled atomic.Bool
	reload := func(ctx context.Context) error {
		reloadCalled.Store(true)
		return nil
	}

	sighupHandler(t.Context(), reload)

	// send SIGHUP to current process
	require.NoError(t, syscall.Kill(syscall.Getpid(), syscall.SIGHUP))

	// verify reload was called
	require.Eventually(t, reloadCalled.Load, time.Second, 10*time.Millisecond)
}

func TestSighupHandler_ReloadError(t *testing.T) {
	var reloadCalls atomic.Int32
	reload := func(ctx context.Context) error {
		reloadCalls.Add(1)
		return errors.New("reload failed")
	}

	sighupHandler(t.Context(), reload)

	// send SIGHUP - error should be logged but handler continues
	require.NoError(t, syscall.Kill(syscall.Getpid(), syscall.SIGHUP))
	require.Eventually(t, func() bool { return reloadCalls.Load() >= 1 }, time.Second, 10*time.Millisecond)

	// send another SIGHUP - handler should still work after error
	require.NoError(t, syscall.Kill(syscall.Getpid(), syscall.SIGHUP))
	require.Eventually(t, func() bool { return reloadCalls.Load() >= 2 }, time.Second, 10*time.Millisecond)
}

func TestValidateBaseURL(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		wantErr bool
	}{
		{"empty", "", "", false},
		{"valid", "/stash", "/stash", false},
		{"valid nested", "/app/stash", "/app/stash", false},
		{"strips trailing slash", "/stash/", "/stash", false},
		{"root only", "/", "", false},
		{"missing leading slash", "stash", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := validateBaseURL(tt.input)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestIntegration_WithBaseURL(t *testing.T) {
	// setup options with base URL
	tmpDir := t.TempDir()
	opts.DB = filepath.Join(tmpDir, "test.db")
	opts.Server.Address = "127.0.0.1:18488"
	opts.Server.ReadTimeout = 5 * time.Second
	opts.Server.BaseURL = "/stash"
	opts.Auth.File = ""

	// start server in background
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- runServer(ctx)
	}()

	// wait for server to start
	waitForServer(t, "http://127.0.0.1:18488/stash/ping")

	client := &http.Client{Timeout: 5 * time.Second}

	t.Run("put and get value via base URL", func(t *testing.T) {
		// put value
		req, err := http.NewRequest(http.MethodPut, "http://127.0.0.1:18488/stash/kv/test/key1", bytes.NewBufferString("value1"))
		require.NoError(t, err)
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusCreated, resp.StatusCode)

		// get value
		resp, err = client.Get("http://127.0.0.1:18488/stash/kv/test/key1")
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		assert.Equal(t, "value1", string(body))
	})

	t.Run("base URL without trailing slash redirects", func(t *testing.T) {
		noRedirectClient := &http.Client{
			Timeout: 5 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		resp, err := noRedirectClient.Get("http://127.0.0.1:18488/stash")
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusMovedPermanently, resp.StatusCode)
		assert.Equal(t, "/stash/", resp.Header.Get("Location"))
	})

	t.Run("root path returns 404", func(t *testing.T) {
		resp, err := client.Get("http://127.0.0.1:18488/kv/test")
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	})

	// shutdown
	cancel()
	select {
	case err := <-errCh:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("server did not shut down in time")
	}

	// reset base URL for other tests
	opts.Server.BaseURL = ""
}

func TestRunRestore(t *testing.T) {
	tmpDir := t.TempDir()
	gitPath := filepath.Join(tmpDir, ".history")
	dbPath := filepath.Join(tmpDir, "test.db")

	// create git store and add some test data
	gitStore, err := git.New(git.Config{Path: gitPath, Branch: "master"})
	require.NoError(t, err)

	// commit test keys
	author := git.DefaultAuthor()
	require.NoError(t, gitStore.Commit(git.CommitRequest{Key: "app/key1", Value: []byte("value1"), Operation: "set",
		Notes: "rotated monthly", Author: author}))
	require.NoError(t, gitStore.Commit(git.CommitRequest{Key: "app/key2", Value: []byte("value2"), Operation: "set", Author: author}))
	require.NoError(t, gitStore.Commit(git.CommitRequest{Key: "config/db", Value: []byte("postgres://localhost"), Operation: "set", Author: author}))

	// get current HEAD commit hash
	headRef, err := gitStore.Head()
	require.NoError(t, err)

	// setup opts for restore
	opts.DB = dbPath
	opts.Git.Path = gitPath
	opts.Git.Branch = "master"
	opts.RestoreCmd.Rev = headRef

	buf := &bytes.Buffer{}
	lgr.Setup(lgr.Out(buf), lgr.Err(buf))
	defer lgr.Setup(lgr.Out(os.Stdout), lgr.Err(os.Stderr))
	err = runRestore(t.Context())
	require.NoError(t, err)
	assert.Contains(t, buf.String(), gitPath)
	assert.NotContains(t, buf.String(), dbPath, "a database url can hold a password")

	// verify keys were restored to database
	kvStore, err := store.New(dbPath)
	require.NoError(t, err)
	defer kvStore.Close()

	entry1, err := kvStore.GetEntry(t.Context(), "app/key1")
	require.NoError(t, err)
	assert.Equal(t, "value1", string(entry1.Value))
	assert.Equal(t, "rotated monthly", entry1.Notes)

	val2, err := kvStore.Get(t.Context(), "app/key2")
	require.NoError(t, err)
	assert.Equal(t, "value2", string(val2))

	val3, err := kvStore.Get(t.Context(), "config/db")
	require.NoError(t, err)
	assert.Equal(t, "postgres://localhost", string(val3))
}

func TestRunRestore_InvalidNotesFailBeforeClearing(t *testing.T) {
	// pins restore clearing the database and then skipping a key the store refused for its notes
	tmpDir := t.TempDir()
	gitPath := filepath.Join(tmpDir, ".history")
	dbPath := filepath.Join(tmpDir, "test.db")

	gitStore, err := git.New(git.Config{Path: gitPath, Branch: "master"})
	require.NoError(t, err)
	require.NoError(t, gitStore.Commit(git.CommitRequest{Key: "app/bad", Value: []byte("v"), Operation: "set",
		Notes: "a\x00b", Author: git.DefaultAuthor()}))
	headRef, err := gitStore.Head()
	require.NoError(t, err)

	existing, err := store.New(dbPath)
	require.NoError(t, err)
	_, _, err = existing.Set(t.Context(), "keep/me", store.Write{Value: []byte("still-here"), Format: "text"})
	require.NoError(t, err)
	require.NoError(t, existing.Close())

	opts.DB = dbPath
	opts.Git.Path = gitPath
	opts.Git.Branch = "master"
	opts.RestoreCmd.Rev = headRef

	err = runRestore(t.Context())
	require.ErrorIs(t, err, store.ErrInvalidNotes)
	assert.Contains(t, err.Error(), "app/bad")

	st, err := store.New(dbPath)
	require.NoError(t, err)
	defer st.Close()
	val, err := st.Get(t.Context(), "keep/me")
	require.NoError(t, err)
	assert.Equal(t, "still-here", string(val))
}

func TestRunRestore_InvalidZKPayloadFailsBeforeClearing(t *testing.T) {
	// pins restore clearing the database and then skipping a secret the store refused as a malformed ZK payload
	tmpDir := t.TempDir()
	gitPath := filepath.Join(tmpDir, ".history")
	dbPath := filepath.Join(tmpDir, "test.db")
	const masterKey = "restore-master-key-0123"

	encryptor, err := store.NewCrypto([]byte(masterKey))
	require.NoError(t, err)
	gitStore, err := git.New(git.Config{Path: gitPath, Branch: "master", Encryptor: encryptor})
	require.NoError(t, err)
	require.NoError(t, gitStore.Commit(git.CommitRequest{Key: "app/secrets/zk", Value: []byte("$ZK$not-base64!!"),
		Operation: "set", Author: git.DefaultAuthor()}))
	headRef, err := gitStore.Head()
	require.NoError(t, err)

	existing, err := store.New(dbPath)
	require.NoError(t, err)
	_, _, err = existing.Set(t.Context(), "keep/me", store.Write{Value: []byte("still-here"), Format: "text"})
	require.NoError(t, err)
	require.NoError(t, existing.Close())

	opts.DB = dbPath
	opts.Git.Path = gitPath
	opts.Git.Branch = "master"
	opts.RestoreCmd.Rev = headRef
	opts.Secrets.Key = masterKey
	defer func() { opts.Secrets.Key = "" }()

	err = runRestore(t.Context())
	require.ErrorIs(t, err, store.ErrInvalidZKPayload)
	assert.Contains(t, err.Error(), "app/secrets/zk")

	st, err := store.New(dbPath)
	require.NoError(t, err)
	defer st.Close()
	val, err := st.Get(t.Context(), "keep/me")
	require.NoError(t, err)
	assert.Equal(t, "still-here", string(val))
}

func TestCheckRestorable(t *testing.T) {
	validZK := "$ZK$" + base64.StdEncoding.EncodeToString(make([]byte, 44))
	shortZK := "$ZK$" + base64.StdEncoding.EncodeToString([]byte("short"))
	tests := []struct {
		name    string
		pairs   map[string]git.KeyValue
		secrets bool
		wantErr string
	}{
		{name: "plain keys", pairs: map[string]git.KeyValue{"app/cfg": {Value: []byte("v"), Notes: "n"}}},
		{name: "valid zk secret", pairs: map[string]git.KeyValue{"app/secrets/zk": {Value: []byte(validZK)}}, secrets: true},
		{name: "malformed zk outside secrets", pairs: map[string]git.KeyValue{"app/cfg": {Value: []byte("$ZK$not-base64!!")}}},
		{name: "secret without key", pairs: map[string]git.KeyValue{"app/secrets/db": {Value: []byte("v")}},
			wantErr: "--secrets.key is required"},
		{name: "invalid notes", pairs: map[string]git.KeyValue{"app/cfg": {Value: []byte("v"), Notes: "a\x00b"}},
			wantErr: store.ErrInvalidNotes.Error()},
		{name: "malformed zk secret", pairs: map[string]git.KeyValue{"app/secrets/zk": {Value: []byte("$ZK$not-base64!!")}},
			secrets: true, wantErr: store.ErrInvalidZKPayload.Error()},
		{name: "short zk secret", pairs: map[string]git.KeyValue{"app/secrets/zk": {Value: []byte(shortZK)}},
			secrets: true, wantErr: store.ErrInvalidZKPayload.Error()},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := checkRestorable(tc.pairs, tc.secrets)
			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}

func TestRunRestore_InvalidRevision(t *testing.T) {
	tmpDir := t.TempDir()
	gitPath := filepath.Join(tmpDir, ".history")

	// create git store (empty)
	_, err := git.New(git.Config{Path: gitPath, Branch: "master"})
	require.NoError(t, err)

	opts.DB = filepath.Join(tmpDir, "test.db")
	opts.Git.Path = gitPath
	opts.Git.Branch = "master"
	opts.RestoreCmd.Rev = "abc123"

	err = runRestore(t.Context())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to checkout revision")
}

func TestRunRestore_EncryptedSecrets(t *testing.T) {
	tmpDir := t.TempDir()
	gitPath := filepath.Join(tmpDir, ".history")
	dbPath := filepath.Join(tmpDir, "test.db")
	const masterKey = "restore-master-key-0123"

	encryptor, err := store.NewCrypto([]byte(masterKey))
	require.NoError(t, err)
	gitStore, err := git.New(git.Config{Path: gitPath, Branch: "master", Encryptor: encryptor})
	require.NoError(t, err)
	author := git.DefaultAuthor()
	require.NoError(t, gitStore.Commit(git.CommitRequest{Key: "app/secrets/db", Value: []byte("hunter2"), Operation: "set", Author: author}))
	require.NoError(t, gitStore.Commit(git.CommitRequest{Key: "app/config", Value: []byte("plain"), Operation: "set", Author: author}))
	headRef, err := gitStore.Head()
	require.NoError(t, err)

	existing, err := store.New(dbPath)
	require.NoError(t, err)
	_, _, err = existing.Set(t.Context(), "keep/me", store.Write{Value: []byte("still-here"), Format: "text"})
	require.NoError(t, err)
	require.NoError(t, existing.Close())

	opts.DB = dbPath
	opts.Git.Path = gitPath
	opts.Git.Branch = "master"
	opts.RestoreCmd.Rev = headRef

	t.Run("wrong key fails before clearing the database", func(t *testing.T) {
		opts.Secrets.Key = "another-master-key-0123"
		err := runRestore(t.Context())
		require.ErrorContains(t, err, "failed to decrypt")

		st, err := store.New(dbPath)
		require.NoError(t, err)
		defer st.Close()
		val, err := st.Get(t.Context(), "keep/me")
		require.NoError(t, err)
		assert.Equal(t, "still-here", string(val))
	})

	t.Run("missing key fails before clearing the database", func(t *testing.T) {
		opts.Secrets.Key = ""
		err := runRestore(t.Context())
		require.ErrorContains(t, err, "no secrets key is configured")

		st, err := store.New(dbPath)
		require.NoError(t, err)
		defer st.Close()
		val, err := st.Get(t.Context(), "keep/me")
		require.NoError(t, err)
		assert.Equal(t, "still-here", string(val))
	})

	t.Run("legacy plaintext secret without key fails before clearing the database", func(t *testing.T) {
		legacyPath := filepath.Join(tmpDir, ".legacy-history")
		plain, err := git.New(git.Config{Path: legacyPath, Branch: "master"})
		require.NoError(t, err)
		require.NoError(t, plain.Commit(git.CommitRequest{Key: "legacy/secrets/token", Value: []byte("plain-old"), Operation: "set", Author: author}))
		legacyRef, err := plain.Head()
		require.NoError(t, err)
		opts.Git.Path, opts.RestoreCmd.Rev = legacyPath, legacyRef
		defer func() { opts.Git.Path, opts.RestoreCmd.Rev = gitPath, headRef }()

		opts.Secrets.Key = ""
		err = runRestore(t.Context())
		require.ErrorContains(t, err, "--secrets.key is required")

		st, err := store.New(dbPath)
		require.NoError(t, err)
		defer st.Close()
		val, err := st.Get(t.Context(), "keep/me")
		require.NoError(t, err)
		assert.Equal(t, "still-here", string(val))
	})

	t.Run("right key restores the secret", func(t *testing.T) {
		opts.Secrets.Key = masterKey
		require.NoError(t, runRestore(t.Context()))

		st, err := store.New(dbPath, store.WithEncryptor(encryptor))
		require.NoError(t, err)
		defer st.Close()
		val, err := st.Get(t.Context(), "app/secrets/db")
		require.NoError(t, err)
		assert.Equal(t, "hunter2", string(val))
		val, err = st.Get(t.Context(), "app/config")
		require.NoError(t, err)
		assert.Equal(t, "plain", string(val))
		_, err = st.Get(t.Context(), "keep/me")
		require.ErrorIs(t, err, store.ErrNotFound)
	})
	opts.Secrets.Key = ""
}

func TestIntegration_WithCache(t *testing.T) {
	tmpDir := t.TempDir()
	opts.DB = filepath.Join(tmpDir, "test.db")
	opts.Server.Address = "127.0.0.1:18493"
	opts.Server.ReadTimeout = 5 * time.Second
	opts.Auth.File = ""
	opts.Cache.Enabled = true
	opts.Cache.MaxKeys = 100

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- runServer(ctx)
	}()

	waitForServer(t, "http://127.0.0.1:18493/ping")

	client := &http.Client{Timeout: 5 * time.Second}

	t.Run("cache serves repeated reads", func(t *testing.T) {
		// put value (creates new key)
		req, err := http.NewRequest(http.MethodPut, "http://127.0.0.1:18493/kv/cached/key1", bytes.NewBufferString("cached-value"))
		require.NoError(t, err)
		resp, err := client.Do(req)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		assert.Equal(t, http.StatusCreated, resp.StatusCode)

		// first read - populates cache
		resp, err = client.Get("http://127.0.0.1:18493/kv/cached/key1")
		require.NoError(t, err)
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		assert.Equal(t, "cached-value", string(body))

		// second read - should hit cache
		resp, err = client.Get("http://127.0.0.1:18493/kv/cached/key1")
		require.NoError(t, err)
		body, err = io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		assert.Equal(t, "cached-value", string(body))
	})

	t.Run("cache invalidates on update", func(t *testing.T) {
		// put initial value
		req, err := http.NewRequest(http.MethodPut, "http://127.0.0.1:18493/kv/cached/key2", bytes.NewBufferString("initial"))
		require.NoError(t, err)
		resp, err := client.Do(req)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())

		// read to populate cache
		resp, err = client.Get("http://127.0.0.1:18493/kv/cached/key2")
		require.NoError(t, err)
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		assert.Equal(t, "initial", string(body))

		// update value
		req, err = http.NewRequest(http.MethodPut, "http://127.0.0.1:18493/kv/cached/key2", bytes.NewBufferString("updated"))
		require.NoError(t, err)
		resp, err = client.Do(req)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())

		// read should return updated value (cache invalidated)
		resp, err = client.Get("http://127.0.0.1:18493/kv/cached/key2")
		require.NoError(t, err)
		body, err = io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		assert.Equal(t, "updated", string(body))
	})

	t.Run("cache invalidates on delete", func(t *testing.T) {
		// put value
		req, err := http.NewRequest(http.MethodPut, "http://127.0.0.1:18493/kv/cached/key3", bytes.NewBufferString("to-delete"))
		require.NoError(t, err)
		resp, err := client.Do(req)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())

		// read to populate cache
		resp, err = client.Get("http://127.0.0.1:18493/kv/cached/key3")
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		assert.Equal(t, http.StatusOK, resp.StatusCode)

		// delete
		req, err = http.NewRequest(http.MethodDelete, "http://127.0.0.1:18493/kv/cached/key3", http.NoBody)
		require.NoError(t, err)
		resp, err = client.Do(req)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		assert.Equal(t, http.StatusNoContent, resp.StatusCode)

		// read should return 404 (cache invalidated)
		resp, err = client.Get("http://127.0.0.1:18493/kv/cached/key3")
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	})

	// shutdown
	cancel()
	select {
	case err := <-errCh:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("server did not shut down in time")
	}

	// reset cache opts
	opts.Cache.Enabled = false
}

func TestRunServer_WithGit(t *testing.T) {
	tmpDir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())

	opts.DB = filepath.Join(tmpDir, "test.db")
	opts.Server.Address = "127.0.0.1:18492"
	opts.Server.ReadTimeout = 5 * time.Second
	opts.Git.Enabled = true
	opts.Git.Path = filepath.Join(tmpDir, ".history")
	opts.Git.Branch = "master"

	errCh := make(chan error, 1)
	go func() {
		errCh <- runServer(ctx)
	}()

	// wait for server to start
	waitForServer(t, "http://127.0.0.1:18492/ping")

	// shutdown
	cancel()
	select {
	case err := <-errCh:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("server did not shut down in time")
	}

	// reset git opts
	opts.Git.Enabled = false
}

func TestIntegration_BodySizeLimit(t *testing.T) {
	tmpDir := t.TempDir()
	opts.DB = filepath.Join(tmpDir, "test.db")
	opts.Server.Address = "127.0.0.1:18494"
	opts.Server.ReadTimeout = 5 * time.Second
	opts.Auth.File = ""
	opts.Limits.BodySize = 100 // 100 bytes limit

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- runServer(ctx)
	}()

	waitForServer(t, "http://127.0.0.1:18494/ping")

	client := &http.Client{Timeout: 5 * time.Second}

	t.Run("request under limit succeeds", func(t *testing.T) {
		body := bytes.NewBufferString(strings.Repeat("x", 50))
		req, err := http.NewRequest(http.MethodPut, "http://127.0.0.1:18494/kv/small-key", body)
		require.NoError(t, err)
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusCreated, resp.StatusCode)
	})

	t.Run("request over limit returns 413", func(t *testing.T) {
		body := bytes.NewBufferString(strings.Repeat("x", 150))
		req, err := http.NewRequest(http.MethodPut, "http://127.0.0.1:18494/kv/large-key", body)
		require.NoError(t, err)
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusRequestEntityTooLarge, resp.StatusCode)
	})

	cancel()
	select {
	case err := <-errCh:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("server did not shut down in time")
	}

	// reset limits
	opts.Limits.BodySize = 0
}

func TestIntegration_RateLimit(t *testing.T) {
	tmpDir := t.TempDir()
	opts.DB = filepath.Join(tmpDir, "test.db")
	opts.Server.Address = "127.0.0.1:18495"
	opts.Server.ReadTimeout = 5 * time.Second
	opts.Auth.File = ""
	opts.Limits.RequestsPerSec = 1 // 1 request per second for testing

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- runServer(ctx)
	}()

	waitForServer(t, "http://127.0.0.1:18495/ping")

	client := &http.Client{Timeout: 5 * time.Second}

	// make rapid requests to /kv/ endpoint - tollbooth returns 429 when rate exceeded
	codes := make([]int, 0, 10)
	for range 10 {
		resp, err := client.Get("http://127.0.0.1:18495/kv/")
		require.NoError(t, err)
		codes = append(codes, resp.StatusCode)
		_ = resp.Body.Close()
	}

	// at least one should be 429 (too many requests) from tollbooth rate limiter
	assert.True(t, slices.Contains(codes, http.StatusTooManyRequests),
		"expected at least one 429 response from rate limiter, got: %v", codes)

	cancel()
	select {
	case err := <-errCh:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("server did not shut down in time")
	}

	// reset limits
	opts.Limits.RequestsPerSec = 0
}

func TestIntegration_MaxConcurrent(t *testing.T) {
	tmpDir := t.TempDir()
	opts.DB = filepath.Join(tmpDir, "test.db")
	opts.Server.Address = "127.0.0.1:18497"
	opts.Server.ReadTimeout = 5 * time.Second
	opts.Auth.File = ""
	opts.Limits.MaxConcurrent = 2      // very low for testing
	opts.Limits.RequestsPerSec = 10000 // high rate limit so it doesn't interfere

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- runServer(ctx)
	}()

	waitForServer(t, "http://127.0.0.1:18497/ping")

	client := &http.Client{Timeout: 5 * time.Second}

	t.Run("concurrent requests within limit succeed", func(t *testing.T) {
		// sequential requests should all succeed
		for range 5 {
			resp, err := client.Get("http://127.0.0.1:18497/kv/")
			require.NoError(t, err)
			assert.Equal(t, http.StatusOK, resp.StatusCode)
			_ = resp.Body.Close()
		}
	})

	t.Run("concurrent requests exceeding limit get 503", func(t *testing.T) {
		// create a slow handler by putting a large value first
		largeValue := strings.Repeat("x", 100000)
		req, err := http.NewRequest(http.MethodPut, "http://127.0.0.1:18497/kv/large", bytes.NewBufferString(largeValue))
		require.NoError(t, err)
		resp, err := client.Do(req)
		require.NoError(t, err)
		_ = resp.Body.Close()

		// fire many concurrent requests
		const numRequests = 20
		var wg sync.WaitGroup
		codes := make(chan int, numRequests)

		for range numRequests {
			wg.Go(func() {
				resp, err := client.Get("http://127.0.0.1:18497/kv/large")
				if err != nil {
					codes <- 0
					return
				}
				codes <- resp.StatusCode
				_ = resp.Body.Close()
			})
		}

		wg.Wait()
		close(codes)

		results := make([]int, 0, numRequests)
		for code := range codes {
			results = append(results, code)
		}

		// with MaxConcurrent=2 and 20 concurrent requests, some should get 503
		has503 := slices.Contains(results, http.StatusServiceUnavailable)
		has200 := slices.Contains(results, http.StatusOK)
		assert.True(t, has200, "some requests should succeed, got: %v", results)
		assert.True(t, has503, "some requests should get 503 (service unavailable), got: %v", results)
	})

	cancel()
	select {
	case err := <-errCh:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("server did not shut down in time")
	}

	// reset limits
	opts.Limits.MaxConcurrent = 0
	opts.Limits.RequestsPerSec = 0
}

func TestIntegration_LoginConcurrency(t *testing.T) {
	tmpDir := t.TempDir()
	opts.DB = filepath.Join(tmpDir, "test.db")
	opts.Server.Address = "127.0.0.1:18496"
	opts.Server.ReadTimeout = 5 * time.Second
	opts.Limits.LoginConcurrency = 2 // very low for testing

	// setup auth
	authContent := `users:
  - name: admin
    password: "$2a$10$mYptn.gre3pNHlkiErjUkuCqVZgkOjWmSG5JzlKqPESw/TU5dtGB6"
    permissions:
      - prefix: "*"
        access: rw
`
	authFile := filepath.Join(tmpDir, "auth.yml")
	require.NoError(t, os.WriteFile(authFile, []byte(authContent), 0o600))
	opts.Auth.File = authFile
	opts.Auth.LoginTTL = time.Hour

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- runServer(ctx)
	}()

	waitForServer(t, "http://127.0.0.1:18496/ping")

	// start concurrent login attempts
	const numLogins = 10
	var wg sync.WaitGroup
	codes := make(chan int, numLogins)

	noRedirectClient := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	for range numLogins {
		wg.Go(func() {
			resp, err := noRedirectClient.PostForm("http://127.0.0.1:18496/login",
				map[string][]string{"username": {"admin"}, "password": {"testpass"}})
			if err != nil {
				codes <- 0 // error case
				return
			}
			codes <- resp.StatusCode
			_ = resp.Body.Close()
		})
	}

	wg.Wait()
	close(codes)

	// collect results
	results := make([]int, 0, numLogins)
	for code := range codes {
		results = append(results, code)
	}

	// some should be throttled (503 from rest.Throttle concurrent limiter)
	assert.True(t, slices.Contains(results, http.StatusServiceUnavailable),
		"expected at least one 503 response for login concurrency throttling, got: %v", results)

	cancel()
	select {
	case err := <-errCh:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("server did not shut down in time")
	}

	// reset
	opts.Auth.File = ""
	opts.Limits.LoginConcurrency = 0
}

func TestIntegration_SDKClient(t *testing.T) {
	tmpDir := t.TempDir()
	opts.DB = filepath.Join(tmpDir, "test.db")
	opts.Server.Address = "127.0.0.1:18498"
	opts.Server.ReadTimeout = 5 * time.Second
	opts.Auth.File = ""

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- runServer(ctx)
	}()

	waitForServer(t, "http://127.0.0.1:18498/ping")

	// create SDK client
	client, err := stash.New("http://127.0.0.1:18498", stash.WithRetry(0, 0))
	require.NoError(t, err)

	t.Run("ping", func(t *testing.T) {
		err := client.Ping(ctx)
		require.NoError(t, err)
	})

	t.Run("set and get", func(t *testing.T) {
		err := client.SetWithFormat(ctx, "sdk/test", `{"foo": "bar"}`, stash.FormatJSON)
		require.NoError(t, err)

		val, err := client.Get(ctx, "sdk/test")
		require.NoError(t, err)
		assert.JSONEq(t, `{"foo": "bar"}`, val)
	})

	t.Run("list", func(t *testing.T) {
		// add another key
		err := client.Set(ctx, "sdk/another", "value")
		require.NoError(t, err)

		keys, err := client.List(ctx, "sdk/")
		require.NoError(t, err)
		assert.Len(t, keys, 2)

		// verify key names
		keyNames := make([]string, len(keys))
		for i, k := range keys {
			keyNames[i] = k.Key
		}
		assert.Contains(t, keyNames, "sdk/test")
		assert.Contains(t, keyNames, "sdk/another")
	})

	t.Run("info", func(t *testing.T) {
		info, err := client.Info(ctx, "sdk/test")
		require.NoError(t, err)
		assert.Equal(t, "sdk/test", info.Key)
		assert.Equal(t, "json", info.Format)
		assert.Equal(t, 14, info.Size)
	})

	t.Run("delete", func(t *testing.T) {
		err := client.Delete(ctx, "sdk/another")
		require.NoError(t, err)

		_, err = client.Get(ctx, "sdk/another")
		require.ErrorIs(t, err, stash.ErrNotFound)
	})

	t.Run("not found", func(t *testing.T) {
		_, err := client.Get(ctx, "nonexistent/key")
		require.ErrorIs(t, err, stash.ErrNotFound)
	})

	cancel()
	select {
	case err := <-errCh:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("server did not shut down in time")
	}
}

func TestIntegration_SDKClient_WithAuth(t *testing.T) {
	tmpDir := t.TempDir()
	opts.DB = filepath.Join(tmpDir, "test.db")
	opts.Server.Address = "127.0.0.1:18499"
	opts.Server.ReadTimeout = 5 * time.Second

	authFile := filepath.Join(tmpDir, "auth.yml")
	authConfig := `tokens:
  - token: "sdk-token"
    permissions:
      - prefix: "*"
        access: rw
`
	require.NoError(t, os.WriteFile(authFile, []byte(authConfig), 0o600))
	opts.Auth.File = authFile

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- runServer(ctx)
	}()

	waitForServer(t, "http://127.0.0.1:18499/ping")

	t.Run("without token returns unauthorized", func(t *testing.T) {
		client, err := stash.New("http://127.0.0.1:18499", stash.WithRetry(0, 0))
		require.NoError(t, err)

		_, err = client.Get(ctx, "any/key")
		require.ErrorIs(t, err, stash.ErrUnauthorized)
	})

	t.Run("with valid token works", func(t *testing.T) {
		client, err := stash.New("http://127.0.0.1:18499",
			stash.WithToken("sdk-token"),
			stash.WithRetry(0, 0),
		)
		require.NoError(t, err)

		err = client.Set(ctx, "auth/test", "secret")
		require.NoError(t, err)

		val, err := client.Get(ctx, "auth/test")
		require.NoError(t, err)
		assert.Equal(t, "secret", val)
	})

	t.Run("with invalid token returns unauthorized", func(t *testing.T) {
		client, err := stash.New("http://127.0.0.1:18499",
			stash.WithToken("wrong-token"),
			stash.WithRetry(0, 0),
		)
		require.NoError(t, err)

		_, err = client.Get(ctx, "any/key")
		require.ErrorIs(t, err, stash.ErrUnauthorized)
	})

	cancel()
	select {
	case err := <-errCh:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("server did not shut down in time")
	}

	opts.Auth.File = ""
}

func TestIntegration_WithSecrets(t *testing.T) {
	// setup options with secrets key
	tmpDir := t.TempDir()
	opts.DB = filepath.Join(tmpDir, "test.db")
	opts.Server.Address = "127.0.0.1:18496"
	opts.Server.ReadTimeout = 5 * time.Second
	opts.Auth.File = ""
	opts.Secrets.Key = "test-secrets-key-at-least-16"

	// start server in background
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- runServer(ctx)
	}()

	// wait for server to start
	waitForServer(t, "http://127.0.0.1:18496/ping")

	client := &http.Client{Timeout: 5 * time.Second}

	t.Run("secret path stores encrypted value", func(t *testing.T) {
		secretValue := "super-secret-password-123"

		// put secret value (creates new key)
		req, err := http.NewRequest(http.MethodPut, "http://127.0.0.1:18496/kv/secrets/db/password", bytes.NewBufferString(secretValue))
		require.NoError(t, err)
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusCreated, resp.StatusCode)

		// get secret value - should return decrypted value
		resp, err = client.Get("http://127.0.0.1:18496/kv/secrets/db/password")
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		assert.Equal(t, secretValue, string(body))
	})

	t.Run("regular path stores plaintext value", func(t *testing.T) {
		regularValue := "regular-config-value"

		// put regular value (creates new key)
		req, err := http.NewRequest(http.MethodPut, "http://127.0.0.1:18496/kv/config/db", bytes.NewBufferString(regularValue))
		require.NoError(t, err)
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusCreated, resp.StatusCode)

		// get regular value
		resp, err = client.Get("http://127.0.0.1:18496/kv/config/db")
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		assert.Equal(t, regularValue, string(body))
	})

	t.Run("list shows secret flag correctly", func(t *testing.T) {
		resp, err := client.Get("http://127.0.0.1:18496/kv/")
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)

		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)

		// verify response contains both keys with correct secret flags
		assert.Contains(t, string(body), `"secrets/db/password"`)
		assert.Contains(t, string(body), `"config/db"`)
		assert.Contains(t, string(body), `"secret":true`)
		assert.Contains(t, string(body), `"secret":false`)
	})

	cancel()
	select {
	case err := <-errCh:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("server did not shut down in time")
	}

	opts.Secrets.Key = ""
}

func TestIntegration_SecretsWithAuth(t *testing.T) {
	tmpDir := t.TempDir()
	opts.DB = filepath.Join(tmpDir, "test.db")
	opts.Server.Address = "127.0.0.1:18500"
	opts.Server.ReadTimeout = 5 * time.Second
	opts.Secrets.Key = "test-secrets-key-at-least-16"

	// create auth config - wildcard does NOT grant secrets, need explicit prefix
	authContent := `tokens:
  - token: "wildcard-token"
    permissions:
      - prefix: "*"
        access: rw
  - token: "secrets-token"
    permissions:
      - prefix: "secrets/*"
        access: rw
      - prefix: "*"
        access: r
  - token: "app-secrets-token"
    permissions:
      - prefix: "app/secrets/*"
        access: rw
      - prefix: "app/*"
        access: r
`
	authFile := filepath.Join(tmpDir, "auth.yml")
	require.NoError(t, os.WriteFile(authFile, []byte(authContent), 0o600))
	opts.Auth.File = authFile
	opts.Auth.LoginTTL = time.Hour

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- runServer(ctx)
	}()

	waitForServer(t, "http://127.0.0.1:18500/ping")

	client := &http.Client{Timeout: 5 * time.Second}

	// helper to make authorized request
	doRequest := func(method, url, token string, body string) (*http.Response, error) {
		var bodyReader io.Reader
		if body != "" {
			bodyReader = bytes.NewBufferString(body)
		} else {
			bodyReader = http.NoBody
		}
		req, err := http.NewRequest(method, url, bodyReader)
		if err != nil {
			return nil, fmt.Errorf("create request: %w", err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		return client.Do(req)
	}

	t.Run("wildcard token cannot write to secrets", func(t *testing.T) {
		resp, err := doRequest(http.MethodPut, "http://127.0.0.1:18500/kv/secrets/db/password", "wildcard-token", "secret-value")
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	})

	t.Run("wildcard token cannot read secrets", func(t *testing.T) {
		// first, create a secret with the secrets-token
		resp, err := doRequest(http.MethodPut, "http://127.0.0.1:18500/kv/secrets/test", "secrets-token", "test-value")
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		require.Equal(t, http.StatusCreated, resp.StatusCode)

		// wildcard token cannot read it
		resp, err = doRequest(http.MethodGet, "http://127.0.0.1:18500/kv/secrets/test", "wildcard-token", "")
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	})

	t.Run("secrets-token can write and read secrets", func(t *testing.T) {
		// write
		resp, err := doRequest(http.MethodPut, "http://127.0.0.1:18500/kv/secrets/db/conn", "secrets-token", "postgres://localhost")
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusCreated, resp.StatusCode)

		// read
		resp, err = doRequest(http.MethodGet, "http://127.0.0.1:18500/kv/secrets/db/conn", "secrets-token", "")
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		assert.Equal(t, "postgres://localhost", string(body))
	})

	t.Run("app-secrets-token can access app/secrets/* but not secrets/*", func(t *testing.T) {
		// can write to app/secrets/*
		resp, err := doRequest(http.MethodPut, "http://127.0.0.1:18500/kv/app/secrets/apikey", "app-secrets-token", "my-api-key")
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusCreated, resp.StatusCode)

		// can read from app/secrets/*
		resp, err = doRequest(http.MethodGet, "http://127.0.0.1:18500/kv/app/secrets/apikey", "app-secrets-token", "")
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)

		// cannot access secrets/* (different path)
		resp, err = doRequest(http.MethodGet, "http://127.0.0.1:18500/kv/secrets/db/conn", "app-secrets-token", "")
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	})

	t.Run("wildcard token can access regular keys", func(t *testing.T) {
		// write
		resp, err := doRequest(http.MethodPut, "http://127.0.0.1:18500/kv/config/db", "wildcard-token", "config-value")
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusCreated, resp.StatusCode)

		// read
		resp, err = doRequest(http.MethodGet, "http://127.0.0.1:18500/kv/config/db", "wildcard-token", "")
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
	})

	cancel()
	select {
	case err := <-errCh:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("server did not shut down in time")
	}

	opts.Auth.File = ""
	opts.Secrets.Key = ""
}

func TestIntegration_SecretsNotConfigured(t *testing.T) {
	tmpDir := t.TempDir()
	opts.DB = filepath.Join(tmpDir, "test.db")
	opts.Server.Address = "127.0.0.1:18501"
	opts.Server.ReadTimeout = 5 * time.Second
	opts.Auth.File = ""
	opts.Secrets.Key = "" // secrets NOT configured

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- runServer(ctx)
	}()

	waitForServer(t, "http://127.0.0.1:18501/ping")

	client := &http.Client{Timeout: 5 * time.Second}

	t.Run("write to secrets path returns 400", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodPut, "http://127.0.0.1:18501/kv/secrets/db/password", bytes.NewBufferString("secret-value"))
		require.NoError(t, err)
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	})

	t.Run("read from secrets path returns 400", func(t *testing.T) {
		resp, err := client.Get("http://127.0.0.1:18501/kv/secrets/db/password")
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	})

	t.Run("regular paths work normally", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodPut, "http://127.0.0.1:18501/kv/config/db", bytes.NewBufferString("config-value"))
		require.NoError(t, err)
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusCreated, resp.StatusCode)
	})

	cancel()
	select {
	case err := <-errCh:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("server did not shut down in time")
	}
}

func TestIntegration_XAuthTokenHeader(t *testing.T) {
	// verify X-Auth-Token header works as alternative to Bearer token
	tmpDir := t.TempDir()
	opts.DB = filepath.Join(tmpDir, "test.db")
	opts.Server.Address = "127.0.0.1:18503"
	opts.Server.ReadTimeout = 5 * time.Second

	authContent := `tokens:
  - token: "x-auth-token"
    permissions:
      - prefix: "*"
        access: rw
`
	authFile := filepath.Join(tmpDir, "auth.yml")
	require.NoError(t, os.WriteFile(authFile, []byte(authContent), 0o600))
	opts.Auth.File = authFile

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- runServer(ctx)
	}()

	waitForServer(t, "http://127.0.0.1:18503/ping")

	client := &http.Client{Timeout: 5 * time.Second}

	t.Run("X-Auth-Token header works for write", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodPut, "http://127.0.0.1:18503/kv/xauth/key1", bytes.NewBufferString("value1"))
		require.NoError(t, err)
		req.Header.Set("X-Auth-Token", "x-auth-token")
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusCreated, resp.StatusCode)
	})

	t.Run("X-Auth-Token header works for read", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:18503/kv/xauth/key1", http.NoBody)
		require.NoError(t, err)
		req.Header.Set("X-Auth-Token", "x-auth-token")
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		assert.Equal(t, "value1", string(body))
	})

	t.Run("X-Auth-Token takes priority over Bearer", func(t *testing.T) {
		// use valid X-Auth-Token with invalid Bearer - should succeed
		req, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:18503/kv/xauth/key1", http.NoBody)
		require.NoError(t, err)
		req.Header.Set("X-Auth-Token", "x-auth-token")
		req.Header.Set("Authorization", "Bearer invalid-token")
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
	})

	cancel()
	select {
	case err := <-errCh:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("server did not shut down in time")
	}

	opts.Auth.File = ""
}

func TestIntegration_PublicACL(t *testing.T) {
	// test public access when token="*" is configured
	tmpDir := t.TempDir()
	opts.DB = filepath.Join(tmpDir, "test.db")
	opts.Server.Address = "127.0.0.1:18504"
	opts.Server.ReadTimeout = 5 * time.Second

	// public read access to "public/*", write requires token
	authContent := `tokens:
  - token: "*"
    permissions:
      - prefix: "public/*"
        access: r
  - token: "writer-token"
    permissions:
      - prefix: "*"
        access: rw
`
	authFile := filepath.Join(tmpDir, "auth.yml")
	require.NoError(t, os.WriteFile(authFile, []byte(authContent), 0o600))
	opts.Auth.File = authFile

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- runServer(ctx)
	}()

	waitForServer(t, "http://127.0.0.1:18504/ping")

	client := &http.Client{Timeout: 5 * time.Second}

	// setup test data using writer token
	req, err := http.NewRequest(http.MethodPut, "http://127.0.0.1:18504/kv/public/data", bytes.NewBufferString("public-value"))
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer writer-token")
	resp, err := client.Do(req)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, http.StatusCreated, resp.StatusCode)

	req, err = http.NewRequest(http.MethodPut, "http://127.0.0.1:18504/kv/private/data", bytes.NewBufferString("private-value"))
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer writer-token")
	resp, err = client.Do(req)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())

	t.Run("anonymous can read public path", func(t *testing.T) {
		resp, err := client.Get("http://127.0.0.1:18504/kv/public/data")
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		assert.Equal(t, "public-value", string(body))
	})

	t.Run("anonymous cannot read private path", func(t *testing.T) {
		resp, err := client.Get("http://127.0.0.1:18504/kv/private/data")
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	})

	t.Run("anonymous cannot write to public path", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodPut, "http://127.0.0.1:18504/kv/public/new", bytes.NewBufferString("new-value"))
		require.NoError(t, err)
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	})

	t.Run("anonymous can list and sees only public keys", func(t *testing.T) {
		resp, err := client.Get("http://127.0.0.1:18504/kv/?prefix=")
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		// should see public/data but not private/data
		assert.Contains(t, string(body), "public/data")
		assert.NotContains(t, string(body), "private/data")
	})

	cancel()
	select {
	case err := <-errCh:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("server did not shut down in time")
	}

	opts.Auth.File = ""
}

func TestIntegration_APIListFiltering(t *testing.T) {
	// test that API list endpoint filters keys by token permissions
	tmpDir := t.TempDir()
	opts.DB = filepath.Join(tmpDir, "test.db")
	opts.Server.Address = "127.0.0.1:18505"
	opts.Server.ReadTimeout = 5 * time.Second

	authContent := `tokens:
  - token: "admin-token"
    permissions:
      - prefix: "*"
        access: rw
  - token: "app-token"
    permissions:
      - prefix: "app/*"
        access: rw
  - token: "readonly-token"
    permissions:
      - prefix: "config/*"
        access: r
`
	authFile := filepath.Join(tmpDir, "auth.yml")
	require.NoError(t, os.WriteFile(authFile, []byte(authContent), 0o600))
	opts.Auth.File = authFile

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- runServer(ctx)
	}()

	waitForServer(t, "http://127.0.0.1:18505/ping")

	client := &http.Client{Timeout: 5 * time.Second}

	// setup test data using admin token
	keys := []string{"app/config", "app/db", "config/main", "other/data"}
	for _, key := range keys {
		req, err := http.NewRequest(http.MethodPut, "http://127.0.0.1:18505/kv/"+key, bytes.NewBufferString("value"))
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer admin-token")
		resp, err := client.Do(req)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
	}

	t.Run("admin sees all keys", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:18505/kv/", http.NoBody)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer admin-token")
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		for _, key := range keys {
			assert.Contains(t, string(body), key)
		}
	})

	t.Run("app-token sees only app/* keys", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:18505/kv/", http.NoBody)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer app-token")
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		// should see app/* keys
		assert.Contains(t, string(body), "app/config")
		assert.Contains(t, string(body), "app/db")
		// should NOT see other keys
		assert.NotContains(t, string(body), "config/main")
		assert.NotContains(t, string(body), "other/data")
	})

	t.Run("readonly-token sees only config/* keys", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:18505/kv/", http.NoBody)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer readonly-token")
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		// should see config/* keys
		assert.Contains(t, string(body), "config/main")
		// should NOT see other keys
		assert.NotContains(t, string(body), "app/config")
		assert.NotContains(t, string(body), "app/db")
		assert.NotContains(t, string(body), "other/data")
	})

	t.Run("list with prefix filter", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:18505/kv/?prefix=app/", http.NoBody)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer admin-token")
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		// should see only app/* keys
		assert.Contains(t, string(body), "app/config")
		assert.Contains(t, string(body), "app/db")
		assert.NotContains(t, string(body), "config/main")
	})

	cancel()
	select {
	case err := <-errCh:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("server did not shut down in time")
	}

	opts.Auth.File = ""
}

func TestIntegration_AuditTrail(t *testing.T) {
	tmpDir := t.TempDir()
	opts.DB = filepath.Join(tmpDir, "test.db")
	opts.Server.Address = "127.0.0.1:18502"
	opts.Server.ReadTimeout = 5 * time.Second
	opts.Secrets.Key = ""

	// enable audit
	opts.Audit.Enabled = true
	opts.Audit.QueryLimit = 1000

	// create auth config with admin user
	authContent := `users:
  - name: admin
    password: "$2a$10$mYptn.gre3pNHlkiErjUkuCqVZgkOjWmSG5JzlKqPESw/TU5dtGB6"
    admin: true
    permissions:
      - prefix: "*"
        access: rw
tokens:
  - token: api-token
    permissions:
      - prefix: "*"
        access: rw
`
	authFile := filepath.Join(tmpDir, "auth.yml")
	require.NoError(t, os.WriteFile(authFile, []byte(authContent), 0o600))
	opts.Auth.File = authFile
	opts.Auth.LoginTTL = time.Hour

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- runServer(ctx)
	}()

	waitForServer(t, "http://127.0.0.1:18502/ping")

	// helper to make requests with auth token
	doRequest := func(method, url, token, body string) (*http.Response, error) {
		var reqBody io.Reader
		if body != "" {
			reqBody = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, url, reqBody)
		if err != nil {
			return nil, fmt.Errorf("create request: %w", err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		client := &http.Client{Timeout: 5 * time.Second}
		return client.Do(req)
	}

	// perform KV operations that should be audited
	t.Run("create key", func(t *testing.T) {
		resp, err := doRequest(http.MethodPut, "http://127.0.0.1:18502/kv/audit-test/key1", "api-token", "value1")
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusCreated, resp.StatusCode)
	})

	t.Run("read key", func(t *testing.T) {
		resp, err := doRequest(http.MethodGet, "http://127.0.0.1:18502/kv/audit-test/key1", "api-token", "")
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
	})

	t.Run("update key", func(t *testing.T) {
		resp, err := doRequest(http.MethodPut, "http://127.0.0.1:18502/kv/audit-test/key1", "api-token", "value2")
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode) // update returns 200
	})

	t.Run("delete key", func(t *testing.T) {
		resp, err := doRequest(http.MethodDelete, "http://127.0.0.1:18502/kv/audit-test/key1", "api-token", "")
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusNoContent, resp.StatusCode)
	})

	t.Run("read nonexistent key", func(t *testing.T) {
		resp, err := doRequest(http.MethodGet, "http://127.0.0.1:18502/kv/audit-test/nonexistent", "api-token", "")
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	})

	// login as admin to query audit log
	t.Run("query audit log", func(t *testing.T) {
		// client that doesn't follow redirects to capture cookies
		client := &http.Client{
			Timeout: 5 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse // don't follow redirects
			},
		}

		// login to get session cookie
		loginData := strings.NewReader("username=admin&password=testpass")
		loginReq, err := http.NewRequest(http.MethodPost, "http://127.0.0.1:18502/login", loginData)
		require.NoError(t, err)
		loginReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		loginResp, err := client.Do(loginReq)
		require.NoError(t, err)
		defer loginResp.Body.Close()

		// extract session cookie
		var sessionCookie *http.Cookie
		for _, c := range loginResp.Cookies() {
			if c.Name == "stash-auth" || c.Name == "__Host-stash-auth" {
				sessionCookie = c
				break
			}
		}
		require.NotNil(t, sessionCookie, "session cookie should be set after login")

		// query audit log
		queryBody := `{"key":"audit-test/*","limit":100}`
		queryReq, err := http.NewRequest(http.MethodPost, "http://127.0.0.1:18502/audit/query", strings.NewReader(queryBody))
		require.NoError(t, err)
		queryReq.Header.Set("Content-Type", "application/json")
		queryReq.AddCookie(sessionCookie)

		queryResp, err := client.Do(queryReq)
		require.NoError(t, err)
		defer queryResp.Body.Close()

		require.Equal(t, http.StatusOK, queryResp.StatusCode, "audit query should succeed")

		// parse response
		var auditResp struct {
			Entries []struct {
				Action    string `json:"action"`
				Key       string `json:"key"`
				Actor     string `json:"actor"`
				ActorType string `json:"actor_type"`
				Result    string `json:"result"`
			} `json:"entries"`
			Total int `json:"total"`
		}
		err = json.NewDecoder(queryResp.Body).Decode(&auditResp)
		require.NoError(t, err)

		// verify we have audit entries for our operations
		assert.GreaterOrEqual(t, auditResp.Total, 5, "should have at least 5 audit entries")

		// build map of actions for verification
		actions := make(map[string]int)
		for _, e := range auditResp.Entries {
			if strings.HasPrefix(e.Key, "audit-test/") {
				actions[e.Action]++
				assert.Equal(t, "token", e.ActorType, "actor type should be token")
				assert.Contains(t, e.Actor, "api-", "actor should contain masked token prefix")
			}
		}

		// verify expected actions were recorded
		assert.Equal(t, 1, actions["create"], "should have 1 create action")
		assert.GreaterOrEqual(t, actions["read"], 1, "should have at least 1 read action")
		assert.Equal(t, 1, actions["update"], "should have 1 update action")
		assert.Equal(t, 1, actions["delete"], "should have 1 delete action")
	})

	t.Run("audit query requires admin", func(t *testing.T) {
		// query without auth should fail
		resp, err := doRequest(http.MethodPost, "http://127.0.0.1:18502/audit/query", "", `{}`)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	})

	cancel()
	select {
	case err := <-errCh:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("server did not shut down in time")
	}

	opts.Audit.Enabled = false
	opts.Auth.File = ""
}

func TestIntegration_SSE(t *testing.T) {
	tmpDir := t.TempDir()
	opts.DB = filepath.Join(tmpDir, "test.db")
	opts.Server.Address = "127.0.0.1:18503"
	opts.Server.ReadTimeout = 5 * time.Second
	opts.Server.ShutdownTimeout = 5 * time.Second
	opts.Auth.File = ""

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- runServer(ctx)
	}()

	waitForServer(t, "http://127.0.0.1:18503/ping")

	client, err := stash.New("http://127.0.0.1:18503")
	require.NoError(t, err)

	t.Run("exact key subscription", func(t *testing.T) {
		subCtx, subCancel := context.WithTimeout(ctx, 5*time.Second)
		defer subCancel()

		sub, err := client.Subscribe(subCtx, "sse-test/key1")
		require.NoError(t, err)
		defer sub.Close()

		// give subscription time to establish (200ms is robust for slow CI)
		time.Sleep(200 * time.Millisecond)

		// create key
		require.NoError(t, client.Set(subCtx, "sse-test/key1", "value1"))

		// receive event
		select {
		case ev := <-sub.Events():
			assert.Equal(t, "sse-test/key1", ev.Key)
			assert.Equal(t, "create", ev.Action)
		case err := <-sub.Errors():
			t.Fatalf("subscription error: %v", err)
		case <-subCtx.Done():
			t.Fatal("timeout waiting for SSE event")
		}
	})

	t.Run("prefix subscription", func(t *testing.T) {
		subCtx, subCancel := context.WithTimeout(ctx, 5*time.Second)
		defer subCancel()

		sub, err := client.SubscribePrefix(subCtx, "sse-prefix")
		require.NoError(t, err)
		defer sub.Close()

		time.Sleep(200 * time.Millisecond)

		// create key under prefix
		require.NoError(t, client.Set(subCtx, "sse-prefix/config/db", "postgres"))

		select {
		case ev := <-sub.Events():
			assert.Equal(t, "sse-prefix/config/db", ev.Key)
			assert.Equal(t, "create", ev.Action)
		case err := <-sub.Errors():
			t.Fatalf("subscription error: %v", err)
		case <-subCtx.Done():
			t.Fatal("timeout waiting for SSE event")
		}
	})

	t.Run("update and delete events", func(t *testing.T) {
		subCtx, subCancel := context.WithTimeout(ctx, 5*time.Second)
		defer subCancel()

		// create key first
		require.NoError(t, client.Set(subCtx, "sse-events/key", "initial"))

		// subscribe
		sub, err := client.Subscribe(subCtx, "sse-events/key")
		require.NoError(t, err)
		defer sub.Close()

		time.Sleep(200 * time.Millisecond)

		// update
		require.NoError(t, client.Set(subCtx, "sse-events/key", "updated"))

		select {
		case ev := <-sub.Events():
			assert.Equal(t, "sse-events/key", ev.Key)
			assert.Equal(t, "update", ev.Action)
		case err := <-sub.Errors():
			t.Fatalf("subscription error: %v", err)
		case <-subCtx.Done():
			t.Fatal("timeout waiting for update event")
		}

		// delete
		require.NoError(t, client.Delete(subCtx, "sse-events/key"))

		select {
		case ev := <-sub.Events():
			assert.Equal(t, "sse-events/key", ev.Key)
			assert.Equal(t, "delete", ev.Action)
		case err := <-sub.Errors():
			t.Fatalf("subscription error: %v", err)
		case <-subCtx.Done():
			t.Fatal("timeout waiting for delete event")
		}
	})

	cancel()
	select {
	case err := <-errCh:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("server did not shut down in time")
	}
}

// TestIntegration_SSE_MultipleEvents tests that SSE connection stays open and receives multiple events.
// Uses http.ResponseController to disable WriteTimeout for long-lived SSE connections.
func TestIntegration_SSE_MultipleEvents(t *testing.T) {
	tmpDir := t.TempDir()
	opts.DB = filepath.Join(tmpDir, "test.db")
	opts.Server.Address = "127.0.0.1:18504"
	opts.Server.ReadTimeout = 5 * time.Second
	opts.Server.ShutdownTimeout = 5 * time.Second
	opts.Auth.File = ""

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() { errCh <- runServer(ctx) }()
	waitForServer(t, "http://127.0.0.1:18504/ping")

	client, err := stash.New("http://127.0.0.1:18504")
	require.NoError(t, err)

	subCtx, subCancel := context.WithTimeout(ctx, 10*time.Second)
	defer subCancel()

	sub, err := client.SubscribePrefix(subCtx, "sse-multi")
	require.NoError(t, err)
	defer sub.Close()

	time.Sleep(200 * time.Millisecond)

	keys := []string{"sse-multi/key1", "sse-multi/key2", "sse-multi/key3"}
	for _, key := range keys {
		require.NoError(t, client.Set(subCtx, key, "value"))
		time.Sleep(200 * time.Millisecond)
	}

	// verify all create events received
	for i := range keys {
		select {
		case ev := <-sub.Events():
			assert.Equal(t, keys[i], ev.Key)
			assert.Equal(t, "create", ev.Action)
		case err := <-sub.Errors():
			t.Fatalf("subscription error on event %d: %v", i, err)
		case <-subCtx.Done():
			t.Fatalf("timeout waiting for event %d", i)
		}
	}

	// update all keys
	for _, key := range keys {
		require.NoError(t, client.Set(subCtx, key, "updated"))
		time.Sleep(200 * time.Millisecond)
	}

	// verify all update events received
	for i := range keys {
		select {
		case ev := <-sub.Events():
			assert.Equal(t, keys[i], ev.Key)
			assert.Equal(t, "update", ev.Action)
		case err := <-sub.Errors():
			t.Fatalf("subscription error on update %d: %v", i, err)
		case <-subCtx.Done():
			t.Fatalf("timeout waiting for update event %d", i)
		}
	}

	// delete all keys
	for _, key := range keys {
		require.NoError(t, client.Delete(subCtx, key))
		time.Sleep(200 * time.Millisecond)
	}

	// verify all delete events received
	for i := range keys {
		select {
		case ev := <-sub.Events():
			assert.Equal(t, keys[i], ev.Key)
			assert.Equal(t, "delete", ev.Action)
		case err := <-sub.Errors():
			t.Fatalf("subscription error on delete %d: %v", i, err)
		case <-subCtx.Done():
			t.Fatalf("timeout waiting for delete event %d", i)
		}
	}

	cancel()
	select {
	case err := <-errCh:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("server did not shut down in time")
	}
}

// TestIntegration_SSE_NoEventsForNonSubscribedKeys verifies that subscription filtering works correctly.
func TestIntegration_SSE_NoEventsForNonSubscribedKeys(t *testing.T) {
	tmpDir := t.TempDir()
	opts.DB = filepath.Join(tmpDir, "test.db")
	opts.Server.Address = "127.0.0.1:18505"
	opts.Server.ReadTimeout = 5 * time.Second
	opts.Server.ShutdownTimeout = 5 * time.Second
	opts.Auth.File = ""

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() { errCh <- runServer(ctx) }()
	waitForServer(t, "http://127.0.0.1:18505/ping")

	client, err := stash.New("http://127.0.0.1:18505")
	require.NoError(t, err)

	subCtx, subCancel := context.WithTimeout(ctx, 5*time.Second)
	defer subCancel()

	// subscribe to specific key
	sub, err := client.Subscribe(subCtx, "subscribed/key")
	require.NoError(t, err)
	defer sub.Close()

	time.Sleep(200 * time.Millisecond)

	// create a DIFFERENT key (not subscribed)
	require.NoError(t, client.Set(subCtx, "other/key", "value"))

	// wait briefly - should NOT receive event
	select {
	case ev := <-sub.Events():
		t.Fatalf("received unexpected event for non-subscribed key: %+v", ev)
	case err := <-sub.Errors():
		t.Fatalf("subscription error: %v", err)
	case <-time.After(500 * time.Millisecond):
		// expected - no event for non-subscribed key
	}

	// now create subscribed key - SHOULD receive event
	require.NoError(t, client.Set(subCtx, "subscribed/key", "value"))

	select {
	case ev := <-sub.Events():
		assert.Equal(t, "subscribed/key", ev.Key)
		assert.Equal(t, "create", ev.Action)
	case err := <-sub.Errors():
		t.Fatalf("subscription error: %v", err)
	case <-subCtx.Done():
		t.Fatal("timeout waiting for subscribed key event")
	}

	cancel()
	select {
	case err := <-errCh:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("server did not shut down in time")
	}
}

// TestIntegration_SSE_AuthDenied verifies that subscription to unauthorized keys is rejected.
func TestIntegration_SSE_AuthDenied(t *testing.T) {
	tmpDir := t.TempDir()
	opts.DB = filepath.Join(tmpDir, "test.db")
	opts.Server.Address = "127.0.0.1:18506"
	opts.Server.ReadTimeout = 5 * time.Second
	opts.Server.ShutdownTimeout = 5 * time.Second

	// create auth config with scoped token
	authContent := `tokens:
  - token: scoped-token
    permissions:
      - prefix: "allowed/*"
        access: rw
`
	authFile := filepath.Join(tmpDir, "auth.yml")
	require.NoError(t, os.WriteFile(authFile, []byte(authContent), 0o600))
	opts.Auth.File = authFile
	opts.Auth.LoginTTL = time.Hour

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() { errCh <- runServer(ctx) }()
	waitForServer(t, "http://127.0.0.1:18506/ping")

	// client with scoped token
	client, err := stash.New("http://127.0.0.1:18506", stash.WithToken("scoped-token"))
	require.NoError(t, err)

	subCtx, subCancel := context.WithTimeout(ctx, 5*time.Second)
	defer subCancel()

	t.Run("subscribe to allowed key succeeds", func(t *testing.T) {
		sub, err := client.Subscribe(subCtx, "allowed/config")
		require.NoError(t, err)
		sub.Close()
	})

	t.Run("subscribe to denied key fails", func(t *testing.T) {
		sub, err := client.Subscribe(subCtx, "denied/secret")
		require.NoError(t, err) // subscribe() returns without error, connection happens async
		defer sub.Close()

		// should receive error from connection (403 Forbidden)
		select {
		case err := <-sub.Errors():
			require.Error(t, err, "expected error for denied subscription")
			assert.Contains(t, err.Error(), "403")
		case <-sub.Events():
			t.Fatal("should not receive events for denied key")
		case <-time.After(2 * time.Second):
			t.Fatal("expected error for subscription to denied key")
		}
	})

	cancel()
	opts.Auth.File = "" // reset for other tests
	select {
	case err := <-errCh:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("server did not shut down in time")
	}
}

func newBareRemote(t *testing.T, kv map[string]string) string {
	t.Helper()
	bare := filepath.Join(t.TempDir(), "remote.git")
	_, err := gogit.PlainInit(bare, true)
	require.NoError(t, err)

	seedPath := filepath.Join(t.TempDir(), "seed")
	seed, err := git.New(git.Config{Path: seedPath, Remote: "origin"})
	require.NoError(t, err)
	seedRepo, err := gogit.PlainOpen(seedPath)
	require.NoError(t, err)
	_, err = seedRepo.CreateRemote(&gitconfig.RemoteConfig{Name: "origin", URLs: []string{bare}})
	require.NoError(t, err)
	for k, v := range kv {
		require.NoError(t, seed.Commit(git.CommitRequest{Key: k, Value: []byte(v), Operation: "set", Author: git.DefaultAuthor()}))
	}
	require.NoError(t, seed.Push())
	return bare
}

func TestRun_GitURLRequiresGitEnabled(t *testing.T) {
	tmpDir := t.TempDir()
	opts.DB = filepath.Join(tmpDir, "test.db")
	opts.Server.Address = "127.0.0.1:18491"
	opts.Auth.File = ""
	opts.Git.Enabled = false
	opts.Git.URL = "/some/remote.git"
	defer func() { opts.Git.URL = "" }()

	err := runServer(t.Context())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--git.url requires --git.enabled")
}

func TestRunRestore_FromGitURL(t *testing.T) {
	bare := newBareRemote(t, map[string]string{"app/key1": "value1", "app/key2": "value2"})
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "test.db")

	opts.DB = dbPath
	opts.Git.Enabled = false
	opts.Git.Path = filepath.Join(tmpDir, ".history")
	opts.Git.Branch = "master"
	opts.Git.Remote = ""
	opts.Git.URL = bare
	opts.RestoreCmd.Rev = "master"
	defer func() { opts.Git.URL = "" }()

	require.NoError(t, runRestore(t.Context()))

	kvStore, err := store.New(dbPath)
	require.NoError(t, err)
	defer kvStore.Close()
	val, err := kvStore.Get(t.Context(), "app/key1")
	require.NoError(t, err)
	assert.Equal(t, "value1", string(val))
	val, err = kvStore.Get(t.Context(), "app/key2")
	require.NoError(t, err)
	assert.Equal(t, "value2", string(val))
}

func runServerBriefly(t *testing.T, addr string, whileUp func()) error {
	t.Helper()
	opts.Server.Address = addr
	opts.Server.ReadTimeout = 5 * time.Second
	opts.Auth.File = ""
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	errCh := make(chan error, 1)
	go func() { errCh <- runServer(ctx) }()
	client := &http.Client{Timeout: 100 * time.Millisecond}
	for range 40 {
		select {
		case err := <-errCh:
			return err
		case <-time.After(50 * time.Millisecond):
		}
		if resp, err := client.Get("http://" + addr + "/ping"); err == nil {
			_ = resp.Body.Close()
			break
		}
	}
	if whileUp != nil {
		whileUp()
	}
	cancel()
	select {
	case err := <-errCh:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("server did not shut down in time")
		return nil
	}
}

func TestRunServer_GitURLSyncsFromDatabase(t *testing.T) {
	bare := newBareRemote(t, map[string]string{"app/a": "old", "app/gone": "x"})
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "test.db")
	db, err := store.New(dbPath)
	require.NoError(t, err)
	notes := "owned by the platform team"
	_, _, err = db.Set(t.Context(), "app/a", store.Write{Value: []byte("new"), Format: "json", Notes: &notes})
	require.NoError(t, err)
	_, _, err = db.Set(t.Context(), "app/b", store.Write{Value: []byte("b"), Format: "text"})
	require.NoError(t, err)
	require.NoError(t, db.Close())

	opts.DB = dbPath
	opts.Secrets.Key = ""
	opts.Git.Enabled = true
	opts.Git.Path = filepath.Join(tmpDir, ".history")
	opts.Git.Branch = "master"
	opts.Git.Remote = ""
	opts.Git.URL = bare
	defer func() { opts.Git.Enabled, opts.Git.URL = false, "" }()

	require.NoError(t, runServerBriefly(t, "127.0.0.1:18492", nil))

	gs, err := git.New(git.Config{Path: opts.Git.Path, URL: bare})
	require.NoError(t, err)
	all, err := gs.ReadAll()
	require.NoError(t, err)
	assert.Equal(t, map[string]git.KeyValue{"app/a": {Value: []byte("new"), Format: "json", Notes: notes},
		"app/b": {Value: []byte("b"), Format: "text"}}, all)

	fromRemote, err := git.New(git.Config{Path: filepath.Join(t.TempDir(), "fresh"), URL: bare})
	require.NoError(t, err)
	remoteAll, err := fromRemote.ReadAll()
	require.NoError(t, err)
	assert.Equal(t, all, remoteAll)
}

func TestRunServer_GitURLPushesInBackground(t *testing.T) {
	setup := func(t *testing.T) (bare string) {
		t.Helper()
		bare = newBareRemote(t, map[string]string{"seed": "1"})
		tmpDir := t.TempDir()
		opts.DB = filepath.Join(tmpDir, "test.db")
		opts.Secrets.Key = ""
		opts.Git.Enabled = true
		opts.Git.Path = filepath.Join(tmpDir, ".history")
		opts.Git.Branch = "master"
		opts.Git.Remote = ""
		opts.Git.URL = bare
		opts.Server.ShutdownTimeout = 5 * time.Second
		t.Cleanup(func() { opts.Git.Enabled, opts.Git.URL = false, "" })
		return bare
	}
	remoteValues := func(t *testing.T, bare string) map[string]git.KeyValue {
		t.Helper()
		gs, err := git.New(git.Config{Path: filepath.Join(t.TempDir(), "check"), URL: bare})
		require.NoError(t, err)
		all, err := gs.ReadAll()
		require.NoError(t, err)
		return all
	}
	put := func(t *testing.T, addr, key, value string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPut, "http://"+addr+"/kv/"+key, strings.NewReader(value))
		require.NoError(t, err)
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		_ = resp.Body.Close()
		require.Equal(t, http.StatusCreated, resp.StatusCode)
	}

	t.Run("key written after startup reaches the remote", func(t *testing.T) {
		bare := setup(t)
		addr := "127.0.0.1:18495"
		require.NoError(t, runServerBriefly(t, addr, func() {
			put(t, addr, "app/new", "v1")
			require.Eventually(t, func() bool { _, ok := remoteValues(t, bare)["app/new"]; return ok },
				5*time.Second, 50*time.Millisecond)
		}))
	})

	t.Run("write right before shutdown is pushed before exit", func(t *testing.T) {
		bare := setup(t)
		addr := "127.0.0.1:18496"
		require.NoError(t, runServerBriefly(t, addr, func() { put(t, addr, "app/last", "v2") }))
		assert.Equal(t, []byte("v2"), remoteValues(t, bare)["app/last"].Value)
	})

	t.Run("unreachable remote with a local copy still starts", func(t *testing.T) {
		bare := setup(t)
		require.NoError(t, runServerBriefly(t, "127.0.0.1:18497", nil))
		require.NoError(t, os.RemoveAll(bare))
		require.NoError(t, runServerBriefly(t, "127.0.0.1:18497", nil))
	})

	t.Run("instance restarted on an old checkout takes over without losing history", func(t *testing.T) {
		bare := setup(t)
		addr := "127.0.0.1:18507"
		pathA, pathB := opts.Git.Path, filepath.Join(t.TempDir(), "b")
		require.NoError(t, runServerBriefly(t, addr, func() { put(t, addr, "app/k1", "v1") }))
		opts.Git.Path = pathB
		require.NoError(t, runServerBriefly(t, addr, func() { put(t, addr, "app/k2", "v2") }))
		opts.Git.Path = pathA
		require.NoError(t, runServerBriefly(t, addr, func() { put(t, addr, "app/k3", "v3") }))

		all := remoteValues(t, bare)
		assert.Equal(t, []byte("v1"), all["app/k1"].Value)
		assert.Equal(t, []byte("v2"), all["app/k2"].Value)
		assert.Equal(t, []byte("v3"), all["app/k3"].Value)
		gs, err := git.New(git.Config{Path: filepath.Join(t.TempDir(), "history"), URL: bare})
		require.NoError(t, err)
		history, err := gs.History("app/k2", 0)
		require.NoError(t, err)
		require.Len(t, history, 1)
		assert.NotEqual(t, "sync", history[0].Operation)
	})

	t.Run("takeover while the remote is unreachable keeps serving and replays its commits once it is back", func(t *testing.T) {
		bare := setup(t)
		addr := "127.0.0.1:18508"
		pathA, pathB := opts.Git.Path, filepath.Join(t.TempDir(), "b")
		require.NoError(t, runServerBriefly(t, addr, func() { put(t, addr, "app/k1", "v1") }))
		opts.Git.Path = pathB
		require.NoError(t, runServerBriefly(t, addr, nil))
		opts.Git.Path = pathA
		require.NoError(t, runServerBriefly(t, addr, func() { put(t, addr, "app/k2", "v2") }))

		away := bare + ".away"
		require.NoError(t, os.Rename(bare, away))
		opts.Git.Path = pathB
		require.NoError(t, runServerBriefly(t, addr, func() { put(t, addr, "app/k3", "v3") }))
		require.NoError(t, os.Rename(away, bare))

		require.NoError(t, runServerBriefly(t, addr, func() { put(t, addr, "app/k4", "v4") }))
		all := remoteValues(t, bare)
		assert.Equal(t, []string{"app/k1", "app/k2", "app/k3", "app/k4"}, slices.Sorted(maps.Keys(all)))
	})

	t.Run("occupied port returns an error", func(t *testing.T) {
		setup(t)
		l, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		defer l.Close()
		require.Error(t, runServerBriefly(t, l.Addr().String(), nil))
	})
}

func TestRunServer_GitURLRefusesUnreadableSecret(t *testing.T) {
	bare := newBareRemote(t, nil)
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "test.db")
	crypto, err := store.NewCrypto([]byte("master-key-0123456789"))
	require.NoError(t, err)
	db, err := store.New(dbPath, store.WithEncryptor(crypto))
	require.NoError(t, err)
	_, _, err = db.Set(t.Context(), "app/secrets/db", store.Write{Value: []byte("pw"), Format: "text"})
	require.NoError(t, err)
	require.NoError(t, db.Close())

	opts.DB = dbPath
	opts.Secrets.Key = ""
	opts.Git.Enabled = true
	opts.Git.Path = filepath.Join(tmpDir, ".history")
	opts.Git.Branch = "master"
	opts.Git.Remote = ""
	opts.Git.URL = bare
	defer func() { opts.Git.Enabled, opts.Git.URL = false, "" }()

	err = runServerBriefly(t, "127.0.0.1:18493", nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "app/secrets/db")
	assert.Contains(t, err.Error(), "--secrets.key")

	opts.Git.URL = ""
	opts.Git.Path = filepath.Join(tmpDir, ".history-local")
	require.NoError(t, runServerBriefly(t, "127.0.0.1:18494", nil))
}
