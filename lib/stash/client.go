package stash

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-pkgz/requester"
	"github.com/go-pkgz/requester/middleware"
)

// defaults for client configuration
const (
	defaultTimeout    = 30 * time.Second
	defaultRetryCount = 3
	defaultRetryDelay = 100 * time.Millisecond
)

// Client is a Stash KV service client.
type Client struct {
	baseURL   string
	requester *requester.Requester
	zkCrypto  *ZKCrypto // for client-side ZK encryption (nil = disabled)
}

// clientConfig holds configuration options during client construction.
type clientConfig struct {
	token        string
	timeout      time.Duration
	retryCount   int
	retryDelay   time.Duration
	httpClient   *http.Client
	zkPassphrase string // for client-side ZK encryption
}

// Option is a functional option for configuring the client.
type Option func(*clientConfig)

// WithToken sets the Bearer token for authentication.
func WithToken(token string) Option {
	return func(cfg *clientConfig) {
		cfg.token = token
	}
}

// WithTimeout sets the HTTP request timeout.
func WithTimeout(timeout time.Duration) Option {
	return func(cfg *clientConfig) {
		cfg.timeout = timeout
	}
}

// WithRetry configures retry behavior.
func WithRetry(count int, delay time.Duration) Option {
	return func(cfg *clientConfig) {
		cfg.retryCount = count
		cfg.retryDelay = delay
	}
}

// WithHTTPClient sets a custom http.Client.
// Note: when using WithHTTPClient, the WithTimeout option has no effect
// since timeout is configured on the http.Client directly.
func WithHTTPClient(client *http.Client) Option {
	return func(cfg *clientConfig) {
		cfg.httpClient = client
	}
}

// WithZKKey enables client-side zero-knowledge encryption with the given passphrase.
// When enabled, all values stored via Set/SetWithFormat will be encrypted before sending
// to the server, and values retrieved via Get/GetBytes will be decrypted if they have
// the $ZK$ prefix. The server never sees plaintext values.
// Passphrase must be at least 16 characters.
func WithZKKey(passphrase string) Option {
	return func(cfg *clientConfig) {
		cfg.zkPassphrase = passphrase
	}
}

// KeyInfo contains metadata about a stored key.
type KeyInfo struct {
	Key         string    `json:"key"`
	Size        int       `json:"size"`
	Format      string    `json:"format"`
	Secret      bool      `json:"secret"`
	ZKEncrypted bool      `json:"zk_encrypted"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// New creates a new Stash client with the given base URL and options.
func New(baseURL string, opts ...Option) (*Client, error) {
	if baseURL == "" {
		return nil, errors.New("base URL is required")
	}

	baseURL, err := normalizeBaseURL(baseURL)
	if err != nil {
		return nil, err
	}

	cfg := &clientConfig{
		timeout:    defaultTimeout,
		retryCount: defaultRetryCount,
		retryDelay: defaultRetryDelay,
	}

	// apply options
	for _, opt := range opts {
		opt(cfg)
	}

	// build requester with middleware
	var middlewares []middleware.RoundTripperHandler
	if cfg.retryCount > 0 {
		middlewares = append(middlewares, middleware.Retry(cfg.retryCount, cfg.retryDelay))
	}
	if cfg.token != "" {
		middlewares = append(middlewares, middleware.Header("Authorization", "Bearer "+cfg.token))
	}

	httpClient := cfg.httpClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: cfg.timeout}
	}

	// initialize ZK encryption if passphrase provided
	var zk *ZKCrypto
	if cfg.zkPassphrase != "" {
		zk, err = NewZKCrypto([]byte(cfg.zkPassphrase))
		if err != nil {
			return nil, fmt.Errorf("invalid ZK passphrase: %w", err)
		}
	}

	return &Client{
		baseURL:   baseURL,
		requester: requester.New(*httpClient, middlewares...),
		zkCrypto:  zk,
	}, nil
}

// Get retrieves a value by key as a string.
func (c *Client) Get(ctx context.Context, key string) (string, error) {
	data, err := c.GetBytes(ctx, key)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// GetOrDefault retrieves a value by key, returning defaultValue if the key doesn't exist.
func (c *Client) GetOrDefault(ctx context.Context, key, defaultValue string) (string, error) {
	val, err := c.Get(ctx, key)
	if errors.Is(err, ErrNotFound) {
		return defaultValue, nil
	}
	return val, err
}

// GetBytes retrieves a value by key as raw bytes.
func (c *Client) GetBytes(ctx context.Context, key string) ([]byte, error) {
	if key == "" {
		return nil, errors.New("key is required")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.keyURL(http.MethodGet, "/kv/", key), http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	resp, err := c.requester.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	if errResp := c.checkResponse(resp); errResp != nil {
		return nil, errResp
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}

	// decrypt if ZK-encrypted and we have the key
	if c.zkCrypto != nil && IsZKEncrypted(body) {
		decrypted, err := c.zkCrypto.Decrypt(body)
		if err != nil {
			return nil, fmt.Errorf("failed to decrypt ZK value: %w", err)
		}
		return decrypted, nil
	}

	return body, nil
}

// Info retrieves metadata for a key.
// Note: this method uses List with prefix filtering, which may be inefficient
// for large keyspaces with many keys sharing the same prefix.
func (c *Client) Info(ctx context.Context, key string) (KeyInfo, error) {
	if key == "" {
		return KeyInfo{}, errors.New("key is required")
	}

	// use list with exact key as prefix and find exact match
	keys, err := c.List(ctx, key)
	if err != nil {
		return KeyInfo{}, err
	}

	for _, k := range keys {
		if k.Key == key {
			return k, nil
		}
	}

	return KeyInfo{}, ErrNotFound
}

// Set stores a value with default text format.
func (c *Client) Set(ctx context.Context, key, value string) error {
	return c.SetWithFormat(ctx, key, value, FormatText)
}

// SetWithFormat stores a value with explicit format.
func (c *Client) SetWithFormat(ctx context.Context, key, value string, format Format) error {
	if key == "" {
		return errors.New("key is required")
	}

	// encrypt if ZK key is configured
	body := value
	if c.zkCrypto != nil {
		encrypted, encErr := c.zkCrypto.Encrypt([]byte(value))
		if encErr != nil {
			return fmt.Errorf("failed to encrypt value: %w", encErr)
		}
		body = string(encrypted)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.keyURL(http.MethodPut, "/kv/", key), strings.NewReader(body))
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("X-Stash-Format", format.String())

	resp, err := c.requester.Do(req)
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	return c.checkResponse(resp)
}

// Delete removes a key.
func (c *Client) Delete(ctx context.Context, key string) error {
	if key == "" {
		return errors.New("key is required")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.keyURL(http.MethodDelete, "/kv/", key), http.NoBody)
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}

	resp, err := c.requester.Do(req)
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	return c.checkResponse(resp)
}

// List returns all keys, optionally filtered by prefix.
// Pass empty string to list all keys.
func (c *Client) List(ctx context.Context, prefix string) ([]KeyInfo, error) {
	u := c.baseURL + "/kv/"
	if prefix != "" {
		u += "?prefix=" + url.QueryEscape(prefix)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	resp, err := c.requester.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	if err := c.checkResponse(resp); err != nil {
		return nil, err
	}

	var keys []KeyInfo
	if err := json.NewDecoder(resp.Body).Decode(&keys); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}

	return keys, nil
}

// Ping checks server connectivity.
func (c *Client) Ping(ctx context.Context) error {
	u := c.baseURL + "/ping"

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, http.NoBody)
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}

	resp, err := c.requester.Do(req)
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	return c.checkResponse(resp)
}

// Close clears sensitive data from memory.
// Call this when the client is no longer needed.
func (c *Client) Close() {
	if c.zkCrypto != nil {
		c.zkCrypto.Clear()
	}
}

// checkResponse handles HTTP response status codes and returns appropriate errors.
func (c *Client) checkResponse(resp *http.Response) error {
	switch resp.StatusCode {
	case http.StatusOK, http.StatusCreated, http.StatusNoContent:
		return nil
	case http.StatusNotFound:
		return ErrNotFound
	case http.StatusUnauthorized:
		return ErrUnauthorized
	case http.StatusForbidden:
		return ErrForbidden
	default:
		return &ResponseError{StatusCode: resp.StatusCode}
	}
}

// normalizeBaseURL collapses repeated slashes in the base path and drops a trailing one, working on
// the escaped path so encoded separators stay as written. the result is ASCII-escaped, so the
// escapes keyURL adds survive request parsing; a non-ASCII path would make Go rebuild the path
// from its decoded form and lose them.
func normalizeBaseURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid base URL: %w", err)
	}
	p := u.EscapedPath()
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	p = strings.TrimSuffix(p, "/")
	if u.Path, err = url.PathUnescape(p); err != nil {
		return "", fmt.Errorf("invalid base URL path: %w", err)
	}
	u.RawPath = p
	return u.String(), nil
}

// keyURL builds the url of key under route for method, escaping each segment so "%" and "%2F" reach
// the server as written; "." and ".." are encoded so nothing resolves them into another key. empty
// segments are dropped, as "//" draws a redirect and a 301 turns PUT or DELETE into GET, except a
// final one, since the server reads a trailing slash as a prefix subscription. a GET under /kv/
// sends the "/" after a leading "history" or "subscribe" as %2F, so it reaches the key rather than
// the history or stream route.
func (c *Client) keyURL(method, route, key string) string {
	base, suffix := c.baseURL, ""
	if i := strings.IndexAny(base, "?#"); i >= 0 {
		base, suffix = strings.TrimSuffix(base[:i], "/"), base[i:]
	}
	segs := strings.Split(key, "/")
	esc := make([]string, 0, len(segs))
	for i, seg := range segs {
		switch {
		case seg == "" && i < len(segs)-1:
			continue
		case seg == "." || seg == "..":
			esc = append(esc, strings.ReplaceAll(seg, ".", "%2E"))
		default:
			esc = append(esc, url.PathEscape(seg))
		}
	}
	path := strings.Join(esc, "/")
	if method == http.MethodGet && route == "/kv/" && (esc[0] == "history" || esc[0] == "subscribe") {
		path = esc[0] + "%2F" + strings.Join(esc[1:], "/")
	}
	return base + route + path + suffix
}
