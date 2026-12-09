package store

import (
	"context"
	"fmt"
	"time"

	"github.com/go-pkgz/lcw/v2"

	"github.com/umputun/stash/app/enum"
)

// cacheEntry holds cached value and format together.
type cacheEntry struct {
	value  []byte
	format string
}

// Cached wraps a store Interface with a loading cache and satisfies the Interface itself.
// Cache is populated on reads via loader function, invalidated on writes.
type Cached struct {
	store Interface
	cache lcw.LoadingCache[cacheEntry]
}

// NewCached creates a new cached store wrapper.
// maxKeys sets the maximum number of entries in the cache.
func NewCached(store Interface, maxKeys int) (*Cached, error) {
	cache, err := lcw.NewLruCache(lcw.NewOpts[cacheEntry]().MaxKeys(maxKeys))
	if err != nil {
		return nil, fmt.Errorf("failed to create cache: %w", err)
	}
	return &Cached{store: store, cache: cache}, nil
}

// Get retrieves the value for a key, using cache with load-through.
// Secrets are never cached to avoid storing decrypted values in memory.
func (c *Cached) Get(ctx context.Context, key string) ([]byte, error) {
	// bypass cache for secrets - don't store decrypted values in memory
	if IsSecret(key) {
		val, err := c.store.Get(ctx, key)
		if err != nil {
			return nil, fmt.Errorf("store get: %w", err)
		}
		return val, nil
	}

	entry, err := c.cache.Get(key, func() (cacheEntry, error) {
		val, format, loadErr := c.store.GetWithFormat(ctx, key)
		if loadErr != nil {
			return cacheEntry{}, fmt.Errorf("load from store: %w", loadErr)
		}
		return cacheEntry{value: val, format: format}, nil
	})
	if err != nil {
		return nil, fmt.Errorf("cache get: %w", err)
	}
	return entry.value, nil
}

// GetWithFormat retrieves the value and format for a key, using cache with load-through.
// Secrets are never cached to avoid storing decrypted values in memory.
func (c *Cached) GetWithFormat(ctx context.Context, key string) ([]byte, string, error) {
	// bypass cache for secrets - don't store decrypted values in memory
	if IsSecret(key) {
		val, format, err := c.store.GetWithFormat(ctx, key)
		if err != nil {
			return nil, "", fmt.Errorf("store get with format: %w", err)
		}
		return val, format, nil
	}

	entry, err := c.cache.Get(key, func() (cacheEntry, error) {
		val, format, loadErr := c.store.GetWithFormat(ctx, key)
		if loadErr != nil {
			return cacheEntry{}, fmt.Errorf("load from store: %w", loadErr)
		}
		return cacheEntry{value: val, format: format}, nil
	})
	if err != nil {
		return nil, "", fmt.Errorf("cache get: %w", err)
	}
	return entry.value, entry.format, nil
}

// Set stores a write and invalidates the cache entry, returning the note stored.
func (c *Cached) Set(ctx context.Context, key string, w Write) (created bool, notes string, err error) {
	created, notes, err = c.store.Set(ctx, key, w)
	if err != nil {
		return false, "", fmt.Errorf("store set: %w", err)
	}
	c.cache.Invalidate(func(k string) bool { return k == key })
	return created, notes, nil
}

// SetWithVersion stores a write with version check and invalidates the cache entry on success.
func (c *Cached) SetWithVersion(ctx context.Context, key string, w Write, expectedVersion time.Time) (string, error) {
	notes, err := c.store.SetWithVersion(ctx, key, w, expectedVersion)
	if err != nil {
		// don't wrap - let caller check error type directly (ErrConflict, ConflictError, etc.)
		return "", err //nolint:wrapcheck // intentionally pass through for error type checks
	}
	c.cache.Invalidate(func(k string) bool { return k == key })
	return notes, nil
}

// GetEntry reads the key's entry from the underlying store (not cached), so the value
// always matches the version returned with it.
func (c *Cached) GetEntry(ctx context.Context, key string) (Entry, error) {
	entry, err := c.store.GetEntry(ctx, key)
	if err != nil {
		return Entry{}, fmt.Errorf("store get entry: %w", err)
	}
	return entry, nil
}

// SetNotes replaces the key's note in the underlying store. The cache holds only value and
// format, which a notes change leaves untouched.
func (c *Cached) SetNotes(ctx context.Context, key, notes string, expectedVersion time.Time) (Entry, error) {
	entry, err := c.store.SetNotes(ctx, key, notes, expectedVersion)
	if err != nil {
		// don't wrap - let caller check error type directly (ErrConflict, ConflictError, etc.)
		return Entry{}, err //nolint:wrapcheck // intentionally pass through for error type checks
	}
	return entry, nil
}

// Delete removes a key and invalidates the cache entry.
func (c *Cached) Delete(ctx context.Context, key string) error {
	// invalidate regardless of error - key might have been cached
	c.cache.Invalidate(func(k string) bool { return k == key })
	if err := c.store.Delete(ctx, key); err != nil {
		return fmt.Errorf("store delete: %w", err)
	}
	return nil
}

// GetInfo retrieves metadata for a key from the underlying store (not cached).
func (c *Cached) GetInfo(ctx context.Context, key string) (KeyInfo, error) {
	info, err := c.store.GetInfo(ctx, key)
	if err != nil {
		return KeyInfo{}, fmt.Errorf("store get info: %w", err)
	}
	return info, nil
}

// List returns all keys from the underlying store (not cached).
func (c *Cached) List(ctx context.Context, filter enum.SecretsFilter) ([]KeyInfo, error) {
	keys, err := c.store.List(ctx, filter)
	if err != nil {
		return nil, fmt.Errorf("store list: %w", err)
	}
	return keys, nil
}

// SecretsEnabled returns whether secrets encryption is enabled in the underlying store.
func (c *Cached) SecretsEnabled() bool {
	return c.store.SecretsEnabled()
}

// Close closes the cache and underlying store.
func (c *Cached) Close() error {
	_ = c.cache.Close()
	if err := c.store.Close(); err != nil {
		return fmt.Errorf("store close: %w", err)
	}
	return nil
}

// Stats returns cache statistics.
func (c *Cached) Stats() lcw.CacheStat {
	return c.cache.Stat()
}
