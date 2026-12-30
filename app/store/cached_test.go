package store

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/umputun/stash/app/enum"
)

func TestCached_GetWithFormat(t *testing.T) {
	t.Run("caches on first read, returns cached on second", func(t *testing.T) {
		dbPath := t.TempDir() + "/test.db"
		underlying, err := New(dbPath)
		require.NoError(t, err)
		defer underlying.Close()

		cached, err := NewCached(underlying, 100)
		require.NoError(t, err)

		// set a value
		_, _, err = cached.Set(t.Context(), "key1", Write{Value: []byte("value1"), Format: "json"})
		require.NoError(t, err)

		// first read - loads from DB
		val, format, err := cached.GetWithFormat(t.Context(), "key1")
		require.NoError(t, err)
		assert.Equal(t, []byte("value1"), val)
		assert.Equal(t, "json", format)

		// check stats - should have 1 miss (first load)
		stats := cached.Stats()
		assert.Equal(t, int64(1), stats.Misses)
		assert.Equal(t, int64(0), stats.Hits)

		// second read - should hit cache
		val2, format2, err := cached.GetWithFormat(t.Context(), "key1")
		require.NoError(t, err)
		assert.Equal(t, []byte("value1"), val2)
		assert.Equal(t, "json", format2)

		// check stats - should have 1 hit now
		stats = cached.Stats()
		assert.Equal(t, int64(1), stats.Misses)
		assert.Equal(t, int64(1), stats.Hits)
	})

	t.Run("invalidates cache on Set", func(t *testing.T) {
		dbPath := t.TempDir() + "/test.db"
		underlying, err := New(dbPath)
		require.NoError(t, err)
		defer underlying.Close()

		cached, err := NewCached(underlying, 100)
		require.NoError(t, err)

		// set and read to populate cache
		_, _, err = cached.Set(t.Context(), "key1", Write{Value: []byte("value1"), Format: "text"})
		require.NoError(t, err)
		_, _, err = cached.GetWithFormat(t.Context(), "key1")
		require.NoError(t, err)

		// update the value
		_, _, err = cached.Set(t.Context(), "key1", Write{Value: []byte("updated"), Format: "yaml"})
		require.NoError(t, err)

		// read again - should get updated value from DB (cache miss)
		val, format, err := cached.GetWithFormat(t.Context(), "key1")
		require.NoError(t, err)
		assert.Equal(t, []byte("updated"), val)
		assert.Equal(t, "yaml", format)

		// should have 2 misses (initial load + after invalidation)
		stats := cached.Stats()
		assert.Equal(t, int64(2), stats.Misses)
	})

	t.Run("invalidates cache on Delete", func(t *testing.T) {
		dbPath := t.TempDir() + "/test.db"
		underlying, err := New(dbPath)
		require.NoError(t, err)
		defer underlying.Close()

		cached, err := NewCached(underlying, 100)
		require.NoError(t, err)

		// set and read to populate cache
		_, _, err = cached.Set(t.Context(), "key1", Write{Value: []byte("value1"), Format: "text"})
		require.NoError(t, err)
		_, _, err = cached.GetWithFormat(t.Context(), "key1")
		require.NoError(t, err)

		// delete the key
		require.NoError(t, cached.Delete(t.Context(), "key1"))

		// read again - should get ErrNotFound
		_, _, err = cached.GetWithFormat(t.Context(), "key1")
		assert.ErrorIs(t, err, ErrNotFound)
	})

	t.Run("returns ErrNotFound for missing key", func(t *testing.T) {
		dbPath := t.TempDir() + "/test.db"
		underlying, err := New(dbPath)
		require.NoError(t, err)
		defer underlying.Close()

		cached, err := NewCached(underlying, 100)
		require.NoError(t, err)

		_, _, err = cached.GetWithFormat(t.Context(), "nonexistent")
		assert.ErrorIs(t, err, ErrNotFound)
	})
}

func TestCached_Get(t *testing.T) {
	t.Run("caches and returns value without format", func(t *testing.T) {
		dbPath := t.TempDir() + "/test.db"
		underlying, err := New(dbPath)
		require.NoError(t, err)
		defer underlying.Close()

		cached, err := NewCached(underlying, 100)
		require.NoError(t, err)

		_, _, err = cached.Set(t.Context(), "key1", Write{Value: []byte("value1"), Format: "text"})
		require.NoError(t, err)

		// first read
		val, err := cached.Get(t.Context(), "key1")
		require.NoError(t, err)
		assert.Equal(t, []byte("value1"), val)

		// second read should hit cache
		val2, err := cached.Get(t.Context(), "key1")
		require.NoError(t, err)
		assert.Equal(t, []byte("value1"), val2)

		stats := cached.Stats()
		assert.Equal(t, int64(1), stats.Hits)
	})
}

func TestCached_List(t *testing.T) {
	t.Run("delegates to underlying store", func(t *testing.T) {
		dbPath := t.TempDir() + "/test.db"
		underlying, err := New(dbPath)
		require.NoError(t, err)
		defer underlying.Close()

		cached, err := NewCached(underlying, 100)
		require.NoError(t, err)

		_, _, err = cached.Set(t.Context(), "key1", Write{Value: []byte("value1"), Format: "text"})
		require.NoError(t, err)
		_, _, err = cached.Set(t.Context(), "key2", Write{Value: []byte("value2"), Format: "json"})
		require.NoError(t, err)

		keys, err := cached.List(t.Context(), enum.SecretsFilterAll)
		require.NoError(t, err)
		assert.Len(t, keys, 2)
	})
}

func TestCached_Notes(t *testing.T) {
	underlying, err := New(t.TempDir() + "/test.db")
	require.NoError(t, err)
	defer underlying.Close()
	cached, err := NewCached(underlying, 100)
	require.NoError(t, err)

	_, notes, err := cached.Set(t.Context(), "key1", Write{Value: []byte("v1"), Notes: new("first")})
	require.NoError(t, err)
	assert.Equal(t, "first", notes)
	_, err = cached.Get(t.Context(), "key1")
	require.NoError(t, err)

	t.Run("set notes keeps the cached value", func(t *testing.T) {
		entry, err := cached.SetNotes(t.Context(), "key1", "second", time.Time{})
		require.NoError(t, err)
		assert.Equal(t, []byte("v1"), entry.Value)

		val, err := cached.Get(t.Context(), "key1")
		require.NoError(t, err)
		assert.Equal(t, []byte("v1"), val)
	})

	t.Run("get entry reads the store", func(t *testing.T) {
		entry, err := cached.GetEntry(t.Context(), "key1")
		require.NoError(t, err)
		assert.Equal(t, "second", entry.Notes)
		assert.Equal(t, []byte("v1"), entry.Value)
	})

	t.Run("set notes conflict is not wrapped", func(t *testing.T) {
		_, err := cached.SetNotes(t.Context(), "key1", "x", time.Unix(1, 0))
		var conflictErr *ConflictError
		require.ErrorAs(t, err, &conflictErr)
	})

	t.Run("get entry of missing key", func(t *testing.T) {
		_, err := cached.GetEntry(t.Context(), "missing")
		require.ErrorIs(t, err, ErrNotFound)
	})
}

func TestCached_Close(t *testing.T) {
	t.Run("closes cache and underlying store", func(t *testing.T) {
		dbPath := t.TempDir() + "/test.db"
		underlying, err := New(dbPath)
		require.NoError(t, err)

		cached, err := NewCached(underlying, 100)
		require.NoError(t, err)

		require.NoError(t, cached.Close())

		// underlying store should be closed - operations should fail
		_, err = underlying.Get(t.Context(), "key1")
		assert.Error(t, err) // should fail because DB is closed
	})
}

func TestCached_FailedWriteDropsEntry(t *testing.T) {
	// a write can reach the database and still return an error, when the reply is lost
	setup := func(t *testing.T) (cached *Cached, failed context.Context) {
		t.Helper()
		underlying, err := New(t.TempDir() + "/test.db")
		require.NoError(t, err)
		t.Cleanup(func() { _ = underlying.Close() })
		cached, err = NewCached(underlying, 100)
		require.NoError(t, err)

		_, _, err = cached.Set(t.Context(), "key1", Write{Value: []byte("old"), Format: "text"})
		require.NoError(t, err)
		_, err = cached.Get(t.Context(), "key1")
		require.NoError(t, err)

		_, _, err = underlying.Set(t.Context(), "key1", Write{Value: []byte("new"), Format: "text"})
		require.NoError(t, err)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		return cached, ctx
	}

	t.Run("set", func(t *testing.T) {
		cached, failed := setup(t)
		_, _, err := cached.Set(failed, "key1", Write{Value: []byte("new"), Format: "text"})
		require.Error(t, err)
		val, err := cached.Get(t.Context(), "key1")
		require.NoError(t, err)
		assert.Equal(t, "new", string(val))
	})

	t.Run("set with version", func(t *testing.T) {
		cached, failed := setup(t)
		info, err := cached.GetInfo(t.Context(), "key1")
		require.NoError(t, err)
		_, err = cached.SetWithVersion(failed, "key1", Write{Value: []byte("new"), Format: "text"}, info.UpdatedAt)
		require.Error(t, err)
		val, err := cached.Get(t.Context(), "key1")
		require.NoError(t, err)
		assert.Equal(t, "new", string(val))
	})
}

func TestCached_SetWithVersion(t *testing.T) {
	t.Run("invalidates cache on successful update", func(t *testing.T) {
		dbPath := t.TempDir() + "/test.db"
		underlying, err := New(dbPath)
		require.NoError(t, err)
		defer underlying.Close()

		cached, err := NewCached(underlying, 100)
		require.NoError(t, err)

		// set initial value and populate cache
		_, _, err = cached.Set(t.Context(), "key1", Write{Value: []byte("value1"), Format: "text"})
		require.NoError(t, err)
		_, _, err = cached.GetWithFormat(t.Context(), "key1")
		require.NoError(t, err)

		// get version for update
		info, err := cached.GetInfo(t.Context(), "key1")
		require.NoError(t, err)

		// update with matching version
		_, err = cached.SetWithVersion(t.Context(), "key1", Write{Value: []byte("updated"), Format: "json"}, info.UpdatedAt)
		require.NoError(t, err)

		// should get updated value (cache was invalidated)
		val, format, err := cached.GetWithFormat(t.Context(), "key1")
		require.NoError(t, err)
		assert.Equal(t, []byte("updated"), val)
		assert.Equal(t, "json", format)

		// should have 2 misses (initial load + after invalidation)
		stats := cached.Stats()
		assert.Equal(t, int64(2), stats.Misses)
	})

	t.Run("returns conflict error on version mismatch", func(t *testing.T) {
		dbPath := t.TempDir() + "/test.db"
		underlying, err := New(dbPath)
		require.NoError(t, err)
		defer underlying.Close()

		cached, err := NewCached(underlying, 100)
		require.NoError(t, err)

		_, _, err = cached.Set(t.Context(), "key1", Write{Value: []byte("value1"), Format: "text"})
		require.NoError(t, err)

		// get initial version
		info1, err := cached.GetInfo(t.Context(), "key1")
		require.NoError(t, err)

		// simulate concurrent update
		time.Sleep(1100 * time.Millisecond)
		_, _, err = cached.Set(t.Context(), "key1", Write{Value: []byte("concurrent"), Format: "yaml"})
		require.NoError(t, err)

		// try to update with old version
		_, err = cached.SetWithVersion(t.Context(), "key1", Write{Value: []byte("my-update"), Format: "json"}, info1.UpdatedAt)
		require.ErrorIs(t, err, ErrConflict)

		// verify ConflictError has details
		var conflictErr *ConflictError
		require.ErrorAs(t, err, &conflictErr)
		assert.Equal(t, []byte("concurrent"), conflictErr.Info.CurrentValue)
		assert.Equal(t, "yaml", conflictErr.Info.CurrentFormat)
	})

	t.Run("zero time behaves like regular set", func(t *testing.T) {
		dbPath := t.TempDir() + "/test.db"
		underlying, err := New(dbPath)
		require.NoError(t, err)
		defer underlying.Close()

		cached, err := NewCached(underlying, 100)
		require.NoError(t, err)

		// create new key with zero time
		_, err = cached.SetWithVersion(t.Context(), "key1", Write{Value: []byte("value1"), Format: "text"}, time.Time{})
		require.NoError(t, err)

		val, err := cached.Get(t.Context(), "key1")
		require.NoError(t, err)
		assert.Equal(t, []byte("value1"), val)
	})
}
