// Package store provides key-value storage implementations.
package store

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/umputun/stash/app/enum"
)

// ErrNotFound is returned when a key is not found in the store.
var ErrNotFound = errors.New("key not found")

// ErrConflict is returned when optimistic locking fails due to concurrent modification.
var ErrConflict = errors.New("version conflict")

// ErrInvalidNotes is returned for notes that are not valid UTF-8 text or contain a NUL byte,
// which PostgreSQL text columns reject.
var ErrInvalidNotes = errors.New("notes must be utf-8 text without NUL bytes")

// ValidNotes reports whether notes can be stored as text by both engines: PostgreSQL rejects
// invalid UTF-8 and NUL bytes that SQLite would keep.
func ValidNotes(notes string) bool {
	return utf8.ValidString(notes) && !strings.ContainsRune(notes, 0)
}

// ErrInvalidZKPayload is returned when a ZK-prefixed value has invalid format.
var ErrInvalidZKPayload = errors.New("invalid ZK payload: must be $ZK$ followed by valid base64 of encrypted data")

// ConflictInfo holds details about a detected version conflict.
type ConflictInfo struct {
	CurrentValue     []byte
	CurrentFormat    string
	CurrentNotes     string
	CurrentVersion   time.Time
	AttemptedVersion time.Time
}

// Write holds what Set and SetWithVersion store for a key.
type Write struct {
	Value  []byte
	Format string  // empty means "text"
	Notes  *string // nil keeps the stored note, empty clears it
}

// Entry is a key's stored state, read from one row so the value matches its version.
type Entry struct {
	Value     []byte
	Format    string
	Notes     string
	UpdatedAt time.Time
}

// ConflictError wraps ErrConflict with conflict details for UI display.
type ConflictError struct {
	Info ConflictInfo
}

// Error returns a string representation of the conflict.
func (e *ConflictError) Error() string {
	return "version conflict: key was modified since " + e.Info.AttemptedVersion.Format(time.RFC3339)
}

// Unwrap returns the underlying ErrConflict sentinel.
func (e *ConflictError) Unwrap() error {
	return ErrConflict
}

// Interface defines the contract for key-value storage operations.
// Both Store (concrete DB) and Cached (wrapper) implement this interface.
type Interface interface {
	Get(ctx context.Context, key string) ([]byte, error)
	GetWithFormat(ctx context.Context, key string) ([]byte, string, error)
	GetInfo(ctx context.Context, key string) (KeyInfo, error)
	GetEntry(ctx context.Context, key string) (Entry, error)
	Set(ctx context.Context, key string, w Write) (created bool, notes string, err error)
	SetWithVersion(ctx context.Context, key string, w Write, expectedVersion time.Time) (notes string, err error)
	SetNotes(ctx context.Context, key, notes string, expectedVersion time.Time) (Entry, error)
	Delete(ctx context.Context, key string) error
	List(ctx context.Context, filter enum.SecretsFilter) ([]KeyInfo, error)
	SecretsEnabled() bool
	Close() error
}

// KeyInfo holds metadata about a stored key.
type KeyInfo struct {
	Key         string    `json:"key" db:"key"`
	Size        int       `json:"size" db:"size"`
	Format      string    `json:"format" db:"format"`
	Secret      bool      `json:"secret" db:"-"`
	ZKEncrypted bool      `json:"zk_encrypted" db:"-"`
	Notes       string    `json:"-" db:"notes"`     // filled by GetInfo only
	HasNotes    bool      `json:"-" db:"has_notes"` // filled by GetInfo and List
	CreatedAt   time.Time `json:"created_at" db:"created_at"`
	UpdatedAt   time.Time `json:"updated_at" db:"updated_at"`
}

// DBType is an alias for enum.DbType for compatibility.
type DBType = enum.DbType

// Database type constants for convenience.
var (
	DBTypeSQLite   = enum.DbTypeSQLite
	DBTypePostgres = enum.DbTypePostgres
)

// RWLocker is an interface for read-write locking.
type RWLocker interface {
	RLock()
	RUnlock()
	Lock()
	Unlock()
}

// noopLocker implements RWLocker with no-op operations (for PostgreSQL).
type noopLocker struct{}

func (noopLocker) RLock()   {}
func (noopLocker) RUnlock() {}
func (noopLocker) Lock()    {}
func (noopLocker) Unlock()  {}

// NormalizeKey normalizes a key by trimming spaces, leading/trailing slashes,
// and replacing spaces with underscores.
func NormalizeKey(key string) string {
	key = strings.TrimSpace(key)
	key = strings.Trim(key, "/")
	key = strings.ReplaceAll(key, " ", "_")
	return key
}
