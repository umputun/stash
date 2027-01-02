# Changelog

All notable changes to this project are documented in this file.

## [0.23.0] - 2027-01-01

### Added
- Free-text notes per key, edited in the web UI or through `GET` and `PUT /notes/{key}`, kept in git history and brought back by `restore` (#174)
  - Notes are never encrypted, not even for secrets and zero-knowledge keys. `PUT /kv/{key}` leaves them unchanged

### Changed
- A request with both a known token and a session cookie is authorized, audited and attributed as the token (#181)
- The audit log takes the key from the matched route, records the size of the written value, and keeps the entry when the client disconnects after a write (#180, #181)
- PostgreSQL with `sslmode=verify-ca` and no `sslrootcert`: the server certificate must also match the host in the URL. Set `sslrootcert` to check only the CA (#189)
- DSA keys, and git servers that offer only a DSA host key, are no longer supported (#189)
- To read a key under `history/` or `subscribe/` without the Go client, send the slash after that first segment as `%2F`. A proxy in front of stash must pass `%2F` unchanged (#180)
- Dependency updates across the Go, JavaScript, Java and Rust modules and the CI workflows

### Fixed
- A subscriber that stopped reading blocked every later write or delete of the keys it watched. It is disconnected when an event can't be written to it within 5 seconds, and has to subscribe again (#185)
- `restore` cleared the database and then skipped zero-knowledge secrets with a broken envelope. It refuses such a revision before clearing (#178)
- The Go client reached another key, or failed, for keys with `%`, `.` or `..` segments, or extra slashes, and for keys under `history/` and `subscribe/` (#180)
- The Go client handles a base URL with repeated slashes or a non-ASCII path, and `New` returns an error for one it can't parse (#181)
- Reading a key that ends in `/ping` returned `pong` instead of its value (#180)
- The password of `--git.url` could appear in the log with a git error, and `restore` logged the database URL (#189, #190)
- A write that reached the database but reported an error left the old value in the cache (#190)
- `--limits.requests-per-sec` below 1 rejected every request (#190)

## [0.22.3] - 2026-12-05

### Fixed
- The web UI key drawer wrapped long values, such as JSON env blobs, mid-line at its 640px desktop default. View, Edit and revision drawers now size themselves when opened from an estimate of the value's longest line, up to 92% of the viewport on wider screens; New Key does the same with the submitted value when an error reopens the form. Highlighted lines past that cap scroll sideways, and View and Edit open at the same width for the same value (#172)
  - Short values and history use the 640px default where space permits. On mobile, drawers fill the screen

## [0.22.2] - 2026-12-04

### Fixed
- With two `--git.url` instances writing to one database and branch, a rejected non-fast-forward push could leave one instance unable to publish its local commits. Stash now replays its unpushed commits on top of the remote's, keeping their author, operation and format, and pushes again, up to three pushes per round; the branch is never forced (#169)
  - Several instances may write at the same time. The README section "Remote as the History Home" lists the limits that remain: git can hold an older value of a key changed through two instances until the next write or startup sync, history is read from the local copy without fetching, and a PUT racing a DELETE of the same key on another instance can report success without storing the value

## [0.22.1] - 2026-12-04

### Fixed
- Pushes were rejected after an idle `--git.url` instance took over the writer role on a shared database. Stash now fetches before the startup sync and before each git commit, then fast-forwards if the local copy is behind. If the histories diverge, stash logs an error and keeps the local commits without force-pushing (#168)
  - Each successful KV write waits for a fetch with a 3-second deadline. That deadline starts before waiting for a push in progress, and the write can wait longer. If the remote is unreachable, writes still succeed and an instance with an existing local copy can start, with a warning logged
  - The README section "Remote as the History Home" lists the conditions for moving the writer role and how to recover a diverged copy

## [0.22.0] - 2026-12-01

### Added
- Redesigned web UI with higher-contrast light and dark themes for Keys, Audit Log and Login (#165)
  - Key values, forms and history open in a slide-over drawer; drafts survive a failed validation or a conflict
  - Sort by Key, Size, Updated or Created in either direction, from the table headers or the controls in card view and narrow layouts
  - Choose All, Keys or Secrets directly; search, sort, direction, filter and page are kept in the URL
- `--git.url` makes a git remote hold the key history, with the local repository as a copy that can be lost (#144)
  - Clones a missing repository, commits the differences with the database on start, and pushes in the background; the database must persist, and only pushed commits survive the loss of the local copy
  - Opt-in, one stash instance per branch; `restore` accepts it too

### Changed
- Key history is built from the `key:` line of commit messages, so commits made by hand without that line no longer appear in a key's history; `restore` still reads their values (#144)
- Git refuses keys with ASCII control characters, and refuses keys with an empty, `.` or `.git` (any case) directory part before writing their file; new writes of such keys stay in the database only (#144)
- On shutdown the server waits for in-flight requests, up to `--server.shutdown-timeout` (#144)
- `--git.ssh-key` takes the SSH user from the remote URL, `git` when it names none; it was always `git` before (#144)
- Dependency updates across the Go, JavaScript, Java and Rust modules and the CI workflows, including the held-back SDK majors (#150)

### Fixed
- Concurrent writes of a key could leave git's latest value older than the database value. The database write and its commit run under one lock now (#144)
- A change of format alone was missing from history when the stored file stayed the same, because git refused the empty commit (#144)
- `restore` reads the committed values of the revision instead of the files on disk (#144)

## [0.21.0] - 2026-09-07

Security fixes from a review of the server (#133). See Changed for the items affecting existing deployments.

### Added
- `--server.trusted-proxies` lists the peers whose X-Forwarded-For and X-Real-IP headers are honored; headers from any other peer are dropped before RealIP reads them

### Fixed
- SSE prefix subscribers received events naming keys their ACL could not read, secrets included, because the subscription check used a dummy key under the prefix. Every connection gets its own topic now, and each published key is checked against that subscriber's credentials
- SSE shutdown returned a session while the dispatcher could still flush to it; handlers are parked until the dispatcher has stopped
- The token middleware checked the raw request path, so an `app/*` token was denied on `/kv/history/app/config` and `/kv/subscribe/app/*`. The ACL key comes from the matched route now
- `GET /kv/{key}` served caller-controlled values under a format content type with no restrictions, so an XML value with an XHTML namespace ran script on the stash origin. Value responses carry `Content-Security-Policy: sandbox` and `X-Content-Type-Options: nosniff`
- Secret values were committed to git history in plaintext while the database held ciphertext. The git store encrypts them with the master key under a `$ENC$` envelope and decrypts for history, revisions and restore; ZK blobs pass through unchanged
- Git writes and deletes go through `os.Root`, so a symlink planted in a checkout cannot redirect them outside the repository; restore skips symlinked entries
- `restore` accepted a repository holding secrets without `--secrets.key`, cleared the database, then skipped every secret it could not write. It refuses before clearing now
- Three `errors.As` call sites use `errors.AsType`, and golangci-lint is pinned so a tag build cannot float onto a linter version the commit was never checked against (5884b90)

### Changed
- Behind a reverse proxy, `--server.trusted-proxies` must list the proxy IPs or CIDRs. Otherwise clients behind that proxy share one rate-limit bucket and audit entries record the proxy address. Forwarded private IPs are ignored; when the forwarded headers hold no accepted public address, stash uses the connecting peer's address
- Restoring a revision that contains any secret-path key requires `--secrets.key`. History and revision reads of `$ENC$`-encrypted values need the same master key they were written with; ZK blobs pass through unchanged
- A `w` grant implies read, through the API and the list as well as the UI. The edit form and the conflict view already returned the current value to anyone allowed to write it
- Twelve dependency updates across the Go, JavaScript and Rust modules and the CI workflows

## [0.20.0] - 2026-08-19

Backfilled from the published release notes; this version shipped without a changelog entry.

### Added
- Rust SDK (#66)
- Shell completions for bash, zsh and fish (#69)

### Changed
- Router wrapped with `http.CrossOriginProtection` for CSRF defence (#102)
- Go raised to 1.26 from 1.25, missing workflow hardening added (#129)
- Coverage reporting migrated from Coveralls to Codecov
- CI workflows hardened, npm caching added (#79)
- Stale file names and interfaces corrected in CLAUDE.md (#128)
- Around ninety dependency updates across the Go, JavaScript and Rust modules

### Fixed
- Compose waits for the postgres healthcheck before starting stash
- The brew formula publish step sets the directory field

## [0.19.0] - 2026-01-04

### Added
- Real-time key change subscriptions via Server-Sent Events (#58)
  - `/kv/subscribe/{key}` for exact key, `/kv/subscribe/{prefix}/*` for prefix
  - Events: create, update, delete with key and timestamp
  - Auto-reconnection with exponential backoff
- SSE subscription support in Python, TypeScript, and Java SDKs (#59)
  - Python: `subscribe()`, `subscribe_prefix()`, `subscribe_all()` with context manager
  - TypeScript: async iterator pattern with `for await (const event of sub)`
  - Java: `Iterable<SubscriptionEvent>` with try-with-resources support
  - All SDKs version bumped to 0.2.0

## [0.18.1] - 2026-01-03

### Changed
- Consolidated ZK crypto to single implementation in lib/stash (#57)
- Extracted audit logger to separate file (5d4daa2)
- Improved code quality in git package (ed80cf1)
- Updated build configuration and Makefile (0d0214d, ea2fbcb, 5b29ae6)
- Added "Why Stash?" section to README (9ad113e, f74b62b)
- Removed [Unreleased] placeholder from changelog (d5b400e)

### Fixed
- Fixed ijhttp env flag in CLAUDE.md (#56)

## [0.18.0] - 2026-01-01

### Added
- Audit trail web UI for viewing and filtering audit logs
- Audit trail for KV operations
  - Tracks read, create, update, delete actions on /kv/* routes
  - Configurable via `--audit.enabled`, `--audit.retention`, `--audit.query-limit`
  - POST /audit/query endpoint for admin users
  - Query by key prefix, actor, actor_type, action, result, time range
  - Automatic cleanup of entries older than retention period (default 90 days)

### Changed
- Refactored auth and audit packages for better separation of concerns
- Audit date/time filter inputs now use plain text with format validation

### Removed
- E2E tests from CI (run locally with `make e2e`)

## [0.17.0] - 2025-12-31

### Added
- Python SDK client library (#48)
  - Published to PyPI (`pip install stash-client`)
  - Same API as Go SDK with Pythonic patterns
  - Context manager support for automatic cleanup
  - Dict-like access (`client["key"] = value`)
  - Cross-compatible ZK encryption with Go client
- TypeScript/JavaScript SDK client library (#49)
  - Published to npm (`npm install @umputun/stash-client`)
  - Node.js 18+ and browser support
  - Modern TypeScript with strict mode
  - ESM and CJS dual output
  - Cross-compatible ZK encryption with Go and Python clients
- Java SDK client library (#50)
  - Published to Maven Central (`io.github.umputun:stash-client`)
  - Java 11+ support with modern builder pattern API
  - Cross-compatible ZK encryption with Go, Python, and TypeScript clients

## [0.16.0] - 2025-12-30

### Added
- Zero-knowledge client-side encryption for sensitive data (#47)
  - Client library: `WithZKKey(passphrase)` option for automatic encrypt/decrypt
  - Server stores opaque `$ZK$<base64>` blobs unchanged (server never sees plaintext)
  - AES-256-GCM encryption with Argon2id key derivation
  - Green shield icon and "Zero-Knowledge Encrypted" badge in web UI
  - Edit disabled for ZK-encrypted keys (server cannot decrypt)

### Changed
- Dependencies: bump go-modules group with 3 updates (#46)

## [0.15.0] - 2025-12-24

### Added
- Secrets vault with encrypted storage using NaCl secretbox + Argon2id (#45)
  - Path-based detection (keys with "secrets" as path segment)
  - Explicit permission grants required (wildcards don't grant secrets access)
  - Lock icon display in table and card views
  - Secrets filter toggle (all/secrets/keys)
- Playwright E2E tests for web UI (#42, #43)
  - Go-based playwright-go tests with browser reuse
  - Build tag isolation from regular test runs

### Changed
- E2E testing infrastructure refactored with proper HTMX waits (#42, #43)
- Dependencies: bump actions/cache from 4 to 5 (#44)

### Fixed
- Makefile run target (#40)
- Secrets error now displays in modal instead of replacing table
- Flaky e2e tests with proper element waiting

## [0.14.0] - 2025-12-18

### Added
- Go SDK client library for programmatic access (#41)
  - Functional options pattern (WithToken, WithTimeout, WithRetry, WithHTTPClient)
  - String-based API: Get, GetOrDefault, GetBytes, Set, SetWithFormat
  - Type-safe Format enum with validation
  - Sentinel errors (ErrNotFound, ErrUnauthorized, ErrForbidden)
  - Automatic retries with configurable delay

### Changed
- Dependencies: bump golang.org/x/crypto, actions/upload-artifact, actions/download-artifact

### Fixed
- CI: move checkout before setup-go (#35, #39)

## [0.13.4] - 2025-12-10

### Fixed
- Improved audit logging with identity helper for user/anonymous tracking

### Changed
- CI: Added explicit permissions blocks and security hardening (#34)
- CI: Created dedicated Docker workflow with dual registry support (ghcr.io + Docker Hub)
- CI: Migrated to native GitHub ARM64 runners for multi-arch builds
- Dependencies: Updated GitHub Actions (checkout v6, upload-artifact v5, download-artifact v6)

## [0.13.3] - 2025-12-07

### Fixed
- View mode icon not updating on toggle (OOB swap)
- Card view click propagation in actions area

### Changed
- Cleanup comments and reduce duplication

## [0.13.2] - 2025-12-07

### Fixed
- Git store concurrency protection with mutex and improved error handling (#30)

## [0.13.1] - 2025-12-07

### Fixed
- Code review issues in web and auth handlers (#29)
  - Missing template fields in permission denied paths
  - Context cancellation check in auth hot-reload
  - Error logging in InvalidateSession
  - Session cookie names extracted to shared package

### Changed
- Move history buttons to left side with clock icon in view and revision modals

## [0.13.0] - 2025-12-05

### Added
- Per-client rate limiting using tollbooth token bucket algorithm (#27)
- SIGHUP signal handling for auth config reload (#26)

## [0.12.1] - 2025-12-04

### Fixed
- Align revision badge with format badge in history modal

## [0.12.0] - 2025-12-04

### Added
- Key history viewing and restore functionality in web UI (#25)
- API endpoint for key history (`GET /kv/history/{key}`)
- Selective session invalidation on auth config reload - only affected users are logged out (#24)

## [0.11.0] - 2025-12-04

### Added
- Persistent session storage in database - sessions survive server restarts (#23)

### Changed
- Migrated manual enums to go-pkgz/enum for type-safe enum handling (#22)
- Added context.Context to all store methods
- Refactored paginate to return struct instead of multiple values

## [0.10.4] - 2025-12-02

### Fixed
- Removed border from cards container

## [0.10.3] - 2025-12-02

### Changed
- Improved table styling with cleaner header and distinct background color
- Reduced table row padding for more compact look
- Updated favicon colors to match primary color scheme

## [0.10.2] - 2025-12-01

### Changed
- Unified blue color scheme using CSS variables for consistency
- Increased default session TTL from 24h to 30 days

## [0.10.1] - 2025-11-30

### Changed
- Refactored code to use Go 1.22+ integer range syntax
- Eliminated else blocks using early returns and continue
- Simplified DB queries with extended adoptQuery
- Moved conflict detection from web handler to store layer
- Enhanced linter configuration with additional static analysis rules

### Fixed
- UI icons and modal/pagination issues

## [0.10.0] - 2025-11-29

### Added
- Auth config hot-reload support with fsnotify file watcher
- Automatic reload of users, tokens, and permissions when config file changes
- Session invalidation on config reload to enforce new permissions immediately
- `--auth.hot-reload` flag and `STASH_AUTH_HOT_RELOAD` environment variable

## [0.9.2] - 2025-11-29

### Added
- JSON schema validation for auth config files

### Fixed
- HTMX requests now handled correctly in session auth middleware

## [0.9.1] - 2025-11-28

### Changed
- Server package refactored into api/web subpackages for better organization
- Improved test coverage

## [0.9.0] - 2025-11-28

### Added
- `GET /kv/` API endpoint to list all keys with metadata
- Optional `?prefix=` query parameter for filtering keys
- Auth-aware key listing (results filtered by caller permissions)
- Pagination for web UI key lists
- `--server.page-size` flag for configurable page size

## [0.8.2] - 2025-11-28

### Added
- Conflict detection for concurrent key edits (optimistic locking)
- Autofocus on form fields

### Changed
- Web handlers split into focused files for maintainability
- Code duplication eliminated with generics

### Fixed
- Static file serving restricted to GET method only

## [0.8.1] - 2025-11-27

### Fixed
- Duplicate key creation in web UI now shows error instead of silently overwriting
- Button visibility in form validation error states

## [0.8.0] - 2025-11-27

### Added
- Optional in-memory cache for read operations using go-pkgz/lcw
- `--cache.enabled` and `--cache.max-keys` flags
- Automatic cache invalidation on write operations

### Changed
- Responsive design improvements for mobile screens
- Progressive column hiding on smaller viewports
- Card view opens modal on click anywhere

## [0.7.3] - 2025-11-26

### Added
- Format metadata stored in git commit messages
- Restore command preserves original format
- Configurable server timeouts (read/write/idle)
- Request rate limiting and body size limits

### Changed
- Key normalization across API and web handlers
- Quick start section added to README

## [0.7.2] - 2025-11-26

### Changed
- Improved audit logging for mutations and access denial

## [0.7.1] - 2025-11-26

### Changed
- API returns format-appropriate Content-Type headers
- Token prefix used for git author identification

## [0.7.0] - 2025-11-26

### Added
- Format validation for web forms (json, yaml, xml, toml, ini, hcl)
- HCL syntax highlighting support
- Save and Submit Anyway buttons for validation errors

### Fixed
- Consistent button heights in toolbar
- Binary values no longer show empty in view modal
- Softer danger color for dark theme readability

## [0.6.0] - 2025-11-26

### Added
- `--git.ssh-key` option for SSH key authentication on git push/pull
- `STASH_GIT_SSH_KEY` environment variable support

## [0.5.0] - 2025-11-26

### Added
- Public access support with `token: "*"` wildcard
- Unauthenticated access to specific key prefixes for public endpoints

## [0.4.0] - 2025-11-25

### Added
- Syntax highlighting for KV values in web UI
- Authenticated username used as git commit author

## [0.3.1] - 2025-11-25

### Fixed
- Improved permission error display in form modal
- Error message auto-hides when user edits fields

## [0.3.0] - 2025-11-25

### Added
- Granular authentication with prefix-based ACL
- Web UI users with username/password login (bcrypt)
- API tokens with bearer authentication
- Prefix-based permissions (`*`, `app/*`, exact match)
- Separate read/write/readwrite access levels
- Longest-match-first permission resolution
- Login rate limiting (5 concurrent attempts)
- HttpOnly/SameSite/Secure cookies

## [0.2.2] - 2025-11-24

### Fixed
- Git sync handles diverged remote histories gracefully
- Local commits preserved when pull/push fails
- Clear warning messages for manual conflict resolution

## [0.2.1] - 2025-11-24

### Added
- Dynamic modal sizing based on content
- Proper UTF-8 support for modal dimensions
- MkDocs documentation site

### Fixed
- Various mkdocs configuration issues

## [0.2.0] - 2025-11-24

### Added
- Git versioning for audit trail and point-in-time recovery
- `--git.enabled`, `--git.path`, `--git.remote`, `--git.push` flags
- `stash restore --rev=<commit>` command for database recovery
- Remote sync with auto-push to backup repository
- Debug logging for key operations

## [0.1.1] - 2025-11-24

### Added
- Responsive design for mobile and tablet devices
- Full-width card layout on mobile
- Full-screen modal on mobile devices

## [0.1.0] - 2025-11-24

Initial release.

### Added
- RESTful API for key-value operations (GET/PUT/DELETE)
- Web UI with HTMX for managing keys
- SQLite and PostgreSQL database support
- Token-based API authentication
- Session-based web authentication with prefix-based ACL
- Light/dark theme support
- Base URL support for subpath deployment
- Graceful shutdown and health checks
- Request throttling and size limits
