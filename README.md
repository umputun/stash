# Stash [![Build Status](https://github.com/umputun/stash/workflows/build/badge.svg)](https://github.com/umputun/stash/actions) [![codecov](https://codecov.io/gh/umputun/stash/graph/badge.svg?token=4PDFE1977E)](https://codecov.io/gh/umputun/stash)

Lightweight key-value configuration service for centralized config management. Store application settings, feature flags, and shared configuration with a simple HTTP API and web UI. A minimal alternative to Consul KV or etcd for microservices and containerized applications that need a straightforward way to manage configuration without complex infrastructure.

## Why Stash?

- **Zero infrastructure** - Single binary, no cluster, no consensus protocols. Download and run.
- **Simple by default, scalable when needed** - Start with SQLite, switch to PostgreSQL with caching for high-load scenarios.
- **Works from anywhere** - Simple HTTP API (curl-friendly) plus client libraries for Go, Python, TypeScript, Java, and Rust.
- **Built-in web UI** - No separate tool needed. View, edit, and manage configuration directly in the browser.
- **True zero-knowledge option** - Client-side encryption where the server never sees plaintext.
- **Git-powered history** - Full audit trail with point-in-time recovery built in.

Stash is ideal for teams that need centralized configuration without the operational overhead of running a distributed key-value store.

## Quick Start

```bash
# run with docker
docker run -p 8080:8080 ghcr.io/umputun/stash

# set a value
curl -X PUT -d 'hello world' http://localhost:8080/kv/greeting

# get the value
curl http://localhost:8080/kv/greeting

# delete the key
curl -X DELETE http://localhost:8080/kv/greeting
```

Web UI available at http://localhost:8080

## Features

- HTTP API for key-value operations (GET, PUT, DELETE)
- Web UI for managing keys (view, create, edit, delete)
- SQLite or PostgreSQL storage (auto-detected from URL)
- Hierarchical keys with slashes (e.g., `app/config/database`)
- Binary-safe values
- Free-text notes per key, editable in the web UI and through the API, kept in git history
- Light/dark theme with system preference detection
- Syntax highlighting for values (json, yaml, xml, toml, ini, shell)
- Optional authentication with username/password login and API tokens
- Prefix-based access control for both users and API tokens (read/write permissions)
- Optional encrypted secrets storage with NaCl secretbox + Argon2id
- Optional client-side zero-knowledge encryption (server never sees plaintext)
- Optional git versioning with full audit trail and point-in-time recovery
- Optional in-memory cache for read operations
- Optional audit logging with retention and admin-only web UI
- Real-time key change notifications via Server-Sent Events (SSE)
- Go, Python, TypeScript/JavaScript, Java, and Rust client libraries with full API support and client-side, zero-knowledge encryption

## Security Note

Regular keys are stored in plaintext. For sensitive credentials:

- **[Zero-Knowledge Encryption](#zero-knowledge-encryption)** - client-side encryption, server never sees plaintext
- **[Secrets Vault](#secrets-vault)** - server-side encryption with path-based access control
- Filesystem-level encryption (LUKS, FileVault) for the database file

## Installation

### From GitHub Releases

Download the latest release for your platform from the [releases page](https://github.com/umputun/stash/releases/latest).

### Homebrew (macOS)

```bash
brew install umputun/apps/stash
```

### Debian/Ubuntu (deb package)

```bash
wget https://github.com/umputun/stash/releases/latest/download/stash_<version>_linux_amd64.deb
sudo dpkg -i stash_<version>_linux_amd64.deb
```

### RHEL/CentOS/Fedora (rpm package)

```bash
wget https://github.com/umputun/stash/releases/latest/download/stash_<version>_linux_amd64.rpm
sudo rpm -i stash_<version>_linux_amd64.rpm
```

### Docker

```bash
docker pull ghcr.io/umputun/stash:latest
```

### Build from source

```bash
make build
```

## Usage

Stash uses subcommands: `server` for running the service and `restore` for recovering data from git history.

```bash
# SQLite (default)
stash server --db=/path/to/stash.db --server.address=:8080

# PostgreSQL
stash server --db="postgres://user:pass@localhost:5432/stash?sslmode=disable"

# With git versioning enabled
stash server --git.enabled --git.path=/data/.history

# Restore from git revision
stash restore --rev=abc1234 --db=/path/to/stash.db --git.path=/data/.history
```

### Server Options

| Option | Environment | Default | Description |
|--------|-------------|---------|-------------|
| `-d, --db` | `STASH_DB` | `stash.db` | Database URL (SQLite file or postgres://...) |
| `--server.address` | `STASH_SERVER_ADDRESS` | `:8080` | Server listen address |
| `--server.read-timeout` | `STASH_SERVER_READ_TIMEOUT` | `5s` | Read timeout |
| `--server.write-timeout` | `STASH_SERVER_WRITE_TIMEOUT` | `30s` | Write timeout |
| `--server.idle-timeout` | `STASH_SERVER_IDLE_TIMEOUT` | `30s` | Idle timeout |
| `--server.shutdown-timeout` | `STASH_SERVER_SHUTDOWN_TIMEOUT` | `5s` | Graceful shutdown timeout |
| `--server.base-url` | `STASH_SERVER_BASE_URL` | - | Base URL path for reverse proxy (e.g., `/stash`) |
| `--server.page-size` | `STASH_SERVER_PAGE_SIZE` | `50` | Keys per page in web UI (0 to disable pagination) |
| `--server.trusted-proxies` | `STASH_SERVER_TRUSTED_PROXIES` | - | Proxy IPs or CIDRs whose `X-Forwarded-For`/`X-Real-IP` headers are trusted (comma-separated) |
| `--limits.body-size` | `STASH_LIMITS_BODY_SIZE` | `1048576` | Max request body size in bytes (1MB) |
| `--limits.requests-per-sec` | `STASH_LIMITS_REQUESTS_PER_SEC` | `100` | Max requests per second per client (rate limit) |
| `--limits.max-concurrent` | `STASH_LIMITS_MAX_CONCURRENT` | `1000` | Max concurrent in-flight requests |
| `--limits.login-concurrency` | `STASH_LIMITS_LOGIN_CONCURRENCY` | `5` | Max concurrent login attempts |
| `--auth.file` | `STASH_AUTH_FILE` | - | Path to auth config file (enables auth) |
| `--auth.login-ttl` | `STASH_AUTH_LOGIN_TTL` | `24h` | Login session TTL |
| `--auth.hot-reload` | `STASH_AUTH_HOT_RELOAD` | `false` | Watch auth config for changes and reload |
| `--cache.enabled` | `STASH_CACHE_ENABLED` | `false` | Enable in-memory cache for reads |
| `--cache.max-keys` | `STASH_CACHE_MAX_KEYS` | `1000` | Maximum number of cached keys |
| `--git.enabled` | `STASH_GIT_ENABLED` | `false` | Enable git versioning |
| `--git.path` | `STASH_GIT_PATH` | `.history` | Git repository path |
| `--git.branch` | `STASH_GIT_BRANCH` | `master` | Git branch name |
| `--git.remote` | `STASH_GIT_REMOTE` | - | Git remote name (for push; `origin` with `--git.url`) |
| `--git.url` | `STASH_GIT_URL` | - | Git remote URL; the local repository becomes a clone of it |
| `--git.push` | `STASH_GIT_PUSH` | `false` | Auto-push after commits |
| `--git.ssh-key` | `STASH_GIT_SSH_KEY` | - | SSH private key path for clone, pull and push |
| `--secrets.key` | `STASH_SECRETS_KEY` | - | Master key for secrets encryption (min 16 chars) |
| `--audit.enabled` | `STASH_AUDIT_ENABLED` | `false` | Enable audit logging |
| `--audit.retention` | `STASH_AUDIT_RETENTION` | `2160h` | Audit log retention period (default 90 days) |
| `--audit.query-limit` | `STASH_AUDIT_QUERY_LIMIT` | `10000` | Max entries per audit query |
| `--dbg` | `DEBUG` | `false` | Debug mode |

### Restore Options

| Option | Environment | Default | Description |
|--------|-------------|---------|-------------|
| `--rev` | - | (required) | Git revision to restore (commit hash, tag, or branch) |
| `-d, --db` | `STASH_DB` | `stash.db` | Database URL |
| `--git.path` | `STASH_GIT_PATH` | `.history` | Git repository path |
| `--git.branch` | `STASH_GIT_BRANCH` | `master` | Git branch name |
| `--git.remote` | `STASH_GIT_REMOTE` | - | Git remote name (pulls before restore if set) |
| `--git.url` | `STASH_GIT_URL` | - | Git remote URL (clones a missing repository, pulls before restore) |
| `--git.ssh-key` | `STASH_GIT_SSH_KEY` | - | SSH private key path for clone and pull |
| `--dbg` | `DEBUG` | `false` | Debug mode |

### Database URLs

| Database | URL Format |
|----------|------------|
| SQLite (file) | `stash.db`, `./data/stash.db`, `file:stash.db` |
| SQLite (memory) | `:memory:` |
| PostgreSQL | `postgres://user:pass@host:5432/dbname?sslmode=disable` |

With `sslmode=verify-ca` and no `sslrootcert`, the server certificate must also match the host in the URL. Set `sslrootcert` to the CA certificate file to check only the CA.

### Subpath Deployment

To serve stash at a subpath (e.g., `example.com/stash`), use `--server.base-url`:

```bash
stash --server.base-url=/stash
```

The base URL must start with `/` and have no trailing slash. All routes, URLs, and cookies will be prefixed accordingly.

When using a reverse proxy, forward requests with the path intact (do not strip the prefix). Example reproxy configuration:

```yaml
labels:
  - reproxy.server=example.com
  - reproxy.route=^/stash/
  - reproxy.port=8080
```

Behind a reverse proxy, list the proxy address with `--server.trusted-proxies` (IPs or CIDRs, comma-separated) so the rate limiter and audit log see the client IP from `X-Forwarded-For`/`X-Real-IP`. Headers from any other peer are ignored, so a client connecting directly cannot pick its own address. Only a public forwarded address is used; a client on a private network is still recorded under the proxy address:

```bash
stash server --server.trusted-proxies=127.0.0.1,::1,10.0.0.0/8
```

## Authentication

Authentication is optional. When `--auth.file` is set, all routes (except `/ping` and `/static/`) require authentication.

### Auth Config File

Create a YAML config file (e.g., `stash-auth.yml`) with users and/or API tokens. See [`stash-auth-example.yml`](stash-auth-example.yml) for a complete example with comments.

```yaml
users:
  - name: admin
    password: "$2a$10$..."  # bcrypt hash
    permissions:
      - prefix: "*"
        access: rw
  - name: readonly
    password: "$2a$10$..."
    permissions:
      - prefix: "*"
        access: r

tokens:
  - token: "a4f8d9e2-7c3b-4a1f-9e2d-8c7b6a5f4e3d"
    admin: true  # grants admin privileges (audit log access)
    permissions:
      - prefix: "app1/*"
        access: rw
  - token: "b7e4c2a1-9d8f-4e3b-8a2c-1f7e6d5c4b3a"
    permissions:
      - prefix: "*"
        access: r
```

Start with authentication enabled:

```bash
stash server --auth.file=/path/to/stash-auth.yml
```

**Security**: The auth config file contains password hashes and API tokens. Set restrictive file permissions:

```bash
chmod 600 stash-auth.yml
```

**Validation**: The auth config is validated against an embedded JSON schema at startup. Invalid configs (wrong field names, invalid access values, etc.) will cause the server to fail with a descriptive error message.

### Hot-Reload

Enable hot-reload to automatically pick up changes to the auth config file without restarting the server:

```bash
stash server --auth.file=/path/to/stash-auth.yml --auth.hot-reload
```

When the auth config file changes:
- New users, tokens, and permissions take effect immediately
- Sessions are selectively invalidated (only users removed or with password changes must re-login)
- Invalid config changes are rejected and the existing config is preserved

Hot-reload watches the directory containing the auth file, so it works correctly with editors that use atomic saves (vim, VSCode, etc.).

Alternatively, send `SIGHUP` to trigger a manual reload without the `--auth.hot-reload` flag:

```bash
kill -HUP $(pgrep stash)
```

### Session Storage

User sessions are stored in the database (same as key-value data), so they persist across server restarts. Expired sessions are automatically cleaned up in the background.

### Generating Password Hashes

```bash
htpasswd -nbBC 10 "" "your-password" | tr -d ':\n' | sed 's/$2y/$2a/'
```

### Access Methods

| Method | Usage | Scope |
|--------|-------|-------|
| Web UI | Username + password login | Prefix-scoped per user |
| API | Bearer token or X-Auth-Token header | Prefix-scoped per token |

### Users (Web UI)

Users authenticate via the web login form with username and password. Each user has prefix-based permissions that control which keys they can read/write.

### API Tokens

Generate secure random tokens (use UUID or similar):

```bash
uuidgen  # macOS/Linux
openssl rand -hex 16  # alternative
```

Use tokens via Bearer authentication or X-Auth-Token header:

```bash
# using Authorization header
curl -H "Authorization: Bearer a4f8d9e2-7c3b-4a1f-9e2d-8c7b6a5f4e3d" \
     http://localhost:8080/kv/app1/config

# using X-Auth-Token header
curl -H "X-Auth-Token: a4f8d9e2-7c3b-4a1f-9e2d-8c7b6a5f4e3d" \
     http://localhost:8080/kv/app1/config
```

A request that carries both a known token and a session cookie is authorized, audited and attributed as the token.

**Warning**: Do not use simple names like "admin" or "monitoring" as tokens - they are easy to guess.

### Prefix Matching

- `*` matches all keys
- `app/*` matches keys starting with `app/`
- `app/config` matches exact key only

When multiple prefixes match, the longest (most specific) wins.

### Permission Levels

- `r` or `read` - read-only access
- `w` or `write` - write access (implies read, since editing needs the current value)
- `rw` or `readwrite` - full read-write access

### Public Access

Use `token: "*"` to allow unauthenticated access to specific prefixes:

```yaml
tokens:
  - token: "*"
    permissions:
      - prefix: "public/*"
        access: r
      - prefix: "status"
        access: r
```

This allows anonymous GET requests to `public/*` keys and the `status` key while still requiring authentication for all other keys.

## Caching

Optional in-memory cache for read operations. The cache is populated on reads (loading cache pattern) and automatically invalidated when keys are modified or deleted.

### When to Use Caching

- **PostgreSQL deployments** - Network latency to the database makes caching beneficial
- **High read volume** - Many clients frequently reading the same keys
- **Read-heavy workloads** - Configuration is read much more often than written

Caching is less useful for:
- SQLite with local storage (already fast, file-based)
- Write-heavy workloads (frequent invalidation negates cache benefits)
- Keys that change frequently

### Enabling Cache

```bash
stash server --cache.enabled --cache.max-keys=1000
```

### How It Works

- First read of a key loads from database and stores in cache
- Subsequent reads return cached value (cache hit)
- Set or delete operations invalidate the affected key
- LRU eviction when cache reaches max-keys limit

## Git Versioning

Optional git versioning tracks all key changes in a local git repository. Every set or delete operation creates a git commit, providing a full audit trail and point-in-time recovery.

### Enabling Git Versioning

```bash
stash server --git.enabled --git.path=/data/.history
```

### Storage Format

Keys are stored as files with `.val` extension. The key path maps directly to the file path:

| Key | File Path |
|-----|-----------|
| `app/config/db` | `.history/app/config/db.val` |
| `app/config/redis` | `.history/app/config/redis.val` |
| `service/timeout` | `.history/service/timeout.val` |

Directory structure example:

```
.history/
├── app/
│   └── config/
│       ├── db.val       # key: app/config/db
│       └── redis.val    # key: app/config/redis
└── service/
    └── timeout.val      # key: service/timeout
```

Values under [secrets paths](#secrets-vault) are written to the repository encrypted with the same master key as the database, marked with a `$ENC$` prefix. History views, revisions and `restore` decrypt them with `--secrets.key`; without the key, or with the wrong one, they fail rather than return ciphertext.

Each commit message carries a `key:` line, and the history of a key is built from those lines. A key's [notes](#key-notes) are stored at the end of the commit message, after a `notes:` line, never in the `.val` file. A change of format or notes alone, with the same value, is recorded as a commit of its own. Commits made by hand without a `key:` line do not appear in any key's history.

Git refuses keys containing control characters or `..`, and keys with an empty, `.` or `.git` directory part (`.git` is matched regardless of case), such as `a//b`, `a/./b` or `.git/x`. A final name such as `.git` stays valid, because the stored file gains the `.val` suffix. Refused keys stay in the database only, and their history view returns an invalid-key error.

### Remote Sync

Enable auto-push to a remote repository for backup:

```bash
# initialize git repo with remote first
cd /data/.history
git init
git remote add origin git@github.com:user/config-backup.git

# run with auto-push
stash server --git.enabled --git.path=/data/.history --git.remote=origin --git.push
```

After each commit stash pulls, then pushes. The pull only fast-forwards: if the local and remote histories diverge, the pull fails and a warning is logged, and the local commits stay unpushed until the repositories are reconciled by hand.

**Note**: For local bare repositories on the same machine, use absolute paths (e.g., `/data/backup.git`). Relative paths like `../backup.git` are not supported by the underlying git library.

### Remote as the History Home

With `--git.url`, the remote repository holds the history and the local repository is a copy that can be lost, for example a container without a volume for `--git.path`:

```bash
stash server --db=postgres://... --git.enabled --git.path=/tmp/history \
  --git.url=git@github.com:user/config-history.git --git.ssh-key=/run/secrets/deploy-key
```

Values live in the database, which must survive restarts: PostgreSQL, or SQLite on a kept volume. A database write succeeds even when the git commit or push fails.

When `--git.path` has no repository, stash clones the branch from `--git.url`. An empty remote gets a fresh repository, and the first push creates the branch. A remote that has other branches but not `--git.branch` is refused with an error naming the branch. An existing local repository must have its remote pointing to exactly `--git.url`. On start it is reset to its local branch head, which discards uncommitted changes and keeps commits not yet pushed. If the branch is missing locally, for example after changing `--git.branch`, stash stops and asks to remove the local repository so it is cloned again.

Before serving, and before each commit while running, stash fetches the branch from the remote and moves the local copy to it when the copy is behind. Commits not yet pushed are kept. When the copy and the remote both moved on (diverged), the commits not yet pushed are replayed on top of the remote's, one new commit each with its original author, operation and format. A copy whose history does not continue the remote's, or that holds a commit without stash's `key:` line, is left alone and reported as an error. Each fetch has a 3-second timeout, and every write waits for it, so writes take one extra round trip to the remote, and up to 3 seconds more while the remote does not answer. The timeout starts before the write waits for a push in progress to finish, so a slow push can use it up; the write still waits for that push. When the remote cannot be reached, or the timeout runs out, stash logs a warning and goes on with the local copy.

Then stash compares the database with the last local commit and commits the differences, one commit per key, authored by `stash` with the operation `sync`. Keys git cannot hold are skipped with a warning and stay database-only: keys refused by the rules above, keys whose file name is too long for the filesystem, and keys whose files collide, such as `a` (stored as `a.val`) next to `a.val/b`. A stored value that cannot be decrypted, for example a secret written before the secrets key was rotated, is replaced by the database value encrypted with the current key. Older revisions stay encrypted with the key they were written with: a single older revision can be read only with its original key, and a history view that spans the rotation fails with either key. The startup sync reconstructs the current values that git can represent, and they reach the remote after a successful push.

Pushes run at startup, after commits, and every minute while a push is pending. On shutdown, stash drains HTTP requests within `--server.shutdown-timeout`, then waits for the push worker and its final pending push. Each push attempt has its own 10-second timeout, covering the connection, the SSH handshake and the transfer, and writes wait for a push in progress, so during a remote outage writes slow down by up to that much per attempt. Requests that outlast the HTTP drain may not be pushed. A push rejected because the remote branch moved is followed by a fetch that replays the local commits on the new remote tip, and the push is tried again, three pushes in all. Any other push failure waits for the next round. A round makes at most three pushes and two fetches, whose timeouts add up to 36 seconds, and shutdown waits for its last round. The branch is never forced. Rewriting the remote branch by hand while instances run makes them replay the rewritten commits and can bring removed commits back: stop every instance and remove every `--git.path` copy before rewriting.

Several instances may share the database and the branch, and all of them may write at the same time, for example behind one load balancer. Each instance fetches the remote before its startup sync and before each commit, and when another instance pushed first, it replays its own commits on top and pushes again. Replay expects the commits stash makes, one key each; a local commit without stash's `key:` line is not replayed. These limits remain:

- a PUT and a DELETE of the same key arriving at two instances at the same moment can report the PUT as done while the key stays deleted;
- a change not yet pushed is replayed on top of commits other instances pushed after it was made. When both changed the same key, git can end with the older value while the database holds the newer one, until the next write of that key or the next startup sync. A notes-only change counts as a change of the key here: it records the value the key had when the notes were set;
- the startup sync is itself a write. It reads the database before committing, so an instance started while others write can commit a value that is already outdated, with the same effect;
- history and revisions are read from the instance's own copy without fetching. An instance that has not written recently can show history without the latest commits made through other instances, and a replayed commit gets a new revision id;
- against an empty remote, one instance starts alone and makes its first push before any other instance starts. Each copy cloned from an empty remote creates its own first commit, so two instances started together have no shared history to replay onto;
- `--cache.enabled` stays off. The cache belongs to one process and does not see writes made through another instance, so it can return values that were changed or deleted since.

If the remote cannot be reached, an instance that already has a local copy in `--git.path` still starts and serves, committing on its copy. One without a local copy cannot clone the remote, so its startup fails. When the remote comes back, the commits made meanwhile are replayed on top of the remote's and pushed. A copy whose history does not continue the remote's is reported as diverged and its commits stay unpushed, never forced. To recover, stop that instance, remove its `--git.path` and start it again: it clones the remote, and the startup sync commits the current database values, without the intermediate history steps of that copy.

Some history can be lost. If a local commit fails during operation, push retries cannot recreate it; the next startup sync repairs the current value. Commits that never reached the remote before the local repository was lost are gone: the startup sync restores the current values, but not those intermediate history steps.

A lost database must be restored before starting stash. Started against an empty database, the sync commits the deletion of every key; earlier commits still hold the data, and `stash restore` brings it back. The secrets key must be kept outside the instance: secrets in git are encrypted with it, and stash refuses to start in this mode when the database holds secrets it cannot decrypt.

SSH remotes (`git@host:repo.git` or `ssh://user@host/repo.git`) use `--git.ssh-key` for clone, pull and push; without it, the SSH agent is used. Specify the SSH user in the URL: with `--git.ssh-key` an omitted user defaults to `git`, while agent authentication uses the local username. Host keys are checked against `SSH_KNOWN_HOSTS`, `~/.ssh/known_hosts` or `/etc/ssh/ssh_known_hosts`, so a container needs one of them. Passphrase-protected private key files cannot be loaded with `--git.ssh-key`. DSA keys, and servers that offer only a DSA host key, are not supported.

### Restore from History

Recover the database to any point in git history:

```bash
# list available commits
cd /data/.history && git log --oneline

# restore to specific revision
stash restore --rev=abc1234 --db=/data/stash.db --git.path=/data/.history
```

The restore command:
1. Clones the repository from `--git.url` when `--git.path` has none
2. Pulls from remote if configured
3. Checks out the specified revision
4. Clears all keys from the database
5. Restores all keys, with their format and notes, from the committed state of that revision

## Secrets Vault

Optional encrypted storage for sensitive values. Keys containing `secrets` as a path segment are automatically encrypted at rest using NaCl secretbox with Argon2id key derivation.

### Enabling Secrets

```bash
# set a secret key (minimum 16 characters)
stash server --secrets.key="your-secret-key-min-16-chars"

# or via environment variable
export STASH_SECRETS_KEY="your-secret-key-min-16-chars"
stash server
```

### Path-Based Detection

Any key with `secrets` as a path segment is encrypted:

| Key Path | Encrypted? |
|----------|------------|
| `secrets/db/password` | ✓ Yes |
| `app/secrets/api-key` | ✓ Yes |
| `config/secrets` | ✓ Yes |
| `app/config` | No (regular key) |
| `my-secrets/key` | No (not a path segment) |

### Explicit Permissions

Secrets require explicit permission grants. Wildcards do NOT grant secrets access:

```yaml
# ❌ This does NOT grant access to app/secrets/*
- prefix: "app/*"
  access: rw

# ✓ This grants access to app/secrets/*
- prefix: "app/secrets/*"
  access: rw

# ❌ Wildcard does NOT grant secrets
- prefix: "*"
  access: rw

# ✓ Explicitly grant all secrets
- prefix: "secrets/*"
  access: rw
```

### Web UI

Secrets are displayed with a lock icon (🔒) in the key list. Use the filter toggle to view All keys, Secrets only, or regular Keys only. The API is identical - encryption is transparent.

### API Behavior

- **400 Bad Request**: Returned when accessing a secret path but `--secrets.key` is not configured
- **403 Forbidden**: Returned when user/token lacks explicit secrets permission

<details markdown>
  <summary>Technical details</summary>

### Encryption

- **Algorithm**: NaCl secretbox (XSalsa20-Poly1305 authenticated encryption)
- **Key derivation**: Argon2id with 64MB memory, 1 iteration, 4 parallel threads
- **Per-value salt**: Each encryption uses a unique 16-byte random salt
- **Nonce**: 24-byte random nonce per encryption
- **Storage format**: `base64(salt ‖ nonce ‖ ciphertext)`

### Security Properties

**Protected against:**
- Database file theft (values encrypted at rest)
- Git history or remote theft (secrets are committed encrypted)
- Ciphertext analysis (unique salt/nonce means identical values encrypt differently)
- Tampering (Poly1305 authentication tag)

**Not protected against:**
- Memory inspection on running server
- Master key compromise
- Authorized users with secrets permissions

### Key Management

The master key (`--secrets.key`) is held in memory during server operation. If compromised, all secrets are exposed. For production:
- Use a strong, randomly generated key (32+ characters recommended)
- Rotate keys by re-encrypting all secrets with a new key (requires manual process)
- Consider environment variable injection from a secrets manager (Vault, AWS Secrets Manager, etc.)

</details>

## Zero-Knowledge Encryption

Optional client-side encryption where the server never sees plaintext values. Encryption and decryption happen entirely in client libraries - the server stores and serves opaque encrypted blobs unchanged. See [Go Client Library](lib/stash/README.md) for usage examples.

### Encrypted Storage Format

Values are stored with `$ZK$` prefix followed by base64-encoded encrypted data:

```
$ZK$<base64(salt ∥ nonce ∥ ciphertext ∥ auth_tag)>
```

- **Algorithm**: AES-256-GCM (authenticated encryption)
- **Key derivation**: Argon2id (64MB memory, 1 iteration, 4 threads)
- **Salt**: 16 bytes per encryption (unique)
- **Nonce**: 12 bytes per encryption (unique)
- **Auth tag**: 16 bytes (GCM authentication)

### Web UI Behavior

The web UI detects ZK-encrypted values by the `$ZK$` prefix and:

- Shows a green shield icon next to encrypted keys
- Displays "Zero-Knowledge Encrypted" badge in the view modal
- Hides the Edit button (server cannot decrypt to show editable content)
- Offers an Edit Notes button instead, which changes the key's notes and leaves the encrypted value as it is

### vs Secrets Vault

| Feature | Zero-Knowledge | Secrets Vault |
|---------|---------------|---------------|
| Encryption | Client-side | Server-side |
| Key holder | Client only | Server |
| Server sees | Encrypted blob | Plaintext (briefly) |
| Web UI edit | Disabled | Enabled |
| Use case | Maximum security | Convenience |

Use Zero-Knowledge when the server should never have access to plaintext (e.g., third-party credentials, sensitive tokens). Use Secrets Vault when you need server-side access but want encryption at rest.

### Security Considerations

**Passphrase requirements**: Security depends on passphrase entropy. Use strong passphrases (16+ characters with mixed case, numbers, symbols). The Argon2id KDF provides protection against brute-force attacks but cannot compensate for weak passphrases.

**Threat model**: ZK encryption protects data confidentiality from the server and database. It does not protect against:
- A malicious server swapping encrypted blobs between keys (ciphertext is not bound to key path)
- Clients storing well-formed but cryptographically invalid `$ZK$` payloads (server validates format, not decryptability)

If your threat model requires protection against an actively malicious server, consider additional integrity checks at the application layer.

## Audit Trail

Optional audit logging tracks all key-value operations with timestamps, actors, and results. Useful for compliance, debugging, and security monitoring.

### Enabling Audit Logging

```bash
stash server --audit.enabled
```

### What Gets Logged

| Action | Trigger |
|--------|---------|
| create | New key created (POST) |
| read | Key value retrieved (GET) |
| update | Key value modified (PUT) |
| delete | Key removed (DELETE) |

Each entry includes:
- Timestamp
- Action (create/read/update/delete)
- Key path
- Actor (username, token prefix, or "public")
- Actor type (user/token/public)
- Client IP address
- Result (success/denied/not_found)
- Value size (for successful operations)

Requests to `/notes/{key}` are logged against that key as `read` (GET) or `update` (PUT), with no value size. The web UI's Edit Notes action is logged as `update` the same way.

### Web UI (Admin Only)

Admins can view the audit log at `/audit` with filters for:
- Key prefix
- Actor
- Action type
- Result
- Actor type
- Date range

The audit page uses the same page size as the main key list (`--server.page-size`).

### Audit API (Admin Only)

Query the audit log programmatically:

```bash
curl -X POST -H "Authorization: Bearer <admin-token>" \
     -d '{"key": "app/*", "action": "delete", "limit": 100}' \
     http://localhost:8080/audit/query
```

Query parameters:
- `key` - Key prefix filter (use `*` suffix for prefix matching)
- `actor` - Actor name filter
- `actor_type` - Filter by actor type: user, token, public
- `action` - Filter by action: read, create, update, delete
- `result` - Filter by result: success, denied, not_found
- `from` - Start timestamp (RFC3339)
- `to` - End timestamp (RFC3339)
- `limit` - Max entries to return (default: query-limit setting)

Admin access is determined by the `admin: true` flag in the auth config:

```yaml
users:
  - name: admin
    password: "$2a$10$..."
    admin: true  # grants access to audit log
    permissions:
      - prefix: "*"
        access: rw
```

### Retention

Old audit entries are automatically deleted after the retention period (default 90 days). Cleanup runs at startup and every hour.

### Combining ZK with Secrets Paths

You can store ZK-encrypted values in secrets paths (e.g., `secrets/api-key`). In this case:

- ZK encryption takes precedence (no double-encryption)
- The key shows both lock icon (secrets path) and shield icon (ZK-encrypted)
- Server validates ZK payload format in secrets paths only (rejects malformed `$ZK$` values)
- Both `Secret` and `ZKEncrypted` flags are set in API responses

This provides the best of both worlds: permission-based access control from secrets paths plus client-side encryption from ZK.

## API

### Get value

```bash
curl http://localhost:8080/kv/mykey
```

Returns the raw value with status 200, or 404 if key not found.

`GET /kv/history/...` and `GET /kv/subscribe/...` are the history and subscription routes, so to read a key whose first segment is `history` or `subscribe`, send the slash after it as `%2F`: `curl http://localhost:8080/kv/history%2Fmykey`. A key named exactly `history` or `subscribe` takes a trailing `%2F`: `curl http://localhost:8080/kv/history%2F`. A proxy in front of stash must pass `%2F` through unchanged for these reads. The Go client does this itself; the other clients do not.

### Set value

```bash
curl -X PUT -d 'my value' http://localhost:8080/kv/mykey
```

Body contains the raw value. Returns 200 on success.

Optionally specify format for syntax highlighting via header or query parameter:

```bash
# using header
curl -X PUT -H "X-Stash-Format: json" -d '{"key": "value"}' http://localhost:8080/kv/config

# using query parameter
curl -X PUT -d '{"key": "value"}' "http://localhost:8080/kv/config?format=json"
```

Supported formats: `text` (default), `json`, `yaml`, `xml`, `toml`, `ini`, `hcl`, `shell`.

### Delete key

```bash
curl -X DELETE http://localhost:8080/kv/mykey
```

Returns 204 on success, or 404 if key not found.

### List keys

```bash
# list all keys
curl http://localhost:8080/kv/

# list keys with prefix filter
curl "http://localhost:8080/kv/?prefix=app/config"

# filter to secrets only (requires --secrets.key configured)
curl "http://localhost:8080/kv/?filter=secrets"

# filter to non-secrets only
curl "http://localhost:8080/kv/?filter=keys"
```

Returns JSON array of key metadata with status 200:

```json
[
  {"key": "app/config/db", "size": 128, "format": "json", "secret": false, "created_at": "...", "updated_at": "..."},
  {"key": "app/secrets/api-key", "size": 64, "format": "text", "secret": true, "created_at": "...", "updated_at": "..."}
]
```

When authentication is enabled, only keys the caller has read permission for are returned.

### Get key history

```bash
curl http://localhost:8080/kv/history/mykey
```

Returns JSON array of historical revisions (requires git versioning enabled). Returns 503 if git is not enabled.

```json
[
  {
    "hash": "abc1234",
    "timestamp": "2025-01-15T10:30:00Z",
    "author": "admin",
    "operation": "set",
    "format": "json",
    "notes": "rotated monthly",
    "value": "eyJrZXkiOiAidmFsdWUifQ=="
  }
]
```

The `value` field contains base64-encoded content for each revision, and `notes` the key's notes at that revision.

### Key notes

Each key can carry free-text notes, shown in the web UI next to the value. Notes are plain text: they are never encrypted, not even for secrets or zero-knowledge keys. With [git versioning](#git-versioning) enabled, each committed revision keeps the notes the key had at that point.

```bash
# set or replace the notes of an existing key (an empty body clears them)
curl -X PUT -d 'rotated monthly by the platform team' http://localhost:8080/notes/app/config

# read them back as text/plain
curl http://localhost:8080/notes/app/config
```

`PUT /notes/{key}` never creates a key and returns 404 for a missing one. Notes follow the key's permissions: reading needs read access, setting needs write access. Notes must be UTF-8 text without NUL characters, otherwise `PUT` returns 400. Notes of a key under a secrets path are plaintext too, but reading or setting them still requires `--secrets.key`, like any other access to that key. With git enabled, a notes change is a commit of its own, and restoring a revision brings back the notes it had. `PUT /kv/{key}` leaves the notes unchanged, and `GET /kv/` does not list them.

### Subscribe to key changes (SSE)

Subscribe to real-time key change notifications via Server-Sent Events:

```bash
# subscribe to exact key
curl -N http://localhost:8080/kv/subscribe/app/config

# subscribe to prefix (all keys under app/) - both forms work
curl -N http://localhost:8080/kv/subscribe/app/*
curl -N http://localhost:8080/kv/subscribe/app/

# subscribe to all keys
curl -N http://localhost:8080/kv/subscribe/*
```

With authentication enabled, a subscription to a key the caller cannot read is refused with 403. A prefix or wildcard subscription is accepted for any authenticated caller and delivers only the events for keys the caller may read; keys outside the caller's permissions, including secrets without an explicit grant, are never mentioned.

Events are delivered as JSON in SSE format:

```
event: change
data: {"key":"app/config","action":"update","timestamp":"2025-01-03T10:30:00Z"}

event: change
data: {"key":"app/db","action":"delete","timestamp":"2025-01-03T10:31:00Z"}
```

Actions: `create`, `update`, `delete`

A subscriber that stops reading is disconnected once an event cannot be written to it within 5 seconds, and has to subscribe again. Events sent while it was away are not replayed.

Go client supports SSE subscriptions via `Subscribe`, `SubscribePrefix`, and `SubscribeAll` methods. See [Go Client Library](lib/stash/README.md) for details.

### Health check

```bash
curl http://localhost:8080/ping
```

Returns `pong` with status 200.

## Web UI

Access the web interface at `http://localhost:8080/`. Features:

- Card and table view modes with format badges, size, and timestamps
- Clickable sortable table columns (Key, Size, Updated, Created) with ascending/descending order, plus sort controls in card view
- Search keys by name and filter by All / Keys / Secrets, with search, sort, filter, and page kept in the URL
- View, create, and edit keys in a slide-over drawer, with delete confirmation
- Notes per key, shown under the value and marked with an icon in the key list
- Syntax highlighting for json, yaml, xml, toml, ini, hcl, shell formats (selectable via dropdown)
- Format validation for json, yaml, xml, toml, ini, hcl (with option to submit anyway if invalid)
- Binary value display (base64 encoded)
- Light/dark theme toggle
- Key history viewing and one-click restore to previous revisions (when git versioning enabled)

![Dashboard Dark](https://raw.githubusercontent.com/umputun/stash/master/site/docs/screenshots/dashboard-dark-desktop.png)

<details markdown>
  <summary>More screenshots</summary>

### Dashboard - Dark Theme (Table View)

![Dashboard Dark Table](https://raw.githubusercontent.com/umputun/stash/master/site/docs/screenshots/dashboard-dark-table.png)

### Dashboard - Light Theme (Card View)

![Dashboard Light Cards](https://raw.githubusercontent.com/umputun/stash/master/site/docs/screenshots/dashboard-light-desktop.png)

### Dashboard - Light Theme (Table View)

![Dashboard Light Table](https://raw.githubusercontent.com/umputun/stash/master/site/docs/screenshots/dashboard-light-table.png)

### View with Syntax Highlighting (JSON)

![View Modal JSON](https://raw.githubusercontent.com/umputun/stash/master/site/docs/screenshots/view-modal-json.png)

### View with Syntax Highlighting (YAML)

![View Modal YAML](https://raw.githubusercontent.com/umputun/stash/master/site/docs/screenshots/view-modal-yaml.png)

### Edit Form with Format Selector

![Edit Form](https://raw.githubusercontent.com/umputun/stash/master/site/docs/screenshots/edit-form.png)

### Edit Form with Validation Error

![Edit Form Error](https://raw.githubusercontent.com/umputun/stash/master/site/docs/screenshots/edit-form-error.png)

### Login Form

![Login Form](https://raw.githubusercontent.com/umputun/stash/master/site/docs/screenshots/login-form.png)

### Key History (Git Versioning)

![History Modal](https://raw.githubusercontent.com/umputun/stash/master/site/docs/screenshots/history-modal.png)

### Revision View

![Revision View](https://raw.githubusercontent.com/umputun/stash/master/site/docs/screenshots/revision-view.png)

</details>

## Examples

```bash
# set a simple value
curl -X PUT -d 'production' http://localhost:8080/kv/app/env

# set JSON configuration
curl -X PUT -d '{"host":"db.example.com","port":5432}' http://localhost:8080/kv/app/config/database

# get the value
curl http://localhost:8080/kv/app/config/database

# delete a key
curl -X DELETE http://localhost:8080/kv/app/env
```

## Go Client Library

```bash
go get github.com/umputun/stash/lib/stash
```

Features: CRUD operations, SSE subscriptions, automatic retries, configurable timeout, Bearer token auth, zero-knowledge encryption. See [full documentation](lib/stash/README.md) for details and examples.

## Python Client Library

A Python client library is available with the same features as the Go client:

```bash
pip install stash-client
```

```python
from stash import Client

client = Client("http://localhost:8080", token="your-api-token")

# get/set/delete/list operations
value = client.get("app/config")
client.set("app/config", '{"debug": true}', fmt="json")
client.delete("app/config")
keys = client.list("app/")

# with zero-knowledge encryption (server never sees plaintext)
zk_client = Client("http://localhost:8080", zk_key="your-secret-passphrase")
zk_client.set("app/secrets/api-key", "secret-value")  # encrypted client-side
```

Features: automatic retries, configurable timeout, Bearer token auth, SSE subscriptions, zero-knowledge encryption (cross-compatible with Go client). See [lib/stash-python/README.md](lib/stash-python/README.md) for full documentation.

## TypeScript/JavaScript Client Library

A TypeScript/JavaScript client library is available for Node.js and browser environments:

```bash
npm install @umputun/stash-client
```

```typescript
import { Client, Format } from '@umputun/stash-client';

const client = new Client('http://localhost:8080', { token: 'your-api-token' });

// get/set/delete/list operations
const value = await client.get('app/config');
await client.set('app/config', '{"debug": true}', Format.Json);
await client.delete('app/config');
const keys = await client.list('app/');

// with zero-knowledge encryption (server never sees plaintext)
const zkClient = new Client('http://localhost:8080', { zkKey: 'your-secret-passphrase' });
await zkClient.set('app/secrets/api-key', 'secret-value');  // encrypted client-side
```

Features: automatic retries, configurable timeout, Bearer token auth, SSE subscriptions, zero-knowledge encryption (cross-compatible with Go and Python clients). See [lib/stash-js/README.md](lib/stash-js/README.md) for full documentation.

## Java Client Library

A Java client library is available via Maven Central:

```gradle
dependencies {
    implementation("io.github.umputun:stash-client:0.1.0")
}
```

```java
import io.github.umputun.stash.Client;
import io.github.umputun.stash.Format;

try (Client client = Client.builder("http://localhost:8080")
        .token("your-api-token")
        .build()) {
    // get/set/delete/list operations
    String value = client.get("app/config");
    client.set("app/config", "{\"debug\": true}", Format.JSON);
    client.delete("app/config");
    List<KeyInfo> keys = client.list("app/");
}

// with zero-knowledge encryption (server never sees plaintext)
try (Client zkClient = Client.builder("http://localhost:8080")
        .zkKey("your-secret-passphrase")
        .build()) {
    zkClient.set("app/secrets/api-key", "secret-value");  // encrypted client-side
}
```

Features: builder pattern, automatic retries, configurable timeout, Bearer token auth, zero-knowledge encryption (cross-compatible with Go, Python, and TypeScript clients). See [lib/stash-java/README.md](lib/stash-java/README.md) for full documentation.

## Rust Client Library

A Rust client library is available via GitHub:

```toml
[dependencies]
stash = { git = "https://github.com/umputun/stash" }

# with zero-knowledge encryption
stash = { git = "https://github.com/umputun/stash", features = ["zk"] }
```

```rust
use stash::{Client, ClientOptions, Format};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = Client::new("http://localhost:8080")?;

    // get/set/delete/list operations
    let value = client.get("app/config").await?;
    client.set("app/config", "new-value", Some(Format::Json)).await?;
    client.delete("app/config").await?;
    let keys = client.list(Some("app/")).await?;

    Ok(())
}

// with zero-knowledge encryption (server never sees plaintext)
let options = ClientOptions {
    zk_key: Some("your-secret-passphrase".to_string()),
    ..Default::default()
};
let zk_client = Client::with_options("http://localhost:8080", options)?;
zk_client.set("app/secrets/api-key", "secret-value", None).await?;
```

Features: async/await, automatic retries with exponential backoff, configurable timeout, Bearer token auth, SSE subscriptions, zero-knowledge encryption (cross-compatible with Go, Python, TypeScript, and Java clients). See [lib/stash-rust/README.md](lib/stash-rust/README.md) for full documentation.

## Docker

### SQLite

```bash
docker run -p 8080:8080 -v /data:/srv/data ghcr.io/umputun/stash \
    server --db=/srv/data/stash.db
```

### With Git Versioning

```bash
docker run -p 8080:8080 -v /data:/srv/data ghcr.io/umputun/stash \
    server --db=/srv/data/stash.db --git.enabled --git.path=/srv/data/.history
```

### PostgreSQL with Docker Compose

```yaml
version: '3.8'
services:
  stash:
    image: ghcr.io/umputun/stash
    environment:
      - STASH_DB=postgres://stash:secret@postgres:5432/stash?sslmode=disable
    depends_on:
      - postgres
    ports:
      - "8080:8080"

  postgres:
    image: postgres:16-alpine
    environment:
      - POSTGRES_USER=stash
      - POSTGRES_PASSWORD=secret
      - POSTGRES_DB=stash
    volumes:
      - postgres_data:/var/lib/postgresql/data

volumes:
  postgres_data:
```

### Production Setup with SSL

See [`docker-compose-example.yml`](docker-compose-example.yml) for a complete production setup with:
- [Reproxy](https://github.com/umputun/reproxy) reverse proxy with automatic SSL (Let's Encrypt)
- PostgreSQL database
- Authentication enabled

```bash
# copy and customize the example
cp docker-compose-example.yml docker-compose.yml

# set your domain in SSL_ACME_FQDN and reproxy.server label
# create auth config file with users and tokens
cat > stash-auth.yml << 'EOF'
users:
  - name: admin
    password: "$2a$10$..."  # generate with htpasswd
    permissions:
      - prefix: "*"
        access: rw
EOF

# set auth file path in .env
echo 'STASH_AUTH_FILE=/srv/data/stash-auth.yml' > .env

# start services
docker-compose up -d
```

## Notes

- **Concurrency**: The API uses last-write-wins semantics. The Web UI has conflict detection - if another user modifies a key while you're editing, you'll see a warning with options to reload or overwrite.

## License

MIT License - see [LICENSE](LICENSE) for details.
