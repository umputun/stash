---
worth: later
where: app/store/db.go:connectSQLite
added: 2026-12-30
---
# SQLite settings are lost when the connection is replaced

`connectSQLite` runs its `PRAGMA` statements once, on the first connection. The driver discards a
connection to a database file that is still marked interrupted when it returns to the pool, after a
cancelled request for example, and database/sql opens a new one without
`busy_timeout`, `synchronous`, `cache_size` and `foreign_keys`. A write that then meets a lock held by
another process fails at once with SQLITE_BUSY instead of waiting up to 5 seconds.

Read from the code, not reproduced. Fix: pass the settings in the DSN (`_pragma=busy_timeout(5000)` and
so on), so every connection gets them. Check `:memory:` and `file:` URLs, which are documented and may
already have a query part. Found while reviewing PR #189.
