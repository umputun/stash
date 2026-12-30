---
worth: later
where: app/main.go:runRestore
added: 2026-12-30
---
# restore loses keys when a write fails after the database was cleared

`stash restore` deletes every key, then writes the ones from git one at a time. A failed write is only
logged as a warning, the key is skipped, and the command still exits 0 with a lower count. A cancelled
context or a lost PostgreSQL connection after the deletion leaves a partly filled database that looks
like a successful restore. A failed pull before that is only a warning too, so the restore can use an
outdated local branch.

The update from pgx v5.11.0 to v5.14.1 made this slightly easier to reach with
`default_query_exec_mode=simple_protocol`: an INSERT whose connection dropped before the first reply
used to be sent again and now returns an error. If it never committed, the key is missing. If only the
reply was lost, the key is there but not counted.

Fix: replace the content in one transaction, roll back on any error and return it. That needs a bulk
replace on the store for both databases. Whether a failed pull should stop the restore is a separate
decision. Found while reviewing PR #189.
