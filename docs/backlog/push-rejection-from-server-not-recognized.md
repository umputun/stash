---
worth: later
where: app/git/service.go:isRejected
added: 2026-12-30
---
# a push rejected by the server is not retried at once

`isRejected` looks for go-git's own text, `non-fast-forward update`. When the remote branch moves after
go-git has read the remote refs, the server itself rejects the push, and its report says only
`non-fast-forward`, without `update` (the example in go-git's `packp/doc.go`). The push then waits for
the next round instead of fetching and pushing again at once. Nothing is lost, the commit stays pending.

Read from the code, not reproduced. Other servers may word it differently, `fetch first` for example, so
check against a real one before widening the match. Found while reviewing PR #189.
