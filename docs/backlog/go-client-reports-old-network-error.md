---
worth: later
where: lib/stash/client.go:New
added: 2026-12-30
---
# the Go client returns an earlier network error instead of the final HTTP status

When the first attempt fails on the network and all later ones get a 5xx, the retry middleware of
`go-pkgz/requester` returns the first network error and drops the last response, so the caller never
sees the typed `ResponseError`. `lastError` in `middleware/retry.go` is not reset by an attempt that got a
response.

Read from the code, not reproduced. The fix belongs in `go-pkgz/requester`, then a version bump here.
Found while reviewing PR #189.
