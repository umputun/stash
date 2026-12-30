---
worth: maybe
where: app/server/server.go:rateLimiter
added: 2026-12-30
---
# the rate limit counts each URL path separately

The README describes `--limits.requests-per-sec` as the maximum per client, but tollbooth adds the
request path to the client address unless `IgnoreURL` is set. With a limit of 1, four quick requests for
one key give 404, 429, 429, 429, while four quick requests for four keys all pass.

`lmt.SetIgnoreURL(true)` makes the code match the README, but it makes the limit stricter on every
running server: with the default of 100, a client that reads more than 100 keys a second starts to get
429. The other choice is to document the limit as per client and path. Needs a decision and, for the
code change, a release note. Found while reviewing PR #189.
