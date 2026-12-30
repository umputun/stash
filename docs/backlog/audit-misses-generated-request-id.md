---
worth: later
where: app/server/audit/logger.go:buildEntry
added: 2026-12-30
---
# audit entries have no request id when the client sends none

`rest.Trace` generates an id for a request without `X-Request-ID`, returns it in the response header and
keeps it in the request context. The audit entry reads only the incoming header, so it stays empty and
the id the client got cannot be found in the audit log. The web handlers do the same in
`app/server/web/handler.go`.

Read from the code, not reproduced. Fix: use `rest.GetTraceID(r)` in both places. Found while reviewing
PR #189.
