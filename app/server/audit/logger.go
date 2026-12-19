package audit

import (
	"context"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/go-pkgz/rest/realip"
	"github.com/umputun/stash/app/enum"
	"github.com/umputun/stash/app/store"
)

// logger handles building and logging audit entries.
type logger struct {
	store Store
	auth  Auth
}

// newLogger creates a new audit logger.
func newLogger(auditStore Store, authSvc Auth) *logger {
	return &logger{store: auditStore, auth: authSvc}
}

// middleware returns HTTP middleware that logs audit entries after handler completes.
// Applies only to /kv/* and /notes/* routes; a notes request is logged against its key.
// Logs read, create, update, delete actions based on method.
func (a *logger) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if strings.HasPrefix(path, "/notes/") {
			rc := newResponseCapture(w)
			next.ServeHTTP(rc, r)
			r = detached(r)
			entry := a.buildEntry(r, rc, store.NormalizeKey(r.PathValue("key")))
			entry.ValueSize = nil // the response body is the notes, not the key's value
			if err := a.store.LogAudit(r.Context(), entry); err != nil {
				log.Printf("[WARN] failed to log audit entry: %v", err)
			}
			return
		}

		// only audit /kv/* routes (not /kv or /kv/ list operations)
		if !strings.HasPrefix(path, "/kv/") && path != "/kv" {
			next.ServeHTTP(w, r)
			return
		}

		// skip SSE subscription endpoints (long-lived streaming connections). the matched route, not
		// the path, tells a stream from a key named subscribe/..., which PUT, DELETE and an escaped GET reach
		if strings.Contains(r.Pattern, "/subscribe/") {
			next.ServeHTTP(w, r)
			return
		}

		// skip list operation (GET /kv or GET /kv/)
		if (path == "/kv" || path == "/kv/") && r.Method == http.MethodGet {
			next.ServeHTTP(w, r)
			return
		}

		// the key the matched route acts on, as the token middleware checks it: a history read acts on
		// the key after history/
		key := store.NormalizeKey(r.PathValue("key"))

		// a write's value is the request body; the API answers it with no body
		var reqBody *countingBody
		if r.Method == http.MethodPut {
			reqBody = &countingBody{ReadCloser: r.Body}
			r.Body = reqBody
		}

		// wrap response to capture status and size
		rc := newResponseCapture(w)
		next.ServeHTTP(rc, r)

		r = detached(r)
		entry := a.buildEntry(r, rc, key)
		switch {
		case strings.Contains(r.Pattern, "/history/"):
			entry.ValueSize = nil // the response body is the revision list, not the key's value
		case reqBody != nil && entry.ValueSize != nil:
			entry.ValueSize = &reqBody.n
		}
		if err := a.store.LogAudit(r.Context(), entry); err != nil {
			log.Printf("[WARN] failed to log audit entry: %v", err)
		}
	})
}

// detached returns the request with a context a client disconnect cannot cancel, so the session
// lookup behind the actor and the audit insert still run after the client goes away.
func detached(r *http.Request) *http.Request {
	return r.WithContext(context.WithoutCancel(r.Context()))
}

// buildEntry creates an audit entry from request and response data.
func (a *logger) buildEntry(r *http.Request, rc *responseCapture, key string) store.AuditEntry {
	actor, actorType := a.extractActor(r)
	action := a.mapAction(r.Method, rc.status)
	result := a.mapStatus(rc.status)

	ip, _ := realip.Get(r) // ignore error, fallback to empty string

	entry := store.AuditEntry{
		Timestamp: time.Now(),
		Action:    action,
		Key:       key,
		Actor:     actor,
		ActorType: actorType,
		Result:    result,
		IP:        ip,
		UserAgent: r.UserAgent(),
		RequestID: r.Header.Get("X-Request-ID"),
	}

	// set value size for successful read/create/update operations
	if result == enum.AuditResultSuccess && action != enum.AuditActionDelete {
		size := rc.bytesWritten
		entry.ValueSize = &size
	}

	return entry
}

// extractActor extracts actor identity from request.
// returns (actor name, actor type) - delegates to auth service.
func (a *logger) extractActor(r *http.Request) (string, enum.ActorType) {
	if a.auth == nil {
		return "anonymous", enum.ActorTypePublic
	}

	actorType, actorName := a.auth.GetRequestActor(r)
	switch actorType {
	case enum.ActorTypeUser.String():
		return actorName, enum.ActorTypeUser
	case enum.ActorTypeToken.String():
		return actorName, enum.ActorTypeToken
	default:
		return "anonymous", enum.ActorTypePublic
	}
}

// mapAction maps HTTP method and response status to audit action.
// for PUT requests, distinguishes between create (201) and update (200).
func (a *logger) mapAction(method string, status int) enum.AuditAction {
	switch method {
	case http.MethodGet:
		return enum.AuditActionRead
	case http.MethodPut:
		if status == http.StatusCreated {
			return enum.AuditActionCreate
		}
		return enum.AuditActionUpdate
	case http.MethodDelete:
		return enum.AuditActionDelete
	default:
		return enum.AuditActionRead // fallback
	}
}

// mapStatus maps HTTP status code to audit result.
func (a *logger) mapStatus(status int) enum.AuditResult {
	switch {
	case status >= 200 && status < 300:
		return enum.AuditResultSuccess
	case status == http.StatusForbidden:
		return enum.AuditResultDenied
	case status == http.StatusNotFound:
		return enum.AuditResultNotFound
	case status == http.StatusUnauthorized:
		return enum.AuditResultDenied
	default:
		return enum.AuditResultNotFound
	}
}

// countingBody counts the bytes a handler reads from the request body.
type countingBody struct {
	io.ReadCloser
	n int
}

// Read counts the bytes read from the wrapped body.
func (b *countingBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.n += n
	return n, err //nolint:wrapcheck // readers compare io.EOF by identity, so it must pass through as is
}
