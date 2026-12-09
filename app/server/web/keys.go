package web

import (
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"strconv"
	"time"

	log "github.com/go-pkgz/lgr"

	"github.com/umputun/stash/app/enum"
	"github.com/umputun/stash/app/git"
	"github.com/umputun/stash/app/store"
	"github.com/umputun/stash/lib/stash"
)

const formValueTrue = "true"

// handleKeyList renders the keys table partial (for HTMX).
func (h *Handler) handleKeyList(w http.ResponseWriter, r *http.Request) {
	h.renderKeyList(w, r, h.parseListState(r))
}

func (h *Handler) renderKeyList(w http.ResponseWriter, r *http.Request, state listState) {
	data, clamped, err := h.buildListData(r, state)
	if err != nil {
		log.Printf("[ERROR] failed to list keys: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	data.OOB = true
	w.Header().Set("HX-Replace-Url", clamped.canonicalURL(h.BaseURL, data.SecretsEnabled))
	if err := h.tmpl.ExecuteTemplate(w, "keys-table", data); err != nil {
		log.Printf("[ERROR] failed to execute template: %v", err)
	}
}

// handleKeyNew renders the new key form.
func (h *Handler) handleKeyNew(w http.ResponseWriter, r *http.Request) {
	// check if user can write at all
	username := h.getCurrentUser(r)
	if !h.Auth.UserCanWrite(username) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	data := templateData{
		IsNew:      true,
		Format:     stash.FormatText.String(),
		Formats:    h.Validator.SupportedFormats(),
		NotesField: true,
		Theme:      h.getTheme(r),
		BaseURL:    h.BaseURL,
		CanWrite:   true,
		Username:   username,
	}
	if err := h.tmpl.ExecuteTemplate(w, "form", data); err != nil {
		log.Printf("[ERROR] failed to execute template: %v", err)
	}
}

// handleKeyView renders the key view modal.
func (h *Handler) handleKeyView(w http.ResponseWriter, r *http.Request) {
	key := store.NormalizeKey(r.PathValue("key"))

	// check read permission
	username := h.getCurrentUser(r)
	if !h.Auth.CheckUserPermission(username, key, false) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	entry, ok := h.getEntry(w, r, key)
	if !ok {
		return
	}
	value, format := entry.Value, entry.Format

	log.Printf("[DEBUG] view %s (%d bytes, format=%s)", key, len(value), format)
	valueSize := len(value)
	h.logAudit(r, key, enum.AuditActionRead, enum.AuditResultSuccess, &valueSize)

	displayValue, isBinary := h.valueForDisplay(value)

	// generate highlighted HTML if not binary
	var highlightedVal template.HTML
	if !isBinary {
		highlightedVal = h.highlighter.Code(displayValue, format)
	}

	data := templateData{
		Key:            key,
		Value:          displayValue,
		HighlightedVal: highlightedVal,
		Format:         format,
		IsBinary:       isBinary,
		ZKEncrypted:    stash.IsZKEncrypted(value),
		Notes:          entry.Notes,
		Theme:          h.getTheme(r),
		BaseURL:        h.BaseURL,
		CanWrite:       h.Auth.CheckUserPermission(username, key, true),
		Username:       username,
		historyData:    historyData{GitEnabled: h.Git != nil},
	}

	if err := h.tmpl.ExecuteTemplate(w, "view", data); err != nil {
		log.Printf("[ERROR] failed to execute template: %v", err)
	}
}

// handleKeyEdit renders the key edit form.
func (h *Handler) handleKeyEdit(w http.ResponseWriter, r *http.Request) {
	key := store.NormalizeKey(r.PathValue("key"))

	// check write permission
	username := h.getCurrentUser(r)
	if !h.Auth.CheckUserPermission(username, key, true) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	entry, ok := h.getEntry(w, r, key)
	if !ok {
		return
	}

	// block editing of ZK-encrypted keys (must use client library with passphrase)
	if stash.IsZKEncrypted(entry.Value) {
		h.renderError(w, "Cannot edit: this key is encrypted with zero-knowledge encryption."+
			" Use the client library with your passphrase to modify it.")
		return
	}

	// notes are shown only to readers; a form without the field keeps them on save
	canRead := h.Auth.CheckUserPermission(username, key, false)
	displayValue, isBinary := h.valueForDisplay(entry.Value)
	data := templateData{
		Key:          key,
		Value:        displayValue,
		Format:       entry.Format,
		Formats:      h.Validator.SupportedFormats(),
		IsBinary:     isBinary,
		NotesField:   canRead,
		Theme:        h.getTheme(r),
		BaseURL:      h.BaseURL,
		CanWrite:     true,
		Username:     username,
		conflictData: conflictData{UpdatedAt: entry.UpdatedAt.UnixNano()},
	}
	if canRead {
		data.Notes = entry.Notes
	}

	if err := h.tmpl.ExecuteTemplate(w, "form", data); err != nil {
		log.Printf("[ERROR] failed to execute template: %v", err)
	}
}

// handleKeyCreate creates a new key.
func (h *Handler) handleKeyCreate(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}

	key := store.NormalizeKey(r.FormValue("key"))
	valueStr := r.FormValue("value")
	notes := r.FormValue("notes")
	isBinary := r.FormValue("is_binary") == formValueTrue
	format := r.FormValue("format")
	if !h.Validator.IsValidFormat(format) {
		format = stash.FormatText.String()
	}

	if key == "" {
		http.Error(w, "key is required", http.StatusBadRequest)
		return
	}

	// check write permission for this specific key
	username := h.getCurrentUser(r)
	if !h.Auth.CheckUserPermission(username, key, true) {
		h.renderFormError(w, templateData{
			Key: key, Value: valueStr, Format: format, Formats: h.Validator.SupportedFormats(), Notes: notes, NotesField: true,
			IsNew: true, Error: "Access denied: you don't have write permission for this key prefix",
			BaseURL: h.BaseURL, CanWrite: false, Username: username,
		})
		return
	}

	// check if key already exists
	_, _, getErr := h.Store.GetWithFormat(r.Context(), key)
	if getErr != nil && !errors.Is(getErr, store.ErrNotFound) {
		if errors.Is(getErr, store.ErrSecretsNotConfigured) {
			h.renderFormError(w, templateData{
				Key: key, Value: valueStr, Format: format, Formats: h.Validator.SupportedFormats(), Notes: notes, NotesField: true,
				IsNew: true, Error: "Secrets not configured: keys with 'secrets' in path require --secrets.key",
				BaseURL: h.BaseURL, CanWrite: true, Username: username,
			})
			return
		}
		log.Printf("[ERROR] failed to check key existence: %v", getErr)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if getErr == nil {
		h.renderFormError(w, templateData{
			Key: key, Value: valueStr, Format: format, Formats: h.Validator.SupportedFormats(), Notes: notes, NotesField: true,
			IsNew: true, Error: fmt.Sprintf("key %q already exists", key),
			BaseURL: h.BaseURL, CanWrite: true, Username: username,
		})
		return
	}

	value, err := h.valueFromForm(valueStr, isBinary)
	if err != nil {
		http.Error(w, "invalid value encoding", http.StatusBadRequest)
		return
	}

	// validate value unless force flag is set or value is binary
	force := r.FormValue("force") == formValueTrue
	if !force && !isBinary {
		if valErr := h.Validator.Validate(format, value); valErr != nil {
			h.renderFormError(w, templateData{
				Key: key, Value: valueStr, Format: format, Formats: h.Validator.SupportedFormats(), Notes: notes, NotesField: true,
				IsNew: true, Error: valErr.Error(), CanForce: true,
				BaseURL: h.BaseURL, CanWrite: true, Username: username,
			})
			return
		}
	}

	err = h.write(func() (git.CommitRequest, error) {
		if _, _, setErr := h.Store.Set(r.Context(), key, store.Write{Value: value, Format: format, Notes: &notes}); setErr != nil {
			return git.CommitRequest{}, fmt.Errorf("set %q: %w", key, setErr)
		}
		return git.CommitRequest{Key: key, Value: value, Operation: "set", Format: format, Notes: notes,
			Author: h.getAuthor(username)}, nil
	})
	if err != nil {
		if msg, ok := h.formErrorMessage(err); ok {
			h.renderFormError(w, templateData{
				Key: key, Value: valueStr, Format: format, Formats: h.Validator.SupportedFormats(), Notes: notes, NotesField: true,
				IsNew: true, Error: msg, BaseURL: h.BaseURL, CanWrite: true, Username: username,
			})
			return
		}
		log.Printf("[ERROR] failed to set key: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	log.Printf("[INFO] create %q (%d bytes, format=%s) by %s", key, len(value), format, h.getIdentityForLog(r))
	valueSize := len(value)
	h.logAudit(r, key, enum.AuditActionCreate, enum.AuditResultSuccess, &valueSize)
	h.publishEvent(key, enum.AuditActionCreate)
	h.handleKeyList(w, r) // return updated keys table
}

// handleKeyUpdate updates an existing key.
func (h *Handler) handleKeyUpdate(w http.ResponseWriter, r *http.Request) {
	key := store.NormalizeKey(r.PathValue("key"))

	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}

	valueStr := r.FormValue("value")
	isBinary := r.FormValue("is_binary") == formValueTrue
	format := r.FormValue("format")
	if !h.Validator.IsValidFormat(format) {
		format = stash.FormatText.String()
	}
	// a form without the notes field keeps the stored notes
	notesText, notesField := r.PostForm.Get("notes"), r.PostForm.Has("notes")
	var notes *string
	if notesField {
		notes = &notesText
	}

	// check write permission
	username := h.getCurrentUser(r)
	if !h.Auth.CheckUserPermission(username, key, true) {
		h.renderFormError(w, templateData{
			Key: key, Value: valueStr, Format: format, Formats: h.Validator.SupportedFormats(),
			Notes: notesText, NotesField: notesField,
			IsBinary: isBinary, IsNew: false, Error: "Access denied: you don't have write permission for this key",
			BaseURL: h.BaseURL, CanWrite: false, Username: username,
		})
		return
	}

	value, err := h.valueFromForm(valueStr, isBinary)
	if err != nil {
		http.Error(w, "invalid value encoding", http.StatusBadRequest)
		return
	}

	// validate value unless force flag is set or value is binary
	force := r.FormValue("force") == formValueTrue
	formUpdatedAt, _ := strconv.ParseInt(r.FormValue("updated_at"), 10, 64)
	if !force && !isBinary {
		if validationErr := h.Validator.Validate(format, value); validationErr != nil {
			h.renderValidationError(w, validationErrorParams{
				Key: key, Value: valueStr, Format: format, IsBinary: isBinary, Notes: notesText, NotesField: notesField,
				Username: username, Error: validationErr.Error(), UpdatedAt: formUpdatedAt,
			})
			return
		}
	}

	// use atomic SetWithVersion for optimistic locking unless force_overwrite is set
	forceOverwrite := r.FormValue("force_overwrite") == formValueTrue
	var expectedVersion time.Time
	if !forceOverwrite && formUpdatedAt > 0 {
		expectedVersion = time.Unix(0, formUpdatedAt).UTC()
	}

	err = h.write(func() (git.CommitRequest, error) {
		wr := store.Write{Value: value, Format: format, Notes: notes}
		stored, setErr := h.Store.SetWithVersion(r.Context(), key, wr, expectedVersion)
		if setErr != nil {
			return git.CommitRequest{}, fmt.Errorf("set %q: %w", key, setErr)
		}
		return git.CommitRequest{Key: key, Value: value, Operation: "set", Format: format, Notes: stored,
			Author: h.getAuthor(username)}, nil
	})
	if err != nil {
		if msg, ok := h.formErrorMessage(err); ok {
			h.renderFormError(w, templateData{
				Key: key, Value: valueStr, Format: format, Formats: h.Validator.SupportedFormats(),
				Notes: notesText, NotesField: notesField, IsBinary: isBinary, IsNew: false,
				Error: msg, BaseURL: h.BaseURL, CanWrite: true, Username: username,
				conflictData: conflictData{UpdatedAt: formUpdatedAt},
			})
			return
		}
		if conflictErr, ok := errors.AsType[*store.ConflictError](err); ok {
			h.renderConflictError(w, conflictErrorParams{
				Key: key, Value: valueStr, Format: format, IsBinary: isBinary, Notes: notesText, NotesField: notesField,
				CanRead:  h.Auth.CheckUserPermission(username, key, false),
				Username: username, FormUpdatedAt: formUpdatedAt, ConflictErr: conflictErr,
			})
			return
		}
		log.Printf("[ERROR] failed to set key: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	log.Printf("[INFO] update %q (%d bytes, format=%s) by %s", key, len(value), format, h.getIdentityForLog(r))
	valueSize := len(value)
	h.logAudit(r, key, enum.AuditActionUpdate, enum.AuditResultSuccess, &valueSize)
	h.publishEvent(key, enum.AuditActionUpdate)
	h.handleKeyList(w, r) // return updated keys table
}

// handleKeyDelete deletes a key.
func (h *Handler) handleKeyDelete(w http.ResponseWriter, r *http.Request) {
	key := store.NormalizeKey(r.PathValue("key"))

	// check write permission
	username := h.getCurrentUser(r)
	if !h.Auth.CheckUserPermission(username, key, true) {
		http.Error(w, "access denied", http.StatusForbidden)
		return
	}

	err := h.write(func() (git.CommitRequest, error) {
		if delErr := h.Store.Delete(r.Context(), key); delErr != nil {
			return git.CommitRequest{}, fmt.Errorf("delete %q: %w", key, delErr)
		}
		return git.CommitRequest{Key: key, Operation: "delete", Author: h.getAuthor(username)}, nil
	})
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			http.Error(w, "key not found", http.StatusNotFound)
			return
		}
		log.Printf("[ERROR] failed to delete key: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	log.Printf("[INFO] delete %q by %s", key, h.getIdentityForLog(r))
	h.logAudit(r, key, enum.AuditActionDelete, enum.AuditResultSuccess, nil)

	h.publishEvent(key, enum.AuditActionDelete)
	h.handleKeyList(w, r) // return updated keys table
}

// handleKeyHistory renders the history modal for a key.
func (h *Handler) handleKeyHistory(w http.ResponseWriter, r *http.Request) {
	key := store.NormalizeKey(r.PathValue("key"))

	// check if git is enabled
	if h.Git == nil {
		http.Error(w, "git not enabled", http.StatusServiceUnavailable)
		return
	}

	// check read permission
	username := h.getCurrentUser(r)
	if !h.Auth.CheckUserPermission(username, key, false) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	history, err := h.Git.History(key, 50)
	if err != nil {
		log.Printf("[ERROR] failed to get history for %s: %v", key, err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	data := templateData{
		Key:         key,
		Theme:       h.getTheme(r),
		BaseURL:     h.BaseURL,
		CanWrite:    h.Auth.CheckUserPermission(username, key, true),
		Username:    username,
		historyData: historyData{History: history, GitEnabled: true},
	}

	if err := h.tmpl.ExecuteTemplate(w, "history", data); err != nil {
		log.Printf("[ERROR] failed to execute template: %v", err)
	}
}

// handleKeyRevision renders a specific revision of a key.
func (h *Handler) handleKeyRevision(w http.ResponseWriter, r *http.Request) {
	key := store.NormalizeKey(r.PathValue("key"))
	rev := r.URL.Query().Get("rev")

	// check if git is enabled
	if h.Git == nil {
		http.Error(w, "git not enabled", http.StatusServiceUnavailable)
		return
	}

	// check read permission
	username := h.getCurrentUser(r)
	if !h.Auth.CheckUserPermission(username, key, false) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	if rev == "" {
		http.Error(w, "revision required", http.StatusBadRequest)
		return
	}

	kv, err := h.Git.GetRevision(key, rev)
	if err != nil {
		log.Printf("[ERROR] failed to get revision %s for %s: %v", rev, key, err)
		http.Error(w, "revision not found", http.StatusNotFound)
		return
	}

	displayValue, isBinary := h.valueForDisplay(kv.Value)

	var highlightedVal template.HTML
	if !isBinary {
		highlightedVal = h.highlighter.Code(displayValue, kv.Format)
	}

	data := templateData{
		Key:            key,
		Value:          displayValue,
		HighlightedVal: highlightedVal,
		Format:         kv.Format,
		IsBinary:       isBinary,
		Notes:          kv.Notes,
		Theme:          h.getTheme(r),
		BaseURL:        h.BaseURL,
		CanWrite:       h.Auth.CheckUserPermission(username, key, true),
		Username:       username,
		historyData:    historyData{GitEnabled: true, RevHash: rev},
	}

	if err := h.tmpl.ExecuteTemplate(w, "revision", data); err != nil {
		log.Printf("[ERROR] failed to execute template: %v", err)
	}
}

// handleKeyRestore restores a key to a specific revision.
func (h *Handler) handleKeyRestore(w http.ResponseWriter, r *http.Request) {
	key := store.NormalizeKey(r.PathValue("key"))

	// check if git is enabled
	if h.Git == nil {
		http.Error(w, "git not enabled", http.StatusServiceUnavailable)
		return
	}

	// check write permission
	username := h.getCurrentUser(r)
	if !h.Auth.CheckUserPermission(username, key, true) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	rev := r.FormValue("rev")
	if rev == "" {
		http.Error(w, "revision required", http.StatusBadRequest)
		return
	}

	kv, err := h.Git.GetRevision(key, rev)
	if err != nil {
		log.Printf("[ERROR] failed to get revision %s for %s: %v", rev, key, err)
		http.Error(w, "revision not found", http.StatusNotFound)
		return
	}

	err = h.write(func() (git.CommitRequest, error) {
		if _, _, setErr := h.Store.Set(r.Context(), key, store.Write{Value: kv.Value, Format: kv.Format, Notes: &kv.Notes}); setErr != nil {
			return git.CommitRequest{}, fmt.Errorf("set %q: %w", key, setErr)
		}
		return git.CommitRequest{Key: key, Value: kv.Value, Operation: "restore", Format: kv.Format, Notes: kv.Notes,
			Author: h.getAuthor(username)}, nil
	})
	if err != nil {
		if errors.Is(err, store.ErrSecretsNotConfigured) {
			h.renderError(w, "Secrets not configured: keys with 'secrets' in path require --secrets.key")
			return
		}
		log.Printf("[ERROR] failed to set key %s: %v", key, err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	log.Printf("[INFO] restore %q to revision %s by %s", key, rev, h.getIdentityForLog(r))
	valueSize := len(kv.Value)
	h.logAudit(r, key, enum.AuditActionUpdate, enum.AuditResultSuccess, &valueSize)
	h.publishEvent(key, enum.AuditActionUpdate)
	h.handleKeyList(w, r) // return updated keys table
}

// handleNotesEdit renders the notes-only form, used for ZK-encrypted keys whose value the server
// cannot edit.
func (h *Handler) handleNotesEdit(w http.ResponseWriter, r *http.Request) {
	key := store.NormalizeKey(r.PathValue("key"))

	username := h.getCurrentUser(r)
	if !h.Auth.CheckUserPermission(username, key, false) || !h.Auth.CheckUserPermission(username, key, true) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	entry, ok := h.getEntry(w, r, key)
	if !ok {
		return
	}

	h.renderNotesForm(w, templateData{
		Key: key, Notes: entry.Notes, BaseURL: h.BaseURL, CanWrite: true, Username: username,
		conflictData: conflictData{UpdatedAt: entry.UpdatedAt.UnixNano()},
	})
}

// handleNotesUpdate replaces the notes of a key, leaving its value and format untouched.
func (h *Handler) handleNotesUpdate(w http.ResponseWriter, r *http.Request) {
	key := store.NormalizeKey(r.PathValue("key"))
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	notes := r.FormValue("notes")

	username := h.getCurrentUser(r)
	if !h.Auth.CheckUserPermission(username, key, true) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	formUpdatedAt, _ := strconv.ParseInt(r.FormValue("updated_at"), 10, 64)
	var expectedVersion time.Time
	if r.FormValue("force_overwrite") != formValueTrue && formUpdatedAt > 0 {
		expectedVersion = time.Unix(0, formUpdatedAt).UTC()
	}

	err := h.write(func() (git.CommitRequest, error) {
		entry, setErr := h.Store.SetNotes(r.Context(), key, notes, expectedVersion)
		if setErr != nil {
			return git.CommitRequest{}, fmt.Errorf("set notes %q: %w", key, setErr)
		}
		return git.CommitRequest{Key: key, Value: entry.Value, Operation: "set", Format: entry.Format, Notes: notes,
			Author: h.getAuthor(username)}, nil
	})
	if conflictErr, ok := errors.AsType[*store.ConflictError](err); ok {
		data := templateData{
			Key: key, Notes: notes, BaseURL: h.BaseURL, CanWrite: true, Username: username,
			conflictData: conflictData{
				Conflict:        true,
				ServerUpdatedAt: conflictErr.Info.CurrentVersion.UnixNano(),
				UpdatedAt:       formUpdatedAt,
			},
		}
		if h.Auth.CheckUserPermission(username, key, false) {
			data.ServerNotes = conflictErr.Info.CurrentNotes
		}
		h.renderNotesForm(w, data)
		return
	}
	if msg, ok := h.formErrorMessage(err); ok {
		h.renderNotesForm(w, templateData{
			Key: key, Notes: notes, Error: msg, BaseURL: h.BaseURL, CanWrite: true, Username: username,
			conflictData: conflictData{UpdatedAt: formUpdatedAt},
		})
		return
	}
	if errors.Is(err, store.ErrNotFound) {
		http.Error(w, "key not found", http.StatusNotFound)
		return
	}
	if err != nil {
		log.Printf("[ERROR] failed to set notes for %s: %v", key, err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	log.Printf("[INFO] update notes %q (%d bytes) by %s", key, len(notes), h.getIdentityForLog(r))
	h.logAudit(r, key, enum.AuditActionUpdate, enum.AuditResultSuccess, nil)
	h.publishEvent(key, enum.AuditActionUpdate)
	h.handleKeyList(w, r) // return updated keys table
}

// renderNotesForm renders the notes-only form into the drawer, also when a submit targets the key list.
func (h *Handler) renderNotesForm(w http.ResponseWriter, data templateData) {
	w.Header().Set("HX-Retarget", "#modal-content")
	w.Header().Set("HX-Reswap", "innerHTML")
	if err := h.tmpl.ExecuteTemplate(w, "notes-form", data); err != nil {
		log.Printf("[ERROR] failed to execute template: %v", err)
	}
}

// formErrorMessage returns the message shown in a form for a store write error the user can fix.
func (h *Handler) formErrorMessage(err error) (string, bool) {
	switch {
	case errors.Is(err, store.ErrSecretsNotConfigured):
		return "Secrets not configured: keys with 'secrets' in path require --secrets.key", true
	case errors.Is(err, store.ErrInvalidNotes):
		return "Notes must be text without NUL characters", true
	default:
		return "", false
	}
}

// getEntry reads the key's entry for a view or form, writing the error response when it fails.
func (h *Handler) getEntry(w http.ResponseWriter, r *http.Request, key string) (store.Entry, bool) {
	entry, err := h.Store.GetEntry(r.Context(), key)
	if errors.Is(err, store.ErrSecretsNotConfigured) {
		h.renderError(w, "Secrets not configured: keys with 'secrets' in path require --secrets.key")
		return store.Entry{}, false
	}
	if errors.Is(err, store.ErrNotFound) {
		http.Error(w, "key not found", http.StatusNotFound)
		return store.Entry{}, false
	}
	if err != nil {
		log.Printf("[ERROR] failed to get key: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return store.Entry{}, false
	}
	return entry, true
}

// validationErrorParams holds parameters for rendering a validation error form.
type validationErrorParams struct {
	Key        string
	Value      string
	Format     string
	IsBinary   bool
	Username   string
	Error      string
	UpdatedAt  int64 // original timestamp from form (preserve for conflict detection on retry)
	Notes      string
	NotesField bool
}

// renderValidationError re-renders the form with a validation error message.
// preserves original updated_at timestamp for conflict detection on retry.
func (h *Handler) renderValidationError(w http.ResponseWriter, p validationErrorParams) {
	w.Header().Set("HX-Retarget", "#modal-content")
	w.Header().Set("HX-Reswap", "innerHTML")
	data := templateData{
		Key:          p.Key,
		Value:        p.Value,
		Format:       p.Format,
		Formats:      h.Validator.SupportedFormats(),
		IsBinary:     p.IsBinary,
		IsNew:        false,
		Notes:        p.Notes,
		NotesField:   p.NotesField,
		Error:        p.Error,
		CanForce:     true,
		BaseURL:      h.BaseURL,
		CanWrite:     true,
		Username:     p.Username,
		conflictData: conflictData{UpdatedAt: p.UpdatedAt},
	}
	if err := h.tmpl.ExecuteTemplate(w, "form", data); err != nil {
		log.Printf("[ERROR] failed to execute template: %v", err)
	}
}

// renderError renders an error message in the modal.
func (h *Handler) renderError(w http.ResponseWriter, errMsg string) {
	data := templateData{Error: errMsg}
	if err := h.tmpl.ExecuteTemplate(w, "error", data); err != nil {
		log.Printf("[ERROR] failed to execute error template: %v", err)
		http.Error(w, errMsg, http.StatusBadRequest)
	}
}

// renderFormError re-renders a form with an error message, using HX-Retarget for HTMX.
func (h *Handler) renderFormError(w http.ResponseWriter, data templateData) {
	w.Header().Set("HX-Retarget", "#modal-content")
	w.Header().Set("HX-Reswap", "innerHTML")
	if err := h.tmpl.ExecuteTemplate(w, "form", data); err != nil {
		log.Printf("[ERROR] failed to execute template: %v", err)
	}
}

// conflictErrorParams holds parameters for rendering a conflict error form.
type conflictErrorParams struct {
	Key           string
	Value         string
	Format        string
	IsBinary      bool
	Username      string
	FormUpdatedAt int64
	ConflictErr   *store.ConflictError
	Notes         string
	NotesField    bool
	CanRead       bool // user may see the server's current notes
}

// renderConflictError renders the form with conflict data when optimistic lock fails.
func (h *Handler) renderConflictError(w http.ResponseWriter, p conflictErrorParams) {
	serverDisplayValue, _ := h.valueForDisplay(p.ConflictErr.Info.CurrentValue)
	w.Header().Set("HX-Retarget", "#modal-content")
	w.Header().Set("HX-Reswap", "innerHTML")
	data := templateData{
		Key:        p.Key,
		Value:      p.Value,
		Format:     p.Format,
		Formats:    h.Validator.SupportedFormats(),
		IsBinary:   p.IsBinary,
		IsNew:      false,
		Notes:      p.Notes,
		NotesField: p.NotesField,
		BaseURL:    h.BaseURL,
		CanWrite:   true,
		Username:   p.Username,
		conflictData: conflictData{
			Conflict:        true,
			ServerValue:     serverDisplayValue,
			ServerFormat:    p.ConflictErr.Info.CurrentFormat,
			ServerUpdatedAt: p.ConflictErr.Info.CurrentVersion.UnixNano(),
			UpdatedAt:       p.FormUpdatedAt,
		},
	}
	if p.CanRead {
		data.ServerNotes = p.ConflictErr.Info.CurrentNotes
	}
	if err := h.tmpl.ExecuteTemplate(w, "form", data); err != nil {
		log.Printf("[ERROR] failed to execute template: %v", err)
	}
	log.Printf("[WARN] conflict detected for key %q: form=%d, server=%d",
		p.Key, p.FormUpdatedAt, p.ConflictErr.Info.CurrentVersion.UnixNano())
}

// write applies a database change through fn and, with git enabled, records it in git
// in the same order as the database. Returns fn's error.
func (h *Handler) write(fn func() (git.CommitRequest, error)) error {
	if h.Git == nil {
		_, err := fn()
		return err
	}
	if err := h.Git.Record(fn); err != nil {
		return fmt.Errorf("record: %w", err)
	}
	return nil
}

// publishEvent publishes a key change event to SSE subscribers if events are enabled.
func (h *Handler) publishEvent(key string, action enum.AuditAction) {
	if h.Events == nil {
		return
	}
	h.Events.Publish(key, action)
}
