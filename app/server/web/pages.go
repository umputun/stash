package web

import (
	"net/http"

	log "github.com/go-pkgz/lgr"

	"github.com/umputun/stash/app/enum"
)

// handleIndex renders the main page.
func (h *Handler) handleIndex(w http.ResponseWriter, r *http.Request) {
	state := h.parseListState(r)
	data, _, err := h.buildListData(r, state)
	if err != nil {
		log.Printf("[ERROR] failed to list keys: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	data.AuthEnabled = h.Auth.Enabled()
	data.AuditEnabled = h.AuditEnabled
	data.IsAdmin = h.Auth.IsAdmin(data.Username)

	if err := h.tmpl.ExecuteTemplate(w, "base.html", data); err != nil {
		log.Printf("[ERROR] failed to execute template: %v", err)
	}
}

// handleThemeToggle toggles the theme between light and dark.
func (h *Handler) handleThemeToggle(w http.ResponseWriter, r *http.Request) {
	newTheme := h.getTheme(r).Toggle()
	http.SetCookie(w, &http.Cookie{
		Name:     "theme",
		Value:    newTheme.String(),
		Path:     h.cookiePath(),
		MaxAge:   365 * 24 * 60 * 60,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})

	w.Header().Set("HX-Refresh", "true")
	w.WriteHeader(http.StatusOK)
}

// handleViewModeToggle toggles the view mode between grid and cards.
func (h *Handler) handleViewModeToggle(w http.ResponseWriter, r *http.Request) {
	newMode := h.getViewMode(r).Toggle()
	http.SetCookie(w, &http.Cookie{
		Name:     "view_mode",
		Value:    newMode.String(),
		Path:     h.cookiePath(),
		MaxAge:   365 * 24 * 60 * 60,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})

	state := h.parseListState(r)
	state.viewMode = newMode
	h.renderKeyList(w, r, state)
}

// handleSortToggle updates the sort preference cookie from an explicit sort value or cycles the current cookie mode.
func (h *Handler) handleSortToggle(w http.ResponseWriter, r *http.Request) {
	query, form := h.parseRequestParams(r)
	newMode := h.getSortMode(r).Next()
	if raw, ok := h.paramValue(query, form, "sort"); ok {
		if parsed, err := enum.ParseSortMode(raw); err == nil {
			newMode = parsed
		}
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "sort_mode",
		Value:    newMode.String(),
		Path:     h.cookiePath(),
		MaxAge:   365 * 24 * 60 * 60,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})

	state := h.parseListState(r)
	state.sortMode = newMode
	dirRaw, _ := h.paramValue(query, form, "dir")
	state.sortDir = h.parseSortDir(dirRaw, newMode)
	state.page = 1
	h.renderKeyList(w, r, state)
}

// handleSecretsFilterToggle updates the secrets filter cookie from an explicit filter value or cycles the current cookie mode.
func (h *Handler) handleSecretsFilterToggle(w http.ResponseWriter, r *http.Request) {
	query, form := h.parseRequestParams(r)
	newFilter := h.getSecretsFilter(r).Next()
	if raw, ok := h.paramValue(query, form, "filter"); ok {
		if parsed, err := enum.ParseSecretsFilter(raw); err == nil {
			newFilter = parsed
		}
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "secrets_filter",
		Value:    newFilter.String(),
		Path:     h.cookiePath(),
		MaxAge:   365 * 24 * 60 * 60,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})

	state := h.parseListState(r)
	state.secretsFilter = newFilter
	state.page = 1
	h.renderKeyList(w, r, state)
}
