//go:build e2e

package e2e

import (
	"fmt"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/playwright-community/playwright-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUI_ThemeToggle(t *testing.T) {
	page := newPage(t)
	login(t, page, "admin", "testpass")

	// get initial theme
	initialTheme, err := page.Locator("html").GetAttribute("data-theme")
	require.NoError(t, err)

	require.NoError(t, page.Locator(`button[title="Toggle theme"]`).Click())
	// wait for theme attribute to change
	assert.Eventually(t, func() bool {
		th, e := page.Locator("html").GetAttribute("data-theme")
		return e == nil && th != initialTheme
	}, 5*time.Second, 100*time.Millisecond, "theme should change")

	theme, err := page.Locator("html").GetAttribute("data-theme")
	require.NoError(t, err)
	assert.NotEmpty(t, theme)
}

func TestUI_DarkThemeCRUD(t *testing.T) {
	page := newPage(t)
	login(t, page, "admin", "testpass")

	// ensure dark theme is active (toggle until we get dark)
	for range 3 {
		theme, err := page.Locator("html").GetAttribute("data-theme")
		require.NoError(t, err)
		if theme == "dark" {
			break
		}
		require.NoError(t, page.Locator(`button[title="Toggle theme"]`).Click())
		assert.Eventually(t, func() bool {
			th, e := page.Locator("html").GetAttribute("data-theme")
			return e == nil && th != theme
		}, 5*time.Second, 100*time.Millisecond)
	}

	// verify dark theme is active
	theme, err := page.Locator("html").GetAttribute("data-theme")
	require.NoError(t, err)
	assert.Equal(t, "dark", theme, "dark theme should be active")

	// create key in dark mode
	keyName := "e2e-ui/dark-theme-test"
	keyValue := "dark mode value"
	createKey(t, page, keyName, keyValue)

	// view key in dark mode
	modal := viewKey(t, page, keyName)
	valueContent := page.Locator(".value-content")
	waitVisible(t, valueContent)

	text, err := valueContent.TextContent()
	require.NoError(t, err)
	assert.Contains(t, text, keyValue)

	// close modal
	require.NoError(t, page.Locator("#main-modal .modal-close").Click())
	waitHidden(t, modal)

	// edit key in dark mode
	updatedValue := "updated in dark mode"
	updateKey(t, page, keyName, updatedValue)

	// verify edit worked
	viewKey(t, page, keyName)
	waitVisible(t, valueContent)

	text, err = valueContent.TextContent()
	require.NoError(t, err)
	assert.Contains(t, text, updatedValue)

	// close and delete
	require.NoError(t, page.Locator("#main-modal .modal-close").Click())
	waitHidden(t, modal)
	deleteKey(t, page, keyName)

	// verify deleted
	visible, err := page.Locator(fmt.Sprintf(`td.key-cell:has-text(%q)`, keyName)).IsVisible()
	require.NoError(t, err)
	assert.False(t, visible, "key should be deleted")
}

func TestUI_ViewModeToggle(t *testing.T) {
	page := newPage(t)
	login(t, page, "admin", "testpass")

	keyName := "e2e-ui/viewmode"
	createKey(t, page, keyName, "test")

	// toggle to cards
	require.NoError(t, page.Locator(`button[title="Toggle view mode"]`).Click())
	cardsContainer := page.Locator(".cards-container")
	waitVisible(t, cardsContainer)

	visible, err := cardsContainer.IsVisible()
	require.NoError(t, err)
	assert.True(t, visible, "cards container should be visible")

	// toggle back to table
	require.NoError(t, page.Locator(`button[title="Toggle view mode"]`).Click())
	waitVisible(t, page.Locator("table"))

	deleteKey(t, page, keyName)
}

func TestUI_SortHeadersAndStateRetention(t *testing.T) {
	page := newPage(t)
	login(t, page, "admin", "testpass")

	prefix := "e2e-sort/"
	kA := prefix + "alpha"
	kB := prefix + "beta"
	kC := prefix + "gamma"
	createKey(t, page, kA, "short")
	createKey(t, page, kB, "a-much-longer-value-for-size-sorting")
	createKey(t, page, kC, "medium-val")
	defer cleanupKeys(t, page, prefix)

	searchInput := page.Locator("#search-input")
	require.NoError(t, searchInput.Fill(prefix))
	assert.Eventually(t, func() bool {
		cnt, e := page.Locator("table.keys-table tbody tr").Count()
		return e == nil && cnt == 3
	}, 5*time.Second, 100*time.Millisecond)

	rowOrder := func() []string {
		texts, e := page.Locator("table.keys-table tbody td.key-cell .key-text").AllTextContents()
		if e != nil {
			return nil
		}
		return texts
	}

	require.NoError(t, page.Locator("#sort-col-key").Click())
	assert.Eventually(t, func() bool {
		s, e := page.Locator("th.col-key-name").GetAttribute("aria-sort")
		return e == nil && s == "ascending"
	}, 5*time.Second, 100*time.Millisecond)
	assert.Equal(t, []string{kA, kB, kC}, rowOrder())

	require.NoError(t, page.Locator("#sort-col-key").Click())
	assert.Eventually(t, func() bool {
		s, e := page.Locator("th.col-key-name").GetAttribute("aria-sort")
		return e == nil && s == "descending"
	}, 5*time.Second, 100*time.Millisecond)
	assert.Equal(t, []string{kC, kB, kA}, rowOrder())
	assert.Contains(t, page.URL(), "sort=key")
	assert.Contains(t, page.URL(), "dir=desc")

	require.NoError(t, page.Locator("#sort-col-size").Click())
	assert.Eventually(t, func() bool {
		s, e := page.Locator("th.col-key-size").GetAttribute("aria-sort")
		return e == nil && s == "descending"
	}, 5*time.Second, 100*time.Millisecond)
	assert.Equal(t, []string{kB, kC, kA}, rowOrder())

	require.NoError(t, page.Locator("#sort-col-size").Click())
	assert.Eventually(t, func() bool {
		s, e := page.Locator("th.col-key-size").GetAttribute("aria-sort")
		return e == nil && s == "ascending"
	}, 5*time.Second, 100*time.Millisecond)
	assert.Equal(t, []string{kA, kC, kB}, rowOrder())

	initialTheme, err := page.Locator("html").GetAttribute("data-theme")
	require.NoError(t, err)
	require.NoError(t, page.Locator(`button[title="Toggle theme"]`).Click())
	assert.Eventually(t, func() bool {
		th, e := page.Locator("html").GetAttribute("data-theme")
		return e == nil && th != initialTheme
	}, 5*time.Second, 100*time.Millisecond)

	assert.Contains(t, page.URL(), "sort=size")
	assert.Contains(t, page.URL(), "dir=asc")
	val, err := page.Locator("#search-input").InputValue()
	require.NoError(t, err)
	assert.Equal(t, prefix, val)
	sortAttr, err := page.Locator("th.col-key-size").GetAttribute("aria-sort")
	require.NoError(t, err)
	assert.Equal(t, "ascending", sortAttr)
	assert.Equal(t, []string{kA, kC, kB}, rowOrder())

	kD := prefix + "delta"
	createKey(t, page, kD, "x")
	assert.Eventually(t, func() bool {
		cnt, e := page.Locator("table.keys-table tbody tr").Count()
		return e == nil && cnt == 4
	}, 5*time.Second, 100*time.Millisecond)
	assert.Equal(t, []string{kD, kA, kC, kB}, rowOrder())
	assert.Contains(t, page.URL(), "sort=size")
	assert.Contains(t, page.URL(), "dir=asc")

	require.NoError(t, page.Locator(`button[title="Toggle view mode"]`).Click())
	waitVisible(t, page.Locator("#cards-sort-control"))
	require.NoError(t, page.Locator("#sort-dir-btn").Click())
	assert.Eventually(t, func() bool {
		txt, e := page.Locator("#sort-dir-btn").TextContent()
		return e == nil && txt == "↓"
	}, 5*time.Second, 100*time.Millisecond)
	assert.Contains(t, page.URL(), "dir=desc")

	require.NoError(t, page.Locator(`button[title="Toggle view mode"]`).Click())
	waitVisible(t, page.Locator("table.keys-table"))
	require.NoError(t, page.Locator("#search-input").Fill(""))
	assert.Eventually(t, func() bool {
		v, e := page.Locator("#search-input").InputValue()
		return e == nil && v == ""
	}, 5*time.Second, 100*time.Millisecond)
}

func TestUI_DelayedSearchDoesNotUndoSortAndSingleValuedInitialRequest(t *testing.T) {
	page := newPage(t)
	login(t, page, "admin", "testpass")

	prefix := "e2e-race/"
	kSmall := prefix + "alpha"
	kLarge := prefix + "beta"
	createKey(t, page, kSmall, "tiny")
	createKey(t, page, kLarge, "much-larger-payload-value-for-size-order")
	defer cleanupKeys(t, page, prefix)

	_, err := page.Goto(baseURL + "/")
	require.NoError(t, err)
	waitVisible(t, page.Locator("table.keys-table"))

	for _, sel := range []string{"#list-filter", "#list-sort", "#list-dir", "#current-page", "#cards-sort-control", "#sort-dir-btn"} {
		cnt, cntErr := page.Locator(sel).Count()
		require.NoError(t, cntErr)
		assert.Equal(t, 1, cnt, sel)
	}

	var (
		mu              sync.Mutex
		search1Started  = make(chan struct{})
		search2Started  = make(chan struct{})
		releaseSearches = make(chan struct{})
		search1Settled  = make(chan struct{})
		search2Settled  = make(chan struct{})
		viewModeStarted = make(chan struct{})
		releaseViewMode = make(chan struct{})
		viewModeDone    = make(chan struct{})
		search1Hit      bool
		search2Hit      bool
		viewModeHit     bool
		firstQuery      url.Values
	)

	require.NoError(t, page.Route("**/web/keys*", func(route playwright.Route) {
		rawURL := route.Request().URL()
		parsed, parseErr := url.Parse(rawURL)
		if parseErr == nil {
			q := parsed.Query()
			mu.Lock()
			if firstQuery == nil {
				firstQuery = q
			}
			isFirst := !search1Hit && q.Get("search") == "e2e-r" && q.Get("sort") == "updated"
			isSecond := !search2Hit && q.Get("search") == prefix && q.Get("sort") == "updated"
			if isFirst {
				search1Hit = true
			}
			if isSecond {
				search2Hit = true
			}
			mu.Unlock()
			if isFirst {
				close(search1Started)
				<-releaseSearches
				_ = route.Continue()
				close(search1Settled)
				return
			}
			if isSecond {
				close(search2Started)
				<-releaseSearches
				_ = route.Continue()
				close(search2Settled)
				return
			}
		}
		_ = route.Continue()
	}))

	require.NoError(t, page.Route("**/web/view-mode*", func(route playwright.Route) {
		mu.Lock()
		isFirstViewMode := !viewModeHit
		if isFirstViewMode {
			viewModeHit = true
		}
		mu.Unlock()
		if isFirstViewMode {
			close(viewModeStarted)
			<-releaseViewMode
			_ = route.Continue()
			close(viewModeDone)
			return
		}
		_ = route.Continue()
	}))

	require.NoError(t, page.Locator("#search-input").Fill("e2e-r"))
	select {
	case <-search1Started:
	case <-time.After(5 * time.Second):
		t.Fatal("first search request did not start")
	}

	require.NoError(t, page.Locator("#search-input").Fill(prefix))
	select {
	case <-search2Started:
	case <-time.After(5 * time.Second):
		t.Fatal("second search request did not start")
	}

	require.NoError(t, page.Locator("#sort-col-size").Click())
	assert.Eventually(t, func() bool {
		s, e := page.Locator("th.col-key-size").GetAttribute("aria-sort")
		return e == nil && s == "descending"
	}, 5*time.Second, 100*time.Millisecond)

	close(releaseSearches)
	for _, ch := range []chan struct{}{search1Settled, search2Settled} {
		select {
		case <-ch:
		case <-time.After(5 * time.Second):
			t.Fatal("held search route did not settle")
		}
	}

	assert.Contains(t, page.URL(), "sort=size")
	assert.Contains(t, page.URL(), "dir=desc")
	sortAttr, err := page.Locator("th.col-key-size").GetAttribute("aria-sort")
	require.NoError(t, err)
	assert.Equal(t, "descending", sortAttr)
	rows, err := page.Locator("table.keys-table tbody td.key-cell .key-text").AllTextContents()
	require.NoError(t, err)
	assert.Equal(t, []string{kLarge, kSmall}, rows)

	mu.Lock()
	q := firstQuery
	mu.Unlock()
	for _, field := range []string{"search", "filter", "sort", "dir"} {
		assert.LessOrEqual(t, len(q[field]), 1, field)
	}
	assert.False(t, strings.Contains(page.URL(), "sort=updated"))

	require.NoError(t, page.Locator("#view-mode-btn").Click())
	select {
	case <-viewModeStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("view-mode POST did not start")
	}
	busyAttr, err := page.Locator("#keys-table").GetAttribute("aria-busy")
	require.NoError(t, err)
	assert.Equal(t, "true", busyAttr)
	sortDisabled, err := page.Locator("#sort-col-key").IsDisabled()
	require.NoError(t, err)
	assert.True(t, sortDisabled, "sort controls should be visibly busy while view-mode POST is in flight")
	viewDisabled, err := page.Locator("#view-mode-btn").IsDisabled()
	require.NoError(t, err)
	assert.True(t, viewDisabled, "view-mode button should be busy while POST is in flight")

	close(releaseViewMode)
	select {
	case <-viewModeDone:
	case <-time.After(5 * time.Second):
		t.Fatal("view-mode route did not finish")
	}

	waitVisible(t, page.Locator(".cards-container"))
	assert.Eventually(t, func() bool {
		disabled, e := page.Locator("#sort-select").IsDisabled()
		return e == nil && !disabled
	}, 5*time.Second, 100*time.Millisecond)
	_, err = page.Locator("#sort-select").SelectOption(playwright.SelectOptionValues{Values: playwright.StringSlice("key")})
	require.NoError(t, err)
	assert.Eventually(t, func() bool {
		return strings.Contains(page.URL(), "sort=key") && strings.Contains(page.URL(), "dir=asc")
	}, 5*time.Second, 100*time.Millisecond)
	cardTexts, err := page.Locator(".cards-container .key-text").AllTextContents()
	require.NoError(t, err)
	assert.Equal(t, []string{kSmall, kLarge}, cardTexts)

	require.NoError(t, page.UnrouteAll())
	require.NoError(t, page.Locator("#view-mode-btn").Click())
	waitVisible(t, page.Locator("table.keys-table"))
	require.NoError(t, page.Locator("#search-input").Fill(""))
	assert.Eventually(t, func() bool {
		v, e := page.Locator("#search-input").InputValue()
		return e == nil && v == ""
	}, 5*time.Second, 100*time.Millisecond)
}

func TestUI_FormatSelector(t *testing.T) {
	page := newPage(t)
	login(t, page, "admin", "testpass")

	// open new key form
	require.NoError(t, page.Locator(`button:has-text("New Key")`).Click())
	modal := page.Locator("#main-modal.active")
	waitVisible(t, modal)

	// check format options exist
	options, err := page.Locator(`select[name="format"] option`).All()
	require.NoError(t, err)
	assert.GreaterOrEqual(t, len(options), 5, "should have at least 5 format options")

	// close
	require.NoError(t, page.Locator("#main-modal .modal-close").Click())
	waitHidden(t, modal)
}

func TestUI_SyntaxHighlighting(t *testing.T) {
	page := newPage(t)
	login(t, page, "admin", "testpass")

	keyName := "e2e-ui/highlight"
	jsonValue := `{"key": "value"}`
	createKeyWithFormat(t, page, keyName, jsonValue, "json")

	modal := viewKey(t, page, keyName)
	highlightedCode := page.Locator(".highlighted-code")
	waitVisible(t, highlightedCode)

	// should have highlighted code
	highlighted, err := highlightedCode.IsVisible()
	require.NoError(t, err)
	assert.True(t, highlighted, "should have syntax highlighting for JSON")

	// cleanup
	require.NoError(t, page.Locator("#main-modal .modal-close").Click())
	waitHidden(t, modal)
	deleteKey(t, page, keyName)
}

func TestUI_SecretsNotConfiguredError(t *testing.T) {
	page := newPage(t)
	login(t, page, "admin", "testpass")

	// try to create a key with "secrets" in path when --secrets.key is not configured
	require.NoError(t, page.Locator(`button:has-text("New Key")`).Click())
	modal := page.Locator("#main-modal.active")
	waitVisible(t, modal)

	require.NoError(t, page.Locator(`input[name="key"]`).Fill("secrets/test-key"))
	require.NoError(t, page.Locator(`textarea[name="value"]`).Fill("test value"))
	require.NoError(t, page.Locator(`#modal-content button[type="submit"]`).Click())

	// should show error message in form
	errorMsg := page.Locator("#form-error")
	waitVisible(t, errorMsg)

	errorText, err := errorMsg.TextContent()
	require.NoError(t, err)
	assert.Contains(t, errorText, "Secrets not configured", "should show secrets not configured error")

	// close modal
	require.NoError(t, page.Locator("#main-modal .modal-close").Click())
	waitHidden(t, modal)
}
