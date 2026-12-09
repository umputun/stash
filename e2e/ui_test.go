//go:build e2e

package e2e

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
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

	waitVisible(t, page.Locator("#sort-col-key"))
	require.NoError(t, page.Locator("#sort-col-key").Click())
	assert.Eventually(t, func() bool {
		s, e := page.Locator("th.col-key-name").GetAttribute("aria-sort")
		return e == nil && s == "descending"
	}, 5*time.Second, 100*time.Millisecond)
	assert.Equal(t, []string{kC, kB, kA}, rowOrder())
	assert.Contains(t, page.URL(), "sort=key")
	assert.Contains(t, page.URL(), "dir=desc")

	waitVisible(t, page.Locator("#sort-col-size"))
	require.NoError(t, page.Locator("#sort-col-size").Click())
	assert.Eventually(t, func() bool {
		s, e := page.Locator("th.col-key-size").GetAttribute("aria-sort")
		return e == nil && s == "descending"
	}, 5*time.Second, 100*time.Millisecond)
	assert.Equal(t, []string{kB, kC, kA}, rowOrder())

	waitVisible(t, page.Locator("#sort-col-size"))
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
		return !strings.Contains(page.URL(), "search=")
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

	sr := newSearchRace(prefix, kSmall, kLarge)
	defer sr.unlockSearches()
	defer sr.unlockViewMode()
	page.OnRequestFailed(sr.onRequestFailed)
	require.NoError(t, page.Route("**/web/keys*", sr.keysRoute))
	require.NoError(t, page.Route("**/web/view-mode*", sr.viewModeRoute))

	sr.checkHeldSearchesKeepSort(t, page)
	sr.checkViewModeBusy(t, page)
	sr.checkCardsSortSelect(t, page)

	require.NoError(t, page.UnrouteAll())
	require.NoError(t, page.Locator("#view-mode-btn").Click())
	waitVisible(t, page.Locator("table.keys-table"))
	require.NoError(t, page.Locator("#search-input").Fill(""))
	assert.Eventually(t, func() bool {
		return !strings.Contains(page.URL(), "search=")
	}, 5*time.Second, 100*time.Millisecond)
}

type searchRace struct {
	prefix          string
	small           string
	large           string
	mu              sync.Mutex
	releaseOnce     sync.Once
	viewModeOnce    sync.Once
	s1FailOnce      sync.Once
	s2FailOnce      sync.Once
	search1Started  chan struct{}
	search2Started  chan struct{}
	releaseSearches chan struct{}
	search1Failed   chan struct{}
	search2Failed   chan struct{}
	viewModeStarted chan struct{}
	releaseViewMode chan struct{}
	viewModeDone    chan struct{}
	search1Hit      bool
	search2Hit      bool
	viewModeHit     bool
	firstQuery      url.Values
}

func newSearchRace(prefix, small, large string) *searchRace {
	return &searchRace{prefix: prefix, small: small, large: large, search1Started: make(chan struct{}), search2Started: make(chan struct{}),
		releaseSearches: make(chan struct{}), search1Failed: make(chan struct{}), search2Failed: make(chan struct{}),
		viewModeStarted: make(chan struct{}), releaseViewMode: make(chan struct{}), viewModeDone: make(chan struct{})}
}

func (sr *searchRace) unlockSearches() { sr.releaseOnce.Do(func() { close(sr.releaseSearches) }) }

func (sr *searchRace) unlockViewMode() { sr.viewModeOnce.Do(func() { close(sr.releaseViewMode) }) }

func (sr *searchRace) onRequestFailed(req playwright.Request) {
	parsed, parseErr := url.Parse(req.URL())
	if parseErr != nil || !strings.HasSuffix(parsed.Path, "/web/keys") {
		return
	}
	switch parsed.Query().Get("search") {
	case "e2e-r":
		sr.s1FailOnce.Do(func() { close(sr.search1Failed) })
	case sr.prefix:
		sr.s2FailOnce.Do(func() { close(sr.search2Failed) })
	}
}

func (sr *searchRace) keysRoute(route playwright.Route) {
	parsed, parseErr := url.Parse(route.Request().URL())
	if parseErr != nil {
		_ = route.Continue()
		return
	}
	q := parsed.Query()
	sr.mu.Lock()
	if sr.firstQuery == nil {
		sr.firstQuery = q
	}
	isFirst := !sr.search1Hit && q.Get("search") == "e2e-r" && q.Get("sort") == "updated"
	isSecond := !sr.search2Hit && q.Get("search") == sr.prefix && q.Get("sort") == "updated"
	if isFirst {
		sr.search1Hit = true
	}
	if isSecond {
		sr.search2Hit = true
	}
	sr.mu.Unlock()
	switch {
	case isFirst:
		close(sr.search1Started)
		<-sr.releaseSearches
	case isSecond:
		close(sr.search2Started)
		<-sr.releaseSearches
	}
	_ = route.Continue()
}

func (sr *searchRace) viewModeRoute(route playwright.Route) {
	sr.mu.Lock()
	isFirstViewMode := !sr.viewModeHit
	if isFirstViewMode {
		sr.viewModeHit = true
	}
	sr.mu.Unlock()
	if isFirstViewMode {
		close(sr.viewModeStarted)
		<-sr.releaseViewMode
		_ = route.Continue()
		close(sr.viewModeDone)
		return
	}
	_ = route.Continue()
}

func (sr *searchRace) checkHeldSearchesKeepSort(t *testing.T, page playwright.Page) {
	t.Helper()
	require.NoError(t, page.Locator("#search-input").Fill("e2e-r"))
	waitSignal(t, sr.search1Started, "first search request did not start")

	require.NoError(t, page.Locator("#search-input").Fill(sr.prefix))
	waitSignal(t, sr.search2Started, "second search request did not start")

	require.NoError(t, page.Locator("#sort-col-size").Click())
	assert.Eventually(t, func() bool {
		s, e := page.Locator("th.col-key-size").GetAttribute("aria-sort")
		return e == nil && s == "descending"
	}, 5*time.Second, 100*time.Millisecond)

	sr.unlockSearches()
	for _, ch := range []chan struct{}{sr.search1Failed, sr.search2Failed} {
		waitSignal(t, ch, "held search request was not aborted")
	}

	assert.Contains(t, page.URL(), "sort=size")
	assert.Contains(t, page.URL(), "dir=desc")
	sortAttr, err := page.Locator("th.col-key-size").GetAttribute("aria-sort")
	require.NoError(t, err)
	assert.Equal(t, "descending", sortAttr)
	rows, err := page.Locator("table.keys-table tbody td.key-cell .key-text").AllTextContents()
	require.NoError(t, err)
	assert.Equal(t, []string{sr.large, sr.small}, rows)

	sr.mu.Lock()
	q := sr.firstQuery
	sr.mu.Unlock()
	for _, field := range []string{"search", "filter", "sort", "dir"} {
		assert.LessOrEqual(t, len(q[field]), 1, field)
	}
	assert.NotContains(t, page.URL(), "sort=updated")
}

func (sr *searchRace) checkViewModeBusy(t *testing.T, page playwright.Page) {
	t.Helper()
	require.NoError(t, page.Locator("#view-mode-btn").Click())
	waitSignal(t, sr.viewModeStarted, "view-mode POST did not start")
	busyAttr, err := page.Locator("#keys-table").GetAttribute("aria-busy")
	require.NoError(t, err)
	assert.Equal(t, "true", busyAttr)
	sortDisabled, err := page.Locator("#sort-col-key").IsDisabled()
	require.NoError(t, err)
	assert.True(t, sortDisabled, "sort controls should be visibly busy while view-mode POST is in flight")
	viewDisabled, err := page.Locator("#view-mode-btn").IsDisabled()
	require.NoError(t, err)
	assert.True(t, viewDisabled, "view-mode button should be busy while POST is in flight")

	sr.unlockViewMode()
	waitSignal(t, sr.viewModeDone, "view-mode route did not finish")
}

func (sr *searchRace) checkCardsSortSelect(t *testing.T, page playwright.Page) {
	t.Helper()
	waitVisible(t, page.Locator(".cards-container"))
	assert.Eventually(t, func() bool {
		disabled, e := page.Locator("#sort-select").IsDisabled()
		return e == nil && !disabled
	}, 5*time.Second, 100*time.Millisecond)
	_, err := page.Locator("#sort-select").SelectOption(playwright.SelectOptionValues{Values: playwright.StringSlice("key")})
	require.NoError(t, err)
	assert.Eventually(t, func() bool {
		return strings.Contains(page.URL(), "sort=key") && strings.Contains(page.URL(), "dir=asc")
	}, 5*time.Second, 100*time.Millisecond)
	cardTexts, err := page.Locator(".cards-container .key-text").AllTextContents()
	require.NoError(t, err)
	assert.Equal(t, []string{sr.small, sr.large}, cardTexts)
}

func waitSignal(t *testing.T, ch <-chan struct{}, msg string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal(msg)
	}
}

type heldRoute struct {
	match   func(playwright.Request) bool
	started chan struct{}
	resume  chan struct{}
	once    sync.Once
	hit     bool
}

func newHeldRoute(match func(playwright.Request) bool) *heldRoute {
	return &heldRoute{match: match, started: make(chan struct{}), resume: make(chan struct{})}
}

func (h *heldRoute) release() { h.once.Do(func() { close(h.resume) }) }

func (h *heldRoute) handle(route playwright.Route) {
	if !h.hit && h.match(route.Request()) {
		h.hit = true
		close(h.started)
		<-h.resume
	}
	_ = route.Continue()
}

func anyRequest(playwright.Request) bool { return true }

func isDelete(req playwright.Request) bool { return req.Method() == "DELETE" }

func abortRoute(t *testing.T, page playwright.Page, pattern string) <-chan struct{} {
	t.Helper()
	aborted := make(chan struct{})
	var once sync.Once
	require.NoError(t, page.Route(pattern, func(route playwright.Route) {
		once.Do(func() { close(aborted) })
		_ = route.Abort("failed")
	}))
	return aborted
}

func TestUI_BusyRecoveryKeyboardFocusAndWriteOverlap(t *testing.T) {
	page := newPage(t)
	login(t, page, "admin", "testpass")

	prefix := "e2e-busy/"
	kSmall := prefix + "alpha"
	kLarge := prefix + "beta"
	kDrop := prefix + "drop"
	createKey(t, page, kSmall, "tiny")
	createKey(t, page, kLarge, "much-larger-payload-value")
	createKey(t, page, kDrop, "to-be-deleted")
	defer cleanupKeys(t, page, prefix)

	_, err := page.Goto(baseURL + "/?search=" + url.QueryEscape(prefix))
	require.NoError(t, err)
	waitVisible(t, page.Locator("table.keys-table"))

	t.Run("keyboard enter preserves focus across busy disable and swap", func(t *testing.T) {
		checkKeyboardSortKeepsFocus(t, page)
	})

	t.Run("failed explicit transition clears busy state and resets cards sort select", func(t *testing.T) {
		checkFailedSortClearsBusy(t, page)
	})

	keys := busyKeys{prefix: prefix, small: kSmall, large: kLarge, drop: kDrop}
	t.Run("write swap during held sort clears busy and allows next sort", func(t *testing.T) {
		keys.checkDeleteDuringHeldSort(t, page)
	})

	t.Run("sort finishing before delete keeps new sort and removes deleted row", func(t *testing.T) {
		keys.checkSortBeforeHeldDelete(t, page)
	})
}

func checkKeyboardSortKeepsFocus(t *testing.T, page playwright.Page) {
	t.Helper()
	sortRoute := newHeldRoute(anyRequest)
	defer sortRoute.release()
	require.NoError(t, page.Route("**/web/sort*", sortRoute.handle))

	require.NoError(t, page.Locator("#sort-col-size").Focus())
	require.NoError(t, page.Keyboard().Press("Enter"))
	waitSignal(t, sortRoute.started, "keyboard sort request did not start")
	sortRoute.release()

	assert.Eventually(t, func() bool {
		s, e1 := page.Locator("th.col-key-size").GetAttribute("aria-sort")
		busy, e2 := page.Locator("#keys-table").GetAttribute("aria-busy")
		return e1 == nil && e2 == nil && s == "descending" && busy == ""
	}, 5*time.Second, 100*time.Millisecond)

	activeID, evalErr := page.Evaluate("document.activeElement ? document.activeElement.id : ''")
	require.NoError(t, evalErr)
	assert.Equal(t, "sort-col-size", activeID)
	require.NoError(t, page.UnrouteAll())
}

func checkFailedSortClearsBusy(t *testing.T, page playwright.Page) {
	t.Helper()
	aborted := abortRoute(t, page, "**/web/sort*")
	waitVisible(t, page.Locator("#sort-col-key"))
	require.NoError(t, page.Locator("#sort-col-key").Click())
	waitSignal(t, aborted, "failed sort route was not hit")
	assert.Eventually(t, func() bool {
		busy, e1 := page.Locator("#keys-table").GetAttribute("aria-busy")
		dis, e2 := page.Locator("#sort-col-key").IsDisabled()
		return e1 == nil && e2 == nil && busy == "" && !dis
	}, 5*time.Second, 100*time.Millisecond)
	require.NoError(t, page.UnrouteAll())

	require.NoError(t, page.Locator("#view-mode-btn").Click())
	waitVisible(t, page.Locator("#cards-sort-control"))
	cardsAborted := abortRoute(t, page, "**/web/sort*")

	_, selectErr := page.Locator("#sort-select").SelectOption(playwright.SelectOptionValues{Values: playwright.StringSlice("key")})
	require.NoError(t, selectErr)
	waitSignal(t, cardsAborted, "failed cards sort route was not hit")
	assert.Eventually(t, func() bool {
		busy, e1 := page.Locator("#keys-table").GetAttribute("aria-busy")
		val, e2 := page.Locator("#sort-select").InputValue()
		applied, e3 := page.Locator("#list-sort").InputValue()
		return e1 == nil && e2 == nil && e3 == nil && busy == "" && val == "size" && applied == "size"
	}, 5*time.Second, 100*time.Millisecond)
	require.NoError(t, page.UnrouteAll())
	require.NoError(t, page.Locator("#view-mode-btn").Click())
	waitVisible(t, page.Locator("table.keys-table"))
}

type busyKeys struct {
	prefix string
	small  string
	large  string
	drop   string
}

func (bk busyKeys) checkDeleteDuringHeldSort(t *testing.T, page playwright.Page) {
	t.Helper()
	delRoute, sortRoute := newHeldRoute(isDelete), newHeldRoute(anyRequest)
	defer delRoute.release()
	defer sortRoute.release()
	require.NoError(t, page.Route("**/web/keys/*", delRoute.handle))
	require.NoError(t, page.Route("**/web/sort*", sortRoute.handle))

	row := page.Locator(fmt.Sprintf(`tr:has-text(%q)`, bk.drop))
	waitVisible(t, row)
	require.NoError(t, row.Locator(".btn-danger").Click())
	waitVisible(t, page.Locator("#confirm-modal.active"))
	require.NoError(t, page.Locator("#confirm-delete-btn").Click())
	waitSignal(t, delRoute.started, "delete request did not start")

	require.NoError(t, page.Keyboard().Press("Escape"))
	waitHidden(t, page.Locator("#confirm-modal.active"))

	waitVisible(t, page.Locator("#sort-col-key"))
	require.NoError(t, page.Locator("#sort-col-key").Click())
	waitSignal(t, sortRoute.started, "sort request did not start")

	delRoute.release()
	waitHidden(t, row)
	sizeDisabledAfterDel, err := page.Locator("#sort-col-size").IsDisabled()
	require.NoError(t, err)
	assert.True(t, sizeDisabledAfterDel, "replacement sort control should remain disabled while preference POST is still held")
	busyAfterDel, err := page.Locator("#keys-table").GetAttribute("aria-busy")
	require.NoError(t, err)
	assert.Equal(t, "true", busyAfterDel)
	sortRoute.release()

	assert.Eventually(t, func() bool {
		busy, e1 := page.Locator("#keys-table").GetAttribute("aria-busy")
		dis, e2 := page.Locator("#sort-col-size").IsDisabled()
		return e1 == nil && e2 == nil && busy == "" && !dis
	}, 5*time.Second, 100*time.Millisecond)
	require.NoError(t, page.UnrouteAll())

	waitVisible(t, page.Locator("#sort-col-size"))
	require.NoError(t, page.Locator("#sort-col-size").Click())
	assert.Eventually(t, func() bool {
		return strings.Contains(page.URL(), "sort=size") && strings.Contains(page.URL(), "dir=desc")
	}, 5*time.Second, 100*time.Millisecond)
	rows, err := page.Locator("table.keys-table tbody td.key-cell .key-text").AllTextContents()
	require.NoError(t, err)
	assert.Equal(t, []string{bk.large, bk.small}, rows)
}

func (bk busyKeys) checkSortBeforeHeldDelete(t *testing.T, page playwright.Page) {
	t.Helper()
	kDrop2 := bk.prefix + "drop2"
	createKey(t, page, kDrop2, "to-be-deleted-late")
	waitVisible(t, page.Locator(fmt.Sprintf(`tr:has-text(%q)`, kDrop2)))

	delRoute, sortRoute := newHeldRoute(isDelete), newHeldRoute(anyRequest)
	defer delRoute.release()
	defer sortRoute.release()
	require.NoError(t, page.Route("**/web/keys/*", delRoute.handle))
	require.NoError(t, page.Route("**/web/sort*", sortRoute.handle))

	row := page.Locator(fmt.Sprintf(`tr:has-text(%q)`, kDrop2))
	require.NoError(t, row.Locator(".btn-danger").Click())
	waitVisible(t, page.Locator("#confirm-modal.active"))
	require.NoError(t, page.Locator("#confirm-delete-btn").Click())
	waitSignal(t, delRoute.started, "delete request did not start")

	require.NoError(t, page.Keyboard().Press("Escape"))
	waitHidden(t, page.Locator("#confirm-modal.active"))

	waitVisible(t, page.Locator("#sort-col-key"))
	require.NoError(t, page.Locator("#sort-col-key").Click())
	waitSignal(t, sortRoute.started, "sort request did not start")

	sortRoute.release()
	assert.Eventually(t, func() bool {
		return strings.Contains(page.URL(), "sort=key") && strings.Contains(page.URL(), "dir=asc")
	}, 5*time.Second, 100*time.Millisecond)

	delRoute.release()
	waitHidden(t, row)
	assert.Eventually(t, func() bool {
		rows, e := page.Locator("table.keys-table tbody td.key-cell .key-text").AllTextContents()
		return e == nil && len(rows) == 2 && rows[0] == bk.small && rows[1] == bk.large
	}, 5*time.Second, 100*time.Millisecond)
	assert.Contains(t, page.URL(), "sort=key")
	assert.Contains(t, page.URL(), "dir=asc")
	require.NoError(t, page.UnrouteAll())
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

func TestUI_DrawerFitsValueWidth(t *testing.T) {
	longKey, shortKey := "e2e-ui/drawer-long", "e2e-ui/drawer-short"
	takenKey := "e2e-ui/drawer-" + strings.Repeat("k", 140)
	var fields strings.Builder
	for i := range 60 {
		fmt.Fprintf(&fields, "  \"F%02d\": \"x\",\n", i)
	}
	longLine := `  "LONG_BEARER_TOKEN": "` + strings.Repeat("Z", 134) + `",`
	longValue := "{\n" + longLine + "\n" + fields.String() + "  \"SHORT\": \"x\"\n}"
	for key, value := range map[string]string{longKey: longValue, shortKey: `{"port": 8080}`, takenKey: `{"a": 1}`} {
		req, err := http.NewRequest(http.MethodPut, baseURL+"/kv/"+key, strings.NewReader(value))
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+apiToken)
		req.Header.Set("X-Stash-Format", "json")
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		require.Contains(t, []int{http.StatusOK, http.StatusCreated}, resp.StatusCode)
		t.Cleanup(func() { deleteKeyViaAPI(t, key) })
	}

	page := newPage(t)
	login(t, page, "admin", "testpass")

	drawerWidth := func(t *testing.T) float64 {
		box, err := page.Locator(".drawer").BoundingBox()
		require.NoError(t, err)
		return box.Width
	}
	openAt := func(t *testing.T, width int, key string) {
		require.NoError(t, page.SetViewportSize(width, 900))
		_, err := page.Goto(baseURL + "/")
		require.NoError(t, err)
		viewKey(t, page, key)
		waitVisible(t, page.Locator("#modal-content .highlighted-code"))
	}
	panelState := func(t *testing.T) map[string]any {
		state, err := page.Locator("#modal-content .value-content").Evaluate(`p => {
			p.scrollLeft = 40;
			return {fits: p.scrollWidth <= p.clientWidth, scrolledX: p.scrollLeft > 0, tall: p.scrollHeight > p.clientHeight};
		}`, nil)
		require.NoError(t, err)
		return state.(map[string]any)
	}

	t.Run("view fits a long line and edit keeps the width", func(t *testing.T) {
		openAt(t, 1920, longKey)
		viewWidth := drawerWidth(t)
		assert.Greater(t, viewWidth, 640.0)
		state := panelState(t)
		assert.Equal(t, true, state["tall"], "the fixture should scroll vertically")
		assert.Equal(t, true, state["fits"], "the longest line should fit without sideways scroll")

		_, err := page.ExpectResponse(regexp.MustCompile(`/web/keys/edit/`), func() error {
			return page.Locator(`#modal-content button:has-text("Edit")`).Click()
		}, playwright.PageExpectResponseOptions{Timeout: playwright.Float(15000)})
		require.NoError(t, err)
		waitVisible(t, page.Locator(`textarea[name="value"]`))
		assert.InDelta(t, viewWidth, drawerWidth(t), 1)
	})

	t.Run("long line is capped and the value panel scrolls both ways", func(t *testing.T) {
		openAt(t, 1280, longKey)
		assert.InDelta(t, 1280*0.92, drawerWidth(t), 1)
		state := panelState(t)
		assert.Equal(t, true, state["tall"], "the value panel should scroll vertically")
		assert.Equal(t, true, state["scrolledX"], "the same panel should scroll sideways past the cap")
	})

	t.Run("short value keeps the default width", func(t *testing.T) {
		openAt(t, 1920, shortKey)
		assert.InDelta(t, 640, drawerWidth(t), 1)
	})

	t.Run("long form error does not widen the drawer", func(t *testing.T) {
		require.NoError(t, page.SetViewportSize(1920, 900))
		_, err := page.Goto(baseURL + "/")
		require.NoError(t, err)
		require.NoError(t, page.Locator(`button:has-text("New Key")`).Click())
		waitVisible(t, page.Locator(`input[name="key"]`))
		require.NoError(t, page.Locator(`input[name="key"]`).Fill(takenKey))
		require.NoError(t, page.Locator(`textarea[name="value"]`).Fill("x"))
		require.NoError(t, page.Locator(`#modal-content button[type="submit"]`).Click())
		waitVisible(t, page.Locator("#form-error"))
		assert.InDelta(t, 640, drawerWidth(t), 1)
	})

	t.Run("mobile drawer takes the full width", func(t *testing.T) {
		openAt(t, 390, longKey)
		assert.InDelta(t, 390, drawerWidth(t), 1)
	})
}
