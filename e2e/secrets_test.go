//go:build e2e

package e2e

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/playwright-community/playwright-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/umputun/stash/lib/stash"
)

// secrets tests run on separate server with --secrets.key enabled
const (
	secretsBaseURL  = "http://localhost:18081"
	secretsDBPath   = "/tmp/stash-e2e-secrets.db"
	secretsGitPath  = "/tmp/stash-e2e-secrets-git"
	secretsAuthFile = "e2e/testdata/auth-secrets.yml"
	secretsKey      = "e2e-test-secret-key-minimum-16-chars"
)

// startSecretsServer starts a separate server with secrets enabled
func startSecretsServer(t *testing.T) func() {
	t.Helper()

	// cleanup old data
	_ = os.Remove(secretsDBPath)
	_ = os.RemoveAll(secretsGitPath)

	cmd := exec.Command("/tmp/stash-e2e", "server",
		"--dbg",
		"--server.address=:18081",
		"--db="+secretsDBPath,
		"--auth.file="+secretsAuthFile,
		"--git.enabled",
		"--git.path="+secretsGitPath,
		"--secrets.key="+secretsKey,
	)
	cmd.Dir = ".."

	require.NoError(t, cmd.Start())
	require.NoError(t, waitForServer(secretsBaseURL+"/ping", 30*time.Second))

	return func() {
		_ = cmd.Process.Kill()
		_ = os.Remove(secretsDBPath)
		_ = os.RemoveAll(secretsGitPath)
	}
}

// ==================== Secrets Tests ====================

func TestSecrets_LockIconDisplayed(t *testing.T) {
	cleanup := startSecretsServer(t)
	defer cleanup()

	page := newPage(t)
	_, err := page.Goto(secretsBaseURL + "/login")
	require.NoError(t, err)

	require.NoError(t, page.Locator("#username").Fill("admin"))
	require.NoError(t, page.Locator("#password").Fill("testpass"))
	require.NoError(t, page.Locator(`button[type="submit"]`).Click())
	waitVisible(t, page.Locator(`h1:has-text("Stash")`))

	// create a secret key
	secretKeyName := "secrets/e2e-test"
	require.NoError(t, page.Locator(`button:has-text("New Key")`).Click())
	modal := page.Locator("#main-modal.active")
	waitVisible(t, modal)

	require.NoError(t, page.Locator(`input[name="key"]`).Fill(secretKeyName))
	require.NoError(t, page.Locator(`textarea[name="value"]`).Fill("secret value"))
	require.NoError(t, page.Locator(`#modal-content button[type="submit"]`).Click())
	waitHidden(t, modal)

	// verify lock icon is displayed
	keyCell := page.Locator(fmt.Sprintf(`td.key-cell:has-text(%q)`, secretKeyName))
	waitVisible(t, keyCell)

	lockIcon := keyCell.Locator(".lock-icon")
	visible, err := lockIcon.IsVisible()
	require.NoError(t, err)
	assert.True(t, visible, "lock icon should be displayed for secret keys")

	// cleanup - delete the key
	row := page.Locator(fmt.Sprintf(`tr:has-text(%q)`, secretKeyName))
	require.NoError(t, row.Locator(".btn-danger").Click())
	confirmModal := page.Locator("#confirm-modal")
	waitVisible(t, confirmModal)
	require.NoError(t, page.Locator("#confirm-delete-btn").Click())
	waitHidden(t, confirmModal)
}

func TestSecrets_RegularKeyNoLockIcon(t *testing.T) {
	cleanup := startSecretsServer(t)
	defer cleanup()

	page := newPage(t)
	_, err := page.Goto(secretsBaseURL + "/login")
	require.NoError(t, err)

	require.NoError(t, page.Locator("#username").Fill("admin"))
	require.NoError(t, page.Locator("#password").Fill("testpass"))
	require.NoError(t, page.Locator(`button[type="submit"]`).Click())
	waitVisible(t, page.Locator(`h1:has-text("Stash")`))

	// create a regular key (not a secret)
	keyName := "e2e-regular/no-lock"
	require.NoError(t, page.Locator(`button:has-text("New Key")`).Click())
	modal := page.Locator("#main-modal.active")
	waitVisible(t, modal)

	require.NoError(t, page.Locator(`input[name="key"]`).Fill(keyName))
	require.NoError(t, page.Locator(`textarea[name="value"]`).Fill("regular value"))
	submitBtn := page.Locator(`#modal-content button[type="submit"]`)
	waitVisible(t, submitBtn)
	require.NoError(t, submitBtn.Click())
	waitHidden(t, modal)
	// wait for key to appear in table (positive confirmation HTMX swap completed)
	waitVisible(t, page.Locator(fmt.Sprintf(`td.key-cell:has-text(%q)`, keyName)))

	// verify no lock icon
	keyCell := page.Locator(fmt.Sprintf(`td.key-cell:has-text(%q)`, keyName))
	waitVisible(t, keyCell)

	lockIcon := keyCell.Locator(".lock-icon")
	visible, err := lockIcon.IsVisible()
	require.NoError(t, err)
	assert.False(t, visible, "lock icon should NOT be displayed for regular keys")

	// cleanup
	row := page.Locator(fmt.Sprintf(`tr:has-text(%q)`, keyName))
	require.NoError(t, row.Locator(".btn-danger").Click())
	confirmModal := page.Locator("#confirm-modal")
	waitVisible(t, confirmModal)
	require.NoError(t, page.Locator("#confirm-delete-btn").Click())
	waitHidden(t, confirmModal)
}

func TestSecrets_UserWithoutSecretsPermissionCannotSee(t *testing.T) {
	cleanup := startSecretsServer(t)
	defer cleanup()

	// create secret as admin
	adminPage := newPage(t)
	_, err := adminPage.Goto(secretsBaseURL + "/login")
	require.NoError(t, err)

	require.NoError(t, adminPage.Locator("#username").Fill("admin"))
	require.NoError(t, adminPage.Locator("#password").Fill("testpass"))
	require.NoError(t, adminPage.Locator(`button[type="submit"]`).Click())
	waitVisible(t, adminPage.Locator(`h1:has-text("Stash")`))

	secretKeyName := "secrets/e2e-hidden"
	require.NoError(t, adminPage.Locator(`button:has-text("New Key")`).Click())
	modal := adminPage.Locator("#main-modal.active")
	waitVisible(t, modal)

	require.NoError(t, adminPage.Locator(`input[name="key"]`).Fill(secretKeyName))
	require.NoError(t, adminPage.Locator(`textarea[name="value"]`).Fill("hidden secret"))
	require.NoError(t, adminPage.Locator(`#modal-content button[type="submit"]`).Click())
	waitHidden(t, modal)

	// verify admin can see it
	keyCell := adminPage.Locator(fmt.Sprintf(`td.key-cell:has-text(%q)`, secretKeyName))
	waitVisible(t, keyCell)
	visible, err := keyCell.IsVisible()
	require.NoError(t, err)
	assert.True(t, visible, "admin should see the secret key")

	// login as user without secrets permission
	page := newPage(t)
	_, err = page.Goto(secretsBaseURL + "/login")
	require.NoError(t, err)

	require.NoError(t, page.Locator("#username").Fill("noSecrets"))
	require.NoError(t, page.Locator("#password").Fill("testpass"))
	require.NoError(t, page.Locator(`button[type="submit"]`).Click())
	waitVisible(t, page.Locator(`h1:has-text("Stash")`))

	// wait for key list container to be visible (page stabilized)
	// note: when no keys visible, there's no table - just empty state in #keys-table div
	waitVisible(t, page.Locator("#keys-table"))

	// user without secrets permission should NOT see the secret key
	keyCellNoSecrets := page.Locator(fmt.Sprintf(`td.key-cell:has-text(%q)`, secretKeyName))
	visible, err = keyCellNoSecrets.IsVisible()
	require.NoError(t, err)
	assert.False(t, visible, "user without secrets permission should NOT see secret keys")

	// cleanup as admin
	row := adminPage.Locator(fmt.Sprintf(`tr:has-text(%q)`, secretKeyName))
	require.NoError(t, row.Locator(".btn-danger").Click())
	confirmModal := adminPage.Locator("#confirm-modal")
	waitVisible(t, confirmModal)
	require.NoError(t, adminPage.Locator("#confirm-delete-btn").Click())
	waitHidden(t, confirmModal)
}

func TestSecrets_CardViewLockIcon(t *testing.T) {
	cleanup := startSecretsServer(t)
	defer cleanup()

	page := newPage(t)
	_, err := page.Goto(secretsBaseURL + "/login")
	require.NoError(t, err)

	require.NoError(t, page.Locator("#username").Fill("admin"))
	require.NoError(t, page.Locator("#password").Fill("testpass"))
	require.NoError(t, page.Locator(`button[type="submit"]`).Click())
	waitVisible(t, page.Locator(`h1:has-text("Stash")`))

	// create a secret key
	secretKeyName := "secrets/e2e-card"
	require.NoError(t, page.Locator(`button:has-text("New Key")`).Click())
	modal := page.Locator("#main-modal.active")
	waitVisible(t, modal)

	require.NoError(t, page.Locator(`input[name="key"]`).Fill(secretKeyName))
	require.NoError(t, page.Locator(`textarea[name="value"]`).Fill("secret for card view"))
	require.NoError(t, page.Locator(`#modal-content button[type="submit"]`).Click())
	waitHidden(t, modal)

	// switch to card view
	require.NoError(t, page.Locator(`button[title="Toggle view mode"]`).Click())
	cardsContainer := page.Locator(".cards-container")
	waitVisible(t, cardsContainer)

	// verify lock icon in card view
	card := page.Locator(fmt.Sprintf(`.key-card:has-text(%q)`, secretKeyName))
	waitVisible(t, card)

	lockIcon := card.Locator(".lock-icon")
	visible, err := lockIcon.IsVisible()
	require.NoError(t, err)
	assert.True(t, visible, "lock icon should be displayed in card view for secret keys")

	// switch back to table view for cleanup
	require.NoError(t, page.Locator(`button[title="Toggle view mode"]`).Click())
	waitVisible(t, page.Locator("table"))

	// cleanup
	row := page.Locator(fmt.Sprintf(`tr:has-text(%q)`, secretKeyName))
	require.NoError(t, row.Locator(".btn-danger").Click())
	confirmModal := page.Locator("#confirm-modal")
	waitVisible(t, confirmModal)
	require.NoError(t, page.Locator("#confirm-delete-btn").Click())
	waitHidden(t, confirmModal)
}

func TestSecrets_FilterToggle(t *testing.T) {
	cleanup := startSecretsServer(t)
	defer cleanup()

	page := newPage(t)
	_, err := page.Goto(secretsBaseURL + "/login")
	require.NoError(t, err)

	require.NoError(t, page.Locator("#username").Fill("admin"))
	require.NoError(t, page.Locator("#password").Fill("testpass"))
	require.NoError(t, page.Locator(`button[type="submit"]`).Click())
	waitVisible(t, page.Locator(`h1:has-text("Stash")`))

	// create a regular key
	regularKeyName := "regular/filter-test"
	require.NoError(t, page.Locator(`button:has-text("New Key")`).Click())
	modal := page.Locator("#main-modal.active")
	waitVisible(t, modal)
	require.NoError(t, page.Locator(`input[name="key"]`).Fill(regularKeyName))
	require.NoError(t, page.Locator(`textarea[name="value"]`).Fill("regular value"))
	require.NoError(t, page.Locator(`#modal-content button[type="submit"]`).Click())
	waitHidden(t, modal)
	// wait for key to appear in table (positive confirmation HTMX swap completed)
	waitVisible(t, page.Locator(fmt.Sprintf(`td.key-cell:has-text(%q)`, regularKeyName)))

	// create a secret key
	secretKeyName := "secrets/filter-test"
	require.NoError(t, page.Locator(`button:has-text("New Key")`).Click())
	waitVisible(t, modal)
	require.NoError(t, page.Locator(`input[name="key"]`).Fill(secretKeyName))
	require.NoError(t, page.Locator(`textarea[name="value"]`).Fill("secret value"))
	require.NoError(t, page.Locator(`#modal-content button[type="submit"]`).Click())
	waitHidden(t, modal)
	// wait for key to appear in table (positive confirmation HTMX swap completed)
	waitVisible(t, page.Locator(fmt.Sprintf(`td.key-cell:has-text(%q)`, secretKeyName)))

	filterAll := page.Locator("#filter-all")
	filterSecrets := page.Locator("#filter-secrets")
	filterKeys := page.Locator("#filter-keys")
	waitVisible(t, filterAll)
	pressed, err := filterAll.GetAttribute("aria-pressed")
	require.NoError(t, err)
	assert.Equal(t, "true", pressed, "default filter should be All")

	regularCell := page.Locator(fmt.Sprintf(`td.key-cell:has-text(%q)`, regularKeyName))
	secretCell := page.Locator(fmt.Sprintf(`td.key-cell:has-text(%q)`, secretKeyName))
	waitVisible(t, regularCell)
	waitVisible(t, secretCell)

	require.NoError(t, filterSecrets.Click())
	assert.Eventually(t, func() bool {
		p, e := page.Locator("#filter-secrets").GetAttribute("aria-pressed")
		return e == nil && p == "true"
	}, 5*time.Second, 100*time.Millisecond, "filter should switch to Secrets")

	secretVisible, err := secretCell.IsVisible()
	require.NoError(t, err)
	assert.True(t, secretVisible, "secret key should be visible in Secrets filter")

	regularVisible, err := regularCell.IsVisible()
	require.NoError(t, err)
	assert.False(t, regularVisible, "regular key should NOT be visible in Secrets filter")

	waitVisible(t, filterKeys)
	require.NoError(t, filterKeys.Click())
	assert.Eventually(t, func() bool {
		p, e := page.Locator("#filter-keys").GetAttribute("aria-pressed")
		return e == nil && p == "true"
	}, 5*time.Second, 100*time.Millisecond, "filter should switch to Keys")

	regularVisible, err = regularCell.IsVisible()
	require.NoError(t, err)
	assert.True(t, regularVisible, "regular key should be visible in Keys filter")

	secretVisible, err = secretCell.IsVisible()
	require.NoError(t, err)
	assert.False(t, secretVisible, "secret key should NOT be visible in Keys filter")

	waitVisible(t, filterAll)
	require.NoError(t, filterAll.Click())
	assert.Eventually(t, func() bool {
		p, e := page.Locator("#filter-all").GetAttribute("aria-pressed")
		return e == nil && p == "true"
	}, 5*time.Second, 100*time.Millisecond, "filter should switch back to All")

	waitVisible(t, regularCell)
	waitVisible(t, secretCell)

	// cleanup - delete both keys
	for _, key := range []string{regularKeyName, secretKeyName} {
		row := page.Locator(fmt.Sprintf(`tr:has-text(%q)`, key))
		require.NoError(t, row.Locator(".btn-danger").Click())
		confirmModal := page.Locator("#confirm-modal")
		waitVisible(t, confirmModal)
		require.NoError(t, page.Locator("#confirm-delete-btn").Click())
		waitHidden(t, confirmModal)
		waitHidden(t, row)
	}
}

func TestSecrets_HeldFilterBusyBeforeSort(t *testing.T) {
	cleanup := startSecretsServer(t)
	defer cleanup()

	page := newPage(t)
	_, err := page.Goto(secretsBaseURL + "/login")
	require.NoError(t, err)

	require.NoError(t, page.Locator("#username").Fill("admin"))
	require.NoError(t, page.Locator("#password").Fill("testpass"))
	require.NoError(t, page.Locator(`button[type="submit"]`).Click())
	waitVisible(t, page.Locator(`h1:has-text("Stash")`))

	createEntry := func(key, value string) {
		require.NoError(t, page.Locator(`button:has-text("New Key")`).Click())
		modal := page.Locator("#main-modal.active")
		waitVisible(t, modal)
		require.NoError(t, page.Locator(`input[name="key"]`).Fill(key))
		require.NoError(t, page.Locator(`textarea[name="value"]`).Fill(value))
		require.NoError(t, page.Locator(`#modal-content button[type="submit"]`).Click())
		waitHidden(t, modal)
	}

	regularKey := "e2e-filter-sort/regular"
	smallSecret := "secrets/e2e-filter-sort/small"
	largeSecret := "secrets/e2e-filter-sort/large"
	createEntry(regularKey, "plain-regular-value-should-not-appear")
	createEntry(smallSecret, "tiny")
	createEntry(largeSecret, "much-larger-secret-payload-for-size-sort")

	var (
		mu             sync.Mutex
		releaseOnce    sync.Once
		secretsStarted = make(chan struct{})
		releaseSecrets = make(chan struct{})
		secretsDone    = make(chan struct{})
		secretsHit     bool
	)
	unlockSecrets := func() { releaseOnce.Do(func() { close(releaseSecrets) }) }
	defer unlockSecrets()

	require.NoError(t, page.Route("**/web/secrets-filter*", func(route playwright.Route) {
		parsed, parseErr := url.Parse(route.Request().URL())
		if parseErr == nil && parsed.Query().Get("filter") == "secretsonly" {
			mu.Lock()
			first := !secretsHit
			if first {
				secretsHit = true
			}
			mu.Unlock()
			if first {
				close(secretsStarted)
				<-releaseSecrets
				_ = route.Continue()
				close(secretsDone)
				return
			}
		}
		_ = route.Continue()
	}))

	require.NoError(t, page.Locator("#filter-secrets").Click())
	select {
	case <-secretsStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("secrets filter request did not start")
	}

	busyAttr, err := page.Locator("#keys-table").GetAttribute("aria-busy")
	require.NoError(t, err)
	assert.Equal(t, "true", busyAttr)
	sizeDisabled, err := page.Locator("#sort-col-size").IsDisabled()
	require.NoError(t, err)
	assert.True(t, sizeDisabled, "Size sort button should be disabled while Secrets filter is in flight")
	allDisabled, err := page.Locator("#filter-all").IsDisabled()
	require.NoError(t, err)
	assert.True(t, allDisabled, "other filter buttons should be disabled while Secrets filter is in flight")
	searchDisabled, err := page.Locator("#search-input").IsDisabled()
	require.NoError(t, err)
	assert.False(t, searchDisabled, "search input should stay enabled while Secrets filter is in flight")

	_, err = page.Evaluate(`() => {
		window.__deferredSearch = false;
		document.body.addEventListener('htmx:beforeRequest', (evt) => {
			if (evt.detail.elt && evt.detail.elt.id === 'search-input' && evt.defaultPrevented) {
				window.__deferredSearch = true;
			}
		});
	}`)
	require.NoError(t, err)
	require.NoError(t, page.Locator("#search-input").Fill("e2e-filter-sort/"))
	assert.Eventually(t, func() bool {
		v, e := page.Evaluate("window.__deferredSearch")
		return e == nil && v == true
	}, 5*time.Second, 50*time.Millisecond, "debounced search should be deferred while Secrets filter is held")
	unlockSecrets()
	select {
	case <-secretsDone:
	case <-time.After(5 * time.Second):
		t.Fatal("secrets filter route did not finish")
	}

	assert.Eventually(t, func() bool {
		p, e1 := page.Locator("#filter-secrets").GetAttribute("aria-pressed")
		dis, e2 := page.Locator("#sort-col-size").IsDisabled()
		return e1 == nil && e2 == nil && p == "true" && !dis &&
			strings.Contains(page.URL(), "filter=secretsonly") &&
			strings.Contains(page.URL(), "search=e2e-filter-sort")
	}, 5*time.Second, 100*time.Millisecond)

	waitVisible(t, page.Locator("#sort-col-size"))
	require.NoError(t, page.Locator("#sort-col-size").Click())
	assert.Eventually(t, func() bool {
		return strings.Contains(page.URL(), "filter=secretsonly") &&
			strings.Contains(page.URL(), "sort=size") &&
			strings.Contains(page.URL(), "dir=desc")
	}, 5*time.Second, 100*time.Millisecond)

	pressed, err := page.Locator("#filter-secrets").GetAttribute("aria-pressed")
	require.NoError(t, err)
	assert.Equal(t, "true", pressed)
	sortAttr, err := page.Locator("th.col-key-size").GetAttribute("aria-sort")
	require.NoError(t, err)
	assert.Equal(t, "descending", sortAttr)
	rows, err := page.Locator("table.keys-table tbody td.key-cell .key-text").AllTextContents()
	require.NoError(t, err)
	assert.Equal(t, []string{largeSecret, smallSecret}, rows)
	require.NoError(t, page.UnrouteAll())

	_, err = page.Goto(secretsBaseURL + "/")
	require.NoError(t, err)
	waitVisible(t, page.Locator("table.keys-table"))
	pressed, err = page.Locator("#filter-secrets").GetAttribute("aria-pressed")
	require.NoError(t, err)
	assert.Equal(t, "true", pressed, "persisted secrets filter should survive bare index load")
	sortAttr, err = page.Locator("th.col-key-size").GetAttribute("aria-sort")
	require.NoError(t, err)
	assert.Equal(t, "descending", sortAttr, "persisted sort mode should survive bare index load")
}

func TestSecrets_ScopedSecretsAccess(t *testing.T) {
	cleanup := startSecretsServer(t)
	defer cleanup()

	// create secrets as admin in different paths
	adminPage := newPage(t)
	_, err := adminPage.Goto(secretsBaseURL + "/login")
	require.NoError(t, err)

	require.NoError(t, adminPage.Locator("#username").Fill("admin"))
	require.NoError(t, adminPage.Locator("#password").Fill("testpass"))
	require.NoError(t, adminPage.Locator(`button[type="submit"]`).Click())
	waitVisible(t, adminPage.Locator(`h1:has-text("Stash")`))

	// create secret in app/secrets/ (appSecrets user should see)
	appSecretKey := "app/secrets/e2e-scoped"
	require.NoError(t, adminPage.Locator(`button:has-text("New Key")`).Click())
	modal := adminPage.Locator("#main-modal.active")
	waitVisible(t, modal)
	require.NoError(t, adminPage.Locator(`input[name="key"]`).Fill(appSecretKey))
	require.NoError(t, adminPage.Locator(`textarea[name="value"]`).Fill("app secret"))
	require.NoError(t, adminPage.Locator(`#modal-content button[type="submit"]`).Click())
	waitHidden(t, modal)

	// create secret in secrets/ (appSecrets user should NOT see)
	globalSecretKey := "secrets/e2e-global"
	require.NoError(t, adminPage.Locator(`button:has-text("New Key")`).Click())
	waitVisible(t, modal)
	require.NoError(t, adminPage.Locator(`input[name="key"]`).Fill(globalSecretKey))
	require.NoError(t, adminPage.Locator(`textarea[name="value"]`).Fill("global secret"))
	require.NoError(t, adminPage.Locator(`#modal-content button[type="submit"]`).Click())
	waitHidden(t, modal)

	// login as appSecrets user
	page := newPage(t)
	_, err = page.Goto(secretsBaseURL + "/login")
	require.NoError(t, err)

	require.NoError(t, page.Locator("#username").Fill("appSecrets"))
	require.NoError(t, page.Locator("#password").Fill("testpass"))
	require.NoError(t, page.Locator(`button[type="submit"]`).Click())
	waitVisible(t, page.Locator(`h1:has-text("Stash")`))

	// wait for table to load
	waitVisible(t, page.Locator("table"))

	// appSecrets should see app/secrets/e2e-scoped (may need a short wait for data)
	appKeyCell := page.Locator(fmt.Sprintf(`td.key-cell:has-text(%q)`, appSecretKey))
	assert.Eventually(t, func() bool {
		vis, e := appKeyCell.IsVisible()
		return e == nil && vis
	}, 5*time.Second, 100*time.Millisecond, "appSecrets user should see app/secrets/* key")

	// appSecrets should NOT see secrets/e2e-global (check immediately - it should never appear)
	globalKeyCell := page.Locator(fmt.Sprintf(`td.key-cell:has-text(%q)`, globalSecretKey))
	visible, err := globalKeyCell.IsVisible()
	require.NoError(t, err)
	assert.False(t, visible, "appSecrets user should NOT see secrets/* key")

	// cleanup as admin - reload page first to ensure fresh state
	_, err = adminPage.Goto(secretsBaseURL + "/")
	require.NoError(t, err)
	waitVisible(t, adminPage.Locator("table"))

	for _, key := range []string{appSecretKey, globalSecretKey} {
		row := adminPage.Locator(fmt.Sprintf(`tr:has-text(%q)`, key))
		deleteBtn := row.Locator(".btn-danger")
		vis, err := deleteBtn.IsVisible()
		if err != nil || !vis {
			continue // key might already be deleted or not visible
		}
		require.NoError(t, deleteBtn.Click())
		confirmModal := adminPage.Locator("#confirm-modal")
		waitVisible(t, confirmModal)
		require.NoError(t, adminPage.Locator("#confirm-delete-btn").Click())
		waitHidden(t, confirmModal)
		// wait for row to disappear before next iteration
		waitHidden(t, row)
	}
}

func TestSecrets_EditSecretValue(t *testing.T) {
	cleanup := startSecretsServer(t)
	defer cleanup()

	page := newPage(t)
	_, err := page.Goto(secretsBaseURL + "/login")
	require.NoError(t, err)

	require.NoError(t, page.Locator("#username").Fill("admin"))
	require.NoError(t, page.Locator("#password").Fill("testpass"))
	require.NoError(t, page.Locator(`button[type="submit"]`).Click())
	waitVisible(t, page.Locator(`h1:has-text("Stash")`))

	// create a secret key
	secretKeyName := "secrets/e2e-edit-test"
	originalValue := "original-secret-value"
	require.NoError(t, page.Locator(`button:has-text("New Key")`).Click())
	modal := page.Locator("#main-modal.active")
	waitVisible(t, modal)

	require.NoError(t, page.Locator(`input[name="key"]`).Fill(secretKeyName))
	require.NoError(t, page.Locator(`textarea[name="value"]`).Fill(originalValue))
	require.NoError(t, page.Locator(`#modal-content button[type="submit"]`).Click())
	waitHidden(t, modal)

	// wait for key to appear
	row := page.Locator(fmt.Sprintf(`tr:has-text(%q)`, secretKeyName))
	waitVisible(t, row)

	// click edit button
	editBtn := row.Locator(".btn-edit")
	waitVisible(t, editBtn)
	require.NoError(t, editBtn.Click())
	waitVisible(t, modal)

	// verify original value is shown
	textarea := page.Locator(`textarea[name="value"]`)
	val, err := textarea.InputValue()
	require.NoError(t, err)
	assert.Equal(t, originalValue, val, "edit form should show original decrypted value")

	// update the value
	updatedValue := "updated-secret-value"
	require.NoError(t, textarea.Fill(updatedValue))
	require.NoError(t, page.Locator(`#modal-content button[type="submit"]`).Click())
	waitHidden(t, modal)

	// verify update by clicking the key cell to open view modal
	keyCell := row.Locator("td.key-cell")
	waitVisible(t, keyCell)
	require.NoError(t, keyCell.Click())
	waitVisible(t, modal)

	// check the displayed value contains updated value
	modalContent := page.Locator("#modal-content")
	text, err := modalContent.TextContent()
	require.NoError(t, err)
	assert.Contains(t, text, updatedValue, "view modal should show updated secret value")

	// close modal
	require.NoError(t, page.Keyboard().Press("Escape"))
	waitHidden(t, modal)

	// cleanup
	require.NoError(t, row.Locator(".btn-danger").Click())
	confirmModal := page.Locator("#confirm-modal")
	waitVisible(t, confirmModal)
	require.NoError(t, page.Locator("#confirm-delete-btn").Click())
	waitHidden(t, confirmModal)
}

func TestSecrets_History(t *testing.T) {
	cleanup := startSecretsServer(t)
	defer cleanup()

	page := newPage(t)
	_, err := page.Goto(secretsBaseURL + "/login")
	require.NoError(t, err)

	require.NoError(t, page.Locator("#username").Fill("admin"))
	require.NoError(t, page.Locator("#password").Fill("testpass"))
	require.NoError(t, page.Locator(`button[type="submit"]`).Click())
	waitVisible(t, page.Locator(`h1:has-text("Stash")`))

	// create a secret key with initial value
	secretKeyName := "secrets/e2e-history-test"
	initialValue := "initial-secret"
	require.NoError(t, page.Locator(`button:has-text("New Key")`).Click())
	modal := page.Locator("#main-modal.active")
	waitVisible(t, modal)

	require.NoError(t, page.Locator(`input[name="key"]`).Fill(secretKeyName))
	require.NoError(t, page.Locator(`textarea[name="value"]`).Fill(initialValue))
	submitBtn := page.Locator(`#modal-content button[type="submit"]`)
	waitVisible(t, submitBtn)
	require.NoError(t, submitBtn.Click())
	waitHidden(t, modal)
	// wait for key to appear in table (positive confirmation HTMX swap completed)
	row := page.Locator(fmt.Sprintf(`tr:has-text(%q)`, secretKeyName))
	waitVisible(t, row)

	// update the secret to create history
	editBtn := row.Locator(".btn-edit")
	waitVisible(t, editBtn)
	require.NoError(t, editBtn.Click())
	waitVisible(t, modal)

	updatedValue := "updated-secret"
	require.NoError(t, page.Locator(`textarea[name="value"]`).Fill(updatedValue))
	require.NoError(t, page.Locator(`#modal-content button[type="submit"]`).Click())
	waitHidden(t, modal)

	// open view modal by clicking the key cell
	keyCell := row.Locator("td.key-cell")
	waitVisible(t, keyCell)
	require.NoError(t, keyCell.Click())
	waitVisible(t, modal)

	// click history button
	historyBtn := modal.Locator(`button:has-text("History")`)
	waitVisible(t, historyBtn)
	require.NoError(t, historyBtn.Click())

	// wait for history table to load
	historyTable := page.Locator(".history-table")
	waitVisible(t, historyTable)

	// verify history shows multiple entries (at least 2 - create and update)
	historyEntries := page.Locator(".history-table tbody tr")
	count, err := historyEntries.Count()
	require.NoError(t, err)
	assert.GreaterOrEqual(t, count, 2, "should have at least 2 history entries (create + update)")

	// close modal
	require.NoError(t, page.Keyboard().Press("Escape"))
	waitHidden(t, modal)

	// cleanup
	require.NoError(t, row.Locator(".btn-danger").Click())
	confirmModal := page.Locator("#confirm-modal")
	waitVisible(t, confirmModal)
	require.NoError(t, page.Locator("#confirm-delete-btn").Click())
	waitHidden(t, confirmModal)
}

func TestZK_InSecretsPath(t *testing.T) {
	// ZK-encrypted values in secrets paths should show both lock and shield icons,
	// and edit button should be hidden (ZK takes precedence over server encryption)
	cleanup := startSecretsServer(t)
	defer cleanup()

	// create a valid ZK-encrypted value using ZKCrypto
	zk, err := stash.NewZKCrypto([]byte("e2e-test-passphrase"))
	require.NoError(t, err)
	zkValueBytes, err := zk.Encrypt([]byte("my-api-key-value"))
	require.NoError(t, err)

	// create a ZK-encrypted key via API using token auth
	zkKey := "secrets/zk-api-key"
	zkValue := string(zkValueBytes)

	req, err := http.NewRequest(http.MethodPut, secretsBaseURL+"/kv/"+zkKey, strings.NewReader(zkValue))
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer e2e-secrets-token-12345")

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode, "should create ZK key via API")

	// login to UI
	page := newPage(t)
	_, err = page.Goto(secretsBaseURL + "/login")
	require.NoError(t, err)

	require.NoError(t, page.Locator("#username").Fill("admin"))
	require.NoError(t, page.Locator("#password").Fill("testpass"))
	require.NoError(t, page.Locator(`button[type="submit"]`).Click())
	waitVisible(t, page.Locator(`h1:has-text("Stash")`))

	// wait for key to appear in table
	row := page.Locator(fmt.Sprintf(`tr:has-text(%q)`, zkKey))
	waitVisible(t, row)

	keyCell := row.Locator("td.key-cell")
	waitVisible(t, keyCell)

	// verify both icons are visible
	lockIcon := keyCell.Locator(".lock-icon")
	lockVisible, err := lockIcon.IsVisible()
	require.NoError(t, err)
	assert.True(t, lockVisible, "lock icon should be visible for secrets path")

	zkIcon := keyCell.Locator(".zk-lock-icon")
	zkVisible, err := zkIcon.IsVisible()
	require.NoError(t, err)
	assert.True(t, zkVisible, "ZK shield icon should be visible for ZK-encrypted value")

	// verify edit button is hidden (ZK values cannot be edited on server)
	editBtn := row.Locator(".btn-edit")
	editVisible, err := editBtn.IsVisible()
	require.NoError(t, err)
	assert.False(t, editVisible, "edit button should be hidden for ZK-encrypted values")

	// cleanup - delete via API
	req, err = http.NewRequest(http.MethodDelete, secretsBaseURL+"/kv/"+zkKey, http.NoBody)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer e2e-secrets-token-12345")

	resp, err = http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusNoContent, resp.StatusCode, "should delete ZK key via API")
}
