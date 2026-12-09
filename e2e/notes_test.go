//go:build e2e

package e2e

import (
	"fmt"
	"io"
	"net/http"
	"regexp"
	"testing"

	"github.com/playwright-community/playwright-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNotes_EditHistoryAndRestore(t *testing.T) {
	page := newPage(t)
	login(t, page, "admin", "testpass")

	keyName := "e2e-notes/lifecycle"
	require.NoError(t, page.Locator(`button:has-text("New Key")`).Click())
	waitVisible(t, page.Locator(`input[name="key"]`))
	require.NoError(t, page.Locator(`input[name="key"]`).Fill(keyName))
	require.NoError(t, page.Locator(`textarea[name="value"]`).Fill("value"))
	require.NoError(t, page.Locator(`textarea[name="notes"]`).Fill("first note"))
	submitForm(t, page, "/web/keys")
	row := page.Locator(fmt.Sprintf(`tr:has-text(%q)`, keyName))
	waitVisible(t, row.Locator(".notes-icon"))

	require.NoError(t, row.Locator(".btn-edit").Click())
	notesInput := page.Locator(`textarea[name="notes"]`)
	waitVisible(t, notesInput)
	text, err := notesInput.InputValue()
	require.NoError(t, err)
	assert.Equal(t, "first note", text)
	require.NoError(t, notesInput.Fill("second note"))
	submitForm(t, page, "/web/keys/")

	modal := viewKeyByText(t, page, keyName)
	notesDisplay := modal.Locator(".notes-display")
	waitVisible(t, notesDisplay)
	text, err = notesDisplay.TextContent()
	require.NoError(t, err)
	assert.Equal(t, "second note", text)

	require.NoError(t, modal.Locator(`button:has-text("History")`).Click())
	notesCells := page.Locator(".history-table .notes-cell")
	waitVisible(t, notesCells.First())
	cells, err := notesCells.AllTextContents()
	require.NoError(t, err)
	assert.Equal(t, []string{"second note", "first note"}, cells)

	require.NoError(t, page.Locator(`button:has-text("Restore")`).Last().Click())
	waitHidden(t, modal)
	assert.Equal(t, "first note", apiGet(t, "/notes/"+keyName))

	deleteKey(t, page, keyName)
}

func TestNotes_ZKKeyNotesOnlyEdit(t *testing.T) {
	page := newPage(t)
	login(t, page, "admin", "testpass")

	keyName := "e2e-notes/zk"
	zkValue := createValidZKValue(t, "secret")
	createZKKeyViaAPI(t, keyName, zkValue)
	t.Cleanup(func() { deleteKeyViaAPI(t, keyName) })
	_, err := page.Reload()
	require.NoError(t, err)

	modal := viewKeyByText(t, page, keyName)
	editNotesBtn := modal.Locator("#edit-notes-btn")
	waitVisible(t, editNotesBtn)
	require.NoError(t, editNotesBtn.Click())
	notesInput := page.Locator(`#notes-form textarea[name="notes"]`)
	waitVisible(t, notesInput)
	require.NoError(t, notesInput.Fill("key lives in vault"))
	resp, err := page.ExpectResponse(regexp.MustCompile(`/web/notes/`), func() error {
		return page.Locator("#save-notes-btn").Click()
	}, playwright.PageExpectResponseOptions{Timeout: playwright.Float(15000)})
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.Status())
	waitHidden(t, modal)

	assert.Equal(t, "key lives in vault", apiGet(t, "/notes/"+keyName))
	assert.Equal(t, zkValue, apiGet(t, "/kv/"+keyName))
}

func submitForm(t *testing.T, page playwright.Page, path string) {
	t.Helper()
	submitBtn := page.Locator(`#modal-content button[type="submit"]`)
	waitVisible(t, submitBtn)
	resp, err := page.ExpectResponse(regexp.MustCompile(regexp.QuoteMeta(path)), func() error {
		return submitBtn.Click()
	}, playwright.PageExpectResponseOptions{Timeout: playwright.Float(15000)})
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.Status())
	waitHidden(t, page.Locator("#main-modal.active"))
}

func apiGet(t *testing.T, path string) string {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, baseURL+path, http.NoBody)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+apiToken)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return string(body)
}
