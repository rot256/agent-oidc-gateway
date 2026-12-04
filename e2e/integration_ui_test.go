//go:build e2e

package e2e_test

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/chromedp"

	"github.com/rot256/agent-oidc-gateway/internal/mcpserver"
)

func (f *integration) denyApproval(t *testing.T, request mcpserver.RequestAccessOutput) {
	t.Helper()
	ctx := f.pocket.bobCtx
	signInViaPocketID(t, ctx, request.ApproveURL, f.uiURL)
	waitForBodyText(t, ctx, "not allowed", 10*time.Second)
	disabled, err := chromedp.Run(ctx, chromedp.Evaluate[bool](
		`document.querySelector('form[action$="/continue"] button').disabled`))
	if err != nil || !disabled {
		t.Fatal("approval button remained enabled for an unauthorized user")
	}
	form := loadIntegrationForm(t, ctx, request.ApproveURL, "form[action$='/continue']", "", "")
	if got := submitIntegrationForm(t, ctx, form); got != http.StatusForbidden {
		t.Errorf("unauthorized approval returned HTTP %d, want 403", got)
	}
}

func (f *integration) approve(t *testing.T, request mcpserver.RequestAccessOutput) {
	t.Helper()
	ctx := f.pocket.aliceCtx
	if err := chromedp.Do(ctx, chromedp.Navigate(request.ApproveURL)); err != nil {
		t.Fatal(err)
	}
	waitAndClickButton(t, ctx, "Approve", 10*time.Second)
	waitForBodyText(t, ctx, "approved", 10*time.Second)
}

func (f *integration) clickRevokeGrant(t *testing.T, session, permission string) {
	t.Helper()
	ctx := f.pocket.aliceCtx
	if err := chromedp.Do(ctx, chromedp.Navigate(f.uiURL+"/")); err != nil {
		t.Fatal(err)
	}
	clicked, err := chromedp.Run(ctx, chromedp.Evaluate[bool](fmt.Sprintf(`(() => {
		const form = (%s)(document, 'form[action="/revoke/grant"]', %q, %q);
		if (!form) return false;
		form.querySelector('button').click();
		return true;
	})()`, selectIntegrationForm, session, permission)))
	if err != nil || !clicked {
		t.Fatalf("find grant revoke button: %v", err)
	}
	waitForBodyText(t, ctx, "Sessions", 10*time.Second)
	// The click starts navigation. Wait for the target row to disappear before
	// issuing another backend request.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		present, err := chromedp.Run(ctx, chromedp.Evaluate[bool](fmt.Sprintf(
			`Boolean((%s)(document, 'form[action="/revoke/grant"]', %q, %q))`,
			selectIntegrationForm, session, permission)))
		if err == nil && !present {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("grant still displayed after revocation")
}

func (f *integration) revokeAll(t *testing.T) {
	t.Helper()
	ctx := f.pocket.aliceCtx
	if err := chromedp.Do(ctx, chromedp.Navigate(f.uiURL+"/")); err != nil {
		t.Fatal(err)
	}
	waitAndClickButton(t, ctx, "Revoke all", 10*time.Second)
	waitForBodyText(t, ctx, "No active sessions", 10*time.Second)
}

const selectIntegrationForm = `(doc, selector, sid, permission) =>
	Array.from(doc.querySelectorAll(selector)).find(form =>
		(!sid || form.elements.session_id?.value === sid) &&
		(!permission || Array.from(form.closest('.gblock').querySelectorAll('.perm'))
			.some(p => p.textContent.trim() === permission)))`

type integrationForm struct {
	Action string `json:"action"`
	Body   string `json:"body"`
}

// These are the same forms the browser renders. Fetching and posting them in
// the signed-in page lets concurrency tests use separate, one-use CSRF tokens
// without navigating that page away from other workers.
func loadIntegrationForm(t *testing.T, ctx context.Context, pageURL, selector, sid, permission string) integrationForm {
	t.Helper()
	form, err := chromedp.Run(ctx, chromedp.Evaluate[integrationForm](fmt.Sprintf(`(async () => {
		const res = await fetch(%q);
		if (!res.ok) return {};
		const doc = new DOMParser().parseFromString(await res.text(), 'text/html');
		const form = (%s)(doc, %q, %q, %q);
		if (!form) return {};
		return {
			action: form.getAttribute('action'),
			body: new URLSearchParams(new FormData(form)).toString()
		};
	})()`, pageURL, selectIntegrationForm, selector, sid, permission), chromedp.EvalAwaitPromise))
	if err != nil || form.Action == "" || !strings.Contains(form.Body, "csrf_token=") {
		t.Fatalf("load status form %s: %v", selector, err)
	}
	return form
}

func submitIntegrationForm(t *testing.T, ctx context.Context, form integrationForm) int {
	t.Helper()
	status, err := chromedp.Run(ctx, chromedp.Evaluate[int](fmt.Sprintf(`(async () => {
		const response = await fetch(%q, {
			method: 'POST',
			headers: {'Content-Type': 'application/x-www-form-urlencoded'},
			body: %q
		});
		await response.text();
		return response.status;
	})()`, form.Action, form.Body), chromedp.EvalAwaitPromise))
	if err != nil {
		t.Fatalf("submit status form: %v", err)
	}
	return status
}
