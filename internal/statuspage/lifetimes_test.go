package statuspage

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

// lifetimePages serves the status pages for a config whose rule for the
// openai secret has bounds, under the gateway-wide 12h idle timeout. It
// returns the service and a signed-in GET of a page.
func lifetimePages(t *testing.T, bounds config.LifetimeBounds) (*credservice.Manager, func(string) string) {
	t.Helper()
	uiAuth := &stubUIAuth{sub: "approver-1"}
	log := auditlog.New(&bytes.Buffer{}, 50)
	cfg := testStatusConfig()
	cfg.Secrets = map[string]secretpolicy.SecretConfig{
		"openai": {
			Value:        secret.New("sk-test"),
			Destinations: []string{"https://api.openai.com"},
			Inject:       secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
		},
	}
	cfg.CredentialGroups["capped"] = []string{"token:use openai@https://api.openai.com"}
	cfg.Access["capped"] = &config.AccessEntry{Principals: []string{"user:approver-1"}, Lifetimes: bounds}
	svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Close() })
	ts, client := newStatusTLSServer(t, NewHandler(svc, uiAuth, log, "gw1"))
	cookie := signIn(t, client, ts.URL, uiAuth)
	get := func(path string) string {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, ts.URL+path, nil)
		req.AddCookie(cookie)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return string(body)
	}
	return svc, get
}

// TestApprovalAndSessionPagesShowTheMaximumLifetime renders a grant under a
// rule with a 30m default and 1h maximum: the approval page says how far
// use can extend it, and the agents page when it ends at the latest.
func TestApprovalAndSessionPagesShowTheMaximumLifetime(t *testing.T) {
	svc, get := lifetimePages(t, config.LifetimeBounds{
		Idle: new(config.Lifetime(30 * time.Minute)),
		Max:  new(config.Lifetime(time.Hour)),
	})
	identity := newUIIdentity(t, svc)
	res, err := svc.RequestAccess(context.Background(), credservice.RequestAccessInput{Identity: identity,
		Pairs: []credservice.PairInput{{Permission: "token:use", Target: "https://api.openai.com"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	page := get("/approve/" + res.RequestID)
	for _, want := range []string{`class="pill">30m Idle</span>`, "Extends on use, up to the maximum lifetime of 1h from approval."} {
		if !strings.Contains(page, want) {
			t.Errorf("approval page lacks %q", want)
		}
	}

	view, err := svc.ApprovePageView(t.Context(), res.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	approved, err := svc.ApproveRequest(approveCtx(t.Context(), view), res.RequestID, "approver-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	deadline := approved.ExpiresAt.Add(30 * time.Minute)
	agents := get("/")
	want := "Expires " + displayDate(approved.ExpiresAt) + ", no later than " + displayDate(deadline)
	if !strings.Contains(agents, want) {
		t.Errorf("agents page lacks %q", want)
	}
}

// TestMaximumBelowTheGatewayIdleShowsAFixedGrant renders a grant under a
// rule with only a 1h maximum, below the gateway-wide 12h idle timeout: the
// grant ends 1h after approval however it is used, so both pages show it
// as fixed, not as extending on use.
func TestMaximumBelowTheGatewayIdleShowsAFixedGrant(t *testing.T) {
	svc, get := lifetimePages(t, config.LifetimeBounds{Max: new(config.Lifetime(time.Hour))})
	identity := newUIIdentity(t, svc)
	res, err := svc.RequestAccess(context.Background(), credservice.RequestAccessInput{Identity: identity,
		Pairs: []credservice.PairInput{{Permission: "token:use", Target: "https://api.openai.com"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	page := get("/approve/" + res.RequestID)
	if !strings.Contains(page, `class="pill">1h Fixed</span>`) || strings.Contains(page, "Idle</span>") || strings.Contains(page, "Extends on use") {
		t.Errorf("approval page must show a fixed 1h grant:\n%s", page)
	}
	view, err := svc.ApprovePageView(t.Context(), res.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	approved, err := svc.ApproveRequest(approveCtx(t.Context(), view), res.RequestID, "approver-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	agents := get("/")
	if !strings.Contains(agents, `class="pill">1h Fixed</span>`) || strings.Contains(agents, "Idle</span>") ||
		strings.Contains(agents, "no later than") || !strings.Contains(agents, "Expires "+displayDate(approved.ExpiresAt)) {
		t.Errorf("agents page must show a fixed 1h grant:\n%s", agents)
	}
}
