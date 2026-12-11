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

// TestApprovalAndSessionPagesShowTheMaximumLifetime renders a grant under a
// rule with a 30m default and 1h maximum: the approval page says how far
// use can extend it, and the agents page when it ends at the latest.
func TestApprovalAndSessionPagesShowTheMaximumLifetime(t *testing.T) {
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
	cfg.Access["capped"] = &config.AccessEntry{
		Principals: []string{"user:approver-1"},
		Lifetimes: config.LifetimeBounds{
			Idle: new(config.Lifetime(30 * time.Minute)),
			Max:  new(config.Lifetime(time.Hour)),
		},
	}
	svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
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
