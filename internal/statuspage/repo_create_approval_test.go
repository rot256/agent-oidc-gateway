package statuspage

import (
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/idp"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

// A repository to create does not exist yet, so the gateway has no
// repository identity to verify: the approval page shows what will be
// created and can be approved, and the Agents page lists the grant.
func TestApprovePageApprovesRepoCreate(t *testing.T) {
	cfg := &config.Config{
		Instance:         "test",
		Lifetimes:        config.LifetimesConfig{LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(time.Hour))}},
		CredentialGroups: map[string][]string{"create": {"github:repos:create acme public template"}},
		Access: map[string]*config.AccessEntry{
			"create":                   {Principals: []string{"user:approver-1"}},
			config.BuiltinPermSessions: {Principals: []string{"user:approver-1"}},
		},
	}
	svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), auditlog.New(io.Discard, 20))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	req, err := svc.RequestAccess(t.Context(), credservice.RequestAccessInput{Identity: newUIIdentity(t, svc),
		Pairs: []credservice.PairInput{{Permission: githubpolicy.PermReposCreate, Target: "Acme/New-Service public template=acme/base"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandler(svc, &stubUIAuth{}, nil, "test", WithBaseURL("https://ui.example.internal"))
	w := httptest.NewRecorder()
	if err := h.createSession(w, "https://idp.example.com", idp.User{Sub: "approver-1"}); err != nil {
		t.Fatal(err)
	}
	cookie := w.Result().Cookies()[0]
	get := func(path string) string {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "https://ui.example.internal"+path, nil)
		r.AddCookie(cookie)
		resp := httptest.NewRecorder()
		h.ServeHTTP(resp, r)
		if resp.Code != http.StatusOK {
			t.Fatalf("GET %s: %d %s", path, resp.Code, resp.Body)
		}
		return resp.Body.String()
	}
	body := get("/approve/" + req.RequestID)
	text := html.UnescapeString(body)
	for _, want := range []string{"GitHub Repos Create", "<bdi>acme/new-service</bdi>", "Visibility Public: anyone can see it", "Copied from template <code><bdi>acme/base</bdi></code>", `type="submit">Approve</button>`} {
		if !strings.Contains(text, want) {
			t.Errorf("approval page lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "identity could not be verified") {
		t.Fatalf("approval page asks to verify a repository that does not exist yet:\n%s", text)
	}

	view, err := svc.ApprovePageView(t.Context(), req.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	post := httptest.NewRequest(http.MethodPost, "https://ui.example.internal/approve/"+req.RequestID+"/continue",
		strings.NewReader(url.Values{"csrf_token": {extractCSRF(t, body)}, "approval_terms": {view.Terms}, "request_nonce": {view.RequestNonce}}.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.Header.Set("Origin", "https://ui.example.internal")
	post.AddCookie(cookie)
	resp := httptest.NewRecorder()
	h.ServeHTTP(resp, post)
	if resp.Code != http.StatusOK || !strings.Contains(resp.Body.String(), "Access Approved") {
		t.Fatalf("approval POST: %d %s", resp.Code, resp.Body)
	}
	if agents := html.UnescapeString(get("/")); !strings.Contains(agents, "GitHub Repos Create") || !strings.Contains(agents, "<bdi>acme/new-service</bdi>") {
		t.Fatalf("Agents page does not list the creation grant:\n%s", agents)
	}
}
