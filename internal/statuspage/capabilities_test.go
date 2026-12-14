package statuspage

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/idp"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

func TestApprovalAndAgentsPageCapabilityRendering(t *testing.T) {
	cfg := testStatusConfig()
	cfg.Capabilities = map[string]config.CapabilityConfig{
		"repo-full": {
			Description: "Push to any branch and manage pull requests.",
			Pairs: []string{
				"github:contents:write={repo}",
				"github:pull-requests:write={repo}",
				"sign:commit",
			},
		},
	}
	cfg.CredentialGroups["repo-full-acme"] = []string{"repo-full acme/*"}
	cfg.Access["repo-full-acme"] = &config.AccessEntry{Principals: []string{"user:approver-1"}}

	withDefaultMain := credservice.WithGitHubRepoIdentityResolver(func(_ context.Context, slug string) (githubpolicy.RepoIdentity, error) {
		return githubpolicy.RepoIdentity{ID: githubrepo.ID(slug), DefaultBranch: "main"}, nil
	})
	svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), auditlog.New(io.Discard, 20), withDefaultMain)
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	id := newUIIdentity(t, svc)
	req, err := svc.RequestAccess(t.Context(), credservice.RequestAccessInput{
		Identity: id,
		Pairs:    []credservice.PairInput{{Permission: "repo-full", Target: "acme/widgets"}},
	})
	if err != nil || req.Status != credservice.RequestPending {
		t.Fatalf("RequestAccess = %+v, %v", req, err)
	}

	h := NewHandler(svc, &stubUIAuth{}, auditlog.New(io.Discard, 20), "gw1", WithBaseURL("https://ui.example"))
	w := httptest.NewRecorder()
	if err := h.createSession(w, "https://idp.example", idp.User{Sub: "approver-1", Username: "approver-1"}); err != nil {
		t.Fatal(err)
	}
	cookie := w.Result().Cookies()[0]
	get := func(path string) string {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "https://ui.example"+path, nil)
		r.AddCookie(cookie)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d\n%s", path, rec.Code, rec.Body.String())
		}
		return rec.Body.String()
	}

	// 1. Approval page: collapsed by default, warnings visible outside <details>, no permission counts.
	approveHTML := get("/approve/" + req.RequestID)
	detailsIdx := strings.Index(approveHTML, `<details class="capability-details">`)
	if detailsIdx < 0 {
		t.Fatalf("approval page missing collapsed <details class=\"capability-details\">:\n%s", approveHTML)
	}
	if strings.Contains(approveHTML, `<details class="capability-details" open`) {
		t.Fatal("capability details must be collapsed by default")
	}
	beforeDetails := approveHTML[:detailsIdx]
	afterDetails := approveHTML[detailsIdx:]

	for _, want := range []string{
		`Client <bdi>test-agent</bdi>`,
		`<bdi>repo-full</bdi>`,
		`<code class="target"><bdi>acme/widgets</bdi></code>`,
		`<bdi>Push to any branch and manage pull requests.</bdi>`,
		`Can reach the default branch.`,
		`Can approve pull requests as the gateway&#39;s GitHub account.`,
	} {
		if !strings.Contains(beforeDetails, want) {
			t.Errorf("collapsed summary before <details> missing %q:\n%s", want, beforeDetails)
		}
	}
	for _, want := range []string{
		`<summary>Show permissions</summary>`,
		`Pull Requests Write`,
		`Sign Commits`,
	} {
		if !strings.Contains(afterDetails, want) {
			t.Errorf("expanded capability details missing %q:\n%s", want, afterDetails)
		}
	}
	for _, forbidden := range []string{"3 permissions", "permissions ("} {
		if strings.Contains(approveHTML, forbidden) {
			t.Errorf("approval page must not show permission counts (%q)", forbidden)
		}
	}

	// 2. Approve, then verify Agents page renders grouped capability collapsed by default.
	view, err := svc.ApprovePageView(t.Context(), req.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ApproveRequest(approveCtx(t.Context(), view), req.RequestID, "approver-1", nil); err != nil {
		t.Fatal(err)
	}
	agentsHTML := get("/")
	for _, want := range []string{
		`<bdi>test-agent</bdi>`,
		`<bdi>repo-full</bdi>`,
		`<code class="target"><bdi>acme/widgets</bdi></code>`,
		`<details class="capability-details">`,
		`<summary>Show permissions</summary>`,
	} {
		if !strings.Contains(agentsHTML, want) {
			t.Errorf("agents page missing %q:\n%s", want, agentsHTML)
		}
	}
	if strings.Contains(agentsHTML, `>Partial<`) {
		t.Fatal("complete capability should not be marked Partial")
	}

	// 3. Revoke one grant of the capability: Agents page marks it Partial without numbers and names the ended pair.
	snap, err := svc.StatusSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var signGrantID string
	for _, g := range snap.Sessions[0].Grants {
		if len(g.Pairs) > 0 && g.Pairs[0].Permission == "sign:commit" {
			signGrantID = g.ID
		}
	}
	if signGrantID == "" {
		t.Fatal("sign:commit grant not found")
	}
	if err := svc.RevokeGrant(t.Context(), snap.Sessions[0].ID, signGrantID, "approver-1", nil); err != nil {
		t.Fatal(err)
	}
	partialHTML := get("/")
	for _, want := range []string{
		`<span class="pill warning">Partial</span>`,
		`Ended: <code><bdi>sign:commit</bdi></code>`,
	} {
		if !strings.Contains(partialHTML, want) {
			t.Errorf("agents page after partial revoke missing %q:\n%s", want, partialHTML)
		}
	}
	if strings.Contains(partialHTML, "2 of 3") {
		t.Fatal("partial capability must not show numeric counts")
	}
}
