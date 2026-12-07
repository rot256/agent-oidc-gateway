package gitgw

import (
	"io"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

func TestGitTransportGrantScope(t *testing.T) {
	cfg := &config.Config{
		Instance: "git-test",
		Lifetimes: config.LifetimesConfig{
			Access: config.Duration(time.Hour),
		},
		CredentialGroups: map[string][]string{
			"github": {"github:* *"},
		},
		Access: map[string]*config.AccessEntry{
			"github": {Principals: []string{"user:approver"}},
		},
	}
	mgr, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), auditlog.New(io.Discard, 50), credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Close() })
	e := newConcEnvWithAuthorizer(t, githubpolicy.PushPolicy{}, mgr)
	ctx := t.Context()
	repo := concOwner + "/" + concRepo
	request, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token, "git")
	identity, err := mgr.Admit(request)
	if err != nil {
		t.Fatal(err)
	}
	grant := func(pairs ...credservice.PairInput) *credservice.RequestAccessResult {
		t.Helper()
		req, err := mgr.RequestAccess(ctx, credservice.RequestAccessInput{Identity: identity, Pairs: pairs})
		if err != nil || req.RequestID == "" {
			t.Fatalf("request access: %+v, %v", req, err)
		}
		view, err := mgr.ApprovePageView(ctx, req.RequestID)
		if err != nil {
			t.Fatalf("approve view: %v", err)
		}
		if _, err := mgr.ApproveRequest(credservice.WithApprovalTerms(ctx, view.Terms), req.RequestID, "approver", nil); err != nil {
			t.Fatalf("approve access: %v", err)
		}
		return req
	}

	// Start with a branch-read grant, then add a branch-write grant for
	// exactly one branch inside the identity's typed branch prefix.
	session := grant(credservice.PairInput{Permission: "github:read", Target: repo + "@main"})
	if out, err := e.lsRemote(session.SessionID); err == nil ||
		!strings.Contains(out, "missing github:read "+repo) ||
		!strings.Contains(out, "gw request github:read="+repo) {
		t.Fatalf("branch read unexpectedly admitted fetch or lacked hint: %v\n%s", err, out)
	}
	branch := identity.BranchPrefix().String() + "allowed"
	other := identity.BranchPrefix().String() + "other"
	grant(credservice.PairInput{Permission: "github:write", Target: repo + "@" + branch})

	oid := e.commit(e.mainOID, "agent change")
	ref := func(branch string) string { return "refs/heads/" + branch }
	out, err := concGit(e.local, e.clientEnv(session.SessionID), "push", "--quiet", e.url(), oid+":"+ref(branch), oid+":"+ref(other))
	if err == nil ||
		!strings.Contains(out, "missing github:write "+repo+"@"+other) ||
		!strings.Contains(out, "gw request github:write="+repo+"@"+other) {
		t.Fatalf("mixed-scope push was not denied for the ungranted branch: %v\n%s", err, out)
	}
	if got := e.upstreamPushLog(); len(got) != 0 {
		t.Fatalf("denied push changed upstream: %+v", got)
	}
	if out, err := e.push(session.SessionID, oid, ref(branch)); err != nil {
		t.Fatalf("push to granted branch: %v\n%s", err, out)
	}

	grant(
		credservice.PairInput{Permission: "github:write", Target: repo},
		credservice.PairInput{Permission: "github:read", Target: repo},
	)
	if out, err := e.push(session.SessionID, oid, ref(other)); err != nil {
		t.Fatalf("repo-wide push to other branch: %v\n%s", err, out)
	}
	if out, err := e.lsRemote(session.SessionID); err != nil || !strings.Contains(out, ref(other)) {
		t.Fatalf("repo-wide fetch: %v\n%s", err, out)
	}
	upstream := refsOf(t, e.upRepo)
	for _, name := range []string{branch, other} {
		if got := upstream[ref(name)]; got != oid {
			t.Errorf("upstream %s = %q, want %s", name, got, oid)
		}
	}
}
