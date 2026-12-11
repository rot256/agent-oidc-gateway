package gitgw

import (
	"io"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

// When policy refuses Contents write on main, the push refusal says to ask
// the human and names the agent's own branches, which a rule allows, with
// the command to add them. A branch the policy allows keeps the plain hint.
func TestRefusedPushNamesAllowedAlternative(t *testing.T) {
	cfg := &config.Config{
		Instance:  "git-refused-alternative-test",
		Lifetimes: config.LifetimesConfig{LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(time.Hour))}},
		CredentialGroups: map[string][]string{
			"own": {
				"github:contents:read *",
				"github:contents:write " + concOwner + "/*@agent/{agent}/*",
				"github:contents:write " + concOwner + "/*@release",
			},
		},
		Access: map[string]*config.AccessEntry{
			"own": {Principals: []string{"user:approver"}},
		},
	}
	mgr, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), auditlog.New(io.Discard, 50), credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Close() })
	repo := concOwner + "/" + concRepo
	e := newConcEnvWithAuthorizer(t, mgr)
	ctx := t.Context()
	request, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token, "writer")
	identity, err := mgr.Admit(request)
	if err != nil {
		t.Fatal(err)
	}
	own := repo + "@" + identity.BranchPrefix().String() + "*"
	req, err := mgr.RequestAccess(ctx, credservice.RequestAccessInput{Identity: identity, Pairs: []credservice.PairInput{
		{Permission: "github:contents:read", Target: repo},
		{Permission: "github:contents:write", Target: own},
	}})
	if err != nil || req.RequestID == "" {
		t.Fatalf("request access: %+v, %v", req, err)
	}
	view, err := mgr.ApprovePageView(ctx, req.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.ApproveRequest(credservice.WithRequestNonce(credservice.WithApprovalTerms(ctx, view.Terms), view.RequestNonce), req.RequestID, "approver", nil); err != nil {
		t.Fatal(err)
	}

	next := e.commit(e.mainOID, "change")
	out, err := e.push(req.SessionID, next, "refs/heads/main")
	want := "missing github:contents:write " + repo + "@main; gateway policy does not allow it: ask the human, or use github:contents:write " +
		own + " instead (run: gw add 'github:contents:write=" + own + "')"
	if err == nil || !strings.Contains(out, want) {
		t.Fatalf("refused push to main: %v\n%s\nwant %q", err, out, want)
	}
	out, err = e.push(req.SessionID, next, "refs/heads/release")
	if err == nil || !strings.Contains(out, "missing github:contents:write "+repo+"@release; run: gw add 'github:contents:write="+repo+"@release'") {
		t.Fatalf("requestable push to release: %v\n%s", err, out)
	}
}
