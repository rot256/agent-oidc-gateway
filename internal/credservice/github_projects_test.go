package credservice

import (
	"errors"
	"maps"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

// TestGitHubProjectGrantCoversRead requests and approves github:projects:write on
// one project: it authorizes write and read on that project and nothing on
// another project or on a repository of the same name.
func TestGitHubProjectGrantCoversRead(t *testing.T) {
	cfg := concConfig(t)
	cfg.CredentialGroups["projects"] = []string{"github:projects:write acme/*"}
	cfg.Access["projects"] = &config.AccessEntry{Principals: []string{"user:approver-1"}}
	mgr := newConcManager(t, cfg)
	identity := newTestIdentity(t, mgr)

	res, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Identity: identity,
		Pairs: []PairInput{{Permission: githubpolicy.PermProjectsWrite, Target: "Acme/3"}}})
	if err != nil {
		t.Fatal(err)
	}
	approveRequest(t, mgr, res.RequestID)

	for _, p := range []struct{ perm, target string }{
		{githubpolicy.PermProjectsWrite, "acme/3"},
		{githubpolicy.PermProjectsRead, "acme/3"},
		{githubpolicy.PermProjectsRead, "ACME/3"},
	} {
		if _, err := mgr.Authorize(t.Context(), identity, concPair(t, p.perm, p.target)); err != nil {
			t.Errorf("Authorize(%s %s): %v", p.perm, p.target, err)
		}
	}
	for _, p := range []struct{ perm, target string }{
		{githubpolicy.PermProjectsRead, "acme/4"},
		{githubpolicy.PermProjectsWrite, "other/3"},
	} {
		var missing *MissingGrantError
		_, err := mgr.Authorize(t.Context(), identity, concPair(t, p.perm, p.target))
		if !errors.As(err, &missing) {
			t.Errorf("Authorize(%s %s) = %v, want a missing grant", p.perm, p.target, err)
			continue
		}
		if got := missing.MissingPairs()[0].String(); got != p.perm+" "+concPair(t, p.perm, p.target).Target.String() {
			t.Errorf("missing pair = %q", got)
		}
	}

	caps, err := mgr.Capabilities(t.Context(), identity)
	if err != nil {
		t.Fatal(err)
	}
	if len(caps.LiveGrants) != 1 {
		t.Fatalf("live grants = %+v", caps.LiveGrants)
	}
}

// TestGitHubProjectRequestRefusedWithoutRule refuses a project pair no rule
// covers, and a project pair under a github:* rule, which is about
// repositories.
func TestGitHubProjectRequestRefusedWithoutRule(t *testing.T) {
	mgr := newConcManager(t, concConfig(t))
	identity := newTestIdentity(t, mgr)
	_, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Identity: identity,
		Pairs: []PairInput{{Permission: githubpolicy.PermProjectsRead, Target: "acme/3"}}})
	var batch *batchError
	if !errors.As(err, &batch) {
		t.Fatalf("RequestAccess under github:* only = %v, want a refusal", err)
	}
}

// TestGitHubProjectStandingAccess gives standing access through an approval-free
// project rule, read included under a write rule.
func TestGitHubProjectStandingAccess(t *testing.T) {
	cfg := standingConfig(t)
	cfg.CredentialGroups["standing"] = append(cfg.CredentialGroups["standing"], "github:projects:write example/*")
	mgr, log := newStandingManager(t, cfg)
	identity := newTestIdentity(t, mgr)
	res, err := mgr.Authorize(t.Context(), identity, concPair(t, githubpolicy.PermProjectsRead, "example/9"))
	if err != nil {
		t.Fatalf("standing project read: %v", err)
	}
	waitStandingLog(t, log, res.GrantID, "standing", "github:projects:write example/*")
	noLiveGrants(t, mgr, identity)
	var missing *MissingGrantError
	if _, err := mgr.Authorize(t.Context(), identity, concPair(t, githubpolicy.PermProjectsWrite, "other/9")); !errors.As(err, &missing) {
		t.Fatalf("project outside the standing rule: %v", err)
	}
}

// TestGitHubProjectGrantSurvivesReload keeps a project grant over a reload that
// leaves GitHub's credentials alone, and ends it when the token changes.
func TestGitHubProjectGrantSurvivesReload(t *testing.T) {
	cfg := concConfig(t)
	cfg.CredentialGroups["projects"] = []string{"github:projects:read acme/*"}
	cfg.Access["projects"] = &config.AccessEntry{Principals: []string{"user:approver-1"}}
	mgr := newConcManager(t, cfg)
	identity := newTestIdentity(t, mgr)
	res, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Identity: identity,
		Pairs: []PairInput{{Permission: githubpolicy.PermProjectsRead, Target: "acme/1"}}})
	if err != nil {
		t.Fatal(err)
	}
	approveRequest(t, mgr, res.RequestID)
	pair := concPair(t, githubpolicy.PermProjectsRead, "acme/1")

	next := *mgr.core.cfg
	next.CredentialGroups = maps.Clone(next.CredentialGroups)
	next.CredentialGroups["signing"] = []string{"sign:commit"}
	if err := mgr.applyConfig(mgr.core, &next, nil); err != nil {
		t.Fatalf("reload: %v", err)
	}
	if _, err := mgr.Authorize(t.Context(), identity, pair); err != nil {
		t.Fatalf("project grant after an unrelated reload: %v", err)
	}

	rotated := next
	rotated.GitHub.Token = secret.New("rotated-token")
	if !pairBackingChanged(pair, &next, &rotated) {
		t.Fatal("a GitHub token change does not end project grants")
	}
	if pairBackingChanged(pair, &next, &next) {
		t.Fatal("an unchanged GitHub configuration ends project grants")
	}
}
