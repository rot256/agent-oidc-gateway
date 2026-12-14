package credservice

import (
	"errors"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

func repoCreatePair(t *testing.T, raw string) grants.Pair {
	t.Helper()
	pair, err := grants.ParsePair(githubpolicy.PermReposCreate, raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	return pair
}

// A github:repos:create pair names a repository that does not exist: it is
// requested, approved and authorized without a repository lookup, and the
// grant ends when it is spent.
func TestRepoCreateGrantIsSpentOnce(t *testing.T) {
	cfg := testConfig()
	cfg.CredentialGroups = map[string][]string{"create": {"github:repos:create acme/agent-* public"}}
	cfg.Access = map[string]*config.AccessEntry{"create": {Principals: []string{"user:approver-1"}}}
	mgr, _ := reloadTestCore(t, cfg)
	_, identity := enrollTestPeer(t, mgr)
	ctx := t.Context()
	res, err := mgr.RequestAccess(ctx, RequestAccessInput{Identity: identity, Pairs: []PairInput{
		{Permission: githubpolicy.PermReposCreate, Target: "Acme/Agent-Tool public"},
		{Permission: githubpolicy.PermReposCreate, Target: "acme/agent-other"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	approved := approveRequest(t, mgr, res.RequestID)
	if len(approved.GrantIDs) != 2 {
		t.Fatalf("grants: %v", approved.GrantIDs)
	}
	pair := repoCreatePair(t, "acme/agent-tool public")
	auth, err := mgr.Authorize(ctx, identity, pair)
	if err != nil {
		t.Fatal(err)
	}
	if auth.RepoID != 0 || auth.Approver != "approver-1" {
		t.Fatalf("authorization: repo ID %d, approver %q", auth.RepoID, auth.Approver)
	}
	// The grant covers exactly what was approved.
	if _, err := mgr.Authorize(ctx, identity, repoCreatePair(t, "acme/agent-tool")); !errors.As(err, new(*MissingGrantError)) {
		t.Fatalf("private creation under a public grant: %v", err)
	}

	auth.SpendGrant(ctx)
	if _, err := mgr.Authorize(ctx, identity, pair); !errors.As(err, new(*MissingGrantError)) {
		t.Fatalf("spent grant still authorizes: %v", err)
	}
	// Spending one grant leaves the others.
	if _, err := mgr.Authorize(ctx, identity, repoCreatePair(t, "acme/agent-other")); err != nil {
		t.Fatalf("other creation grant: %v", err)
	}
	auth.SpendGrant(ctx) // a spent grant is left alone
}

func TestRepoCreateReloadChecksGrantsAgainstRules(t *testing.T) {
	cfg := testConfig()
	cfg.CredentialGroups = map[string][]string{"create": {"github:repos:create acme public", "github:read acme/*"}}
	cfg.Access = map[string]*config.AccessEntry{"create": {Principals: []string{"user:approver-1"}}}
	mgr, core := reloadTestCore(t, cfg)
	peer, identity := enrollTestPeer(t, mgr)
	ctx := t.Context()
	res, err := mgr.RequestAccess(ctx, RequestAccessInput{Identity: identity, Pairs: []PairInput{
		{Permission: githubpolicy.PermReposCreate, Target: "acme/kept"},
		{Permission: githubpolicy.PermReposCreate, Target: "acme/dropped public"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	approveRequest(t, mgr, res.RequestID)
	kept, dropped := repoCreatePair(t, "acme/kept"), repoCreatePair(t, "acme/dropped public")
	keptUse, err := mgr.Authorize(ctx, identity, kept)
	if err != nil {
		t.Fatal(err)
	}
	droppedUse, err := mgr.Authorize(ctx, identity, dropped)
	if err != nil {
		t.Fatal(err)
	}

	// The rule no longer allows public repositories.
	next := *cfg
	next.CredentialGroups = map[string][]string{"create": {"github:repos:create acme"}}
	if err := mgr.applyConfig(core, &next, nil); err != nil {
		t.Fatal(err)
	}
	if !isClosed(droppedUse.Done) || isClosed(keptUse.Done) {
		t.Fatal("reload did not end only the creation grant the rules no longer cover")
	}
	fresh := admitTestPeer(t, mgr, peer)
	if _, err := mgr.Authorize(ctx, fresh, dropped); err == nil {
		t.Fatal("dropped creation grant survived the reload")
	}
	if after, err := mgr.Authorize(ctx, fresh, kept); err != nil || after.GrantID != keptUse.GrantID {
		t.Fatalf("kept creation grant: %+v, %v", after, err)
	}
}

// Under an approval-free rule creation is standing access: no request or
// grant, and spending changes nothing.
func TestRepoCreateStandingIsNotSpent(t *testing.T) {
	cfg := testConfig()
	cfg.CredentialGroups = map[string][]string{"create": {"github:repos:create acme/{agent}-*"}}
	cfg.Access = map[string]*config.AccessEntry{"create": {None: true}}
	mgr, _ := reloadTestCore(t, cfg)
	_, identity := enrollTestPeer(t, mgr)
	agent := identity.principal().Name()
	pair := repoCreatePair(t, "acme/"+agent+"-x")
	auth, err := mgr.Authorize(t.Context(), identity, pair)
	if err != nil {
		t.Fatal(err)
	}
	if auth.Approver != "policy:standing" {
		t.Fatalf("approver %q", auth.Approver)
	}
	auth.SpendGrant(t.Context())
	if _, err := mgr.Authorize(t.Context(), identity, pair); err != nil {
		t.Fatalf("standing access after a creation: %v", err)
	}
	if _, err := mgr.Authorize(t.Context(), identity, repoCreatePair(t, "acme/someone-x")); err == nil {
		t.Fatal("a name outside the rule's {agent} pattern was authorized")
	}
	standing, _ := cfg.StandingRules()
	if len(standing) != 1 || standing[0].Permission != githubpolicy.PermReposCreate {
		t.Fatalf("standing rules: %+v", standing)
	}
}
