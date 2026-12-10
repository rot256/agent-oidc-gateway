package credservice

import (
	"context"
	"net/http"
	"slices"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

// An approval-free raw rule without a redemption budget is standing access:
// the secret is redeemed with no request or grant, as often as needed.
func TestStandingRawWithoutBudget(t *testing.T) {
	cfg := rawConfig()
	cfg.Access["raw-auto"] = &config.AccessEntry{None: true}
	m := newConcManager(t, cfg)
	p, _ := enrollTestPeer(t, m)
	add := rawRequest(t, m, p, `{"permission":"token:raw","target":"deploy"}`, http.StatusOK)
	if len(add.Pairs) != 1 || add.Pairs[0].Outcome != pairEntryStanding.String() || add.Pairs[0].GrantID != "" {
		t.Fatalf("gw add of a budget-less approval-free raw pair: %+v", add)
	}
	for range 3 {
		got := redeemItems(t, m, p, `{"secret":"deploy","max_value_bytes":100}`, false, 1000, http.StatusOK)
		if len(got) != 1 || got[0].Value == nil || *got[0].Value != rawTestValue {
			t.Fatalf("standing raw redemption: %+v", got)
		}
	}
	caps := controlResult[CapabilitiesResult](t, control(m, t.Context(), p, http.MethodGet, routeCapabilities, ""), http.StatusOK)
	if len(caps.LiveGrantTerms) != 0 || !slices.Contains(caps.Standing, config.RuleSummary{Permission: "token:raw", Target: "deploy"}) {
		t.Fatalf("standing raw access listed as a grant or missing: %+v %+v", caps.LiveGrantTerms, caps.Standing)
	}
}

// A redemption budget is a term only a request can apply: a budgeted
// approval-free raw rule is granted at once by gw add, never used without
// that grant.
func TestBudgetedRawIsInstantNotStanding(t *testing.T) {
	m := newConcManager(t, rawConfig())
	p, _ := enrollTestPeer(t, m)
	redeemItems(t, m, p, `{"secret":"deploy","max_value_bytes":100}`, false, 1000, http.StatusForbidden)
	add := rawRequest(t, m, p, `{"permission":"token:raw","target":"deploy","max_redemptions":1}`, http.StatusOK)
	if len(add.Pairs) != 1 || add.Pairs[0].Outcome != "new" || add.Pairs[0].GrantID == "" {
		t.Fatalf("gw add of a budgeted raw pair: %+v", add)
	}
	redeemItems(t, m, p, `{"secret":"deploy","max_value_bytes":100}`, false, 1000, http.StatusOK)
	redeemItems(t, m, p, `{"secret":"deploy","max_value_bytes":100}`, false, 1000, http.StatusForbidden)
}

// An approval-free dangerous Hetzner permission is standing access, scoped
// at use time by the writes the identity holds then, as a granted one is
// when requested.
func TestStandingHetznerDangerousScopedAtUse(t *testing.T) {
	cfg := testConfig()
	cfg.Hetzner.Projects = map[string]hetznerpolicy.HetznerProjectConfig{"fixture": {Token: secret.New("project-fixture"), ScopeLabelKeys: []string{"env"}}}
	cfg.CredentialGroups["hetzner"] = []string{"hcloud:dangerous fixture"}
	cfg.Access["hetzner"] = &config.AccessEntry{None: true}
	cfg.CredentialGroups["scoped-write"] = []string{"hcloud:write fixture[env=dev]"}
	cfg.Access["scoped-write"] = &config.AccessEntry{Principals: []string{"user:approver-1"}}
	m, err := newTestManager(t, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	_, identity := enrollTestPeer(t, m)
	pairs := func() []grants.Pair {
		t.Helper()
		res, err := m.AuthorizeHetzner(context.Background(), identity, "fixture")
		if err != nil {
			t.Fatal(err)
		}
		return res.Pairs
	}
	unscoped := concPair(t, "hcloud:dangerous", "fixture")
	if got := pairs(); !slices.Equal(got, []grants.Pair{unscoped}) {
		t.Fatalf("standing dangerous without writes: %v", got)
	}
	req, err := m.RequestAccess(t.Context(), RequestAccessInput{Identity: identity, Pairs: []PairInput{{Permission: "hcloud:write", Target: "fixture[env=dev]"}}})
	if err != nil || req.Status != RequestPending {
		t.Fatalf("scoped write request: %+v, %v", req, err)
	}
	approveRequest(t, m, req.RequestID)
	got := pairs()
	if slices.Contains(got, unscoped) || !slices.Contains(got, concPair(t, "hcloud:dangerous", "fixture[env=dev]")) {
		t.Fatalf("standing dangerous not scoped by the held write: %v", got)
	}
}
