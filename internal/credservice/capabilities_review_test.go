package credservice

import (
	"errors"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

func TestCapabilitiesReviewListingAndRequestAgreement(t *testing.T) {
	for _, v := range []struct {
		name         string
		pairs, rules []string
	}{
		{"matching-repos", []string{"github:contents:read={repo}", "github:issues:read={repo}"}, []string{"github:contents:read acme/*", "github:issues:read */app"}},
		{"matching-agent", []string{"github:contents:write={repo}@agent/{agent}/*"}, []string{"github:contents:write acme/*@agent/worker/*"}},
	} {
		t.Run(v.name, func(t *testing.T) {
			cfg := multiClientCapConfig(t)
			cfg.Capabilities = map[string]config.CapabilityConfig{"work": {Description: "Work", Pairs: v.pairs}}
			cfg.CredentialGroups = map[string][]string{"work-group": v.rules}
			cfg.Access = map[string]*config.AccessEntry{
				config.BuiltinPermSessions: {Principals: []string{"user:alice"}},
				"work-group":               {Clients: []string{"hermes"}, Principals: []string{"user:alice"}},
			}
			m, err := NewUnlocked(cfg, nil, WithGitHubRepoResolver(githubrepo.Resolve))
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			_, id := enrollClientIdentity(t, m, hermesToken, "worker")
			ctx := t.Context()
			caps, err := m.Capabilities(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			r, err := m.RequestAccess(ctx, RequestAccessInput{Identity: id, Pairs: []PairInput{{Permission: "work", Target: "acme/app"}}})
			if len(caps.Capabilities) != 1 {
				t.Errorf("listed capabilities = %d, want 1", len(caps.Capabilities))
			}
			if err != nil || r == nil || r.Status != RequestPending {
				t.Errorf("request = (%v, %v), want pending", r, err)
			}
		})
	}
}

func TestCapabilitiesReviewBatchApproverDiscovery(t *testing.T) {
	cfg := testConfig()
	cfg.CredentialGroups = map[string][]string{
		"code": {"github:contents:read acme/*"},
		"bugs": {"github:issues:read acme/*"},
	}
	cfg.Access = map[string]*config.AccessEntry{
		"code": {Principals: []string{"user:alice"}},
		"bugs": {Principals: []string{"user:bob"}},
	}
	cfg.Capabilities = map[string]config.CapabilityConfig{
		"read": {Description: "Read", Pairs: []string{"github:contents:read={repo}", "github:issues:read={repo}"}},
	}
	m, _ := reloadTestCore(t, cfg, WithGitHubRepoResolver(githubrepo.Resolve))
	id := newTestIdentity(t, m)
	c, err := m.Capabilities(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	_, reqErr := m.RequestAccess(t.Context(), RequestAccessInput{Identity: id, Pairs: []PairInput{{Permission: "read", Target: "acme/app"}}})
	if len(c.Capabilities) > 0 && reqErr != nil {
		t.Errorf("unrequestable capability listed: caps=%v err=%v", c.Capabilities, reqErr)
	}
}

func TestCapabilitiesReviewMixedAWSSourceIP(t *testing.T) {
	cfg := testConfig()
	cfg.CredentialGroups = map[string][]string{"deploy-group": {"deploy"}}
	cfg.Access = map[string]*config.AccessEntry{"deploy-group": {Principals: []string{"user:alice"}}}
	cfg.AWS.Templates = map[string]aws.Template{
		"role": {RoleARN: "arn:aws:iam::123456789012:role/role", SessionPolicy: "{}", SourceIPFromAgent: new(true)},
	}
	cfg.Capabilities = map[string]config.CapabilityConfig{
		"deploy": {Description: "Deploy", Pairs: []string{"aws:assume=role", "sign:commit"}},
	}
	m, _ := reloadTestCore(t, cfg)
	id := newTestIdentity(t, m)
	if _, err := m.RequestAccess(t.Context(), RequestAccessInput{Identity: id, Pairs: []PairInput{{Permission: "deploy"}}}); err == nil {
		t.Fatal("missing source IP unexpectedly accepted")
	}
	if _, err := m.RequestAccess(t.Context(), RequestAccessInput{Identity: id, Pairs: []PairInput{{Permission: "deploy", SourceIP: "93.184.216.34"}}}); err != nil {
		t.Errorf("valid explicit source IP rejected: %v", err)
	}
}

func TestCapabilitiesReviewMixedRawBudget(t *testing.T) {
	cfg := rawConfig()
	cfg.Capabilities = map[string]config.CapabilityConfig{
		"deploy": {Description: "Deploy", Pairs: []string{"token:raw=deploy", "sign:commit"}},
	}
	m, _ := reloadTestCore(t, cfg)
	id := newTestIdentity(t, m)
	if _, err := m.RequestAccess(t.Context(), RequestAccessInput{Identity: id, Pairs: []PairInput{{Permission: "deploy"}}}); err == nil {
		t.Fatal("missing max_redemptions unexpectedly accepted")
	}
	if _, err := m.RequestAccess(t.Context(), RequestAccessInput{Identity: id, Pairs: []PairInput{{Permission: "deploy", MaxRedemptions: new(1)}}}); err != nil {
		t.Errorf("bounded request rejected: %v", err)
	}
}

func TestCapabilitiesReviewLifetimeAdviceUsesCapability(t *testing.T) {
	cfg := testConfig()
	cfg.CredentialGroups = map[string][]string{"review": {"work acme/*"}}
	cfg.Access = map[string]*config.AccessEntry{
		"review": {Principals: []string{"user:alice"}, Lifetimes: config.LifetimeBounds{Max: new(config.Lifetime(time.Hour))}},
	}
	cfg.Capabilities = map[string]config.CapabilityConfig{
		"work": {Description: "Read", Pairs: []string{"github:contents:read={repo}"}},
	}
	m, _ := reloadTestCore(t, cfg, WithGitHubRepoResolver(githubrepo.Resolve))
	id := newTestIdentity(t, m)
	ask := func(in PairInput) error {
		_, err := m.RequestAccess(t.Context(), RequestAccessInput{Identity: id, Pairs: []PairInput{in}})
		return err
	}
	err := ask(PairInput{Permission: "work", Target: "acme/app", Lifetime: "2h"})
	issue := lifetimeIssue(t, err)
	a := issue.Alternative
	if a == nil {
		t.Fatal("missing alternative")
	}
	if e := ask(PairInput{Permission: a.Permission, Target: a.Target}); e != nil {
		var b *batchError
		_ = errors.As(e, &b)
		t.Errorf("suggestion (%s=%s) rejected: %v", a.Permission, a.Target, e)
	}
}

func TestCapabilitiesReviewReloadRegrouping(t *testing.T) {
	cfg := multiClientCapConfig(t)
	cfg.CredentialGroups = map[string][]string{"tools": {"gateway:logs", "sign:commit"}}
	cfg.Access = map[string]*config.AccessEntry{"tools": {None: true}}
	cfg.Capabilities = map[string]config.CapabilityConfig{
		"tool": {Description: "Logs", Pairs: []string{"gateway:logs"}},
	}
	m, err := NewUnlocked(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	peer, id := enrollClientIdentity(t, m, hermesToken, "worker")
	if _, err := m.RequestAccess(t.Context(), RequestAccessInput{Identity: id, Pairs: []PairInput{{Permission: "tool"}}}); err != nil {
		t.Fatal(err)
	}
	next := *cfg
	next.Capabilities = map[string]config.CapabilityConfig{
		"tool": {Description: "Sign", Pairs: []string{"sign:commit"}},
	}
	if err := m.applyConfig(m.core, &next, nil); err != nil {
		t.Fatal(err)
	}
	c, err := m.Capabilities(t.Context(), admitTestPeer(t, m, peer))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.LiveGrants) != 1 {
		t.Fatalf("live grants = %d, want 1", len(c.LiveGrants))
	}
	g := c.LiveGrants[0]
	represented := false
	for _, a := range c.CapabilityAccess {
		for _, p := range a.Pairs {
			if p.GrantID == g.ID && p.Permission == g.Pairs[0].Permission {
				represented = true
				if a.ExpiresAt == nil || a.ExpiresAt.IsZero() {
					t.Errorf("group lost finite expiry for grant %s", g.ID)
				}
			}
		}
	}
	if !represented && !g.Capability.IsZero() {
		t.Errorf("live grant %s (%s) still tagged with capability %+v but not represented in CapabilityAccess=%+v",
			g.ID, g.Pairs[0].Permission, g.Capability, c.CapabilityAccess)
	}
}

func TestCapabilitiesReviewExpansionDedupAndDefaults(t *testing.T) {
	// Expansion-time deduplication when distinct templates collide on one target.
	cfg := testConfig()
	cfg.CredentialGroups = map[string][]string{"reads": {"github:contents:read *"}}
	cfg.Access = map[string]*config.AccessEntry{"reads": {Principals: []string{"user:alice"}}}
	cfg.Capabilities = map[string]config.CapabilityConfig{
		"read-both": {Description: "Read", Pairs: []string{"github:contents:read={repo}", "github:contents:read=acme/app"}},
	}
	m, _ := reloadTestCore(t, cfg, WithGitHubRepoResolver(githubrepo.Resolve))
	id := newTestIdentity(t, m)
	res, err := m.RequestAccess(t.Context(), RequestAccessInput{
		Identity: id,
		Pairs:    []PairInput{{Permission: "read-both", Target: "acme/app"}},
	})
	if err != nil || res.Status != RequestPending || len(res.Pairs) != 1 {
		t.Fatalf("colliding expansion = (%+v, %v), want 1 pending pair", res, err)
	}

	// JSON defaults path for mixed AWS + signing capability, plus rejection when
	// no member consumes source_ip or max_redemptions.
	awsCfg := testConfig()
	awsCfg.CredentialGroups = map[string][]string{"g": {"deploy", "plain"}}
	awsCfg.Access = map[string]*config.AccessEntry{"g": {Principals: []string{"user:alice"}}}
	awsCfg.AWS.Templates = map[string]aws.Template{
		"role": {RoleARN: "arn:aws:iam::123456789012:role/role", SessionPolicy: "{}", SourceIPFromAgent: new(true)},
	}
	awsCfg.Capabilities = map[string]config.CapabilityConfig{
		"deploy": {Description: "Deploy", Pairs: []string{"aws:assume=role", "sign:commit"}},
		"plain":  {Description: "Plain", Pairs: []string{"sign:commit", "gateway:logs"}},
	}
	m2, _ := reloadTestCore(t, awsCfg)
	id2 := newTestIdentity(t, m2)
	if _, err := m2.RequestAccess(t.Context(), RequestAccessInput{
		Identity: id2,
		SourceIP: "93.184.216.34",
		Pairs:    []PairInput{{Permission: "deploy"}},
	}); err != nil {
		t.Fatalf("JSON default source_ip on mixed AWS capability rejected: %v", err)
	}
	if _, err := m2.RequestAccess(t.Context(), RequestAccessInput{
		Identity: id2,
		SourceIP: "93.184.216.34",
		Pairs:    []PairInput{{Permission: "plain"}},
	}); err == nil {
		t.Fatal("source_ip on capability with no AWS member unexpectedly accepted")
	}
	if _, err := m2.RequestAccess(t.Context(), RequestAccessInput{
		Identity:       id2,
		MaxRedemptions: new(1),
		Pairs:          []PairInput{{Permission: "plain"}},
	}); err == nil {
		t.Fatal("max_redemptions on capability with no raw member unexpectedly accepted")
	}
}

func TestCapabilitiesReviewReloadRetainedAddedRemoved(t *testing.T) {
	cfg := multiClientCapConfig(t)
	cfg.CredentialGroups = map[string][]string{"tools": {"gateway:logs", "sign:commit", "github:contents:read *"}}
	cfg.Access = map[string]*config.AccessEntry{"tools": {Principals: []string{"user:alice"}}}
	cfg.Capabilities = map[string]config.CapabilityConfig{
		"kit": {Description: "Kit v1", Pairs: []string{"gateway:logs", "sign:commit"}},
	}
	m, err := NewUnlocked(cfg, nil, WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	peer, id := enrollClientIdentity(t, m, hermesToken, "worker")
	req, err := m.RequestAccess(t.Context(), RequestAccessInput{
		Identity: id,
		Pairs:    []PairInput{{Permission: "kit"}},
	})
	if err != nil || req.Status != RequestPending {
		t.Fatalf("request kit: (%+v, %v)", req, err)
	}
	view, err := m.ApprovePageView(t.Context(), req.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.ApproveRequest(WithRequestNonce(WithApprovalTerms(t.Context(), view.Terms), view.RequestNonce), req.RequestID, "alice", nil); err != nil {
		t.Fatal(err)
	}

	// Reload: retain gateway:logs, remove sign:commit, add github:contents:read=acme/app.
	next := *cfg
	next.Capabilities = map[string]config.CapabilityConfig{
		"kit": {Description: "Kit v2", Pairs: []string{"gateway:logs", "github:contents:read=acme/app"}},
	}
	if err := m.applyConfig(m.core, &next, nil); err != nil {
		t.Fatal(err)
	}
	caps, err := m.Capabilities(t.Context(), admitTestPeer(t, m, peer))
	if err != nil {
		t.Fatal(err)
	}
	if len(caps.LiveGrants) != 2 || len(caps.CapabilityAccess) != 1 {
		t.Fatalf("grants=%d groups=%d, want 2 and 1", len(caps.LiveGrants), len(caps.CapabilityAccess))
	}
	group := caps.CapabilityAccess[0]
	if group.Description != "Kit v1" || group.Partial || group.ExpiresAt == nil {
		t.Fatalf("reloaded group = %+v, want issued description Kit v1, non-partial, finite expiry", group)
	}
	if len(group.Pairs) != 2 {
		t.Fatalf("reloaded group pairs = %+v, want both issued live grants represented", group.Pairs)
	}
}
