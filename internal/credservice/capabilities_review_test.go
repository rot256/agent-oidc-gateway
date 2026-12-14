package credservice

import (
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/examplegateway"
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
			peer, id := enrollClientIdentity(t, m, hermesToken)
			if v.name == "matching-agent" {
				next := *cfg
				next.CredentialGroups = map[string][]string{
					"work-group": {"github:contents:write acme/*@" + id.BranchPrefix().String() + "*"},
				}
				if err := m.applyConfig(m.core, &next, nil); err != nil {
					t.Fatal(err)
				}
				id = admitTestPeer(t, m, peer)
			}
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
	peer, id := enrollClientIdentity(t, m, hermesToken)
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
	peer, id := enrollClientIdentity(t, m, hermesToken)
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

func TestCapabilitiesReviewDecisionMatrix(t *testing.T) {
	const c = "github:contents:read"
	const i = "github:issues:read"
	const k = "github:actions:read"
	const s = "standing"
	const p = "sent_for_approval"
	const a = "granted_now"
	const target = "acme/app"
	both := []string{c, i}
	named := []string{"work acme/*"}
	manual := []string{c + " acme/*", i + " */app"}
	longA, longB := strings.Repeat("a", 34), strings.Repeat("b", 34)
	for _, x := range []struct {
		name, client, repo                           string
		perms, hermesFree, alice, bob, limited, want []string
	}{
		{"named-hermes", "hermes", target, both, named, nil, nil, nil, []string{a, a}},
		{"named-t3", "t3", target, both, named, named, nil, nil, []string{p, p}},
		{"named-other", "other", target, both, named, nil, nil, nil, nil},
		{"limited", "t3", target, both, nil, named, nil, []string{"hermes"}, nil},
		{"manual", "hermes", target, both, nil, manual, nil, nil, []string{p, p}},
		{"standing", "hermes", target, both, manual, nil, nil, nil, []string{s, s}},
		{"mixed", "hermes", target, both, manual[:1], manual[1:], nil, nil, []string{s, p}},
		{"mixed-t3", "t3", target, both, manual[:1], manual[1:], nil, nil, nil},
		{"split-manual", "hermes", target, both, nil, manual[:1], manual[1:], nil, nil},
		{"missing-member", "hermes", target, both, manual[:1], nil, nil, nil, nil},
		{"overlap", "hermes", target, both, manual[:1], named, nil, nil, []string{s, p}},
		{"disjoint", "hermes", target, both, nil, []string{c + " acme/*", i + " widgets/*"}, nil, nil, nil},
		{"prefix-suffix", "hermes", "acme/team-prod", both, nil, []string{c + " acme/team*", i + " acme/*prod"}, nil, nil, []string{p, p}},
		{"managed", "hermes", "team_abc/app", both, nil, []string{c + " team_*/*", i + " */app"}, nil, nil, []string{p, p}},
		{"git-suffix", "hermes", "acme/abc.gita", both, nil, []string{c + " acme/abc*", i + " acme/*.git*"}, nil, nil, []string{p, p}},
		{"long", "hermes", "acme/" + longB + longA, both, nil, []string{c + " acme/*" + longA, i + " acme/" + longB + "*"}, nil, nil, []string{p, p}},
		{"three", "hermes", "acme/team-api-prod", []string{c, i, k}, nil, []string{c + " acme/*api*", i + " acme/team-*", k + " acme/*-prod"}, nil, nil, []string{p, p, p}},
		{"write-implies-read", "hermes", target, both, []string{"github:contents:write acme/*@agent/{agent}/*"}, manual[1:], nil, nil, []string{s, p}},
	} {
		t.Run(x.name, func(t *testing.T) {
			cfg := multiClientCapConfig(t)
			pairs := []string{}
			for _, perm := range x.perms {
				pairs = append(pairs, perm+"={repo}")
			}
			cfg.Capabilities = map[string]config.CapabilityConfig{"work": {Description: "Work", Pairs: pairs, Clients: x.limited}}
			cfg.CredentialGroups = map[string][]string{}
			cfg.Access = map[string]*config.AccessEntry{config.BuiltinPermSessions: {Principals: []string{"user:alice"}}}
			for j, g := range [][]string{x.hermesFree, x.alice, x.bob} {
				if len(g) == 0 {
					continue
				}
				name := []string{"free", "review", "extra"}[j]
				cfg.CredentialGroups[name] = g
				cfg.Access[name] = []*config.AccessEntry{{None: true, Clients: []string{"hermes"}}, {Principals: []string{"user:alice"}}, {Principals: []string{"user:bob"}}}[j]
			}
			m, err := NewUnlocked(cfg, nil, WithGitHubRepoResolver(githubrepo.Resolve))
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			_, id := enrollClientIdentity(t, m, map[string]string{"hermes": hermesToken, "t3": t3Token, "other": otherToken}[x.client])
			ctx := t.Context()
			caps, err := m.Capabilities(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			listed := slices.ContainsFunc(caps.Capabilities, func(d CapabilityDescription) bool { return d.Name == "work" })
			r, err := m.RequestAccess(ctx, RequestAccessInput{Identity: id, public: true, Pairs: []PairInput{{Permission: "work", Target: x.repo}}})
			if listed != (err == nil) {
				t.Errorf("listed=%v add err=%v target=%s", listed, err, x.repo)
			}
			if (err == nil) != (x.want != nil) {
				var be *batchError
				if errors.As(err, &be) {
					t.Log(be.issues)
				}
				t.Fatalf("request err=%v want %v", err, x.want)
			}
			live := func(final bool) {
				cc, e := m.Capabilities(ctx, id)
				if e != nil {
					t.Fatal(e)
				}
				expected := map[string]bool{}
				for j, mode := range x.want {
					if mode == a || mode == p && final {
						expected[x.perms[j]] = mode == a
					}
				}
				for _, g := range cc.LiveGrants {
					if len(g.Pairs) != 1 {
						t.Fatal(g.Pairs)
					}
					pair := g.Pairs[0]
					auto, ok := expected[pair.Permission]
					if !ok || auto != g.AutoApproved || pair.Target.String() != x.repo {
						t.Errorf("unexpected grant %v auto=%v", pair, g.AutoApproved)
					}
					delete(expected, pair.Permission)
				}
				if len(expected) != 0 {
					t.Errorf("missing grants %v", expected)
				}
			}
			live(false)
			if err != nil {
				return
			}
			if len(r.Outcomes) != len(x.want) {
				t.Fatal(r.Outcomes)
			}
			for j, o := range r.Outcomes {
				if o.Permission != x.perms[j] || o.Target != x.repo || o.Disposition != x.want[j] {
					t.Errorf("got %s %s %s want %s %s %s", o.Permission, o.Target, o.Disposition, x.perms[j], x.repo, x.want[j])
				}
			}
			if slices.Contains(x.want, p) {
				if r.Status != RequestPending {
					t.Fatal(r.Status)
				}
				v, e := m.ApprovePageView(ctx, r.RequestID)
				if e != nil {
					t.Fatal(e)
				}
				_, e = m.ApproveRequest(WithRequestNonce(WithApprovalTerms(ctx, v.Terms), v.RequestNonce), r.RequestID, "alice", nil)
				if e != nil {
					t.Fatal(e)
				}
			} else if r.Status != RequestApproved {
				t.Error(r.Status)
			}
			live(true)
		})
	}
}

func TestCapabilitiesReviewMixedMembersMatrix(t *testing.T) {
	for _, x := range []struct {
		name                          string
		defaults, override, immediate bool
	}{
		{"per-input", false, false, false}, {"defaults", true, false, false}, {"override", true, true, false}, {"auto", true, false, true},
	} {
		t.Run(x.name, func(t *testing.T) {
			cfg := rawConfig()
			cfg.AWS.Templates = map[string]aws.Template{}
			for _, n := range []string{"agent", "fixed", "second"} {
				cfg.AWS.Templates[n] = aws.Template{RoleARN: "arn:aws:iam::123456789012:role/" + n, SessionPolicy: "{}", SourceIPFromAgent: new(n != "fixed")}
			}
			cfg.Capabilities = map[string]config.CapabilityConfig{"deploy": {Description: "Deploy", Pairs: []string{"gateway:logs", "aws:assume=fixed", "token:raw=deploy", "aws:assume=agent", "token:raw=backup", "aws:assume=second"}}}
			cfg.CredentialGroups = map[string][]string{"tools": {"deploy"}}
			entry := &config.AccessEntry{Lifetimes: config.LifetimeBounds{Max: new(config.Lifetime(time.Hour))}}
			if x.immediate {
				entry.None = true
			} else {
				entry.Principals = []string{"user:alice"}
			}
			cfg.Access = map[string]*config.AccessEntry{"tools": entry}
			m, _ := reloadTestCore(t, cfg)
			ctx := t.Context()
			id := newTestIdentity(t, m)
			ip, budget := "93.184.216.34", 2
			req := RequestAccessInput{Identity: id, public: true, Pairs: []PairInput{{Permission: "deploy"}}}
			if x.defaults {
				req.SourceIP = ip
				req.MaxRedemptions = new(budget)
			}
			if x.override {
				ip, budget = "93.184.216.35", 3
			}
			if x.override || !x.defaults {
				req.Pairs[0].SourceIP = ip
				req.Pairs[0].MaxRedemptions = new(budget)
			}
			req.Lifetime = "2h"
			_, err := m.RequestAccess(ctx, req)
			var bad *batchError
			if !errors.As(err, &bad) || len(bad.issues) != 6 {
				t.Fatalf("expected six lifetime issues, got %v / %+v", err, bad)
			}
			for _, issue := range bad.issues {
				alt := issue.Alternative
				if alt == nil || !alt.Capability || alt.Permission != "deploy" || alt.SourceIP != ip || alt.MaxRedemptions != budget {
					t.Errorf("retry %+v %+v", issue, alt)
				}
			}
			req.Lifetime = ""
			r, err := m.RequestAccess(ctx, req)
			if err != nil {
				t.Fatal(err)
			}
			check := func(o []RequestPairResult) {
				if len(o) != 6 {
					t.Fatalf("outcomes=%d", len(o))
				}
				for _, v := range o {
					wantIP, wantN := "", 0
					if v.Permission == "aws:assume" && v.Target != "fixed" {
						wantIP = ip
					}
					if v.Permission == "token:raw" {
						wantN = budget
					}
					if v.SourceIP != wantIP || v.MaxRedemptions != wantN {
						t.Errorf("%s %s ip=%q n=%d want %q %d", v.Permission, v.Target, v.SourceIP, v.MaxRedemptions, wantIP, wantN)
					}
				}
			}
			check(r.Outcomes)
			if !x.immediate {
				v, e := m.ApprovePageView(ctx, r.RequestID)
				if e != nil {
					t.Fatal(e)
				}
				_, e = m.ApproveRequest(WithRequestNonce(WithApprovalTerms(ctx, v.Terms), v.RequestNonce), r.RequestID, "alice", nil)
				if e != nil {
					t.Fatal(e)
				}
			}
			caps, e := m.Capabilities(ctx, id)
			if e != nil {
				t.Fatal(e)
			}
			check(caps.LiveGrantTerms)
		})
	}
}

func TestCapabilitiesReviewPublicSigningUnconfigured(t *testing.T) {
	cfg := multiClientCapConfig(t)
	cfg.Capabilities = map[string]config.CapabilityConfig{"publish": {Description: "Publish", Pairs: []string{"sign:commit", "gateway:logs"}}}
	cfg.CredentialGroups = map[string][]string{"tools": {"publish"}}
	cfg.Access = map[string]*config.AccessEntry{"tools": {Principals: []string{"user:alice"}}}
	m, e := NewUnlocked(cfg, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	peer, id := enrollClientIdentity(t, m, hermesToken)
	caps, e := m.Capabilities(t.Context(), id)
	if e != nil {
		t.Fatal(e)
	}
	r := control(m, t.Context(), peer, http.MethodPost, routeRequests, `{"pairs":[{"permission":"publish"}]}`)
	if len(caps.Capabilities) != 0 && r.Code != 200 {
		t.Errorf("listed=%v signingConfigured=%v response=%d %s", caps.Capabilities, caps.SigningPublicKey != "", r.Code, r.Body.String())
	}
}

func TestCapabilitiesReviewReloadGenerationsAndRelease(t *testing.T) {
	for _, mode := range []string{"remove", "replace", "two-generations"} {
		t.Run(mode, func(t *testing.T) {
			cfg := multiClientCapConfig(t)
			cfg.Capabilities = map[string]config.CapabilityConfig{"kit": {Description: "Logs", Pairs: []string{"gateway:logs"}}}
			cfg.CredentialGroups = map[string][]string{"tools": {"gateway:logs", "github:issues:read acme/*"}}
			cfg.Access = map[string]*config.AccessEntry{"tools": {None: true}}
			m, e := NewUnlocked(cfg, nil, WithGitHubRepoResolver(githubrepo.Resolve))
			if e != nil {
				t.Fatal(e)
			}
			defer m.Close()
			peer, id := enrollClientIdentity(t, m, hermesToken)
			ctx := t.Context()
			ask := func() {
				t.Helper()
				r, e := m.RequestAccess(ctx, RequestAccessInput{Identity: id, public: true, Pairs: []PairInput{{Permission: "kit", Lifetime: "1h"}}})
				if e != nil || len(r.Outcomes) != 1 {
					t.Fatal(r, e)
				}
			}
			ask()
			next := *cfg
			next.Capabilities = nil
			if mode != "remove" {
				next.Capabilities = map[string]config.CapabilityConfig{"kit": {Description: "Issues", Pairs: []string{"github:issues:read=acme/app"}}}
			}
			if e = m.applyConfig(m.core, &next, nil); e != nil {
				t.Fatal(e)
			}
			id = admitTestPeer(t, m, peer)
			want := map[string]string{"gateway:logs": "Logs"}
			if mode == "two-generations" {
				ask()
				want["github:issues:read"] = "Issues"
			}
			caps, e := m.Capabilities(ctx, id)
			if e != nil {
				t.Fatal(e)
			}
			if len(caps.LiveGrants) != len(want) {
				t.Fatal(caps.LiveGrants)
			}
			for _, g := range caps.CapabilityAccess {
				if g.Standing {
					continue
				}
				for _, p := range g.Pairs {
					if !p.Live || p.GrantID == "" || g.ExpiresAt == nil || g.Description != want[p.Permission] {
						t.Errorf("expected %s under %q, got %+v", p.Permission, want[p.Permission], g)
					}
					delete(want, p.Permission)
				}
			}
			if len(want) != 0 {
				t.Error("unrepresented", want)
			}
			rel, err := m.core.release(ctx, id, releaseInput{Pairs: []releasePair{{Permission: "kit"}}})
			after, e := m.Capabilities(ctx, id)
			if e != nil {
				t.Fatal(e)
			}
			if err != nil || len(after.LiveGrants) != 0 {
				t.Errorf("release by displayed name err=%v released=%d live=%d", err, len(rel.ReleasedGrantIDs), len(after.LiveGrants))
			}
		})
	}
}

func TestCapabilitiesReviewPendingDescriptionSurvivesReload(t *testing.T) {
	cfg := multiClientCapConfig(t)
	cfg.Capabilities = map[string]config.CapabilityConfig{"kit": {Description: "Logs", Pairs: []string{"gateway:logs"}}}
	cfg.CredentialGroups = map[string][]string{"tools": {"gateway:logs", "github:issues:read acme/*"}}
	cfg.Access = map[string]*config.AccessEntry{"tools": {Principals: []string{"user:alice"}}}
	m, e := NewUnlocked(cfg, nil, WithGitHubRepoResolver(githubrepo.Resolve))
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	_, id := enrollClientIdentity(t, m, hermesToken)
	ctx := t.Context()
	r, e := m.RequestAccess(ctx, RequestAccessInput{Identity: id, public: true, Pairs: []PairInput{{Permission: "kit"}}})
	if e != nil {
		t.Fatal(e)
	}
	before, e := m.ApprovePageView(ctx, r.RequestID)
	if e != nil {
		t.Fatal(e)
	}
	next := *cfg
	next.Capabilities = map[string]config.CapabilityConfig{"kit": {Description: "Issues", Pairs: []string{"github:issues:read=acme/app"}}}
	if e = m.applyConfig(m.core, &next, nil); e != nil {
		t.Fatal(e)
	}
	after, e := m.ApprovePageView(ctx, r.RequestID)
	if e != nil {
		t.Fatal(e)
	}
	if after.State == RequestPending && (len(after.Capabilities) != 1 || after.Capabilities[0].Description != "Logs") {
		t.Errorf("before=%v after=%v pending pair=%s", before.Capabilities, after.Capabilities, after.PairViews[0].Pair.Permission)
	}
}

func TestCapabilitiesReviewAmbiguousReleaseListsGrantIDs(t *testing.T) {
	cfg := multiClientCapConfig(t)
	cfg.Capabilities = map[string]config.CapabilityConfig{
		"work": {Description: "Read issues", Pairs: []string{"github:issues:read={repo}"}},
	}
	cfg.CredentialGroups = map[string][]string{"tools": {"github:issues:read acme/*"}}
	cfg.Access = map[string]*config.AccessEntry{"tools": {None: true}}
	m, err := NewUnlocked(cfg, nil, WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	_, id := enrollClientIdentity(t, m, hermesToken)
	ctx := t.Context()

	r1, err := m.RequestAccess(ctx, RequestAccessInput{Identity: id, public: true, Pairs: []PairInput{{Permission: "work", Target: "acme/app", Lifetime: "1h"}}})
	if err != nil || len(r1.Outcomes) != 1 {
		t.Fatalf("first add = %+v, %v", r1, err)
	}
	r2, err := m.RequestAccess(ctx, RequestAccessInput{Identity: id, public: true, Pairs: []PairInput{{Permission: "work", Target: "acme/lib", Lifetime: "1h"}}})
	if err != nil || len(r2.Outcomes) != 1 {
		t.Fatalf("second add = %+v, %v", r2, err)
	}

	// Targetless release of a capability with live targeted grants releases all
	// matching live grants across targets and prints their released grant IDs.
	rel, err := m.core.release(ctx, id, releaseInput{Pairs: []releasePair{{Permission: "work"}}})
	if err != nil {
		t.Fatalf("targetless release err = %v, want nil", err)
	}
	for _, want := range []string{r1.Outcomes[0].GrantID, r2.Outcomes[0].GrantID} {
		if !slices.Contains(rel.ReleasedGrantIDs, want) {
			t.Fatalf("released IDs %v missing %q", rel.ReleasedGrantIDs, want)
		}
	}
	caps, err := m.Capabilities(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if len(caps.LiveGrants) != 0 {
		t.Fatalf("targetless release left live grants: %+v", caps.LiveGrants)
	}
}

func TestCapabilitiesReviewDynamicAgentCatalogDiscoveryAndRequest(t *testing.T) {
	cfg := multiClientCapConfig(t)
	cfg.AWS.Templates = map[string]aws.Template{
		"example-role": {
			RoleARN:           "arn:aws:iam::123456789012:role/example-role",
			SessionPolicy:     "{}",
			SourceIPFromAgent: new(true),
		},
	}
	cfg.Capabilities = map[string]config.CapabilityConfig{
		"agent-aws": {Description: "Per-agent AWS role", Pairs: []string{"aws:assume={agent}-role"}},
	}
	cfg.CredentialGroups = map[string][]string{"aws-group": {"aws:assume example-role"}}
	cfg.Access = map[string]*config.AccessEntry{"aws-group": {Principals: []string{"user:alice"}}}

	m, err := NewUnlocked(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	exPeer, exID := enrollClientIdentity(t, m, hermesToken)
	otherPeer, _ := enrollClientIdentity(t, m, hermesToken)
	role := exID.principal().Name() + "-role"
	next := *cfg
	next.AWS.Templates = map[string]aws.Template{role: cfg.AWS.Templates["example-role"]}
	next.CredentialGroups = map[string][]string{"aws-group": {"aws:assume " + role}}
	if err := m.applyConfig(m.core, &next, nil); err != nil {
		t.Fatal(err)
	}
	exID = admitTestPeer(t, m, exPeer)
	otherID := admitTestPeer(t, m, otherPeer)
	ctx := t.Context()

	exCaps, err := m.Capabilities(ctx, exID)
	if err != nil {
		t.Fatal(err)
	}
	if len(exCaps.Capabilities) != 1 || exCaps.Capabilities[0].Name != "agent-aws" {
		t.Fatalf("example agent capabilities = %+v, want [agent-aws]", exCaps.Capabilities)
	}
	otherCaps, err := m.Capabilities(ctx, otherID)
	if err != nil {
		t.Fatal(err)
	}
	if len(otherCaps.Capabilities) != 0 {
		t.Fatalf("other agent capabilities = %+v, want empty", otherCaps.Capabilities)
	}

	req, err := m.RequestAccess(ctx, RequestAccessInput{
		Identity: exID,
		public:   true,
		Pairs:    []PairInput{{Permission: "agent-aws", SourceIP: "93.184.216.34"}},
	})
	if err != nil || req.Status != RequestPending || len(req.Pairs) != 1 || req.Pairs[0].Target.String() != role {
		t.Fatalf("example agent request = %+v, %v", req, err)
	}
	if _, err := m.RequestAccess(ctx, RequestAccessInput{
		Identity: otherID,
		public:   true,
		Pairs:    []PairInput{{Permission: "agent-aws", SourceIP: "93.184.216.34"}},
	}); err == nil {
		t.Fatal("other agent request unexpectedly succeeded")
	}
}

func TestCapabilitiesReviewReleaseAllGenerationsAndShapes(t *testing.T) {
	for _, x := range []string{"same-target", "two-targets", "two-targets-removed", "changed-shape", "overlap", "pending", "case"} {
		t.Run(x, func(t *testing.T) {
			cfg := multiClientCapConfig(t)
			first := []string{"github:contents:read={repo}"}
			second := []string{"github:issues:read={repo}"}
			target, other, selector := "acme/app", "acme/app", "acme/app"
			switch x {
			case "two-targets", "two-targets-removed":
				other = "acme/lib"
				selector = ""
				second = first
			case "changed-shape":
				second = []string{"gateway:logs"}
				other = ""
			case "overlap":
				first = append(first, second...)
			case "case":
				selector = "ACME/APP"
			}
			cfg.Capabilities = map[string]config.CapabilityConfig{"kit": {Description: "First", Pairs: first}}
			cfg.CredentialGroups = map[string][]string{"tools": {"github:contents:read acme/*", "github:issues:read acme/*", "gateway:logs"}}
			cfg.Access = map[string]*config.AccessEntry{"tools": {None: true}}
			if x == "pending" {
				cfg.Access["tools"] = &config.AccessEntry{Principals: []string{"user:alice"}}
			}
			m, e := NewUnlocked(cfg, nil, WithGitHubRepoResolver(githubrepo.Resolve))
			if e != nil {
				t.Fatal(e)
			}
			defer m.Close()
			peer, id := enrollClientIdentity(t, m, hermesToken)
			ctx := t.Context()
			ask := func(slug string) *RequestAccessResult {
				t.Helper()
				r, e := m.RequestAccess(ctx, RequestAccessInput{Identity: id, public: true, Pairs: []PairInput{{Permission: "kit", Target: slug, Lifetime: "1h"}}})
				if e != nil {
					t.Fatal(e)
				}
				return r
			}
			r1 := ask(target)
			if x == "overlap" {
				_, e = m.core.release(ctx, id, releaseInput{GrantIDs: []string{r1.Outcomes[1].GrantID}})
				if e != nil {
					t.Fatal(e)
				}
			}
			next := *cfg
			next.Capabilities = map[string]config.CapabilityConfig{"kit": {Description: "Second", Pairs: second}}
			if x == "case" {
				next.Capabilities = nil
			}
			if e = m.applyConfig(m.core, &next, nil); e != nil {
				t.Fatal(e)
			}
			id = admitTestPeer(t, m, peer)
			if x != "case" {
				ask(other)
			}
			if x == "two-targets-removed" {
				last := next
				last.Capabilities = nil
				if e = m.applyConfig(m.core, &last, nil); e != nil {
					t.Fatal(e)
				}
				id = admitTestPeer(t, m, peer)
			}
			if x == "pending" {
				v, e := m.ApprovePageView(ctx, r1.RequestID)
				if e != nil {
					t.Fatal(e)
				}
				if len(v.PairViews) != 2 || v.PairViews[0].CapabilityDescription != "First" || v.PairViews[1].CapabilityDescription != "Second" || v.PairViews[0].CapabilityDefID == v.PairViews[1].CapabilityDefID {
					t.Fatalf("pending groups: %+v", v.PairViews)
				}
				return
			}
			caps, e := m.Capabilities(ctx, id)
			if e != nil {
				t.Fatal(e)
			}
			if x == "overlap" {
				if len(caps.CapabilityAccess) < 2 {
					t.Fatal("missing generation")
				}
				a, b := caps.CapabilityAccess[0], caps.CapabilityAccess[1]
				if a.Description != "First" || b.Description != "Second" {
					t.Fatalf("wrong service grouping: a=%+v b=%+v", a, b)
				}
				return
			}
			rel, e := m.core.release(ctx, id, releaseInput{Pairs: []releasePair{{Permission: "kit", Target: selector}}})
			after, err := m.Capabilities(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			if x == "case" || x == "changed-shape" {
				if e != nil || len(rel.ReleasedGrantIDs) != 1 || rel.ReleasedGrantIDs[0] != r1.Outcomes[0].GrantID || len(after.LiveGrants) != len(caps.LiveGrants)-1 {
					t.Errorf("release err=%v before=%d released=%d live=%d", e, len(caps.LiveGrants), len(rel.ReleasedGrantIDs), len(after.LiveGrants))
				}
				return
			}
			// Contract: gw rm <name>[=<target>] releases every live grant issued under
			// that name and target across all definition generations and returns their IDs.
			if e != nil || len(caps.LiveGrants) != 2 || len(rel.ReleasedGrantIDs) != 2 || len(after.LiveGrants) != 0 {
				t.Fatalf("expected all matching grants released, got err=%v released=%v live=%d", e, rel.ReleasedGrantIDs, len(after.LiveGrants))
			}
			for _, g := range caps.LiveGrants {
				if !slices.Contains(rel.ReleasedGrantIDs, g.ID) {
					t.Errorf("released IDs %v missing %q", rel.ReleasedGrantIDs, g.ID)
				}
			}
		})
	}
}

func TestCapabilitiesReviewPolicyConsistency(t *testing.T) {
	for _, x := range []string{"fixed-case", "same-case", "no-sign", "sign", "branch-standing", "long-mask", "dynamic-raw", "missing-raw"} {
		t.Run(x, func(t *testing.T) {
			cfg := multiClientCapConfig(t)
			target := ""
			pairs := []string{"github:contents:read=acme/app", "github:issues:read=acme/app"}
			cfg.Access = map[string]*config.AccessEntry{"tools": {Principals: []string{"user:alice"}}}
			cfg.CredentialGroups = map[string][]string{"tools": {"work"}}
			want := true
			switch x {
			case "fixed-case":
				pairs[0] = "github:contents:read=Acme/App"
				want = false
			case "no-sign", "sign":
				pairs = []string{"sign:commit", "github:issues:read={repo}"}
				target = "acme/app"
				want = x == "sign"
				if want {
					cfg.Signing.Key = secret.New(concEd25519PEM(t))
				}
			case "branch-standing":
				pairs = []string{"github:contents:read={repo}", "github:issues:read={repo}"}
				target = "acme/app"
				cfg.CredentialGroups = map[string][]string{"tools": {"github:issues:read acme/*"}, "write": {"github:contents:write acme/*@agent/{agent}/*"}}
				cfg.Access["write"] = &config.AccessEntry{None: true}
			case "long-mask":
				pairs = []string{"github:contents:read={repo}"}
				target = "acme/" + strings.Repeat("a", 64)
				cfg.CredentialGroups["tools"] = []string{"github:contents:read acme/" + strings.Repeat("a*", 64)}
			case "dynamic-raw", "missing-raw":
				pairs = []string{"token:raw={agent}-key", "gateway:logs"}
				want = x == "dynamic-raw"

			}
			cfg.Capabilities = map[string]config.CapabilityConfig{"work": {Description: "Work", Pairs: pairs}}
			m, e := NewUnlocked(cfg, nil, WithGitHubRepoResolver(githubrepo.Resolve))
			if e != nil {
				t.Fatal(e)
			}
			defer m.Close()
			peer, id := enrollClientIdentity(t, m, hermesToken)
			secretName := id.principal().Name() + "-key"
			if x == "dynamic-raw" {
				next := *cfg
				next.Secrets = maps.Clone(cfg.Secrets)
				next.Secrets[secretName] = rawConfig().Secrets["deploy"]
				if err := m.applyConfig(m.core, &next, nil); err != nil {
					t.Fatal(err)
				}
				id = admitTestPeer(t, m, peer)
			}
			ctx := t.Context()
			caps, e := m.Capabilities(ctx, id)
			if e != nil {
				t.Fatal(e)
			}
			listed := slices.ContainsFunc(caps.Capabilities, func(d CapabilityDescription) bool { return d.Name == "work" })
			r, e := m.RequestAccess(ctx, RequestAccessInput{Identity: id, public: true, Pairs: []PairInput{{Permission: "work", Target: target}}})
			if listed != (e == nil) || listed != want {
				t.Errorf("listed=%t add err=%v want=%t", listed, e, want)
			}
			if x == "dynamic-raw" && e == nil && r.Outcomes[0].Target != secretName {
				t.Error(r.Outcomes)
			}
		})
	}
}

func TestCapabilitiesReviewReleaseIssuanceBoundary(t *testing.T) {
	for _, tc := range []string{
		"alias-only", "direct-only", "borrowed", "redefined",
		"same-target", "other-target", "removed", "shared-fixed",
		"omitted", "mixed-shape", "two-names", "two-names-removed",
	} {
		t.Run(tc, func(t *testing.T) {
			cfg := multiClientCapConfig(t)
			ctx := t.Context()
			const app = "acme/app"
			const lib = "acme/lib"
			const code = "github:contents:read={repo}"
			const issues = "github:issues:read={repo}"
			const log = "gateway:logs"
			kit := config.CapabilityConfig{Description: "Kit original", Pairs: []string{code}}
			if tc == "borrowed" {
				kit.Pairs = append(kit.Pairs, issues)
			}
			if tc == "shared-fixed" {
				kit.Pairs = append(kit.Pairs, log)
			}
			alias := config.CapabilityConfig{Description: "Other set", Pairs: []string{code}}
			cfg.Capabilities = map[string]config.CapabilityConfig{"kit": kit, "other": alias}
			cfg.CredentialGroups = map[string][]string{"tools": {"github:contents:read acme/*", "github:issues:read acme/*", log}}
			cfg.Access = map[string]*config.AccessEntry{"tools": {None: true}}
			m, e := NewUnlocked(cfg, nil, WithGitHubRepoResolver(githubrepo.Resolve))
			if e != nil {
				t.Fatal(e)
			}
			defer m.Close()
			peer, id := enrollClientIdentity(t, m, hermesToken)
			ask := func(name, target, life string) {
				t.Helper()
				_, e := m.RequestAccess(ctx, RequestAccessInput{Identity: id, public: true, Pairs: []PairInput{{Permission: name, Target: target, Lifetime: life}}})
				if e != nil {
					t.Fatalf("ask %s=%s: %v", name, target, e)
				}
			}
			reload := func(nextPair string) {
				next := *cfg
				next.Capabilities = map[string]config.CapabilityConfig{"other": alias}
				if nextPair != "" {
					next.Capabilities["kit"] = config.CapabilityConfig{Description: "Kit new", Pairs: []string{nextPair}}
				}
				if e := m.applyConfig(m.core, &next, nil); e != nil {
					t.Fatal(e)
				}
				id = admitTestPeer(t, m, peer)
			}
			selector := "Acme/App"
			switch tc {
			case "two-names", "two-names-removed":
				ask("other", app, "15m")
				ask("kit", app, "1h")
				if tc == "two-names-removed" {
					reload("")
				}
			case "alias-only":
				ask("other", app, "1h")
			case "direct-only":
				ask("github:contents:read", app, "1h")
			case "borrowed":
				ask("other", app, "1h")
				ask("kit", app, "15m")
			case "redefined":
				ask("kit", app, "1h")
				reload(issues)
				ask("github:issues:read", app, "1h")
			case "same-target":
				ask("kit", app, "1h")
				reload(issues)
				ask("kit", app, "1h")
			case "other-target", "removed", "omitted":
				ask("kit", app, "1h")
				ask("kit", lib, "1h")
				if tc == "removed" {
					reload("")
				}
				if tc == "omitted" {
					selector = ""
				}
			case "shared-fixed":
				ask("kit", lib, "1h")
				ask("kit", app, "15m")
			case "mixed-shape":
				ask("kit", app, "1h")
				reload(log)
				ask("kit", "", "1h")
				selector = ""
			}
			before, e := m.Capabilities(ctx, id)
			if e != nil {
				t.Fatal(e)
			}
			var want, keep []string
			for _, g := range before.LiveGrants {
				if g.Capability.Name == "kit" && (g.Capability.Target == app && selector != "" || selector == "" && (tc != "mixed-shape" || g.Capability.Target == "")) {
					want = append(want, g.ID)
				} else {
					keep = append(keep, g.ID)
				}
			}
			if (tc == "borrowed" || tc == "two-names" || tc == "two-names-removed") && (len(want) != 1 || len(keep) != 1) {
				t.Fatalf("fixture %v %v", want, keep)
			}
			if tc == "same-target" {
				var defs []string
				for _, a := range before.CapabilityAccess {
					if !a.Standing {
						defs = append(defs, a.DefID)
					}
				}
				if len(defs) != 2 || defs[0] == "" || defs[0] == defs[1] {
					t.Fatalf("definition identities %v", defs)
				}
			}
			rel, e := m.core.release(ctx, id, releaseInput{Pairs: []releasePair{{Permission: "kit", Target: selector}}})
			if e != nil {
				t.Fatal(e)
			}
			after, e := m.Capabilities(ctx, id)
			if e != nil {
				t.Fatal(e)
			}
			snap, e := m.StatusSnapshot(ctx)
			if e != nil {
				t.Fatal(e)
			}
			var live, status, groups, delta []string
			for _, g := range after.LiveGrants {
				live = append(live, g.ID)
			}
			for _, s := range snap.Sessions {
				for _, g := range s.Grants {
					status = append(status, g.ID)
				}
				for _, a := range s.Capabilities {
					groups = append(groups, a.GrantIDs...)
				}
			}
			for _, g := range before.LiveGrants {
				if !slices.Contains(live, g.ID) {
					delta = append(delta, g.ID)
				}
			}
			slices.Sort(status)
			slices.Sort(live)
			slices.Sort(delta)
			slices.Sort(groups)
			slices.Sort(want)
			slices.Sort(keep)
			slices.Sort(rel.ReleasedGrantIDs)
			if !slices.Equal(delta, rel.ReleasedGrantIDs) || !slices.Equal(live, status) {
				t.Errorf("response or snapshot diverges: delta=%v released=%v live=%v status=%v", delta, rel.ReleasedGrantIDs, live, status)
			}
			if !slices.Equal(delta, want) || !slices.Equal(live, keep) {
				t.Errorf("release crossed issuance boundary: want released=%v got=%v, want keep=%v got=%v", want, delta, keep, live)
			}
			if tc != "redefined" && tc != "direct-only" && !slices.Equal(groups, live) {
				t.Errorf("snapshot groups %v differ from live %v", groups, live)
			}
		})
	}
}

func TestCapabilitiesReviewHeldGrantDiscovery(t *testing.T) {
	for _, targeted := range []bool{false, true} {
		name := "fixed"
		if targeted {
			name = "targeted"
		}
		t.Run(name, func(t *testing.T) {
			cfg := multiClientCapConfig(t)
			ctx := t.Context()
			selector, slug := "", "acme/app"
			if targeted {
				selector, slug = "acme/app", "{repo}"
			}
			cfg.Capabilities = map[string]config.CapabilityConfig{
				"kit": {Description: "Work", Pairs: []string{"github:contents:read=" + slug, "github:issues:read=" + slug}},
			}
			cfg.CredentialGroups = map[string][]string{
				"code": {"github:contents:read acme/*"},
				"bugs": {"github:issues:read acme/*"},
			}
			cfg.Access = map[string]*config.AccessEntry{
				"code": {Principals: []string{"user:alice"}},
				"bugs": {Principals: []string{"user:bob"}},
			}
			m, e := NewUnlocked(cfg, nil, WithGitHubRepoResolver(githubrepo.Resolve))
			if e != nil {
				t.Fatal(e)
			}
			defer m.Close()
			_, id := enrollClientIdentity(t, m, hermesToken)
			ask := func(p, target, life string) (*RequestAccessResult, error) {
				return m.RequestAccess(ctx, RequestAccessInput{Identity: id, public: true, Pairs: []PairInput{{Permission: p, Target: target, Lifetime: life}}})
			}
			approve := func(r *RequestAccessResult, approver string) {
				t.Helper()
				v, e := m.ApprovePageView(ctx, r.RequestID)
				if e != nil {
					t.Fatal(e)
				}
				if _, e = m.ApproveRequest(WithRequestNonce(WithApprovalTerms(ctx, v.Terms), v.RequestNonce), r.RequestID, approver, nil); e != nil {
					t.Fatal(e)
				}
			}
			if _, e = ask("kit", selector, "15m"); e == nil {
				t.Fatal("unexpected success without held grant")
			}
			beforeCaps, e := m.Capabilities(ctx, id)
			if e != nil {
				t.Fatal(e)
			}
			if slices.ContainsFunc(beforeCaps.Capabilities, func(d CapabilityDescription) bool { return d.Name == "kit" }) {
				t.Fatal("kit unexpectedly listed before held grant")
			}
			r, e := ask("github:contents:read", "acme/app", "1h")
			if e != nil {
				t.Fatal(e)
			}
			approve(r, "alice")
			view, e := m.Capabilities(ctx, id)
			if e != nil {
				t.Fatal(e)
			}
			listed, unverified := false, false
			for _, d := range view.Capabilities {
				if d.Name == "kit" {
					listed, unverified = true, d.AvailabilityUnverified
				}
			}
			r, e = ask("kit", selector, "15m")
			if e != nil {
				t.Fatal(e)
			}
			if r.Status != RequestPending {
				t.Fatalf("unexpected result %+v", r)
			}
			approve(r, "bob")
			after, e := m.Capabilities(ctx, id)
			if e != nil || len(after.LiveGrants) != 2 {
				t.Fatalf("after approve: err=%v live=%d", e, len(after.LiveGrants))
			}
			if !listed || !unverified {
				t.Errorf("targeted=%t: got listed=%t unverified=%t, want both true for held-dependent visibility", targeted, listed, unverified)
			}
		})
	}
}

func reviewApprove(t *testing.T, m *Manager, r *RequestAccessResult, name string) {
	t.Helper()
	ctx := t.Context()
	v, e := m.ApprovePageView(ctx, r.RequestID)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = m.ApproveRequest(WithRequestNonce(WithApprovalTerms(ctx, v.Terms), v.RequestNonce), r.RequestID, name, nil); e != nil {
		t.Fatal(e)
	}
}

func reviewKitListing(t *testing.T, m *Manager, id Identity) (listed bool, unverified bool) {
	t.Helper()
	view, e := m.Capabilities(t.Context(), id)
	if e != nil {
		t.Fatal(e)
	}
	for _, d := range view.Capabilities {
		if d.Name == "kit" {
			return true, d.AvailabilityUnverified
		}
	}
	return false, false
}

func reviewCheckDispositions(t *testing.T, r *RequestAccessResult, e error, want ...string) {
	t.Helper()
	if len(want) == 0 {
		var b *batchError
		if !errors.As(e, &b) || len(b.issues) == 0 {
			t.Fatalf("expected refusal, got %v", e)
		}
		return
	}
	if e != nil {
		t.Fatal(e)
	}
	var got []string
	for _, o := range r.Outcomes {
		got = append(got, string(o.Disposition))
	}
	if !slices.Equal(got, want) {
		t.Fatalf("outcomes %v, want %v", got, want)
	}
}

func reviewStrictExampleConfig(t *testing.T, acl string) *config.Config {
	t.Helper()
	raw := string(examplegateway.Filled(t, "../.."))
	head, _, _ := strings.Cut(raw, "\ncapabilities:\n")
	_, tail, _ := strings.Cut(raw, "\nlifetimes:\n")
	raw = head + "\ncapabilities:\n" + acl + "\n  \"gateway:sessions\": [\"user:alice\"]\n  \"gateway:revoke\": [\"user:alice\"]\nlifetimes:\n" + tail
	raw = strings.Replace(raw, "    staging:\n", "    staging:\n      scope_label_keys: [env]\n", 1)
	pre, tmpl, ok := strings.Cut(raw, "    example-role:\n")
	if !ok {
		t.Fatal("example template missing")
	}
	raw = pre + "    first:\n" + strings.ReplaceAll(tmpl, "example-role", "first") + "\n    second:\n" + strings.ReplaceAll(tmpl, "example-role", "second")
	raw = strings.Replace(raw, "https_origin: https://gateway.internal:8443", "https_origin: https://gateway.internal", 1)
	cfg, e := config.ParseStrict([]byte(raw))
	if e != nil {
		t.Fatal(e)
	}
	return cfg
}

func TestCapabilitiesReviewHeldStateChanges(t *testing.T) {
	const content = "github:contents:read"
	const issue = "github:issues:read"
	const app = "acme/app"
	const lib = "acme/lib"
	const pending = "sent_for_approval"
	for _, shape := range []string{"fixed", "repo"} {
		for _, mode := range []string{"expires", "revoked", "released", "other", "standing", "held", "short", "broader", "mixed"} {
			t.Run(shape+"/"+mode, func(t *testing.T) {
				cfg := multiClientCapConfig(t)
				selector, slug := "", app
				if shape == "repo" {
					selector, slug = app, "{repo}"
				}
				pairs := []string{content + "=" + slug, issue + "=" + slug}
				cfg.CredentialGroups = map[string][]string{"code": {content + " acme/*"}, "bugs": {issue + " acme/app"}}
				cfg.Access = map[string]*config.AccessEntry{"code": {Principals: []string{"user:alice"}}, "bugs": {Principals: []string{"user:bob"}}}
				if mode == "standing" {
					cfg.Access["code"] = &config.AccessEntry{None: true}
				}
				if mode == "mixed" {
					cfg.CredentialGroups["standing"] = []string{"github:actions:read acme/*"}
					cfg.Access["standing"] = &config.AccessEntry{None: true}
					pairs = append(pairs, "github:actions:read="+slug)
				}
				if mode == "broader" {
					cfg.CredentialGroups["code"] = []string{content + " acme/*", "github:contents:write acme/*@agent/{agent}/*"}
				}
				cfg.Capabilities = map[string]config.CapabilityConfig{"kit": {Description: "Kit", Pairs: pairs}}
				start := time.Now().UTC()
				var offset atomic.Int64
				m, e := NewUnlocked(cfg, nil, WithClock(func() time.Time { return start.Add(time.Duration(offset.Load())) }), WithGitHubRepoResolver(githubrepo.Resolve))
				if e != nil {
					t.Fatal(e)
				}
				defer m.Close()
				_, id := enrollClientIdentity(t, m, hermesToken)
				ctx := t.Context()
				ask := func(p, target, life string) (*RequestAccessResult, error) {
					if mode == "mixed" || mode == "standing" {
						return m.RequestAccess(ctx, RequestAccessInput{Identity: id, public: true, Pairs: []PairInput{{Permission: p, Target: target}}})
					}
					return m.RequestAccess(ctx, RequestAccessInput{Identity: id, public: true, Pairs: []PairInput{{Permission: p, Target: target, Lifetime: life, Refresh: new(false)}}})
				}
				listed, unverified := reviewKitListing(t, m, id)
				if listed != (mode == "standing") || (listed && unverified) {
					t.Fatalf("initial listing got listed=%t unverified=%t, want listed=%t unverified=false", listed, unverified, mode == "standing")
				}
				if mode == "standing" {
					r, e := ask("kit", selector, "15m")
					reviewCheckDispositions(t, r, e, "standing", pending)
					return
				}
				p, repo := content, app
				if mode == "other" {
					repo = lib
				}
				if mode == "broader" {
					p = "github:contents:write"
					repo = app + "@" + id.BranchPrefix().String() + "*"
				}
				r, e := ask(p, repo, "1h")
				if e != nil {
					t.Fatal(e)
				}
				reviewApprove(t, m, r, "alice")
				listed, unverified = reviewKitListing(t, m, id)
				wantListed := mode != "other"
				if listed != wantListed || (wantListed && !unverified) {
					t.Fatalf("after first grant: got listed=%t unverified=%t, want listed=%t unverified=%t", listed, unverified, wantListed, wantListed)
				}
				switch mode {
				case "expires":
					offset.Store(int64(time.Hour))
				case "revoked":
					view, e := m.Capabilities(ctx, id)
					if e != nil || len(view.LiveGrants) != 1 {
						t.Fatal(e)
					}
					if e = m.RevokeGrant(ctx, r.SessionID, view.LiveGrants[0].ID, "alice", nil); e != nil {
						t.Fatal(e)
					}
				case "released":
					view, e := m.Capabilities(ctx, id)
					if e != nil || len(view.LiveGrants) != 1 {
						t.Fatal(e)
					}
					rr, e := m.core.release(ctx, id, releaseInput{GrantIDs: []string{view.LiveGrants[0].ID}})
					if e != nil || len(rr.ReleasedGrantIDs) != 1 {
						t.Fatal(e)
					}
				case "short":
					offset.Store(int64(55 * time.Minute))
				}
				r, e = ask("kit", selector, "15m")
				switch mode {
				case "expires", "revoked", "released", "other":
					reviewCheckDispositions(t, r, e)
					if listed, _ := reviewKitListing(t, m, id); listed {
						t.Fatal("stale or irrelevant coverage remained listed")
					}
				case "short":
					reviewCheckDispositions(t, r, e)
					listed, unverified := reviewKitListing(t, m, id)
					if !listed || !unverified {
						t.Fatalf("short remaining: got listed=%t unverified=%t, want both true", listed, unverified)
					}
					r, e = ask("kit", selector, "2m")
					reviewCheckDispositions(t, r, e, "held", pending)
				case "mixed":
					reviewCheckDispositions(t, r, e, "held", pending, "standing")
				default:
					reviewCheckDispositions(t, r, e, "held", pending)
				}
			})
		}
	}
}

func TestCapabilitiesReviewHeldTermsAndAWSIP(t *testing.T) {
	const a = "93.184.216.34"
	const b = "93.184.216.35"
	for _, mode := range []string{"exact", "other-ip", "larger-budget", "unlimited", "smaller-budget", "conflicting-ips", "common-ip", "second-choice"} {
		t.Run(mode, func(t *testing.T) {
			both := mode == "conflicting-ips" || mode == "common-ip" || mode == "second-choice"
			rules := `  kit:
    description: Kit
    pairs: ["aws:assume=first", "aws:assume=second", "gateway:logs"]
credential_groups:
  cloud: ["aws:assume first", "aws:assume second"]
  logs: ["gateway:logs"]
access:
  cloud: ["user:alice"]
  logs: ["user:bob"]`
			if !both {
				rules = strings.ReplaceAll(rules, "aws:assume=second", "token:raw=deploy-key")
				rules = strings.ReplaceAll(rules, "aws:assume second", "token:raw deploy-key")
			}
			cfg := reviewStrictExampleConfig(t, rules)
			m, _ := reloadTestCore(t, cfg)
			id := newTestIdentity(t, m)
			ask := func(p, target, ip, life string, budget *int) (*RequestAccessResult, error) {
				return m.RequestAccess(t.Context(), RequestAccessInput{Identity: id, public: true, Pairs: []PairInput{{Permission: p, Target: target, SourceIP: ip, MaxRedemptions: budget, Lifetime: life, Refresh: new(false)}}})
			}
			hold := func(p, target, ip string, budget *int) {
				t.Helper()
				r, e := ask(p, target, ip, "1h", budget)
				if e != nil {
					t.Fatal(e)
				}
				reviewApprove(t, m, r, "alice")
			}
			if listed, _ := reviewKitListing(t, m, id); listed {
				t.Fatal("early listing without any held grant")
			}
			hold("aws:assume", "first", a, nil)
			// Holding an overlapping member lists the capability as unverified.
			if listed, unverified := reviewKitListing(t, m, id); !listed || !unverified {
				t.Fatalf("after first held grant: got listed=%t unverified=%t, want both true", listed, unverified)
			}
			n := new(2)
			if both {
				n = nil
				if mode != "common-ip" {
					hold("aws:assume", "second", b, nil)
				}
				if mode != "conflicting-ips" {
					hold("aws:assume", "second", a, nil)
				}
			} else {
				hold("token:raw", "deploy-key", "", new(2))
			}
			listed, unverified := reviewKitListing(t, m, id)
			if !listed || !unverified {
				t.Fatalf("after held grants: got listed=%t unverified=%t, want both true", listed, unverified)
			}
			if mode == "conflicting-ips" {
				for _, ip := range []string{a, b, "93.184.216.36", ""} {
					r, e := ask("kit", "", ip, "15m", nil)
					reviewCheckDispositions(t, r, e)
				}
				return
			}
			switch mode {
			case "other-ip":
				r, e := ask("kit", "", b, "15m", n)
				reviewCheckDispositions(t, r, e)
			case "larger-budget":
				r, e := ask("kit", "", a, "15m", new(3))
				reviewCheckDispositions(t, r, e)
			case "unlimited":
				r, e := ask("kit", "", a, "15m", nil)
				reviewCheckDispositions(t, r, e)
			case "smaller-budget":
				n = new(1)
			}
			r, e := ask("kit", "", a, "15m", n)
			reviewCheckDispositions(t, r, e, "held", "held", "sent_for_approval")
			for _, o := range r.Outcomes {
				ip, budget := "", 0
				if o.Permission == "aws:assume" {
					ip = a
				}
				if o.Permission == "token:raw" {
					budget = 2
				}
				if o.SourceIP != ip || o.MaxRedemptions != budget {
					t.Errorf("%s unexpected effective IP or budget: %q, %d", o.Permission, o.SourceIP, o.MaxRedemptions)
				}
			}
		})
	}
}

func TestCapabilitiesReviewHetznerScopeProjectionDiscovery(t *testing.T) {
	const project = "staging"
	const dev = project + "[env=dev]"
	for _, provider := range []string{"hcloud", "hetzner:storage"} {
		for _, mode := range []string{"narrow", "narrow-removed", "projected", "projected-removed"} {
			t.Run(provider+"/"+mode, func(t *testing.T) {
				cfg := reviewStrictExampleConfig(t, strings.ReplaceAll(`  kit:
    description: Kit
    pairs: ["hcloud:dangerous=staging", "gateway:logs"]
credential_groups:
  cloud: ["hcloud:dangerous staging*", "hcloud:write staging*"]
  logs: ["gateway:logs"]
access:
  cloud: ["user:alice"]
  logs: ["user:bob"]`, "hcloud:", provider+":"))
				m, _ := reloadTestCore(t, cfg)
				id := newTestIdentity(t, m)
				ctx := t.Context()
				target := project
				if mode == "narrow" || mode == "narrow-removed" {
					target = dev
				}
				r, e := m.RequestAccess(ctx, RequestAccessInput{
					Identity: id, public: true, Lifetime: "1h", Refresh: new(false),
					Pairs: []PairInput{
						{Permission: provider + ":write", Target: dev},
						{Permission: provider + ":dangerous", Target: target},
					},
				})
				if e != nil {
					t.Fatal(e)
				}
				reviewApprove(t, m, r, "alice")
				removed := mode == "projected-removed" || mode == "narrow-removed"
				if removed {
					rel, e := m.core.release(ctx, id, releaseInput{Pairs: []releasePair{{Permission: provider + ":write", Target: dev}}})
					if e != nil || len(rel.ReleasedGrantIDs) != 1 {
						t.Fatal(e)
					}
				}
				// Every case holds a dangerous grant overlapping kit's dangerous member,
				// so discovery lists kit as unverified (never hiding valid narrow cases
				// and never falsely marking removed-write cases as verified).
				listed, unverified := reviewKitListing(t, m, id)
				if !listed || !unverified {
					t.Errorf("got listed=%t unverified=%t, want both true", listed, unverified)
				}
				r, e = m.RequestAccess(ctx, RequestAccessInput{Identity: id, public: true, Lifetime: "15m", Refresh: new(false), Pairs: []PairInput{{Permission: "kit"}}})
				if removed {
					reviewCheckDispositions(t, r, e)
				} else {
					reviewCheckDispositions(t, r, e, "held", "sent_for_approval")
					reviewApprove(t, m, r, "bob")
				}
			})
		}
	}
}

func TestCapabilitiesReviewStandingAndHeldLifetimes(t *testing.T) {
	for _, mode := range []string{"short", "default", "direct"} {
		t.Run(mode, func(t *testing.T) {
			rules := `  kit:
    description: Kit
    pairs: ["github:contents:read=acme/app", "github:issues:read=acme/app", "gateway:logs"]
credential_groups:
  code: ["github:contents:write acme/*@agent/{agent}/*"]
  bugs: ["github:issues:read acme/*"]
  logs: ["gateway:logs"]
access:
  code: none
  bugs: ["user:alice"]
  logs: ["user:bob"]`
			if mode == "direct" {
				rules = strings.Replace(rules, "github:contents:write acme/*@agent/{agent}/*", "github:contents:read acme/*", 1)
			}
			cfg := reviewStrictExampleConfig(t, rules)
			start := time.Now()
			m, _ := reloadTestCore(t, cfg, WithGitHubRepoResolver(githubrepo.Resolve), WithClock(func() time.Time { return start }))
			id := newTestIdentity(t, m)
			life := "1h"
			if mode == "default" {
				life = ""
			}
			ask := func(p, target, lt string, refresh *bool) (*RequestAccessResult, error) {
				return m.RequestAccess(t.Context(), RequestAccessInput{Identity: id, public: true, Pairs: []PairInput{{Permission: p, Target: target, Lifetime: lt, Refresh: refresh}}})
			}
			r, e := ask("github:issues:read", "acme/app", life, nil)
			if e != nil {
				t.Fatal(e)
			}
			reviewApprove(t, m, r, "alice")
			// Visibility depends on the held issues grant, so discovery lists kit
			// as unverified in all three modes while submission stays exact.
			listed, unverified := reviewKitListing(t, m, id)
			if !listed || !unverified {
				t.Errorf("got listed=%t unverified=%t, want both true", listed, unverified)
			}
			r, e = ask("kit", "", "", nil)
			if mode == "default" {
				reviewCheckDispositions(t, r, e, "standing", "held", "sent_for_approval")
			} else {
				reviewCheckDispositions(t, r, e)
				r, e = ask("kit", "", "15m", nil)
				if mode == "direct" {
					reviewCheckDispositions(t, r, e, "granted_now", "held", "sent_for_approval")
				} else {
					reviewCheckDispositions(t, r, e)
					r, e = ask("kit", "", "", new(false))
					reviewCheckDispositions(t, r, e)
				}
			}
		})
	}
}
