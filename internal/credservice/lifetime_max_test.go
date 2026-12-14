package credservice

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

const cappedDest = "https://api.openai.com"

// cappedConfig adds a rule for the openai secret whose access entry sets an
// idle timeout of 30m and a maximum lifetime of 1h; the broader secrets rule
// has no lifetimes, so the smaller maximum applies to the pair.
func cappedConfig(approvalFree bool) *config.Config {
	cfg := testConfig()
	cfg.CredentialGroups = maps.Clone(cfg.CredentialGroups)
	cfg.Access = maps.Clone(cfg.Access)
	cfg.CredentialGroups["capped"] = []string{"token:use openai"}
	entry := &config.AccessEntry{Principals: []string{"user:approver-1"}}
	if approvalFree {
		entry = &config.AccessEntry{None: true}
	}
	entry.Lifetimes = config.LifetimeBounds{
		Idle: new(config.Lifetime(30 * time.Minute)),
		Max:  new(config.Lifetime(time.Hour)),
	}
	cfg.Access["capped"] = entry
	return cfg
}

func cappedPair(t *testing.T) grants.Pair {
	t.Helper()
	return concPair(t, "token:use", "openai@"+cappedDest)
}

func TestParseGrantSpecMaximum(t *testing.T) {
	capped := config.GrantLifetime{Idle: 30 * time.Minute, Max: time.Hour}
	fixed := config.GrantLifetime{Max: time.Hour}
	no := false
	for _, tc := range []struct {
		input       string
		refresh     *bool
		lt          config.GrantLifetime
		want        time.Duration
		wantRefresh bool
		wantErr     error
	}{
		{"", nil, capped, 30 * time.Minute, true, nil},
		{"default", nil, capped, 30 * time.Minute, true, nil},
		{"", &no, capped, 30 * time.Minute, false, nil},
		// A lifetime at the maximum is fixed: refreshing could not
		// extend it.
		{"1h", nil, capped, time.Hour, false, nil},
		{"59m", nil, capped, 59 * time.Minute, true, nil},
		{"61m", nil, capped, 0, false, errLifetimeExceedsMax},
		{"1d", nil, capped, 0, false, errLifetimeExceedsMax},
		{"never", nil, capped, 0, false, errLifetimeExceedsMax},
		{"bogus", nil, capped, 0, false, errInvalidLifetime},
		// Only a maximum: a fixed grant for it, and an explicit shorter
		// lifetime is fixed too.
		{"", nil, fixed, time.Hour, false, nil},
		{"20m", nil, fixed, 20 * time.Minute, false, nil},
		{"2h", nil, fixed, 0, false, errLifetimeExceedsMax},
		{"never", nil, config.GrantLifetime{Idle: time.Hour}, 0, false, nil},
	} {
		spec, err := parseGrantSpec(tc.input, tc.refresh, tc.lt)
		if !errors.Is(err, tc.wantErr) || (err == nil && (spec.accessDur != tc.want || spec.refresh != tc.wantRefresh || spec.maxDur != tc.lt.Max)) {
			t.Errorf("parseGrantSpec(%q, %v, %+v) = %+v, %v; want %v refresh %t, %v", tc.input, tc.refresh, tc.lt, spec, err, tc.want, tc.wantRefresh, tc.wantErr)
		}
	}
}

// lifetimeIssue returns the single issue of a batch rejection.
func lifetimeIssue(t *testing.T, err error) PairIssue {
	t.Helper()
	var bad *batchError
	if !errors.As(err, &bad) || len(bad.issues) != 1 {
		t.Fatalf("err = %v, want one rejected pair", err)
	}
	return bad.issues[0]
}

func TestLifetimeBeyondMaximumIsRefusedWithAdvice(t *testing.T) {
	for _, approvalFree := range []bool{false, true} {
		mgr := newTimingManager(t, cappedConfig(approvalFree))
		identity := newTestIdentity(t, mgr)
		ctx := t.Context()
		yes := true
		for _, in := range []PairInput{
			{Permission: "token:use", Target: cappedDest, Lifetime: "2h"},
			{Permission: "token:use", Target: cappedDest, Lifetime: "61m", Refresh: &yes},
			{Permission: "token:use", Target: cappedDest, Lifetime: "never"},
		} {
			_, err := mgr.RequestAccess(ctx, RequestAccessInput{Identity: identity, Pairs: []PairInput{in}})
			issue := lifetimeIssue(t, err)
			if issue.Code != errcode.LifetimeExceedsMaximum ||
				!strings.Contains(issue.Message, "maximum lifetime of 1h") ||
				issue.Suggestion != "Add the pair without --lifetime to get the idle timeout of 30m." {
				t.Fatalf("lifetime %q: issue = %+v", in.Lifetime, issue)
			}
			alt := issue.Alternative
			if alt == nil || alt.Permission != "token:use" || alt.Target != "openai@"+cappedDest || alt.Refused || alt.Standing != approvalFree {
				t.Fatalf("lifetime %q: alternative = %+v, want the plain pair (standing %t)", in.Lifetime, alt, approvalFree)
			}
		}
		// Nothing was recorded by the refusals.
		c := timingCore(t, mgr)
		c.mu.RLock()
		s := c.active[identity.ID()]
		c.mu.RUnlock()
		if s != nil && (len(s.grants) != 0 || len(s.pending) != 0) {
			t.Fatalf("refused requests left state: %d grants, %d pending", len(s.grants), len(s.pending))
		}

		// The maximum itself and the default are accepted, never lowered.
		res, err := mgr.RequestAccess(ctx, RequestAccessInput{Identity: identity, Pairs: []PairInput{
			{Permission: "token:use", Target: cappedDest, Lifetime: "1h"},
		}})
		if err != nil || len(res.Outcomes) != 1 {
			t.Fatalf("lifetime at the maximum: %+v, %v", res, err)
		}
		if got := res.Outcomes[0]; got.Lifetime != "1h" || got.AccessDuration != "1h" || got.MaxLifetime != "1h" {
			t.Fatalf("lifetime at the maximum: outcome %+v", got)
		}
	}
}

func TestDefaultLifetimeComesFromTheCoveringRule(t *testing.T) {
	mgr := newTimingManager(t, cappedConfig(false))
	identity := newTestIdentity(t, mgr)
	res, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Identity: identity, Pairs: []PairInput{
		{Permission: "token:use", Target: cappedDest},
		{Permission: "github:contents:read", Target: "acme/widgets"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	byPerm := map[string]RequestPairResult{}
	for _, o := range res.Outcomes {
		byPerm[o.Permission] = o
	}
	if o := byPerm["token:use"]; o.Lifetime != "default" || o.AccessDuration != "30m" || o.MaxLifetime != "1h" || !o.Refresh {
		t.Fatalf("capped pair outcome = %+v", o)
	}
	if o := byPerm["github:contents:read"]; o.AccessDuration != "12h" || o.MaxLifetime != "" {
		t.Fatalf("uncapped pair outcome = %+v", o)
	}
	view, err := mgr.ApprovePageView(t.Context(), res.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	for _, pv := range view.PairViews {
		want := time.Duration(0)
		if pv.Pair.Permission == "token:use" {
			want = time.Hour
		}
		if pv.MaxLifetime != want {
			t.Fatalf("approval page %s max lifetime = %v, want %v", pv.Pair.Permission, pv.MaxLifetime, want)
		}
	}
}

func TestMaximumLifetimeIsAHardDeadlineDespiteRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var out bytes.Buffer
		mgr, err := newTestManager(t, cappedConfig(false), auditlog.New(&out, 64),
			WithGitHubRepoResolver(githubrepo.Resolve), WithSweeperInterval(timingNoSweep))
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.Close()
		ctx := t.Context()
		identity := newTestIdentity(t, mgr)
		res, err := mgr.RequestAccess(ctx, RequestAccessInput{Identity: identity, Pairs: []PairInput{
			{Permission: "token:use", Target: cappedDest},
		}})
		if err != nil {
			t.Fatal(err)
		}
		approved := approveRequest(t, mgr, res.RequestID)
		start := time.Now()
		deadline := start.Add(time.Hour)
		if !approved.ExpiresAt.Equal(start.Add(30 * time.Minute)) {
			t.Fatalf("approved expiry = %v, want the 30m idle timeout", approved.ExpiresAt)
		}

		pair := cappedPair(t)
		var first *AuthorizationResult
		// Use the grant every 10 minutes: each use refreshes it by 30m,
		// but never past one hour after approval.
		for at := 10 * time.Minute; at < time.Hour; at += 10 * time.Minute {
			sleepUntil(t, start.Add(at))
			got, err := mgr.Authorize(ctx, identity, pair)
			if err != nil {
				t.Fatalf("use at +%v: %v", at, err)
			}
			if first == nil {
				first = got
			}
			want := start.Add(at + 30*time.Minute)
			if want.After(deadline) {
				want = deadline
			}
			if !got.ExpiresAt.Equal(want) {
				t.Fatalf("use at +%v: expiry %v, want %v", at, got.ExpiresAt, want)
			}
		}
		caps, err := mgr.Capabilities(ctx, identity)
		if err != nil || len(caps.LiveGrantTerms) != 1 {
			t.Fatalf("capabilities: %+v, %v", caps, err)
		}
		if live := caps.LiveGrantTerms[0]; live.Deadline == nil || !live.Deadline.Equal(deadline) || live.MaxLifetime != "1h" {
			t.Fatalf("live grant terms = %+v, want deadline %v", live, deadline)
		}

		sleepUntil(t, deadline)
		if !isClosed(first.Done) {
			t.Fatal("a refreshed grant outlived its maximum lifetime")
		}
		if _, err := mgr.Authorize(ctx, identity, pair); err == nil {
			t.Fatal("use after the maximum lifetime was authorized")
		}

		log := out.String()
		for _, want := range []string{`"msg":"grant_approved"`, `"lifetime":"30m"`, `"refresh":true`, `"max_lifetime":"1h"`,
			`"deadline":"` + deadline.UTC().Format(time.RFC3339) + `"`} {
			if !strings.Contains(log, want) {
				t.Fatalf("audit log lacks %s:\n%s", want, log)
			}
		}
	})
}

func TestExplicitLifetimeIsLoggedAsRequested(t *testing.T) {
	var out bytes.Buffer
	mgr, err := newTestManager(t, cappedConfig(true), auditlog.New(&out, 64), WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	identity := newTestIdentity(t, mgr)
	res, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Identity: identity, Pairs: []PairInput{
		{Permission: "token:use", Target: cappedDest, Lifetime: "47m"},
	}})
	if err != nil || !res.GrantedImmediately {
		t.Fatalf("approval-free capped grant: %+v, %v", res, err)
	}
	log := out.String()
	if !strings.Contains(log, `"msg":"grant_auto_approved"`) || !strings.Contains(log, `"lifetime":"requested"`) ||
		!strings.Contains(log, `"max_lifetime":"1h"`) || strings.Contains(log, "47m") {
		t.Fatalf("audit log must carry the config terms and never the agent's duration:\n%s", log)
	}
}

func TestHeldGrantWithEarlierDeadlineDoesNotCoverARefreshingRequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mgr := newTimingManager(t, cappedConfig(false))
		defer mgr.Close()
		ctx := t.Context()
		identity := newTestIdentity(t, mgr)
		res, err := mgr.RequestAccess(ctx, RequestAccessInput{Identity: identity, Pairs: []PairInput{
			{Permission: "token:use", Target: cappedDest, Lifetime: "1h"},
		}})
		if err != nil {
			t.Fatal(err)
		}
		approveRequest(t, mgr, res.RequestID)
		start := time.Now()
		plain := RequestAccessInput{Identity: identity, Pairs: []PairInput{{Permission: "token:use", Target: cappedDest}}}
		// Right after approval the 1h grant (fixed: it is at the
		// maximum) meets a default (30m, refreshing) add: it lasts as
		// long as the new grant could.
		again, err := mgr.RequestAccess(ctx, plain)
		if err != nil || !again.AlreadyGranted {
			t.Fatalf("add right after approval: %+v, %v", again, err)
		}
		// Ten minutes on it still expires later than a new grant would,
		// but a new grant could refresh until 70m and this one ends at
		// 60m: it does not hold the pair.
		sleepUntil(t, start.Add(10*time.Minute))
		later, err := mgr.RequestAccess(ctx, plain)
		if err != nil || later.AlreadyGranted || later.Status != RequestPending {
			t.Fatalf("add with a later hard deadline: %+v, %v", later, err)
		}
	})
}

func TestReloadLoweringTheMaximumEndsPendingExplicitLifetimes(t *testing.T) {
	cfg := cappedConfig(false)
	mgr := newTimingManager(t, cfg)
	defer mgr.Close()
	ctx := context.Background()
	explicit := newTestIdentity(t, mgr)
	byDefault := newTestIdentity(t, mgr)
	r1, err := mgr.RequestAccess(ctx, RequestAccessInput{Identity: explicit, Pairs: []PairInput{
		{Permission: "token:use", Target: cappedDest, Lifetime: "50m"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	r2, err := mgr.RequestAccess(ctx, RequestAccessInput{Identity: byDefault, Pairs: []PairInput{
		{Permission: "token:use", Target: cappedDest},
	}})
	if err != nil {
		t.Fatal(err)
	}

	c := timingCore(t, mgr)
	next := *c.cfg
	next.Access = maps.Clone(c.cfg.Access)
	lowered := *next.Access["capped"]
	lowered.Lifetimes.Max = new(config.Lifetime(20 * time.Minute))
	next.Access["capped"] = &lowered
	if err := mgr.applyConfig(c, &next, nil); err != nil {
		t.Fatal(err)
	}

	if view, err := mgr.ApprovePageView(ctx, r1.RequestID); err != nil || view.State != RequestExpired {
		t.Fatalf("explicit lifetime above the new maximum: %+v, %v", view, err)
	}
	view, err := mgr.ApprovePageView(ctx, r2.RequestID)
	if err != nil || view.State != RequestPending || len(view.PairViews) != 1 {
		t.Fatalf("default lifetime request: %+v, %v", view, err)
	}
	// The default request now shows the new terms: the default lowered to
	// the new maximum.
	if pv := view.PairViews[0]; pv.AccessDuration != 20*time.Minute || pv.MaxLifetime != 20*time.Minute {
		t.Fatalf("default request terms after reload = %+v", pv)
	}
}

func TestCapabilitiesListRuleLifetimes(t *testing.T) {
	cfg := cappedConfig(false)
	cfg.Lifetimes.Max = new(config.Lifetime(7 * 24 * time.Hour))
	mgr := newTimingManager(t, cfg)
	defer mgr.Close()
	identity := newTestIdentity(t, mgr)
	caps, err := mgr.Capabilities(t.Context(), identity)
	if err != nil {
		t.Fatal(err)
	}
	want := LifetimesCapability{Idle: "12h", Max: "7d", Rules: []RuleLifetimeTerm{
		{Permission: "token:use", Target: "openai", Idle: "30m", Max: "1h"},
	}}
	got := caps.Lifetimes
	if got.Idle != want.Idle || got.Max != want.Max || len(got.Rules) != 1 || got.Rules[0] != want.Rules[0] {
		t.Fatalf("lifetimes capability = %+v, want %+v", got, want)
	}

	plain := newTimingManager(t, testConfig())
	defer plain.Close()
	caps, err = plain.Capabilities(t.Context(), newTestIdentity(t, plain))
	if err != nil {
		t.Fatal(err)
	}
	if l := caps.Lifetimes; l.Idle != "12h" || l.Max != "365d" || l.Rules != nil {
		t.Fatalf("plain lifetimes capability = %+v", l)
	}
}

// A rule with only a maximum and no idle timeout anywhere gives fixed
// grants: they end at the maximum after approval however they are used,
// and agents see no idle timeout for the rule.
func TestMaximumWithoutIdleGivesFixedGrants(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := cappedConfig(false)
		cfg.Lifetimes.Idle, cfg.Lifetimes.Max = nil, new(config.Lifetime(7*24*time.Hour))
		cfg.Access["capped"].Lifetimes = config.LifetimeBounds{Max: new(config.Lifetime(time.Hour))}
		mgr := newTimingManager(t, cfg)
		defer mgr.Close()
		ctx := t.Context()
		identity := newTestIdentity(t, mgr)
		caps, err := mgr.Capabilities(ctx, identity)
		if err != nil {
			t.Fatal(err)
		}
		if l := caps.Lifetimes; l.Idle != "" || l.Max != "7d" || len(l.Rules) != 1 || l.Rules[0].Idle != "" || l.Rules[0].Max != "1h" {
			t.Fatalf("lifetimes capability = %+v", l)
		}
		res, err := mgr.RequestAccess(ctx, RequestAccessInput{Identity: identity, Pairs: []PairInput{
			{Permission: "token:use", Target: cappedDest},
		}})
		if err != nil {
			t.Fatal(err)
		}
		if o := res.Outcomes[0]; o.AccessDuration != "1h" || o.Refresh || o.MaxLifetime != "1h" {
			t.Fatalf("fixed grant outcome = %+v", o)
		}
		approveRequest(t, mgr, res.RequestID)
		start := time.Now()
		sleepUntil(t, start.Add(50*time.Minute))
		used, err := mgr.Authorize(ctx, identity, cappedPair(t))
		if err != nil || !used.ExpiresAt.Equal(start.Add(time.Hour)) {
			t.Fatalf("use of a fixed grant: %+v, %v", used, err)
		}
		sleepUntil(t, start.Add(time.Hour))
		if !isClosed(used.Done) {
			t.Fatal("a fixed grant outlived its maximum lifetime")
		}
	})
}

// The advice after refusing github:contents:read beyond the maximum names the
// shorthand the agent asked for, not its first expansion.
func TestLifetimeRefusalKeepsGitHubReadShorthand(t *testing.T) {
	cfg := testConfig()
	cfg.Access = maps.Clone(cfg.Access)
	entry := *cfg.Access["all-github"]
	entry.Lifetimes = config.LifetimeBounds{Max: new(config.Lifetime(time.Hour))}
	cfg.Access["all-github"] = &entry
	mgr := newTimingManager(t, cfg)
	defer mgr.Close()
	_, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Identity: newTestIdentity(t, mgr), Pairs: []PairInput{
		{Permission: "github:contents:read", Target: "acme/widgets", Lifetime: "2h"},
	}})
	issue := lifetimeIssue(t, err)
	if issue.Code != errcode.LifetimeExceedsMaximum || issue.Alternative == nil ||
		issue.Alternative.Permission != "github:contents:read" || issue.Alternative.Target != "acme/widgets" ||
		issue.Suggestion != "Add the pair without --lifetime to get a fixed lifetime of 1h." {
		t.Fatalf("issue = %+v, alternative %+v", issue, issue.Alternative)
	}
}

func TestLifetimeRefusalNamesAFixedLifetime(t *testing.T) {
	cfg := cappedConfig(false)
	cfg.Access["capped"].Lifetimes = config.LifetimeBounds{Max: new(config.Lifetime(time.Hour))}
	cfg.Lifetimes.Idle, cfg.Lifetimes.Max = nil, new(config.Lifetime(7*24*time.Hour))
	mgr := newTimingManager(t, cfg)
	defer mgr.Close()
	_, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Identity: newTestIdentity(t, mgr), Pairs: []PairInput{
		{Permission: "token:use", Target: cappedDest, Lifetime: "2h"},
	}})
	if issue := lifetimeIssue(t, err); issue.Suggestion != "Add the pair without --lifetime to get a fixed lifetime of 1h." {
		t.Fatalf("issue = %+v", issue)
	}
}

// A rule with only a maximum below the gateway-wide idle timeout gives a
// fixed grant: the idle timeout would reach the maximum, so refreshing
// could never extend the grant. Every surface says so: the add outcome,
// the agent's capabilities, the refusal advice and the audit log; and a
// lifetime the agent asks for at the maximum is fixed as well.
func TestMaximumBelowTheGatewayIdleGivesFixedGrants(t *testing.T) {
	cfg := cappedConfig(false)
	cfg.Access["capped"].Lifetimes = config.LifetimeBounds{Max: new(config.Lifetime(time.Hour))}
	var out bytes.Buffer
	mgr, err := newTestManager(t, cfg, auditlog.New(&out, 64), WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	ctx := t.Context()
	identity := newTestIdentity(t, mgr)
	caps, err := mgr.Capabilities(ctx, identity)
	if err != nil {
		t.Fatal(err)
	}
	if l := caps.Lifetimes; l.Idle != "12h" || len(l.Rules) != 1 || l.Rules[0].Idle != "" || l.Rules[0].Max != "1h" {
		t.Fatalf("lifetimes capability = %+v", l)
	}
	_, err = mgr.RequestAccess(ctx, RequestAccessInput{Identity: identity, Pairs: []PairInput{
		{Permission: "token:use", Target: cappedDest, Lifetime: "2h"},
	}})
	if issue := lifetimeIssue(t, err); issue.Suggestion != "Add the pair without --lifetime to get a fixed lifetime of 1h." {
		t.Fatalf("issue = %+v", issue)
	}
	yes := true
	for _, in := range []PairInput{
		{Permission: "token:use", Target: cappedDest},
		{Permission: "token:use", Target: cappedDest, Lifetime: "1h", Refresh: &yes},
	} {
		other := newTestIdentity(t, mgr)
		res, err := mgr.RequestAccess(ctx, RequestAccessInput{Identity: other, Pairs: []PairInput{in}})
		if err != nil {
			t.Fatal(err)
		}
		if o := res.Outcomes[0]; o.AccessDuration != "1h" || o.Refresh || o.MaxLifetime != "1h" || res.Refresh {
			t.Fatalf("lifetime %q refresh %v: outcome %+v, result refresh %t", in.Lifetime, in.Refresh, o, res.Refresh)
		}
		view, err := mgr.ApprovePageView(ctx, res.RequestID)
		if err != nil || len(view.PairViews) != 1 || view.PairViews[0].Refresh {
			t.Fatalf("approval view: %+v, %v", view, err)
		}
		out.Reset()
		approveRequest(t, mgr, res.RequestID)
		if log := out.String(); !strings.Contains(log, `"msg":"grant_approved"`) || !strings.Contains(log, `"refresh":false`) {
			t.Fatalf("audit log must record a fixed grant:\n%s", log)
		}
	}
}

// Re-adding the same plain pair while it is pending is not a conflict, even
// when a reload in between changes whether an idle timeout applies (and so
// whether the default refreshes on use).
func TestReaddAfterReloadChangingRefreshIsNotAConflict(t *testing.T) {
	idle := config.LifetimeBounds{Idle: new(config.Lifetime(30 * time.Minute)), Max: new(config.Lifetime(time.Hour))}
	fixed := config.LifetimeBounds{Max: new(config.Lifetime(time.Hour))}
	for _, tc := range []struct {
		name          string
		before, after config.LifetimeBounds
	}{
		{"idle to fixed", idle, fixed},
		{"fixed to idle", fixed, idle},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := cappedConfig(false)
			cfg.Access["capped"].Lifetimes = tc.before
			mgr := newTimingManager(t, cfg)
			defer mgr.Close()
			ctx := t.Context()
			peer, identity := enrollTestPeer(t, mgr)
			plain := RequestAccessInput{Identity: identity, Pairs: []PairInput{{Permission: "token:use", Target: cappedDest}}}
			first, err := mgr.RequestAccess(ctx, plain)
			if err != nil {
				t.Fatal(err)
			}

			c := timingCore(t, mgr)
			next := *c.cfg
			next.Access = maps.Clone(c.cfg.Access)
			entry := *next.Access["capped"]
			entry.Lifetimes = tc.after
			next.Access["capped"] = &entry
			if err := mgr.applyConfig(c, &next, nil); err != nil {
				t.Fatal(err)
			}

			// The same agent, admitted again under the new config.
			plain.Identity = admitTestPeer(t, mgr, peer)
			again, err := mgr.RequestAccess(ctx, plain)
			if err != nil {
				t.Fatalf("identical plain add after reload: %v", err)
			}
			if again.PendingID == "" || again.PendingID != first.PendingID {
				t.Fatalf("re-add is pending as %q, want the pending %q", again.PendingID, first.PendingID)
			}
		})
	}
}

// A pending pair is resolved again under the config current at approval,
// from what the agent asked for. A re-add that asks for refresh explicitly
// is not the pending pair that left it to the default, even while the
// default refreshes too: a reload to fixed grants would approve the pending
// pair without the refresh the re-add asked for. It conflicts, in the same
// batch as across adds; the same explicit terms stay the same pair across
// such a reload.
func TestReaddDifferingInExplicitRefreshConflicts(t *testing.T) {
	idle := config.LifetimeBounds{Idle: new(config.Lifetime(30 * time.Minute)), Max: new(config.Lifetime(time.Hour))}
	fixed := config.LifetimeBounds{Max: new(config.Lifetime(time.Hour))}
	yes := true
	asDefault := PairInput{Permission: "token:use", Target: cappedDest, Lifetime: "30m"}
	explicit := PairInput{Permission: "token:use", Target: cappedDest, Lifetime: "30m", Refresh: &yes}

	cfg := cappedConfig(false)
	cfg.Access["capped"].Lifetimes = idle
	mgr := newTimingManager(t, cfg)
	defer mgr.Close()
	ctx := t.Context()

	batch := RequestAccessInput{Identity: newTestIdentity(t, mgr), Pairs: []PairInput{asDefault, explicit}}
	_, err := mgr.RequestAccess(ctx, batch)
	var bad *batchError
	if !errors.As(err, &bad) || len(bad.issues) != 2 || bad.issues[0].Code != errcode.ConflictingPair {
		t.Fatalf("one batch with and without --refresh: %v, want two conflicting_pair issues", err)
	}

	identity := newTestIdentity(t, mgr)
	if _, err := mgr.RequestAccess(ctx, RequestAccessInput{Identity: identity, Pairs: []PairInput{asDefault}}); err != nil {
		t.Fatal(err)
	}
	_, err = mgr.RequestAccess(ctx, RequestAccessInput{Identity: identity, Pairs: []PairInput{explicit}})
	if issue := lifetimeIssue(t, err); issue.Code != errcode.ConflictingPair {
		t.Fatalf("re-add with --refresh: %+v", issue)
	}

	// The same explicit terms, added again after a reload to fixed grants,
	// are still the pending pair.
	other, otherIdentity := enrollTestPeer(t, mgr)
	pending, err := mgr.RequestAccess(ctx, RequestAccessInput{Identity: otherIdentity, Pairs: []PairInput{explicit}})
	if err != nil {
		t.Fatal(err)
	}
	c := timingCore(t, mgr)
	next := *c.cfg
	next.Access = maps.Clone(c.cfg.Access)
	entry := *next.Access["capped"]
	entry.Lifetimes = fixed
	next.Access["capped"] = &entry
	if err := mgr.applyConfig(c, &next, nil); err != nil {
		t.Fatal(err)
	}
	again, err := mgr.RequestAccess(ctx, RequestAccessInput{Identity: admitTestPeer(t, mgr, other), Pairs: []PairInput{explicit}})
	if err != nil || again.PendingID != pending.PendingID {
		t.Fatalf("identical explicit re-add after reload: %+v, %v; want pending %q", again, err, pending.PendingID)
	}
}
