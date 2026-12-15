package credservice

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/decider"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

// TestAutoOnlyPairsAreRequestableAndInventoried verifies that access mappings
// with `approvers: auto` alone are treated as requestable by advice and
// capabilities inventory (rule 119), including boxes, signing, raw budgets,
// and the no-live-intent hint wording.
func TestAutoOnlyPairsAreRequestableAndInventoried(t *testing.T) {
	cfg := intentTestConfig(t, "https://jev.invalid/v1/systemone", "https://openai.invalid/v1/chat/completions")
	minConf := 0.85
	rawCap := int32(3)
	cfg.Secrets = map[string]secretpolicy.SecretConfig{
		"auto-raw-secret": {
			Value: secret.New("super-secret-value"),
			Raw:   true,
		},
	}
	cfg.CredentialGroups["auto-box"] = []string{"ssh:box1:agent"}
	cfg.Access["auto-box"] = &config.AccessEntry{Auto: true, Decider: "jev-main", AutoMinConfidence: &minConf}
	cfg.CredentialGroups["auto-sign-tag"] = []string{"sign:tag"}
	cfg.Access["auto-sign-tag"] = &config.AccessEntry{Auto: true, Decider: "jev-main", AutoMinConfidence: &minConf}
	cfg.CredentialGroups["auto-raw"] = []string{"token:raw auto-raw-secret"}
	cfg.Access["auto-raw"] = &config.AccessEntry{
		Auto:              true,
		Decider:           "jev-main",
		AutoMinConfidence: &minConf,
		MaxRedemptions:    &rawCap,
	}

	mgr, _, id := newIntentTestManager(t, cfg, nil, nil)
	core, err := mgr.getCore()
	if err != nil {
		t.Fatal(err)
	}
	p := id.principal()
	prPair, err := grants.ParsePair("github:pull-requests:read", "acme/app", nil)
	if err != nil {
		t.Fatal(err)
	}
	rawPair, err := grants.ParsePair(secretpolicy.PermTokenRaw, "auto-raw-secret", nil)
	if err != nil {
		t.Fatal(err)
	}
	terms := config.ApprovalPair{Pair: prPair, AgentName: p.Name(), BranchPrefix: p.BranchPrefix(), Client: p.Client()}

	core.mu.Lock()
	status := core.cfg.CheckPairPolicy(terms, true)
	advice := core.adviseLocked(p, prPair)
	rawAdvice := core.adviseLocked(p, rawPair)
	boxRefused := core.refusedLocked(p, "ssh:box1:agent", "box1")
	core.unlock()

	if status != config.PairPolicyAutoOnly {
		t.Fatalf("CheckPairPolicy = %v, want PairPolicyAutoOnly", status)
	}
	if advice.Refused {
		t.Errorf("advice for auto-only pair is Refused; want requestable")
	}
	if !advice.RequiresIntent {
		t.Errorf("advice for auto-only pair with no live intent should set RequiresIntent")
	}
	if msg := MissingGrantMessage(prPair, advice); !strings.Contains(msg, "bx intent") {
		t.Errorf("MissingGrantMessage without live intent = %q, want mention of bx intent", msg)
	}
	if need := NeedFor(prPair, advice); !need.RequiresIntent || !strings.Contains(need.AdviceText(), "bx intent") {
		t.Errorf("NeedFor/AdviceText without live intent = %+v (%q), want RequiresIntent + bx intent", need, need.AdviceText())
	}
	if rawAdvice.Refused || rawAdvice.MaxRedemptions != 3 {
		t.Errorf("rawAdvice = %+v, want Refused=false MaxRedemptions=3", rawAdvice)
	}
	if boxRefused {
		t.Errorf("auto-only box account marked refused")
	}

	caps, err := mgr.Capabilities(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(caps.Boxes, func(b sshpolicy.BoxCapability) bool { return b.Name == "box1" }) {
		t.Errorf("capabilities inventory hides box1 reachable through an auto-only rule; boxes=%+v", caps.Boxes)
	}
	if caps.SignTagRefused {
		t.Errorf("SignTagRefused set for an auto-only sign:tag rule")
	}
	if !caps.SignTagRequiresIntent {
		t.Errorf("SignTagRequiresIntent = false for auto-only sign:tag without live intent, want true")
	}
	if caps.SignCommitRequiresIntent {
		t.Errorf("SignCommitRequiresIntent = true for human-approvable sign:commit, want false")
	}
}

// TestAutoOnlyGrantableMatchesDiscoveryAndAdvice verifies end-to-end that with
// an approved intent, an approvers: auto-only box and sign:tag are visible in
// capabilities, advised as requestable (without RequiresIntent), and granted
// immediately by RequestAccess.
func TestAutoOnlyGrantableMatchesDiscoveryAndAdvice(t *testing.T) {
	jevSrv, jevState := newFakeDeciderServer(t, func(r *http.Request, body []byte) (int, string) {
		return http.StatusOK, jevApproveJSON(0.95, "systemone-v1-2026-12-14")
	})
	client := combinedTLSClient(jevSrv)
	cfg := intentTestConfig(t, jevSrv.URL+"/v1/systemone", "https://openai.invalid/v1/chat/completions")
	minConf := 0.85
	cfg.CredentialGroups["auto-box"] = []string{"ssh:box1:agent"}
	cfg.Access["auto-box"] = &config.AccessEntry{Auto: true, Decider: "jev-main", AutoMinConfidence: &minConf}
	cfg.CredentialGroups["auto-sign-tag"] = []string{"sign:tag"}
	cfg.Access["auto-sign-tag"] = &config.AccessEntry{Auto: true, Decider: "jev-main", AutoMinConfidence: &minConf}
	mgr, _, id := newIntentTestManager(t, cfg, client, nil)

	created, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Debug box1 and tag release", Lifetime: "2h"})
	if err != nil {
		t.Fatal(err)
	}
	approveIntentForTest(t, mgr, created.RequestID, "alice") // alice holds gateway:revoke

	caps, err := mgr.Capabilities(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	boxHidden := !slices.ContainsFunc(caps.Boxes, func(b sshpolicy.BoxCapability) bool { return b.Name == "box1" })
	signTagRefused := caps.SignTagRefused
	if caps.SignTagRequiresIntent {
		t.Errorf("SignTagRequiresIntent = true after live intent approved, want false")
	}

	boxPair, err := grants.ParsePair("ssh:box1:agent", "box1", nil)
	if err != nil {
		t.Fatal(err)
	}
	var implicitAdvice PairAdvice
	if _, err := mgr.Authorize(WithoutAutoDecide(t.Context()), id, boxPair); err != nil {
		var missing *MissingGrantError
		if errors.As(err, &missing) {
			implicitAdvice = missing.AdviceFor(0)
		}
	}

	res, err := mgr.RequestAccess(t.Context(), RequestAccessInput{
		Identity: id,
		Pairs:    []PairInput{{Permission: "ssh:box1:agent", Target: "box1"}, {Permission: "sign:tag"}},
		public:   true,
	})
	if err != nil {
		t.Fatalf("RequestAccess auto-only box+sign:tag under intent: %v", err)
	}
	if res.Status != RequestApproved || !res.GrantedImmediately || jevState.callCount() != 2 {
		t.Fatalf("bx add result: status=%v immediate=%v decider_calls=%d", res.Status, res.GrantedImmediately, jevState.callCount())
	}
	if boxHidden || signTagRefused || implicitAdvice.Refused || implicitAdvice.RequiresIntent {
		t.Errorf("inconsistent discovery/advice with live intent: boxHidden=%v signTagRefused=%v advice=%+v",
			boxHidden, signTagRefused, implicitAdvice)
	}
}

// TestOwnerRevokeAutoGrantInvalidatesIntentCache verifies L2: revoking an
// auto-issued grant via owner RevokeGrant drops that pair from the intent's
// approval cache and bumps cacheGen so the revoke sticks rather than being
// re-installed from cache on the next use.
func TestOwnerRevokeAutoGrantInvalidatesIntentCache(t *testing.T) {
	var approve atomic.Bool
	approve.Store(true)
	jevSrv, jevState := newFakeDeciderServer(t, func(r *http.Request, body []byte) (int, string) {
		if approve.Load() {
			return http.StatusOK, jevApproveJSON(0.95, "systemone-v1-2026-12-14")
		}
		return http.StatusOK, `{"answers":{"decision":{"choice":"deny","probabilities":{"approve":0.05,"deny":0.95},"confidence":0.95}},"model":"systemone-v1-2026-12-14"}`
	})
	cfg := intentTestConfig(t, jevSrv.URL+"/v1/systemone", "https://openai.invalid/v1/chat/completions")
	mgr, _, id := newIntentTestManager(t, cfg, jevSrv.Client(), nil)

	created, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Read acme/app"})
	if err != nil {
		t.Fatal(err)
	}
	approveIntentForTest(t, mgr, created.RequestID, "alice")

	res1, err := mgr.RequestAccess(t.Context(), RequestAccessInput{
		Identity: id,
		Pairs:    []PairInput{{Permission: "github:contents:read", Target: "acme/app"}},
		public:   true,
	})
	if err != nil || !res1.GrantedImmediately || jevState.callCount() != 1 {
		t.Fatalf("initial auto-approve: res=%+v err=%v calls=%d", res1, err, jevState.callCount())
	}

	core, err := mgr.getCore()
	if err != nil {
		t.Fatal(err)
	}
	core.mu.Lock()
	snapSession := core.active[id.ID()]
	genBefore := snapSession.intents[created.IntentID].cacheGen
	sessionID := snapSession.id
	core.unlock()

	// Owner revokes the auto-issued grant.
	if err := mgr.RevokeGrant(WithActorIdentity(t.Context(), "https://idp.example.com", "alice"), sessionID, res1.GrantID, "alice", nil); err != nil {
		t.Fatalf("RevokeGrant: %v", err)
	}

	core.mu.Lock()
	it := core.active[id.ID()].intents[created.IntentID]
	genAfter := it.cacheGen
	cacheLen := len(it.cache)
	core.unlock()
	if genAfter <= genBefore {
		t.Fatalf("cacheGen did not bump on owner revoke: before=%d after=%d", genBefore, genAfter)
	}
	if cacheLen != 0 {
		t.Fatalf("intent cache still holds %d entries after owner revoke, want 0", cacheLen)
	}

	// Next request must consult the decider again (now denying -> escalates to pending).
	approve.Store(false)
	res2, err := mgr.RequestAccess(t.Context(), RequestAccessInput{
		Identity: id,
		Pairs:    []PairInput{{Permission: "github:contents:read", Target: "acme/app"}},
		public:   true,
	})
	if err != nil {
		t.Fatalf("RequestAccess after owner revoke: %v", err)
	}
	if jevState.callCount() != 2 {
		t.Fatalf("decider callCount = %d, want 2 (must not hit cache after owner revoke)", jevState.callCount())
	}
	if res2.GrantedImmediately || res2.Status != RequestPending {
		t.Fatalf("want escalation to pending after owner revoke + decider deny, got %+v", res2)
	}
}

// TestIntentCacheAndDenyCacheBoundedAndPruned verifies L7: both per-intent
// caches are capped at maxIntentCacheEntries (evicting LRU/oldest entries),
// and expired deny-cache entries are pruned on lookup and insert.
func TestIntentCacheAndDenyCacheBoundedAndPruned(t *testing.T) {
	it := &intentState{}
	base := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)

	// Fill approval cache past maxIntentCacheEntries; key 0 is oldest and must be evicted.
	for i := 0; i < maxIntentCacheEntries+5; i++ {
		k := decisionCacheKey{permission: "github:contents:read", target: fmt.Sprintf("acme/repo-%04d", i)}
		it.putCacheLocked(k, cachedDecision{decidedAt: base.Add(time.Duration(i) * time.Second)}, base.Add(time.Duration(i)*time.Second))
	}
	if len(it.cache) != maxIntentCacheEntries {
		t.Fatalf("len(it.cache) = %d, want %d", len(it.cache), maxIntentCacheEntries)
	}
	for i := 0; i < 5; i++ {
		k := decisionCacheKey{permission: "github:contents:read", target: fmt.Sprintf("acme/repo-%04d", i)}
		if _, exists := it.cache[k]; exists {
			t.Fatalf("oldest cache key %v should have been evicted", k)
		}
	}

	// Expired deny-cache entry is pruned on lookup.
	expiredKey := decisionCacheKey{permission: "github:contents:read", target: "acme/expired"}
	it.putDenyCacheLocked(expiredKey, cachedDenial{
		fingerprint: "fp",
		reason:      AutoDecisionDeny,
		expiresAt:   base.Add(30 * time.Second),
	}, base)
	if _, hit := it.lookupDenyCacheLocked(expiredKey, "fp", cachedDecisionTerms{}, base.Add(31*time.Second)); hit {
		t.Fatalf("expired deny entry should not hit")
	}
	if _, stillPresent := it.denyCache[expiredKey]; stillPresent {
		t.Fatalf("expired deny entry should be pruned on lookup")
	}

	// Fill deny cache with live entries past maxIntentCacheEntries.
	for i := 0; i < maxIntentCacheEntries+5; i++ {
		k := decisionCacheKey{permission: "github:contents:read", target: fmt.Sprintf("acme/deny-%04d", i)}
		it.putDenyCacheLocked(k, cachedDenial{
			fingerprint: "fp",
			reason:      AutoDecisionDeny,
			expiresAt:   base.Add(time.Duration(60+i) * time.Second),
		}, base)
	}
	if len(it.denyCache) != maxIntentCacheEntries {
		t.Fatalf("len(it.denyCache) = %d, want %d", len(it.denyCache), maxIntentCacheEntries)
	}
	// Once those expire, inserting one fresh entry prunes all expired ones.
	later := base.Add(2 * time.Hour)
	freshKey := decisionCacheKey{permission: "github:contents:read", target: "acme/fresh"}
	it.putDenyCacheLocked(freshKey, cachedDenial{
		fingerprint: "fp",
		reason:      AutoDecisionDeny,
		expiresAt:   later.Add(time.Minute),
	}, later)
	if len(it.denyCache) != 1 {
		t.Fatalf("len(it.denyCache) after pruning expired on insert = %d, want 1", len(it.denyCache))
	}
}

// TestDeciderCacheTTLIntentAndDuration verifies rule 142:
//   - denial-cache: intent (default) caches denials for the intent's lifetime on
//     both explicit and implicit paths, applying auto-fallback and auditing with
//     decided_by="cache" without calling the decider again.
//   - denial-cache: <duration> expires after the configured duration.
//   - approval-cache: <duration> expires after the configured duration.
func TestDeciderCacheTTLIntentAndDuration(t *testing.T) {
	t.Run("denial_cache_intent_lifetime_explicit_and_implicit", func(t *testing.T) {
		var curNow time.Time
		baseNow := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
		curNow = baseNow
		nowFn := func() time.Time { return curNow }

		jevSrv, jevState := newFakeDeciderServer(t, func(r *http.Request, body []byte) (int, string) {
			if strings.Contains(string(body), "recent_decisions") {
				t.Errorf("decider payload unexpectedly contained recent_decisions: %s", string(body))
			}
			return http.StatusOK, `{"answers":{"decision":{"choice":"deny","probabilities":{"approve":0.05,"deny":0.95},"confidence":0.95}},"model":"systemone-v1-2026-12-14"}`
		})
		cfg := intentTestConfig(t, jevSrv.URL+"/v1/systemone", "https://openai.invalid/v1/chat/completions")
		mgr, abuf, id := newIntentTestManager(t, cfg, jevSrv.Client(), nowFn)

		created, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Read acme/app", Lifetime: "4h"})
		if err != nil {
			t.Fatal(err)
		}
		approveIntentForTest(t, mgr, created.RequestID, "alice")

		// 1st explicit bx add: calls decider (deny) -> escalates to pending.
		res1, err := mgr.RequestAccess(t.Context(), RequestAccessInput{
			Identity: id,
			Pairs:    []PairInput{{Permission: "github:contents:read", Target: "acme/app"}},
			public:   true,
		})
		if err != nil || res1.GrantedImmediately || res1.Status != RequestPending {
			t.Fatalf("first denied add = (%+v, %v), want pending", res1, err)
		}
		if jevState.callCount() != 1 {
			t.Fatalf("callCount = %d, want 1", jevState.callCount())
		}

		// Advance clock 1 hour (still inside 4h intent lifetime) -> cached denial hits!
		curNow = curNow.Add(1 * time.Hour)
		res2, err := mgr.RequestAccess(t.Context(), RequestAccessInput{
			Identity: id,
			Pairs:    []PairInput{{Permission: "github:contents:read", Target: "acme/app"}},
			public:   true,
		})
		if err != nil || res2.GrantedImmediately || res2.Status != RequestPending {
			t.Fatalf("cached denied add = (%+v, %v), want pending", res2, err)
		}
		if jevState.callCount() != 1 {
			t.Fatalf("expected 0 extra decider calls under denial-cache=intent, got %d", jevState.callCount())
		}

		// Implicit Authorize path also hits the cached denial with 0 decider calls.
		pair, _ := grants.ParsePair("github:contents:read", "acme/app", nil)
		if _, err := mgr.Authorize(t.Context(), id, pair); err == nil {
			t.Fatal("implicit Authorize unexpectedly succeeded on cached denial")
		}
		if jevState.callCount() != 1 {
			t.Fatalf("implicit Authorize made extra decider call: %d, want 1", jevState.callCount())
		}

		auditText := abuf.String()
		if !strings.Contains(auditText, `"decided_by":"cache"`) || !strings.Contains(auditText, `"decision":"deny"`) {
			t.Fatalf("expected cached denial audited with decided_by=cache, got:\n%s", auditText)
		}
	})

	t.Run("denial_cache_duration_expires", func(t *testing.T) {
		curNow := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
		nowFn := func() time.Time { return curNow }

		jevSrv, jevState := newFakeDeciderServer(t, func(r *http.Request, body []byte) (int, string) {
			return http.StatusOK, `{"answers":{"decision":{"choice":"deny","probabilities":{"approve":0.05,"deny":0.95},"confidence":0.95}},"model":"systemone-v1-2026-12-14"}`
		})
		cfg := intentTestConfig(t, jevSrv.URL+"/v1/systemone", "https://openai.invalid/v1/chat/completions")
		d := cfg.Deciders["jev-main"]
		d.DenialCache = &config.DeciderCacheTTL{Duration: 30 * time.Second}
		cfg.Deciders["jev-main"] = d
		cfg.Access["auto-read"].AutoFallback = config.AutoFallbackRefuse
		mgr, _, id := newIntentTestManager(t, cfg, jevSrv.Client(), nowFn)

		created, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Read acme/app", Lifetime: "4h"})
		if err != nil {
			t.Fatal(err)
		}
		approveIntentForTest(t, mgr, created.RequestID, "alice")

		if _, err := mgr.RequestAccess(t.Context(), RequestAccessInput{
			Identity: id,
			Pairs:    []PairInput{{Permission: "github:contents:read", Target: "acme/app"}},
			public:   true,
		}); err == nil {
			t.Fatal("expected refuse fallback error on denied add")
		}
		if jevState.callCount() != 1 {
			t.Fatalf("callCount = %d, want 1", jevState.callCount())
		}
		// At +20s: still cached -> 0 new calls, still refused.
		curNow = curNow.Add(20 * time.Second)
		if _, err := mgr.RequestAccess(t.Context(), RequestAccessInput{
			Identity: id,
			Pairs:    []PairInput{{Permission: "github:contents:read", Target: "acme/app"}},
			public:   true,
		}); err == nil {
			t.Fatal("expected refuse fallback error on cached denial")
		}
		if jevState.callCount() != 1 {
			t.Fatalf("at +20s callCount = %d, want 1", jevState.callCount())
		}
		// At +31s: denial cache expired -> decider called again.
		curNow = curNow.Add(11 * time.Second)
		if _, err := mgr.RequestAccess(t.Context(), RequestAccessInput{
			Identity: id,
			Pairs:    []PairInput{{Permission: "github:contents:read", Target: "acme/app"}},
			public:   true,
		}); err == nil {
			t.Fatal("expected refuse fallback error after denial cache expiry")
		}
		if jevState.callCount() != 2 {
			t.Fatalf("at +31s callCount = %d, want 2", jevState.callCount())
		}
	})

	t.Run("approval_cache_duration_expires", func(t *testing.T) {
		curNow := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
		nowFn := func() time.Time { return curNow }

		jevSrv, jevState := newFakeDeciderServer(t, func(r *http.Request, body []byte) (int, string) {
			return http.StatusOK, jevApproveJSON(0.95, "systemone-v1-2026-12-14")
		})
		cfg := intentTestConfig(t, jevSrv.URL+"/v1/systemone", "https://openai.invalid/v1/chat/completions")
		d := cfg.Deciders["jev-main"]
		d.ApprovalCache = &config.DeciderCacheTTL{Duration: 10 * time.Minute}
		cfg.Deciders["jev-main"] = d
		mgr, _, id := newIntentTestManager(t, cfg, jevSrv.Client(), nowFn)

		created, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Read acme/app", Lifetime: "4h"})
		if err != nil {
			t.Fatal(err)
		}
		approveIntentForTest(t, mgr, created.RequestID, "alice")

		res1, err := mgr.RequestAccess(t.Context(), RequestAccessInput{
			Identity: id,
			Pairs:    []PairInput{{Permission: "github:contents:read", Target: "acme/app"}},
			public:   true,
		})
		if err != nil || !res1.GrantedImmediately || jevState.callCount() != 1 {
			t.Fatalf("first approve = (%+v, %v) calls=%d", res1, err, jevState.callCount())
		}
		core, err := mgr.getCore()
		if err != nil {
			t.Fatal(err)
		}
		// Release at +5m -> still inside 10m approval-cache -> cache hit (0 new calls).
		curNow = curNow.Add(5 * time.Minute)
		if _, err := core.release(t.Context(), id, releaseInput{GrantIDs: []string{res1.GrantID}}); err != nil {
			t.Fatal(err)
		}
		res2, err := mgr.RequestAccess(t.Context(), RequestAccessInput{
			Identity: id,
			Pairs:    []PairInput{{Permission: "github:contents:read", Target: "acme/app"}},
			public:   true,
		})
		if err != nil || !res2.GrantedImmediately || jevState.callCount() != 1 {
			t.Fatalf("at +5m expected cache hit: res=%+v err=%v calls=%d", res2, err, jevState.callCount())
		}
		// Release at +11m -> approval-cache expired -> fresh decider call!
		curNow = curNow.Add(6 * time.Minute)
		if _, err := core.release(t.Context(), id, releaseInput{GrantIDs: []string{res2.GrantID}}); err != nil {
			t.Fatal(err)
		}
		res3, err := mgr.RequestAccess(t.Context(), RequestAccessInput{
			Identity: id,
			Pairs:    []PairInput{{Permission: "github:contents:read", Target: "acme/app"}},
			public:   true,
		})
		if err != nil || !res3.GrantedImmediately || jevState.callCount() != 2 {
			t.Fatalf("at +11m expected cache expiry and fresh decider call: res=%+v err=%v calls=%d", res3, err, jevState.callCount())
		}
	})
}

func TestAutoDecisionLabelClassifyAndCacheable(t *testing.T) {
	tests := []struct {
		name          string
		res           decider.Result
		err           error
		want          AutoDecisionLabel
		wantCacheable bool
	}{
		{
			name:          "approved",
			res:           decider.Result{Approved: true, Choice: decider.ChoiceApprove},
			want:          AutoDecisionApprove,
			wantCacheable: false,
		},
		{
			name:          "denied",
			res:           decider.Result{Approved: false, Choice: decider.ChoiceDeny, Reason: decider.ReasonDenied},
			want:          AutoDecisionDeny,
			wantCacheable: true,
		},
		{
			name:          "low_confidence",
			res:           decider.Result{Approved: false, Choice: decider.ChoiceApprove, Reason: decider.ReasonLowConfidence},
			want:          AutoDecisionLowConfidence,
			wantCacheable: true,
		},
		{
			name:          "refusal",
			err:           &decider.CallError{Kind: decider.ErrKindRefusal},
			want:          AutoDecisionRefusal,
			wantCacheable: true,
		},
		{
			name:          "timeout_call_error",
			err:           &decider.CallError{Kind: decider.ErrKindTimeout},
			want:          AutoDecisionTimeout,
			wantCacheable: false,
		},
		{
			name:          "timeout_deadline",
			err:           context.DeadlineExceeded,
			want:          AutoDecisionTimeout,
			wantCacheable: false,
		},
		{
			name:          "invalid_response",
			err:           &decider.CallError{Kind: decider.ErrKindInvalidResponse},
			want:          AutoDecisionInvalidResponse,
			wantCacheable: false,
		},
		{
			name:          "model_mismatch",
			err:           &decider.CallError{Kind: decider.ErrKindModelMismatch},
			want:          AutoDecisionModelMismatch,
			wantCacheable: false,
		},
		{
			name:          "transport_error",
			err:           &decider.CallError{Kind: decider.ErrKindTransport},
			want:          AutoDecisionError,
			wantCacheable: false,
		},
		{
			name:          "generic_error",
			err:           errors.New("boom"),
			want:          AutoDecisionError,
			wantCacheable: false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := classifyDecisionAuditLabel(tc.res, tc.err)
			if got != tc.want {
				t.Fatalf("classifyDecisionAuditLabel = %q, want %q", got, tc.want)
			}
			if got.cacheable() != tc.wantCacheable {
				t.Fatalf("%q.cacheable() = %v, want %v", got, got.cacheable(), tc.wantCacheable)
			}
		})
	}
	if AutoDecisionRateLimited.cacheable() {
		t.Fatalf("%q.cacheable() = true, want false", AutoDecisionRateLimited)
	}
}
