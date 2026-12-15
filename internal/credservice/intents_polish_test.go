package credservice

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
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
		reason:      "deny",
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
			reason:      "deny",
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
		reason:      "deny",
		expiresAt:   later.Add(time.Minute),
	}, later)
	if len(it.denyCache) != 1 {
		t.Fatalf("len(it.denyCache) after pruning expired on insert = %d, want 1", len(it.denyCache))
	}
}
