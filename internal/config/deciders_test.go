package config

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

func deciderBaseYAML(t *testing.T) string {
	t.Helper()
	sshKeyPEM, _ := testSSHPrivateKeyPEM(t)
	lines := strings.Split(strings.TrimRight(sshKeyPEM, "\n"), "\n")
	for i := range lines {
		lines[i] = "    " + lines[i]
	}
	return `instance: test-gw
listen:
  addr: 127.0.0.1:8443
  cert: /etc/bxtion/cert.pem
  key: /etc/bxtion/key.pem
status-page:
  addr: 127.0.0.1:8444
  cert: /etc/bxtion/ui.pem
  key: /etc/bxtion/ui-key.pem
idp:
  issuer: https://idp.example.com
  client-id: bxtion-ui
lifetimes:
  idle: 1h
  max: 8h
github:
  token: ghp_test_token_value
  ssh-key: |
` + strings.Join(lines, "\n") + `
  host-keys:
    - "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
  identity:
    name: Alice Example
    email: alice@example.com
`
}

func TestDecidersAndAutoAccessConfig(t *testing.T) {
	raw := deciderBaseYAML(t) + `
deciders:
  jev-main:
    kind: jev
    model: systemone-v1
    api-key: jev-secret-key
    timeout: 15s
  openai-backup:
    kind: openai
    endpoint: https://api.openai.example.internal/v1/chat/completions
    model: gpt-4o-mini
    api-key: sk-test-key
credential-groups:
  repo-rw:
    - "github:contents:write acme/*"
  auto-only-read:
    - "github:contents:read acme/*"
access:
  "gateway:sessions": ["user:alice"]
  "gateway:revoke": ["user:alice"]
  repo-rw:
    approvers: ["user:bob", "auto"]
    decider: jev-main
    auto-min-confidence: 0.9
    auto-fallback: escalate
  auto-only-read:
    approvers: auto
    decider: openai-backup
    auto-fallback: refuse
`
	cfg, err := ParseStrict([]byte(raw))
	if err != nil {
		t.Fatalf("ParseStrict valid decider config failed: %v", err)
	}
	if got := cfg.Deciders["jev-main"].EffectiveEndpoint(); got != DefaultJevEndpoint {
		t.Errorf("jev EffectiveEndpoint = %q, want %q", got, DefaultJevEndpoint)
	}
	if got := cfg.Deciders["jev-main"].EffectiveTimeout(); got != 15*time.Second {
		t.Errorf("jev EffectiveTimeout = %v, want 15s", got)
	}
	if got := cfg.Deciders["openai-backup"].EffectiveEndpoint(); got != "https://api.openai.example.internal/v1/chat/completions" {
		t.Errorf("openai EffectiveEndpoint = %q", got)
	}

	writePair, err := grants.ParsePair("github:contents:write", "acme/app@agent/test/*", nil)
	if err != nil {
		t.Fatal(err)
	}
	writeTerms := ApprovalPair{Pair: writePair}
	if st := cfg.CheckPairPolicy(writeTerms, false); st != PairPolicyManual {
		t.Errorf("CheckPairPolicy(writeTerms) = %v, want PairPolicyManual", st)
	}
	if !cfg.HasAutoPolicy(writeTerms) {
		t.Errorf("HasAutoPolicy(writeTerms) = false, want true")
	}
	pol, ok := cfg.AutoPolicyForApprover(writeTerms, "bob", nil)
	if !ok {
		t.Fatalf("AutoPolicyForApprover(bob) = false, want true")
	}
	if pol.Decider != "jev-main" || pol.DeciderKind != DeciderKindJev || pol.MinConfidence != 0.9 || pol.Fallback != AutoFallbackEscalate {
		t.Errorf("unexpected AutoPolicy: %+v", pol)
	}
	// Alice is not an approver of repo-rw, so Alice's intent cannot activate repo-rw.
	if _, ok := cfg.AutoPolicyForApprover(writeTerms, "alice", nil); ok {
		t.Errorf("AutoPolicyForApprover(alice) on repo-rw = true, want false")
	}

	readPair, err := grants.ParsePair("github:contents:read", "acme/app", nil)
	if err != nil {
		t.Fatal(err)
	}
	readTerms := ApprovalPair{Pair: readPair}
	if st := cfg.CheckPairPolicy(readTerms, false); st != PairPolicyAutoOnly {
		t.Errorf("CheckPairPolicy(readTerms) = %v, want PairPolicyAutoOnly", st)
	}
	// Alice has gateway:revoke, so Alice can approve intents activating auto-only-read.
	pol, ok = cfg.AutoPolicyForApprover(readTerms, "alice", nil)
	if !ok {
		t.Fatalf("AutoPolicyForApprover(alice) on auto-only-read = false, want true")
	}
	if pol.Decider != "openai-backup" || pol.DeciderKind != DeciderKindOpenAI || pol.MinConfidence != 0 || pol.Fallback != AutoFallbackRefuse {
		t.Errorf("unexpected AutoPolicy for auto-only-read: %+v", pol)
	}
	if _, ok := cfg.AutoPolicyForApprover(readTerms, "bob", nil); ok {
		t.Errorf("AutoPolicyForApprover(bob) on auto-only-read = true, want false")
	}
	if !cfg.CanApproveIntent("bob", nil, "") || !cfg.CanApproveIntent("alice", nil, "") {
		t.Errorf("expected both bob and alice to be able to approve intents")
	}
	if cfg.CanApproveIntent("charlie", nil, "") {
		t.Errorf("charlie should not be able to approve intents")
	}
	if !cfg.HasIntentApprover("") {
		t.Errorf("HasIntentApprover = false, want true")
	}
	if ceil := cfg.AutoCeilingForApprover("", "bob", nil); len(ceil) != 1 || ceil[0].Permission != "github:contents:write" {
		t.Errorf("AutoCeilingForApprover(bob) = %+v", ceil)
	}
	if ceil := cfg.AutoCeilingForApprover("", "alice", nil); len(ceil) != 1 || ceil[0].Permission != "github:contents:read" {
		t.Errorf("AutoCeilingForApprover(alice) = %+v", ceil)
	}
	fp1 := cfg.AutoRuleFingerprint(writeTerms, "bob", nil)
	if fp1 == "" {
		t.Fatalf("expected non-empty AutoRuleFingerprint")
	}
	// Changing threshold must change the fingerprint.
	raw2 := strings.Replace(raw, "auto-min-confidence: 0.9", "auto-min-confidence: 0.95", 1)
	cfg2, err := ParseStrict([]byte(raw2))
	if err != nil {
		t.Fatal(err)
	}
	fp2 := cfg2.AutoRuleFingerprint(writeTerms, "bob", nil)
	if fp2 == fp1 {
		t.Errorf("AutoRuleFingerprint did not change when auto-min-confidence changed")
	}
}

func TestSingleDeciderDefaultAndAutoList(t *testing.T) {
	raw := deciderBaseYAML(t) + `
deciders:
  only-jev:
    kind: jev
    model: systemone-v1
    api-key: key-123
credential-groups:
  repo-read:
    - "github:contents:read acme/*"
access:
  "gateway:sessions": ["user:alice"]
  "gateway:revoke": ["user:alice"]
  repo-read: ["user:alice", "auto"]
`
	cfg, err := ParseStrict([]byte(raw))
	if err != nil {
		t.Fatalf("ParseStrict single-decider default failed: %v", err)
	}
	pair, _ := grants.ParsePair("github:contents:read", "acme/repo", nil)
	pol, ok := cfg.AutoPolicyForApprover(ApprovalPair{Pair: pair}, "alice", nil)
	if !ok {
		t.Fatalf("expected AutoPolicyForApprover to match default single decider")
	}
	if pol.Decider != "only-jev" || pol.MinConfidence != DefaultAutoMinConfidence || pol.Fallback != AutoFallbackEscalate {
		t.Errorf("unexpected default AutoPolicy: %+v", pol)
	}
	disabled, err := ParseStrict([]byte(raw + "intents: false\n"))
	if err != nil {
		t.Fatal(err)
	}
	terms := ApprovalPair{Pair: pair}
	if disabled.HasIntentApprover("") || disabled.HasAutoPolicy(terms) || disabled.CanApproveIntent("alice", nil, "") || len(disabled.AutoCeiling("")) != 0 || disabled.HasApproverForIntentAndPairs("", nil) {
		t.Fatal("disabled intents still available")
	}
	if !disabled.CanApprove("alice", nil, terms) {
		t.Fatal("manual approval disabled")
	}

}

func TestDeciderAndAutoAccessValidationErrors(t *testing.T) {
	base := deciderBaseYAML(t) + `
credential-groups:
  repo-read:
    - "github:contents:read acme/*"
`

	cases := []struct {
		name    string
		tail    string
		wantErr error
	}{
		{
			name: "snake_case api_key rejected",
			tail: `
deciders:
  d1:
    kind: jev
    model: m1
    api_key: secret
access:
  "gateway:sessions": ["user:alice"]
`,
			wantErr: nil, // checked via YAMLKeyStyleError below
		},
		{
			name: "snake_case auto_min_confidence rejected",
			tail: `
deciders:
  d1:
    kind: jev
    model: m1
    api-key: secret
access:
  "gateway:sessions": ["user:alice"]
  repo-read:
    approvers: ["user:alice", "auto"]
    auto_min_confidence: 0.9
`,
			wantErr: nil,
		},
		{
			name: "snake_case auto_fallback rejected",
			tail: `
deciders:
  d1:
    kind: jev
    model: m1
    api-key: secret
access:
  "gateway:sessions": ["user:alice"]
  repo-read:
    approvers: ["user:alice", "auto"]
    auto_fallback: refuse
`,
			wantErr: nil,
		},
		{
			name: "invalid decider name",
			tail: `
deciders:
  Bad_Name:
    kind: jev
    model: m1
    api-key: secret
access:
  "gateway:sessions": ["user:alice"]
`,
			wantErr: ErrInvalidDecider,
		},
		{
			name: "invalid decider kind",
			tail: `
deciders:
  d1:
    kind: anthropic
    model: m1
    api-key: secret
access:
  "gateway:sessions": ["user:alice"]
`,
			wantErr: ErrInvalidDecider,
		},
		{
			name: "http decider endpoint rejected",
			tail: `
deciders:
  d1:
    kind: jev
    endpoint: http://localhost:8080/v1/systemone
    model: m1
    api-key: secret
access:
  "gateway:sessions": ["user:alice"]
`,
			wantErr: ErrInvalidDecider,
		},
		{
			name: "missing model rejected",
			tail: `
deciders:
  d1:
    kind: jev
    api-key: secret
access:
  "gateway:sessions": ["user:alice"]
`,
			wantErr: ErrInvalidDecider,
		},
		{
			name: "missing api-key rejected",
			tail: `
deciders:
  d1:
    kind: jev
    model: m1
access:
  "gateway:sessions": ["user:alice"]
`,
			wantErr: ErrInvalidDecider,
		},
		{
			name: "timeout above max rejected",
			tail: `
deciders:
  d1:
    kind: jev
    model: m1
    api-key: secret
    timeout: 5m
access:
  "gateway:sessions": ["user:alice"]
`,
			wantErr: ErrInvalidDecider,
		},
		{
			name: "auto on builtin gateway:sessions rejected",
			tail: `
deciders:
  d1:
    kind: jev
    model: m1
    api-key: secret
access:
  "gateway:sessions": ["user:alice", "auto"]
`,
			wantErr: ErrInvalidACL,
		},
		{
			name: "auto on builtin gateway:revoke rejected",
			tail: `
deciders:
  d1:
    kind: jev
    model: m1
    api-key: secret
access:
  "gateway:revoke": auto
`,
			wantErr: ErrInvalidACL,
		},
		{
			name: "duplicate auto in approvers rejected",
			tail: `
deciders:
  d1:
    kind: jev
    model: m1
    api-key: secret
access:
  repo-read: ["auto", "auto"]
`,
			wantErr: ErrInvalidAccessEntry,
		},
		{
			name: "unknown decider rejected",
			tail: `
deciders:
  d1:
    kind: jev
    model: m1
    api-key: secret
access:
  repo-read:
    approvers: ["user:alice", "auto"]
    decider: nope
`,
			wantErr: ErrInvalidACL,
		},
		{
			name: "missing decider with multiple deciders rejected",
			tail: `
deciders:
  d1:
    kind: jev
    model: m1
    api-key: secret
  d2:
    kind: openai
    model: m2
    api-key: secret
access:
  repo-read: ["user:alice", "auto"]
`,
			wantErr: ErrInvalidACL,
		},
		{
			name: "decider without auto rejected",
			tail: `
deciders:
  d1:
    kind: jev
    model: m1
    api-key: secret
access:
  repo-read:
    approvers: ["user:alice"]
    decider: d1
`,
			wantErr: ErrInvalidACL,
		},
		{
			name: "auto-min-confidence on openai decider rejected",
			tail: `
deciders:
  d1:
    kind: openai
    model: gpt-4o-mini
    api-key: secret
access:
  repo-read:
    approvers: ["user:alice", "auto"]
    decider: d1
    auto-min-confidence: 0.8
`,
			wantErr: ErrInvalidACL,
		},
		{
			name: "auto-min-confidence zero rejected",
			tail: `
deciders:
  d1:
    kind: jev
    model: m1
    api-key: secret
access:
  repo-read:
    approvers: ["user:alice", "auto"]
    auto-min-confidence: 0
`,
			wantErr: ErrInvalidAccessEntry,
		},
		{
			name: "auto-min-confidence above 1 rejected",
			tail: `
deciders:
  d1:
    kind: jev
    model: m1
    api-key: secret
access:
  repo-read:
    approvers: ["user:alice", "auto"]
    auto-min-confidence: 1.01
`,
			wantErr: ErrInvalidAccessEntry,
		},
		{
			name: "invalid auto-fallback rejected",
			tail: `
deciders:
  d1:
    kind: jev
    model: m1
    api-key: secret
access:
  repo-read:
    approvers: ["user:alice", "auto"]
    auto-fallback: deny
`,
			wantErr: ErrInvalidAccessEntry,
		},
		{
			name: "max-calls-per-minute zero rejected",
			tail: `
deciders:
  d1:
    kind: jev
    model: m1
    api-key: secret
    max-calls-per-minute: 0
access:
  repo-read: ["user:alice", "auto"]
`,
			wantErr: ErrInvalidDecider,
		},
		{
			name: "max-calls-per-minute too high rejected",
			tail: `
deciders:
  d1:
    kind: jev
    model: m1
    api-key: secret
    max-calls-per-minute: 1001
access:
  repo-read: ["user:alice", "auto"]
`,
			wantErr: ErrInvalidDecider,
		},
		{
			name: "snake_case max_calls_per_minute rejected",
			tail: `
deciders:
  d1:
    kind: jev
    model: m1
    api-key: secret
    max_calls_per_minute: 10
access:
  repo-read: ["user:alice", "auto"]
`,
			wantErr: nil,
		},
		{
			name: "accept-models empty entry rejected",
			tail: `
deciders:
  d1:
    kind: jev
    model: jev-latest
    accept-models: [""]
    api-key: secret
access:
  repo-read: ["user:alice", "auto"]
`,
			wantErr: ErrInvalidDecider,
		},
		{
			name: "accept-models duplicate entry rejected",
			tail: `
deciders:
  d1:
    kind: jev
    model: jev-latest
    accept-models: ["jev-1.14.0", "jev-1.14.0"]
    api-key: secret
access:
  repo-read: ["user:alice", "auto"]
`,
			wantErr: ErrInvalidDecider,
		},
		{
			name: "snake_case accept_models rejected",
			tail: `
deciders:
  d1:
    kind: jev
    model: jev-latest
    accept_models: ["jev-1.14.0"]
    api-key: secret
access:
  repo-read: ["user:alice", "auto"]
`,
			wantErr: nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseStrict([]byte(base + tc.tail))
			if err == nil {
				t.Fatalf("expected error, got nil")
			}
			if tc.wantErr == nil {
				var styleErr *YAMLKeyStyleError
				if !errors.As(err, &styleErr) {
					t.Fatalf("expected *YAMLKeyStyleError, got %T: %v", err, err)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("error = %v, want errors.Is(%v)", err, tc.wantErr)
			}
		})
	}
}

func TestACLUnknownGroupDiagnostic(t *testing.T) {
	filled := string(loadFilledExampleGatewayYAML(t))
	filled = strings.Replace(filled, "\naccess:\n", "\naccess:\n  missing-group:\n    approvers: [\"user:alice\"]\n", 1)
	_, err := ParseStrict([]byte(filled))
	if err == nil {
		t.Fatal("expected error for unknown credential group, got nil")
	}
	var aclErr *ACLError
	if !errors.As(err, &aclErr) || aclErr.Reason != ACLUnknownGroup {
		t.Fatalf("error = %v, want ACLError with ACLUnknownGroup", err)
	}
	if got := aclDiagnostic(err); got != "access entry names an unknown credential group" {
		t.Fatalf("aclDiagnostic(err) = %q, want %q", got, "access entry names an unknown credential group")
	}
}

func TestDeciderCacheTTLConfigParsingAndValidation(t *testing.T) {
	base := deciderBaseYAML(t) + `
credential-groups:
  repo-read:
    - "github:contents:read acme/*"
`

	// 1. Default when omitted: both approval-cache and denial-cache default to "intent".
	cfgDefault, err := ParseStrict([]byte(base + `
deciders:
  d1:
    kind: jev
    model: jev-latest
    api-key: secret
access:
  "gateway:sessions": ["user:alice"]
  repo-read: ["user:alice", "auto"]
`))
	if err != nil {
		t.Fatalf("ParseStrict default cache TTL: %v", err)
	}
	d1 := cfgDefault.Deciders["d1"]
	if !d1.EffectiveApprovalCache().IntentLifetime || !d1.EffectiveDenialCache().IntentLifetime {
		t.Fatalf("default caches = (approval=%+v, denial=%+v), want both intent lifetime", d1.EffectiveApprovalCache(), d1.EffectiveDenialCache())
	}

	// 2. Explicit "intent" and explicit Go durations parse cleanly.
	cfgExplicit, err := ParseStrict([]byte(base + `
deciders:
  d1:
    kind: jev
    model: jev-latest
    api-key: secret
    approval-cache: intent
    denial-cache: 30s
  d2:
    kind: openai
    model: gpt-5
    api-key: secret
    approval-cache: 10m
    denial-cache: intent
access:
  "gateway:sessions": ["user:alice"]
  repo-read:
    approvers: ["user:alice", "auto"]
    decider: d1
`))
	if err != nil {
		t.Fatalf("ParseStrict explicit cache TTLs: %v", err)
	}
	if !cfgExplicit.Deciders["d1"].EffectiveApprovalCache().IntentLifetime {
		t.Fatalf("d1 approval-cache = %+v, want intent", cfgExplicit.Deciders["d1"].EffectiveApprovalCache())
	}
	if got := cfgExplicit.Deciders["d1"].EffectiveDenialCache(); got.IntentLifetime || got.Duration != 30*time.Second {
		t.Fatalf("d1 denial-cache = %+v, want 30s", got)
	}
	if got := cfgExplicit.Deciders["d2"].EffectiveApprovalCache(); got.IntentLifetime || got.Duration != 10*time.Minute {
		t.Fatalf("d2 approval-cache = %+v, want 10m", got)
	}
	if !cfgExplicit.Deciders["d2"].EffectiveDenialCache().IntentLifetime {
		t.Fatalf("d2 denial-cache = %+v, want intent", cfgExplicit.Deciders["d2"].EffectiveDenialCache())
	}

	// 3. Invalid values and snake_case keys are rejected.
	invalidCases := []struct {
		name      string
		extra     string
		wantStyle bool
	}{
		{"invalid approval-cache string", "    approval-cache: forever\n", false},
		{"invalid denial-cache string", "    denial-cache: bogus\n", false},
		{"zero approval-cache", "    approval-cache: 0s\n", false},
		{"negative denial-cache", "    denial-cache: -5s\n", false},
		{"approval-cache above max", "    approval-cache: 8761h\n", false},
		{"denial-cache above max", "    denial-cache: 400d\n", false},
		{"empty approval-cache", "    approval-cache: \"\"\n", false},
		{"non-scalar denial-cache", "    denial-cache: [30s]\n", false},
		{"snake_case approval_cache", "    approval_cache: 10m\n", true},
		{"snake_case denial_cache", "    denial_cache: 30s\n", true},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			raw := base + "\ndeciders:\n  d1:\n    kind: jev\n    model: jev-latest\n    api-key: secret\n" + tc.extra + "access:\n  \"gateway:sessions\": [\"user:alice\"]\n"
			_, err := ParseStrict([]byte(raw))
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if tc.wantStyle {
				var styleErr *YAMLKeyStyleError
				if !errors.As(err, &styleErr) {
					t.Fatalf("expected *YAMLKeyStyleError, got %T: %v", err, err)
				}
				return
			}
			if !errors.Is(err, ErrInvalidDecider) {
				t.Fatalf("error = %v, want errors.Is(ErrInvalidDecider)", err)
			}
		})
	}
}

func TestHasApproverForIntentAndPairs(t *testing.T) {
	cfg, err := ParseStrict([]byte(deciderBaseYAML(t) + `
deciders:
  d1:
    kind: jev
    model: jev-latest
    api-key: secret
credential-groups:
  auto-read:
    - "github:contents:read acme/*"
  alice-only:
    - "github:issues:write acme/*"
  bob-only:
    - "github:actions:write acme/*"
access:
  "gateway:sessions": ["user:alice"]
  auto-read:
    approvers: ["user:alice", "auto"]
    decider: d1
  alice-only: ["user:alice"]
  bob-only: ["user:bob"]
`))
	if err != nil {
		t.Fatalf("ParseStrict: %v", err)
	}
	alicePair, err := grants.ParsePair("github:issues:write", "acme/app", nil)
	if err != nil {
		t.Fatal(err)
	}
	bobPair, err := grants.ParsePair("github:actions:write", "acme/app", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.HasApproverForIntentAndPairs("dev", nil) {
		t.Fatal("expected alice to be able to approve intent-only request")
	}
	if !cfg.HasApproverForIntentAndPairs("dev", []ApprovalPair{{Pair: alicePair, Client: "dev"}}) {
		t.Fatal("expected alice to be able to approve intent + alice-only pair")
	}
	if cfg.HasApproverForIntentAndPairs("dev", []ApprovalPair{{Pair: bobPair, Client: "dev"}}) {
		t.Fatal("expected disjoint approvers (alice for intent, bob for pair) to be rejected")
	}
	if cfg.HasApproverForIntentAndPairs("dev", []ApprovalPair{
		{Pair: alicePair, Client: "dev"},
		{Pair: bobPair, Client: "dev"},
	}) {
		t.Fatal("expected mixed alice+bob pairs with intent to be rejected")
	}
}
