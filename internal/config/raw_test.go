package config

import (
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

func TestRawSecretConfig(t *testing.T) {
	for _, tc := range []struct {
		name, fields string
		valid        bool
	}{
		{"raw only", "    raw: true\n", true},
		{"raw and forwarding", "    raw: true\n    destinations: [https://api.example.com]\n    inject: {header: 'Authorization: Bearer {}'}\n", true},
		{"raw off", "    raw: false\n", false},
		{"invalid flag", "    raw: 'private-test-canary'\n", false},
		{"duplicate flag", "    raw: true\n    raw: false\n", false},
		{"inject without forwarding", "    raw: true\n    inject: {}\n", false},
		{"upstream CA without forwarding", "    raw: true\n    upstream_ca: invalid\n", false},
		{"destination CAs without forwarding", "    raw: true\n    destination_cas: {}\n", false},
		{"upgrade without forwarding", "    raw: true\n    upgrade: false\n", false},
		{"forwarding without injection", "    raw: true\n    destinations: [https://api.example.com]\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := ParseStrict(configWithSecretsYAML(t, "secrets:\n  example-api:\n    value: private-test-canary\n"+tc.fields))
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%t, returned %v", tc.valid, err)
			}
			if err != nil && strings.Contains(err.Error(), "private-test-canary") {
				t.Fatal("configuration error disclosed a secret")
			}
			if tc.valid && !cfg.Secrets["example-api"].Raw {
				t.Fatal("raw opt-in was not decoded")
			}
		})
	}
}

func TestRawACLExactRulesAndRequiredCaps(t *testing.T) {
	for _, raw := range []string{
		"token:* key", "token:raw", "token:raw *", "token:raw key-*", "token:raw https://api.example.com",
		"token:raw key@https://api.example.com",
	} {
		if _, err := ParseCredentialRule(raw); err == nil {
			t.Errorf("accepted inexact raw rule %q", raw)
		}
	}
	for _, tc := range []struct {
		name, rule, access string
		valid              bool
	}{
		{"auto without cap", "token:raw key", "none", true},
		{"auto with cap", "token:raw key", "{approvers: none, max_redemptions: 1}", true},
		{"human with cap", "token:raw key", "{approvers: [user:ops], max_redemptions: 2147483647}", true},
		{"human without cap", "token:raw key", "[user:ops]", true},
		{"cap is zero", "token:raw key", "{approvers: none, max_redemptions: 0}", false},
		{"cap is negative", "token:raw key", "{approvers: none, max_redemptions: -1}", false},
		{"cap is not an integer", "token:raw key", "{approvers: none, max_redemptions: 2.0}", false},
		{"cap is null", "token:raw key", "{approvers: none, max_redemptions: null}", false},
		{"cap overflows", "token:raw key", "{approvers: none, max_redemptions: 2147483648}", false},
		{"cap without raw permission", "token:use key", "{approvers: none, max_redemptions: 1}", false},
		{"duplicate approvers", "token:raw key", "{approvers: none, approvers: [user:ops], max_redemptions: 1}", false},
		{"duplicate cap", "token:raw key", "{approvers: none, max_redemptions: 1, max_redemptions: 2}", false},
		{"missing approvers", "token:raw key", "{max_redemptions: 1}", false},
		{"unknown access field", "token:raw key", "{approvers: none, max_redemptions: 1, typo: true}", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var entry AccessEntry
			err := yaml.Unmarshal([]byte(tc.access), &entry)
			if err == nil {
				cfg := Config{Access: map[string]*AccessEntry{"test": &entry}, CredentialGroups: map[string][]string{"test": {tc.rule}}}
				err = cfg.validateACL()
			}
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%t, returned %v", tc.valid, err)
			}
		})
	}
}

func TestRawApprovalUsesWholePath(t *testing.T) {
	cfg := Config{
		CredentialGroups: map[string][]string{
			"auto": {"token:raw key"}, "strict": {"token:raw key"}, "uncapped": {"token:raw key"}, "forward": {"token:use *"},
		},
		Access: map[string]*AccessEntry{
			"auto":     {None: true, MaxRedemptions: new(int32(2))},
			"strict":   {Principals: []string{"user:alice"}, MaxRedemptions: new(int32(4))},
			"uncapped": {Principals: []string{"user:bob"}},
			"forward":  {None: true},
		},
	}
	if err := cfg.validateACL(); err != nil {
		t.Fatal(err)
	}
	pair, err := grants.ParsePair("token:raw", "key", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		budget           int
		auto, alice, bob bool
	}{
		{0, false, false, true},
		{2, true, true, true},
		{3, false, true, true},
		{5, false, false, true},
	} {
		terms := ApprovalPair{Pair: pair, MaxRedemptions: tc.budget}
		if cfg.IsAutoApproved(terms) != tc.auto || cfg.CanApprove("alice", nil, terms) != tc.alice ||
			cfg.CanApprove("bob", nil, terms) != tc.bob {
			t.Errorf("incorrect complete path decision for budget %d", tc.budget)
		}
	}
	if cfg.CanApprove("stranger", nil, ApprovalPair{Pair: pair, MaxRedemptions: 2}) {
		t.Fatal("automatic path was accepted as human approval")
	}
	// The budget is a term only a request can apply: the budgeted raw rule
	// is granted at once, never standing access.
	standing, instant := cfg.StandingRules("")
	if !slices.Equal(standing, []RuleSummary{{Permission: "token:use", Target: "*"}}) ||
		!slices.Equal(instant, []RuleSummary{{Permission: "token:raw", Target: "key"}}) {
		t.Fatalf("budget-gated rule advertised as unconditional: %+v %+v", standing, instant)
	}
	if _, ok := cfg.StandingAccess(ApprovalPair{Pair: pair}); ok {
		t.Fatal("a budgeted raw rule gave standing access")
	}
}

func TestRawSecretValueValidation(t *testing.T) {
	const canary = "private-raw-canary"
	atLimit := canary + strings.Repeat("x", secretpolicy.MaxRawValueBytes-len(canary))
	for _, tc := range []struct {
		name, yamlValue, wantError string
	}{
		{"at limit", atLimit, ""},
		{"too large", atLimit + "x", "exceeds 64 KiB"},
		{"not UTF-8", "!!binary /w==", "must be valid UTF-8"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := ParseStrict(configWithSecretsYAML(t, "secrets:\n  example-api:\n    raw: true\n    value: "+tc.yamlValue+"\n"))
			if tc.wantError == "" {
				if err != nil || cfg.Secrets["example-api"].Value.Len() != secretpolicy.MaxRawValueBytes {
					t.Fatal("configuration rejected or changed a valid 64 KiB raw value")
				}
				return
			}
			if err == nil || !strings.Contains(errCauseText(err), "secrets.example-api.value") ||
				!strings.Contains(errCauseText(err), tc.wantError) || strings.Contains(err.Error(), canary) || strings.Contains(errCauseText(err), canary) {
				t.Fatalf("invalid raw value was not rejected with a safe configuration error: %v (cause: %s)", err, errCauseText(err))
			}
		})
	}
}
