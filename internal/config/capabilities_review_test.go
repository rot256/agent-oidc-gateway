package config

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
)

func TestCapabilitiesReviewDistinctTemplatesValidation(t *testing.T) {
	for _, pairs := range [][]string{
		{"github:contents:read={repo}", "github:contents:read=owner/repo"},
		{"github:contents:write={repo}@agent/{agent}/*", "github:contents:write={repo}@agent/agent/*"},
	} {
		cfg := &Config{Capabilities: map[string]CapabilityConfig{"dev": {Description: "Dev", Pairs: pairs}}}
		if err := cfg.validateACL(); err != nil {
			t.Errorf("%v: %v", pairs, err)
		}
	}
}

func TestCapabilitiesReviewTargetGrammar(t *testing.T) {
	c := Capability{
		UsesRepo: true,
		Pairs: []CapabilityPair{
			{Permission: "github:contents:write", Target: "{repo}@agent/{agent}/*"},
			{Permission: "sign:commit"},
		},
	}
	for _, s := range []string{"*", "acme/*", "acme/widget@main", "acme/widget#1", "acme/widget/docs", "a/b/c", "acme/", "/widget"} {
		if _, err := c.ParseTarget(s); !errors.Is(err, ErrCapabilityTarget) {
			t.Errorf("ParseTarget(%q) = %v, want ErrCapabilityTarget", s, err)
		}
	}
	for _, owner := range []string{"acme", "widgets"} {
		for _, a := range []string{"alex", "alex-2", "agent"} {
			r, err := c.ParseTarget(owner + "/Repo")
			if err != nil {
				t.Fatal(err)
			}
			want := []CapabilityPair{
				{Permission: "github:contents:write", Target: owner + "/repo@agent/" + a + "/*"},
				{Permission: "sign:commit"},
			}
			if got := c.Expand(r, a); !slices.Equal(got, want) {
				t.Errorf("Expand(%s/Repo, %s) = %v, want %v", owner, a, got, want)
			}
		}
	}
}

func TestCapabilitiesReviewOverlapPrecedence(t *testing.T) {
	a := AccessEntry{Clients: []string{"hermes"}, Principals: []string{"user:alice"}}
	b := AccessEntry{None: true}
	for _, maps := range [][]AccessEntry{{a, b}, {b, a}} {
		cfg := &Config{
			Clients:          testClientsMap("hermes", "t3"),
			CredentialGroups: map[string][]string{"g": {"sign:commit"}},
			Access:           map[string]*AccessEntry{"g": {Mappings: maps}},
		}
		if err := cfg.validateACL(); err != nil {
			t.Fatal(err)
		}
		var terms ApprovalPair
		terms.Pair.Permission = "sign:commit"
		terms.Client = "hermes"
		if !cfg.IsAutoApproved(terms) {
			t.Error("expected documented approval-free precedence")
		}
	}
}

func TestCapabilitiesReviewStrictDiagnosticsAndCatalog(t *testing.T) {
	raw := string(loadFilledExampleGatewayYAML(t))
	for _, v := range []struct {
		name     string
		from, to string
		wantDiag string
	}{
		{"old_rule_shorthand", "github:contents:read *", "github:read *", "permission"},
		{"old_capability_member", "github:contents:read={repo}", "github:read={repo}", "permission"},
		{"missing_aws_template", "github:contents:read={repo}", "aws:assume=missing-example", ""},
	} {
		t.Run(v.name, func(t *testing.T) {
			input := strings.Replace(raw, v.from, v.to, 1)
			if raw == input {
				t.Fatalf("fixture did not contain %q", v.from)
			}
			_, err := ParseStrict([]byte(input))
			if err == nil {
				t.Fatalf("%s unexpectedly accepted", v.to)
			}
			diag := cfgval.Diagnostic(err, "fallback")
			if v.wantDiag != "" && !strings.Contains(strings.ToLower(diag.Error()), v.wantDiag) {
				t.Errorf("diagnostic = %q, want substring %q (err=%v)", diag.Error(), v.wantDiag, err)
			}
		})
	}
}
