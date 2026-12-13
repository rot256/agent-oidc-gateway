package config

import (
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

// TestParseCredentialRuleProjects parses github:projects rules, including
// OWNER/* patterns, and matches them against concrete OWNER/NUMBER pairs.
func TestParseCredentialRuleProjects(t *testing.T) {
	pair := func(perm, target string) grants.Pair {
		t.Helper()
		p, err := grants.ParsePair(perm, target, nil)
		if err != nil {
			t.Fatalf("ParsePair(%q, %q): %v", perm, target, err)
		}
		return p
	}
	cases := []struct {
		rule        string
		target      string
		match, miss []grants.Pair
	}{
		{
			rule: "github:projects:read Acme/*", target: "acme/*",
			match: []grants.Pair{pair("github:projects:read", "acme/1"), pair("github:projects:read", "ACME/12")},
			miss:  []grants.Pair{pair("github:projects:write", "acme/1"), pair("github:projects:read", "other/1"), pair("github:issues:read", "acme/1")},
		},
		{
			rule: "github:projects:write acme/7", target: "acme/7",
			match: []grants.Pair{pair("github:projects:write", "acme/7")},
			miss:  []grants.Pair{pair("github:projects:write", "acme/70"), pair("github:projects:read", "acme/7")},
		},
		{
			rule: "github:* *", target: "*",
			match: []grants.Pair{pair("github:issues:read", "acme/widgets")},
			miss:  []grants.Pair{pair("github:projects:read", "acme/1"), pair("github:projects:write", "acme/1")},
		},
	}
	for _, tc := range cases {
		rule, err := ParseCredentialRule(tc.rule)
		if err != nil {
			t.Fatalf("ParseCredentialRule(%q): %v", tc.rule, err)
		}
		if rule.Target != tc.target {
			t.Errorf("rule %q target = %q, want %q", tc.rule, rule.Target, tc.target)
		}
		for _, p := range tc.match {
			if !rule.MatchesPair(p) {
				t.Errorf("rule %q does not match %s", tc.rule, p)
			}
		}
		for _, p := range tc.miss {
			if rule.MatchesPair(p) {
				t.Errorf("rule %q matches %s", tc.rule, p)
			}
		}
	}
	for _, bad := range []string{
		"github:projects:read acme",
		"github:projects:read acme/0",
		"github:projects:write acme/1 delete",
		"github:projects:write acme/{agent}",
		"github:projects:admin acme/1",
	} {
		if _, err := ParseCredentialRule(bad); err == nil {
			t.Errorf("ParseCredentialRule(%q) accepted", bad)
		}
	}
}

// TestProjectRulesAreStandingEligible makes an approval-free project rule
// standing access, like the repository rules.
func TestProjectRulesAreStandingEligible(t *testing.T) {
	cfg := &Config{
		CredentialGroups: map[string][]string{"projects": {"github:projects:write acme/*"}},
		Access:           map[string]*AccessEntry{"projects": {None: true}},
	}
	if err := cfg.validateACL(); err != nil {
		t.Fatal(err)
	}
	st, ok := cfg.StandingAccess(ApprovalPair{Pair: grants.Pair{Permission: "github:projects:read",
		Target: grants.Target{Kind: grants.TargetProject, Owner: "acme", ProjectNumber: 2}}})
	if !ok || st.Pair.Permission != "github:projects:write" || st.Pair.Target.String() != "acme/2" {
		t.Fatalf("StandingAccess = %+v, %v", st, ok)
	}
}
