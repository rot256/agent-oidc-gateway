package config

import (
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

func TestHCloudACLRules(t *testing.T) {
	readStaging, _ := grants.ParsePair("hcloud:read", "staging", nil)
	writeStaging, _ := grants.ParsePair("hcloud:write", "staging", nil)
	writeDev, _ := grants.ParsePair("hcloud:write", "staging[env=dev]", nil)
	writeProdLbl, _ := grants.ParsePair("hcloud:write", "staging[env=prod]", nil)
	dangerDev, _ := grants.ParsePair("hcloud:dangerous", "staging[env=dev]", nil)
	writeOtherProj, _ := grants.ParsePair("hcloud:write", "prod[env=dev]", nil)

	cases := []struct {
		rule  string
		pair  grants.Pair
		match bool
	}{
		{"hcloud:read staging", readStaging, true},
		{"hcloud:read staging", writeStaging, false},
		{"hcloud:write staging", writeStaging, true},
		{"hcloud:write staging", writeDev, true},
		{"hcloud:write staging", writeOtherProj, false},
		{"hcloud:write staging[env=dev]", writeDev, true},
		{"hcloud:write staging[env=dev]", writeStaging, false},
		{"hcloud:write staging[env=dev]", writeProdLbl, false},
		{"hcloud:write staging[env=*]", writeDev, true},
		{"hcloud:write staging[env=*]", writeProdLbl, true},
		{"hcloud:write staging[env=*]", writeStaging, false},
		{"hcloud:dangerous staging[env=dev]", dangerDev, true},
		{"hcloud:dangerous staging[env=dev]", writeDev, false},
		{"hcloud:* staging", readStaging, true},
		{"hcloud:* staging", writeDev, true},
		{"hcloud:* staging", dangerDev, true},
		{"hcloud:* staging", writeOtherProj, false},
		{"hcloud:* *", writeOtherProj, true},
	}

	for _, tc := range cases {
		rule, err := ParseCredentialRule(tc.rule)
		if err != nil {
			t.Fatalf("ParseCredentialRule(%q): %v", tc.rule, err)
		}
		if got := rule.MatchesPair(tc.pair); got != tc.match {
			t.Errorf("rule %q MatchesPair(%s) = %v, want %v", tc.rule, tc.pair, got, tc.match)
		}
	}

	badRules := []string{
		"hcloud:read staging[env=dev]",
		"hcloud:write staging[env=]",
		"hcloud:write staging[=dev]",
		"hcloud:write staging[env=a=b]",
		"hcloud:unknown staging",
	}
	for _, raw := range badRules {
		if _, err := ParseCredentialRule(raw); err == nil {
			t.Errorf("ParseCredentialRule(%q) unexpectedly succeeded", raw)
		}
	}
}
