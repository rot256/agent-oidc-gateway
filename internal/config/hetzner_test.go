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
	dnsZone, _ := grants.ParsePair("hcloud:dns", "staging/example.com", nil)
	dnsRec, _ := grants.ParsePair("hcloud:dns", "staging/example.com/www", nil)
	dnsOtherRec, _ := grants.ParsePair("hcloud:dns", "staging/example.com/api", nil)
	dnsOtherZone, _ := grants.ParsePair("hcloud:dns", "staging/other.example.net", nil)
	stRead, _ := grants.ParsePair("hetzner:storage:read", "staging", nil)
	stWriteDev, _ := grants.ParsePair("hetzner:storage:write", "staging[env=dev]", nil)
	stDangerDev, _ := grants.ParsePair("hetzner:storage:dangerous", "staging[env=dev]", nil)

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
		{"hcloud:dns staging/example.com", dnsZone, true},
		{"hcloud:dns staging/example.com", dnsRec, true},
		{"hcloud:dns staging/example.com", dnsOtherZone, false},
		{"hcloud:dns staging/example.com/www", dnsRec, true},
		{"hcloud:dns staging/example.com/www", dnsZone, false},
		{"hcloud:dns staging/example.com/www", dnsOtherRec, false},
		{"hcloud:dns staging/example.com/*", dnsRec, true},
		{"hcloud:dns staging/example.com/*", dnsZone, false},
		{"hcloud:* staging", readStaging, true},
		{"hcloud:* staging", writeDev, true},
		{"hcloud:* staging", dangerDev, true},
		{"hcloud:* staging", dnsZone, true},
		{"hcloud:* staging", dnsRec, true},
		{"hcloud:* staging", writeOtherProj, false},
		{"hcloud:* staging", stRead, false},
		{"hcloud:* *", writeOtherProj, true},
		{"hetzner:storage:read staging", stRead, true},
		{"hetzner:storage:read staging", readStaging, false},
		{"hetzner:storage:write staging[env=dev]", stWriteDev, true},
		{"hetzner:storage:write staging", stWriteDev, true},
		{"hetzner:storage:* staging", stRead, true},
		{"hetzner:storage:* staging", stWriteDev, true},
		{"hetzner:storage:* staging", stDangerDev, true},
		{"hetzner:storage:* staging", readStaging, false},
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

func TestHetznerAgentLabelKeysValidation(t *testing.T) {
	baseYAML := `instance: gw-test
listen:
  addr: 127.0.0.1:8443
  cert: /tmp/a.crt
  key: /tmp/a.key
status_page:
  addr: 127.0.0.1:8444
  cert: /tmp/s.crt
  key: /tmp/s.key
idp:
  issuer: https://idp.example.com
  client_id: test-ui
lifetimes:
  access: 12h
  refresh_window: 24h
  session_idle: 60m
github:
  token: ghp_test
  ssh_key: |
    -----BEGIN OPENSSH PRIVATE KEY-----
    test
    -----END OPENSSH PRIVATE KEY-----
  host_keys: ["ssh-ed25519 AAAA"]
  identity: { name: Owner, email: owner@example.com }
limits:
  mirror_disk: 50GiB
`
	valid := baseYAML + `hetzner:
  projects:
    staging:
      token: hc-test-token
      agent_label_keys: ["agent/role", "agent/build"]
`
	cfg, err := ParseStrict([]byte(valid))
	if err != nil {
		t.Fatalf("valid agent_label_keys rejected: %v", err)
	}
	if len(cfg.Hetzner.Projects["staging"].AgentLabelKeys) != 2 {
		t.Fatalf("expected 2 agent_label_keys, got %v", cfg.Hetzner.Projects["staging"].AgentLabelKeys)
	}

	for name, bad := range map[string]string{
		"empty_key": baseYAML + `hetzner:
  projects:
    staging:
      token: hc-test-token
      agent_label_keys: [""]
`,
		"invalid_key": baseYAML + `hetzner:
  projects:
    staging:
      token: hc-test-token
      agent_label_keys: ["bad key with spaces"]
`,
		"duplicate_key": baseYAML + `hetzner:
  projects:
    staging:
      token: hc-test-token
      agent_label_keys: ["agent/role", "agent/role"]
`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseStrict([]byte(bad)); err == nil {
				t.Errorf("ParseStrict(%s) unexpectedly succeeded", name)
			}
		})
	}
}
