package config

import (
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
)

func standingTestConfig(t *testing.T, rules ...string) *Config {
	t.Helper()
	c := &Config{
		CredentialGroups: map[string][]string{"auto": rules, "manual": {"github:* *"}},
		Access: map[string]*AccessEntry{
			"auto":   {None: true},
			"manual": {Principals: []string{"user:alice"}},
		},
	}
	if err := c.validateACL(); err != nil {
		t.Fatal(err)
	}
	return c
}

func mustPair(t *testing.T, perm, target string) grants.Pair {
	t.Helper()
	p, err := grants.ParsePair(perm, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestStandingAccessRules(t *testing.T) {
	c := standingTestConfig(t,
		"github:contents:write acme/*@agent/{agent}/*",
		"github:pull-requests:write acme/app",
		"hcloud:write staging[env=dev]",
		"hcloud:write prod[env=*]",
		"hcloud:dangerous staging",
		"hcloud:* other",
		"token:use api",
		"aws:ec2:DescribeInstances us-west-2",
	)
	agent := func(pair grants.Pair) ApprovalPair { return ApprovalPair{Pair: pair, AgentName: "bot"} }
	for _, tc := range []struct {
		name, perm, target string
		want               string // the standing pair, or "" for none
	}{
		{"own branch push", "github:contents:write", "acme/app@agent/bot/topic", "github:contents:write acme/app@agent/bot/topic"},
		{"push admission", "github:contents:write", "acme/app@*", ""},
		{"other agent's branch", "github:contents:write", "acme/app@agent/other/topic", ""},
		{"write implies read", "github:contents:read", "acme/app", "github:contents:read acme/app"},
		{"PR write implies PR read", "github:pull-requests:read", "acme/app", "github:pull-requests:read acme/app"},
		{"not covered", "github:issues:read", "acme/app", ""},
		{"exact label", "hcloud:write", "staging[env=dev]", "hcloud:write staging[env=dev]"},
		{"label pattern names no pair", "hcloud:write", "prod[env=dev]", ""},
		{"dangerous is scoped at use time", "hcloud:dangerous", "staging", "hcloud:dangerous staging"},
		{"permission wildcard names each member", "hcloud:read", "other", "hcloud:read other"},
		{"wildcard member dangerous", "hcloud:dangerous", "other", "hcloud:dangerous other"},
		{"wildcard DNS needs a zone", "hcloud:dns", "other/example.com", ""},
		{"AWS regional read", "aws:ec2:DescribeInstances", "us-west-2", "aws:ec2:DescribeInstances us-west-2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, ok := c.StandingAccess(agent(mustPair(t, tc.perm, tc.target)))
			got := ""
			if ok {
				got = st.Pair.Permission + " " + st.Pair.Target.String()
				if st.Group != "auto" {
					t.Fatalf("group = %q", st.Group)
				}
			}
			if got != tc.want {
				t.Fatalf("standing pair = %q, want %q", got, tc.want)
			}
		})
	}

	st, ok := c.StandingAccess(agent(mustPair(t, "token:use", "api@https://api.example.com")))
	if !ok || st.Rule != "token:use api" || !c.StandingStillAllowed(st, agent(st.Pair)) {
		t.Fatalf("token:use standing access = %+v, %t", st, ok)
	}
	narrowed := standingTestConfig(t, "token:use other")
	if narrowed.StandingStillAllowed(st, agent(st.Pair)) {
		t.Fatal("standing access survived removal of its rule")
	}

	standing, instant := c.StandingRules("")
	// Only the label pattern leaves a term to the request.
	if len(standing) != 7 || len(instant) != 1 {
		t.Fatalf("standing %+v, instant %+v", standing, instant)
	}
	if got := c.StandingHetzner("staging", ""); len(got) != 0 {
		t.Fatalf("standing access on an unconfigured Hetzner project = %+v", got)
	}
	c.Hetzner.Projects = map[string]hetznerpolicy.HetznerProjectConfig{"staging": {}}
	if got := c.StandingHetzner("staging", ""); len(got) != 2 || got[0].Pair != mustPair(t, "hcloud:write", "staging[env=dev]") ||
		got[1].Pair != mustPair(t, "hcloud:dangerous", "staging") {
		t.Fatalf("Hetzner standing access = %+v", got)
	}
}
