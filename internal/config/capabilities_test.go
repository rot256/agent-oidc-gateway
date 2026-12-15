package config

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

func testClientsMap(names ...string) map[string]ClientConfig {
	out := make(map[string]ClientConfig, len(names))
	for i, name := range names {
		out[name] = ClientConfig{
			TokenHash: "sha256:" + strings.Repeat("0", 62) + string([]byte{'0' + byte(i/10), '0' + byte(i%10)}),
		}
	}
	return out
}

func TestCapabilitiesConfigValidation(t *testing.T) {
	baseCfg := func() *Config {
		return &Config{
			Clients: testClientsMap("alpha", "sigma", "other"),
			Capabilities: map[string]CapabilityConfig{
				"github-read": {
					Description: "Read code, pull requests, issues and CI runs.",
					Pairs: []string{
						"github:contents:read={repo}",
						"github:pull-requests:read={repo}",
						"github:issues:read={repo}",
						"github:actions:read={repo}",
					},
				},
				"repo-dev": {
					Description: "Work on a repository on own branches.",
					Clients:     []string{"alpha", "sigma"},
					Pairs: []string{
						"github:contents:write={repo}@agent/{agent}/*",
						"github:pull-requests:write={repo}",
						"github:actions:write={repo}",
						"sign:commit",
					},
				},
				"ops-sign": {
					Description: "Sign commits only.",
					Pairs:       []string{"sign:commit"},
				},
			},
			CredentialGroups: map[string][]string{
				"repo-dev-acme": {"repo-dev acme/*"},
				"ops":           {"ops-sign"},
			},
			Access: map[string]*AccessEntry{
				"repo-dev-acme": {
					Mappings: []AccessEntry{
						{Clients: []string{"alpha"}, None: true},
						{Clients: []string{"sigma"}, Principals: []string{"user:alice"}},
					},
				},
				"ops": {Principals: []string{"user:alice"}},
			},
		}
	}

	t.Run("valid capabilities and capability rules", func(t *testing.T) {
		cfg := baseCfg()
		if err := cfg.validateACL(); err != nil {
			t.Fatalf("validateACL failed: %v", err)
		}
		capDev, ok := cfg.CapabilityFor("repo-dev", "alpha")
		if !ok || !capDev.UsesRepo || capDev.TargetFormat() != "OWNER/REPO" {
			t.Fatalf("repo-dev for alpha = %+v, %v", capDev, ok)
		}
		if _, ok := cfg.CapabilityFor("repo-dev", "other"); ok {
			t.Fatal("repo-dev should not apply to client other")
		}
		capOps, ok := cfg.CapabilityFor("ops-sign", "other")
		if !ok || capOps.UsesRepo || capOps.TargetFormat() != "" {
			t.Fatalf("ops-sign for other = %+v, %v", capOps, ok)
		}
	})

	cases := []struct {
		name   string
		mutate func(*Config)
		reason CapabilityReason
	}{
		{
			name: "name with colon",
			mutate: func(c *Config) {
				c.Capabilities["github:read"] = CapabilityConfig{Description: "Read.", Pairs: []string{"sign:commit"}}
			},
			reason: CapabilityInvalidName,
		},
		{
			name: "uppercase name",
			mutate: func(c *Config) {
				c.Capabilities["RepoDev"] = CapabilityConfig{Description: "Dev.", Pairs: []string{"sign:commit"}}
			},
			reason: CapabilityInvalidName,
		},
		{
			name: "double hyphen name",
			mutate: func(c *Config) {
				c.Capabilities["repo--dev"] = CapabilityConfig{Description: "Dev.", Pairs: []string{"sign:commit"}}
			},
			reason: CapabilityInvalidName,
		},
		{
			name: "too long name",
			mutate: func(c *Config) {
				c.Capabilities[strings.Repeat("a", MaxCapabilityNameLength+1)] = CapabilityConfig{Description: "Long.", Pairs: []string{"sign:commit"}}
			},
			reason: CapabilityInvalidName,
		},
		{
			name: "builtin clash openid",
			mutate: func(c *Config) {
				c.Capabilities["openid"] = CapabilityConfig{Description: "Clash.", Pairs: []string{"sign:commit"}}
			},
			reason: CapabilityBuiltinClash,
		},
		{
			name: "empty description",
			mutate: func(c *Config) {
				c.Capabilities["empty-desc"] = CapabilityConfig{Description: "", Pairs: []string{"sign:commit"}}
			},
			reason: CapabilityInvalidDescription,
		},
		{
			name: "multiline description",
			mutate: func(c *Config) {
				c.Capabilities["multi-desc"] = CapabilityConfig{Description: "line1\nline2", Pairs: []string{"sign:commit"}}
			},
			reason: CapabilityInvalidDescription,
		},
		{
			name: "empty pairs",
			mutate: func(c *Config) {
				c.Capabilities["no-pairs"] = CapabilityConfig{Description: "Empty.", Pairs: nil}
			},
			reason: CapabilityNoPairs,
		},
		{
			name: "nested capability",
			mutate: func(c *Config) {
				c.Capabilities["nested"] = CapabilityConfig{Description: "Nested.", Pairs: []string{"github-read={repo}"}}
			},
			reason: CapabilityNested,
		},
		{
			name: "unknown placeholder",
			mutate: func(c *Config) {
				c.Capabilities["bad-ph"] = CapabilityConfig{Description: "Bad.", Pairs: []string{"github:contents:write={repo}@{branch}"}}
			},
			reason: CapabilityUnknownPlaceholder,
		},
		{
			name: "placeholder in permission",
			mutate: func(c *Config) {
				c.Capabilities["perm-ph"] = CapabilityConfig{Description: "Bad.", Pairs: []string{"github:{repo}:read=acme/app"}}
			},
			reason: CapabilityUnknownPlaceholder,
		},
		{
			name: "misplaced repo placeholder in non-github pair",
			mutate: func(c *Config) {
				c.Capabilities["bad-repo"] = CapabilityConfig{Description: "Bad.", Pairs: []string{"hcloud:read={repo}"}}
			},
			reason: CapabilityMisplacedRepo,
		},
		{
			name: "misplaced repo placeholder in branch",
			mutate: func(c *Config) {
				c.Capabilities["bad-repo2"] = CapabilityConfig{Description: "Bad.", Pairs: []string{"github:contents:write=acme/app@{repo}"}}
			},
			reason: CapabilityMisplacedRepo,
		},
		{
			name: "empty target after equals",
			mutate: func(c *Config) {
				c.Capabilities["empty-eq"] = CapabilityConfig{Description: "Bad.", Pairs: []string{"sign:commit="}}
			},
			reason: CapabilityInvalidPair,
		},
		{
			name: "invalid pair permission",
			mutate: func(c *Config) {
				c.Capabilities["bad-pair"] = CapabilityConfig{Description: "Bad.", Pairs: []string{"github:read={repo}"}}
			},
			reason: CapabilityInvalidPair,
		},
		{
			name: "duplicate pair canonical",
			mutate: func(c *Config) {
				c.Capabilities["dup-pair"] = CapabilityConfig{
					Description: "Dup.",
					Pairs:       []string{"github:contents:write={repo}", "github:contents:write={repo}@*"},
				}
			},
			reason: CapabilityDuplicatePair,
		},
		{
			name: "empty clients slice",
			mutate: func(c *Config) {
				c.Capabilities["empty-clients"] = CapabilityConfig{
					Description: "Empty clients.",
					Clients:     []string{},
					Pairs:       []string{"sign:commit"},
				}
			},
			reason: CapabilityInvalidClients,
		},
		{
			name: "duplicate client in capability",
			mutate: func(c *Config) {
				c.Capabilities["dup-clients"] = CapabilityConfig{
					Description: "Dup clients.",
					Clients:     []string{"alpha", "alpha"},
					Pairs:       []string{"sign:commit"},
				}
			},
			reason: CapabilityInvalidClients,
		},
		{
			name: "unknown client in capability",
			mutate: func(c *Config) {
				c.Capabilities["unk-client"] = CapabilityConfig{
					Description: "Unknown.",
					Clients:     []string{"ghost"},
					Pairs:       []string{"sign:commit"},
				}
			},
			reason: CapabilityUnknownClient,
		},
		{
			name: "target on no-repo capability rule",
			mutate: func(c *Config) {
				c.CredentialGroups["ops"] = []string{"ops-sign acme/*"}
			},
			reason: CapabilityInvalidRule,
		},
		{
			name: "options on capability rule",
			mutate: func(c *Config) {
				c.CredentialGroups["repo-dev-acme"] = []string{"repo-dev acme/* delete"}
			},
			reason: CapabilityInvalidRule,
		},
		{
			name: "invalid repo pattern on capability rule",
			mutate: func(c *Config) {
				c.CredentialGroups["repo-dev-acme"] = []string{"repo-dev acme/app@main"}
			},
			reason: CapabilityInvalidRule,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := baseCfg()
			tc.mutate(cfg)
			err := cfg.validateACL()
			if err == nil {
				t.Fatalf("expected CapabilityError(%s), got nil", tc.reason)
			}
			var capErr *CapabilityError
			if !errors.As(err, &capErr) || !errors.Is(err, ErrInvalidCapability) || capErr.Reason != tc.reason {
				t.Fatalf("err = %v, want CapabilityError(%s)", err, tc.reason)
			}
		})
	}
}

func TestCapabilityExpandAndParseTarget(t *testing.T) {
	cfg := &Config{
		Clients: testClientsMap("alpha"),
		Capabilities: map[string]CapabilityConfig{
			"repo-dev": {
				Description: "Dev work.",
				Pairs: []string{
					"github:contents:write={repo}@agent/{agent}/*",
					"github:pull-requests:write={repo}",
					"sign:commit",
				},
			},
			"ops-sign": {
				Description: "Sign only.",
				Pairs:       []string{"sign:commit"},
			},
		},
	}
	if err := cfg.validateACL(); err != nil {
		t.Fatal(err)
	}

	repoDev, ok := cfg.CapabilityFor("repo-dev", "alpha")
	if !ok {
		t.Fatal("missing repo-dev")
	}
	canonical, err := repoDev.ParseTarget("Acme/Widgets")
	if err != nil || canonical != "acme/widgets" {
		t.Fatalf("ParseTarget = %q, %v, want acme/widgets", canonical, err)
	}
	if _, err := repoDev.ParseTarget(""); !errors.Is(err, ErrCapabilityTarget) {
		t.Fatalf("empty target err = %v, want ErrCapabilityTarget", err)
	}
	if _, err := repoDev.ParseTarget("acme/widgets@main"); !errors.Is(err, ErrCapabilityTarget) {
		t.Fatalf("branch target err = %v, want ErrCapabilityTarget", err)
	}

	expanded := repoDev.Expand("Acme/Widgets", "worker-2")
	want := []CapabilityPair{
		{Permission: "github:contents:write", Target: "Acme/Widgets@agent/worker-2/*"},
		{Permission: "github:pull-requests:write", Target: "Acme/Widgets"},
		{Permission: "sign:commit", Target: ""},
	}
	if !slices.Equal(expanded, want) {
		t.Fatalf("Expand = %+v, want %+v", expanded, want)
	}

	opsSign, ok := cfg.CapabilityFor("ops-sign", "alpha")
	if !ok {
		t.Fatal("missing ops-sign")
	}
	if got, err := opsSign.ParseTarget(""); err != nil || got != "" {
		t.Fatalf("ParseTarget empty for no-repo = %q, %v", got, err)
	}
	if _, err := opsSign.ParseTarget("acme/widgets"); !errors.Is(err, ErrCapabilityTarget) {
		t.Fatalf("unexpected target err = %v, want ErrCapabilityTarget", err)
	}
}

func TestPerClientAccessYAMLAndPolicyEvaluation(t *testing.T) {
	rawYAML := `
clients:
  alpha:
    token-hash: "sha256:0000000000000000000000000000000000000000000000000000000000000001"
  sigma:
    token-hash: "sha256:0000000000000000000000000000000000000000000000000000000000000002"
  other:
    token-hash: "sha256:0000000000000000000000000000000000000000000000000000000000000003"
capabilities:
  repo-dev:
    description: Work on a repo.
    pairs:
      - "github:contents:write={repo}@agent/{agent}/*"
      - "github:pull-requests:write={repo}"
      - "sign:commit"
  github-read:
    description: Read a repo.
    pairs:
      - "github:contents:read={repo}"
      - "github:pull-requests:read={repo}"
      - "github:issues:read={repo}"
      - "github:actions:read={repo}"
  raw-bundle:
    description: Redeem deploy key.
    pairs:
      - "token:raw=deploy"
credential-groups:
  repo-dev-acme:
    - "repo-dev acme/*"
  reads:
    - "github:contents:read *"
    - "github:pull-requests:read *"
    - "github:issues:read *"
    - "github:actions:read *"
  raw-group:
    - "raw-bundle"
access:
  "gateway:sessions": ["user:alice"]
  repo-dev-acme:
    - clients: [alpha]
      approvers: none
    - clients: [sigma]
      approvers: ["user:alice"]
  reads:
    clients: [alpha, sigma]
    approvers: none
  raw-group:
    clients: [alpha]
    approvers: none
    max-redemptions: 2
`
	var cfg Config
	if err := yaml.Unmarshal([]byte(rawYAML), &cfg); err != nil {
		t.Fatalf("yaml.Unmarshal: %v", err)
	}
	cfg.Secrets = map[string]secretpolicy.SecretConfig{
		"deploy": {Value: secret.New("val"), Raw: true},
	}
	if err := cfg.validateACL(); err != nil {
		t.Fatalf("validateACL: %v", err)
	}

	writePair, _ := grants.ParsePair("github:contents:write", "acme/app@agent/worker/*", nil)
	prPair, _ := grants.ParsePair("github:pull-requests:write", "acme/app", nil)
	signPair, _ := grants.ParsePair("sign:commit", "", nil)
	otherRepoPair, _ := grants.ParsePair("github:pull-requests:write", "evil/app", nil)
	ref := CapabilityRef{Name: "repo-dev", Target: "acme/app"}

	// alpha gets auto-approved on repo-dev=acme/app, sigma needs alice, other is refused.
	for _, pair := range []grants.Pair{writePair, prPair, signPair} {
		alphaTerms := ApprovalPair{Pair: pair, AgentName: "worker", Client: "alpha", Capability: ref}
		sigmaTerms := ApprovalPair{Pair: pair, AgentName: "worker", Client: "sigma", Capability: ref}
		otherTerms := ApprovalPair{Pair: pair, AgentName: "worker", Client: "other", Capability: ref}
		directTerms := ApprovalPair{Pair: pair, AgentName: "worker", Client: "alpha"}

		if !cfg.IsAutoApproved(alphaTerms) {
			t.Errorf("alpha should be auto-approved for %v via repo-dev", pair)
		}
		if cfg.IsAutoApproved(sigmaTerms) || !cfg.CanApprove("alice", nil, sigmaTerms) {
			t.Errorf("sigma should require alice approval for %v via repo-dev", pair)
		}
		if cfg.IsAutoApproved(otherTerms) || cfg.CanApprove("alice", nil, otherTerms) || cfg.HasApprover([]ApprovalPair{otherTerms}) {
			t.Errorf("other should be denied for %v via repo-dev", pair)
		}
		if cfg.IsAutoApproved(directTerms) || cfg.HasApprover([]ApprovalPair{directTerms}) {
			t.Errorf("capability rule must not cover individual pair %v requested without capability", pair)
		}
	}

	// Capability rule never grants outside its repo pattern.
	evilTerms := ApprovalPair{Pair: otherRepoPair, AgentName: "worker", Client: "alpha", Capability: CapabilityRef{Name: "repo-dev", Target: "evil/app"}}
	if cfg.IsAutoApproved(evilTerms) || cfg.HasApprover([]ApprovalPair{evilTerms}) {
		t.Fatal("repo-dev acme/* must not cover evil/app")
	}

	// Visibility: alpha sees github-read, raw-bundle, repo-dev; sigma sees github-read, repo-dev; other sees none.
	capNames := func(client string) []string {
		var names []string
		for _, c := range cfg.VisibleCapabilitiesFor(client, "", true) {
			names = append(names, c.Name)
		}
		return names
	}
	if got := capNames("alpha"); !slices.Equal(got, []string{"github-read", "raw-bundle", "repo-dev"}) {
		t.Fatalf("alpha visible caps = %v", got)
	}
	if got := capNames("sigma"); !slices.Equal(got, []string{"github-read", "repo-dev"}) {
		t.Fatalf("sigma visible caps = %v", got)
	}
	if got := capNames("other"); len(got) != 0 {
		t.Fatalf("other visible caps = %v, want empty", got)
	}
}

func TestPerClientAccessValidationErrorsAndPartialOverlap(t *testing.T) {
	t.Run("duplicate exact client set refused", func(t *testing.T) {
		cfg := &Config{
			Clients:          testClientsMap("alpha", "sigma"),
			CredentialGroups: map[string][]string{"g": {"sign:commit"}},
			Access: map[string]*AccessEntry{
				"g": {
					Mappings: []AccessEntry{
						{Clients: []string{"sigma", "alpha"}, None: true},
						{Clients: []string{"alpha", "sigma"}, Principals: []string{"user:alice"}},
					},
				},
			},
		}
		err := cfg.validateACL()
		var aclErr *ACLError
		if !errors.As(err, &aclErr) || aclErr.Reason != ACLOverlappingMappings {
			t.Fatalf("err = %v, want ACLOverlappingMappings", err)
		}
	})

	t.Run("two catch-all mappings refused", func(t *testing.T) {
		cfg := &Config{
			Clients:          testClientsMap("alpha"),
			CredentialGroups: map[string][]string{"g": {"sign:commit"}},
			Access: map[string]*AccessEntry{
				"g": {
					Mappings: []AccessEntry{
						{None: true},
						{Principals: []string{"user:alice"}},
					},
				},
			},
		}
		err := cfg.validateACL()
		var aclErr *ACLError
		if !errors.As(err, &aclErr) || aclErr.Reason != ACLOverlappingMappings {
			t.Fatalf("err = %v, want ACLOverlappingMappings", err)
		}
	})

	t.Run("partial overlap allowed: approval-free beats approvable", func(t *testing.T) {
		cfg := &Config{
			Clients:          testClientsMap("alpha", "sigma"),
			CredentialGroups: map[string][]string{"g": {"sign:commit"}},
			Access: map[string]*AccessEntry{
				"g": {
					Mappings: []AccessEntry{
						{Clients: []string{"alpha"}, None: true},
						{Principals: []string{"user:alice"}},
					},
				},
			},
		}
		if err := cfg.validateACL(); err != nil {
			t.Fatalf("validateACL: %v", err)
		}
		signPair, _ := grants.ParsePair("sign:commit", "", nil)
		if !cfg.IsAutoApproved(ApprovalPair{Pair: signPair, Client: "alpha"}) {
			t.Fatal("alpha should be auto-approved")
		}
		if cfg.IsAutoApproved(ApprovalPair{Pair: signPair, Client: "sigma"}) {
			t.Fatal("sigma should not be auto-approved")
		}
		if !cfg.CanApprove("alice", nil, ApprovalPair{Pair: signPair, Client: "sigma"}) {
			t.Fatal("sigma should be approvable by alice via catch-all mapping")
		}
	})

	t.Run("unknown client in access entry refused", func(t *testing.T) {
		cfg := &Config{
			Clients:          testClientsMap("alpha"),
			CredentialGroups: map[string][]string{"g": {"sign:commit"}},
			Access: map[string]*AccessEntry{
				"g": {Clients: []string{"ghost"}, None: true},
			},
		}
		err := cfg.validateACL()
		var aclErr *ACLError
		if !errors.As(err, &aclErr) || aclErr.Reason != ACLUnknownClient || aclErr.Client != "ghost" {
			t.Fatalf("err = %v, want ACLUnknownClient(ghost)", err)
		}
	})

	t.Run("clients on builtin permission refused", func(t *testing.T) {
		cfg := &Config{
			Clients: testClientsMap("alpha"),
			Access: map[string]*AccessEntry{
				BuiltinPermSessions: {Clients: []string{"alpha"}, Principals: []string{"user:alice"}},
			},
		}
		err := cfg.validateACL()
		var aclErr *ACLError
		if !errors.As(err, &aclErr) || aclErr.Reason != ACLClientsOnBuiltin {
			t.Fatalf("err = %v, want ACLClientsOnBuiltin", err)
		}
	})

	t.Run("clients on group containing builtin permission refused", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			entry *AccessEntry
		}{
			{
				name:  "single mapping with clients",
				entry: &AccessEntry{Clients: []string{"alpha"}, Principals: []string{"user:alice"}},
			},
			{
				name: "multi-mapping list",
				entry: &AccessEntry{Mappings: []AccessEntry{
					{Clients: []string{"alpha"}, Principals: []string{"user:alice"}},
					{Clients: []string{"sigma"}, Principals: []string{"user:bob"}},
				}},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg := &Config{
					Clients:          testClientsMap("alpha", "sigma"),
					CredentialGroups: map[string][]string{"ops": {BuiltinPermSessions, "github:contents:read acme/*"}},
					Access:           map[string]*AccessEntry{"ops": tc.entry},
				}
				err := cfg.validateACL()
				var aclErr *ACLError
				if !errors.As(err, &aclErr) || aclErr.Reason != ACLClientsOnBuiltin {
					t.Fatalf("err = %v, want ACLClientsOnBuiltin", err)
				}
			})
		}
	})

	t.Run("mixed list in YAML refused", func(t *testing.T) {
		raw := `
access:
  g:
    - "user:alice"
    - clients: [alpha]
      approvers: none
`
		var cfg Config
		err := yaml.Unmarshal([]byte(raw), &cfg)
		var entryErr *AccessEntryError
		if !errors.As(err, &entryErr) || entryErr.Reason != AccessEntryMixedList {
			t.Fatalf("err = %v, want AccessEntryMixedList", err)
		}
	})

	t.Run("removed github:read rule refused naming capabilities", func(t *testing.T) {
		cfg := &Config{
			Clients:          testClientsMap("alpha"),
			CredentialGroups: map[string][]string{"reads": {"github:read acme/*"}},
			Access:           map[string]*AccessEntry{"reads": {None: true}},
		}
		err := cfg.validateACL()
		if err == nil || !strings.Contains(err.Error(), "capabilities:") {
			t.Fatalf("github:read rule err = %v, want error mentioning capabilities:", err)
		}
	})
}
