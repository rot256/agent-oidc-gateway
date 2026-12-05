package config

import (
	"strconv"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

func TestACLPrefixSeparationAndMatching(t *testing.T) {
	cfg := &Config{
		CredentialGroups: map[string][]string{
			"user-only":    {"github:write acme/*"},
			"idp-only":     {"github:read acme/*"},
			"boxes":        {"ssh:box1:agent"},
			"inference":    {"token:use openai"},
			"automation":   {"token:use k3s", "token:use ci-runner"},
			"signing-only": {"sign:commit"},
		},
		Access: map[string]*AccessEntry{
			BuiltinPermSessions: {Principals: []string{"idp:ops"}},
			BuiltinPermRevoke:   {Principals: []string{"user:ops"}},
			"user-only":         {Principals: []string{"user:ops"}},
			"idp-only":          {Principals: []string{"idp:ops"}},
			"boxes":             {Principals: []string{"idp:gateway-ops"}},
			"inference":         {Principals: []string{"user:alice", "user:bob"}},
			"automation":        {None: true},
			"signing-only":      {Principals: []string{"user:alice"}},
		},
	}

	writePair, _ := grants.ParsePair("github:write", "Acme/infra@agent/abc/work", nil)
	readPair, _ := grants.ParsePair("github:read", "acme/infra", nil)
	otherRepoPair, _ := grants.ParsePair("github:write", "other/repo", nil)
	boxExecPair, _ := grants.ParsePair("ssh:box1:agent:exec", "box1", nil)
	openaiPair := grants.Pair{
		Permission: secretpolicy.PermTokenUse,
		Target:     grants.Target{Kind: grants.TargetDestination, Secret: "openai", Destination: "https://api.openai.com"},
	}
	k3sPair := grants.Pair{
		Permission: secretpolicy.PermTokenUse,
		Target:     grants.Target{Kind: grants.TargetDestination, Secret: "k3s", Destination: "https://k3s.internal"},
	}
	signPair, _ := grants.ParsePair("sign:commit", "", nil)

	// Name collision separation: username "ops" (with NO groups) MUST match user:ops
	// and MUST NOT match idp:ops.
	if !cfg.CanApprovePair("ops", nil, writePair) {
		t.Errorf("user:ops should approve user-only (github:write acme/*)")
	}
	if cfg.CanApprovePair("ops", nil, readPair) {
		t.Errorf("user:ops MUST NOT match idp:ops group")
	}
	if !cfg.HasBuiltinPermission(BuiltinPermRevoke, "ops", nil) || cfg.HasBuiltinPermission(BuiltinPermSessions, "ops", nil) {
		t.Errorf("user:ops should have gateway:revoke only, not gateway:sessions (idp:ops)")
	}

	// Conversely, username "alice" in group "ops" MUST match idp:ops and MUST NOT match user:ops.
	if !cfg.CanApprovePair("alice", []string{"ops"}, readPair) {
		t.Errorf("idp:ops member should approve idp-only (github:read acme/*)")
	}
	if cfg.CanApprovePair("alice", []string{"ops"}, writePair) {
		t.Errorf("idp:ops member MUST NOT match user:ops")
	}
	if !cfg.HasBuiltinPermission(BuiltinPermSessions, "alice", []string{"ops"}) || cfg.HasBuiltinPermission(BuiltinPermRevoke, "alice", []string{"ops"}) {
		t.Errorf("idp:ops member should have gateway:sessions only, not gateway:revoke (user:ops)")
	}

	// Repo glob boundary: acme/* must not match other/repo.
	if cfg.CanApprovePair("ops", nil, otherRepoPair) {
		t.Errorf("acme/* must not match other/repo")
	}

	// SSH 3-part rule covers :exec/:sftp variants.
	if !cfg.CanApprovePair("carol", []string{"gateway-ops"}, boxExecPair) {
		t.Errorf("ssh:box1:agent rule should cover ssh:box1:agent:exec")
	}
	if cfg.CanApprovePair("carol", nil, boxExecPair) {
		t.Errorf("carol without gateway-ops must not approve box1")
	}

	// token:use secret name rule + access: none auto-approval.
	if !cfg.CanApprovePair("bob", nil, openaiPair) || cfg.CanApprovePair("carol", nil, openaiPair) {
		t.Errorf("unexpected inference token:use openai matching")
	}
	if !cfg.IsAutoApprovedPair(k3sPair) || cfg.IsAutoApprovedPair(openaiPair) {
		t.Errorf("unexpected IsAutoApprovedPair results")
	}

	// sign:commit.
	if !cfg.CanApprovePair("alice", nil, signPair) || cfg.CanApprovePair("bob", nil, signPair) {
		t.Errorf("unexpected sign:commit matching")
	}
}

func TestACLValidationErrors(t *testing.T) {
	ghKey, _ := testSSHPrivateKeyPEM(t)
	signKey, _ := testSSHPrivateKeyPEM(t)
	base := string(sampleConfigYAML(t, ghKey, signKey))

	cases := []struct {
		name    string
		replace string
		with    string
		wantErr string
	}{
		{
			name:    "bare principal in access",
			replace: `  all-github: ["user:alice"]`,
			with:    `  all-github: ["alice"]`,
			wantErr: `must start with "user:" or "idp:"`,
		},
		{
			name:    "bare principal in unlock",
			replace: `  - "user:alice"`,
			with:    `  - "alice"`,
			wantErr: `must start with "user:" or "idp:"`,
		},
		{
			name:    "unknown group in access",
			replace: `  all-github: ["user:alice"]`,
			with:    `  all-github: ["user:alice"]` + "\n" + `  nonexistent: ["user:alice"]`,
			wantErr: `unknown credential group`,
		},
		{
			name:    "none on built-in gateway:sessions",
			replace: `  "gateway:sessions": ["user:alice"]`,
			with:    `  "gateway:sessions": none`,
			wantErr: `cannot be "none"`,
		},
		{
			name:    "none on built-in gateway:revoke",
			replace: `  "gateway:revoke": ["user:alice"]`,
			with:    `  "gateway:revoke": none`,
			wantErr: `cannot be "none"`,
		},
		{
			name:    "redefining built-in group name",
			replace: `  all-github: ["github:* acme/*"]`,
			with:    `  "gateway:sessions": ["github:read acme/*"]`,
			wantErr: `cannot redefine built-in`,
		},
		{
			name:    "forbidden OIDC scope in credential_groups",
			replace: `  all-github: ["github:* acme/*"]`,
			with:    `  all-github: ["openid"]`,
			wantErr: `forbidden OIDC scope`,
		},
		{
			name:    "invalid scalar in access",
			replace: `  inference: ["user:alice"]`,
			with:    `  inference: "user:alice"`,
			wantErr: `must be "none"`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := strings.Replace(base, tc.replace, tc.with, 1)
			if raw == base {
				t.Fatalf("test fixture replacement %q did not match", tc.replace)
			}
			_, err := ParseStrict([]byte(raw))
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("ParseStrict error = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}

func TestParseBootstrapStatusPage_UnlockPrincipals(t *testing.T) {
	raw := []byte(`instance: gw1
status_page:
  addr: 127.0.0.1:8444
  cert: /tmp/s.crt
  key: /tmp/s.key
idp:
  issuer: https://idp.example.com
  client_id: gw-ui
unlock:
  - "user:alice"
  - "idp:gateway-ops"
`)
	bs, err := ParseBootstrapStatusPage(raw)
	if err != nil {
		t.Fatalf("ParseBootstrapStatusPage: %v", err)
	}
	if len(bs.UnlockPrincipals) != 2 || bs.UnlockPrincipals[0] != "user:alice" || bs.UnlockPrincipals[1] != "idp:gateway-ops" {
		t.Fatalf("unexpected UnlockPrincipals: %+v", bs.UnlockPrincipals)
	}

	// Bare principal in cleartext unlock must be rejected.
	badBare := strings.Replace(string(raw), `"user:alice"`, `"alice"`, 1)
	if _, err := ParseBootstrapStatusPage([]byte(badBare)); err == nil {
		t.Fatalf("expected error for bare principal in bootstrap unlock")
	}

	// Encrypted unlock entry must be rejected.
	badEnc := strings.Replace(string(raw), `"user:alice"`, `"ENC[AES256_GCM,data:abc]"`, 1)
	if _, err := ParseBootstrapStatusPage([]byte(badEnc)); err == nil {
		t.Fatalf("expected error for encrypted unlock entry")
	}
}

func TestACLBranchRules_CaseExactAndNoSeparatorCrossing(t *testing.T) {
	mustPair := func(perm, target string) grants.Pair {
		t.Helper()
		p, err := grants.ParsePair(perm, target, nil)
		if err != nil {
			t.Fatalf("ParsePair(%q, %q): %v", perm, target, err)
		}
		return p
	}

	makeCfg := func(rule string) *Config {
		t.Helper()
		cfg := &Config{
			CredentialGroups: map[string][]string{"g": {rule}},
			Access:           map[string]*AccessEntry{"g": {None: true}},
		}
		if err := cfg.validateACL(); err != nil {
			t.Fatalf("validateACL(%q): %v", rule, err)
		}
		return cfg
	}

	// 1. "github:write *" covers every repo, branch, and PR.
	cfgAll := makeCfg("github:write *")
	for _, tgt := range []string{"acme/app", "other/repo@main", "acme/app@evil@main", "other/repo#42"} {
		if !cfgAll.IsAutoApprovedPair(mustPair("github:write", tgt)) {
			t.Fatalf("github:write * should cover %s", tgt)
		}
	}

	// 2. "github:write acme/*" covers every acme repo with all its branches and PRs.
	cfgOrg := makeCfg("github:write acme/*")
	for _, tgt := range []string{"acme/app", "ACME/Other@main", "acme/app@evil@main", "acme/app#42"} {
		if !cfgOrg.IsAutoApprovedPair(mustPair("github:write", tgt)) {
			t.Fatalf("github:write acme/* should cover %s", tgt)
		}
	}
	if cfgOrg.IsAutoApprovedPair(mustPair("github:write", "other/app@main")) {
		t.Fatalf("github:write acme/* must not cover other/app@main")
	}

	// 3. "github:write acme/app" covers every branch and PR of that repo.
	cfgRepo := makeCfg("github:write acme/app")
	for _, tgt := range []string{"acme/app", "ACME/APP@main", "acme/app@Feature/X", "acme/app#7"} {
		if !cfgRepo.IsAutoApprovedPair(mustPair("github:write", tgt)) {
			t.Fatalf("github:write acme/app should cover %s", tgt)
		}
	}
	if cfgRepo.IsAutoApprovedPair(mustPair("github:write", "acme/other@main")) {
		t.Fatalf("github:write acme/app must not cover acme/other@main")
	}

	// 4. "github:write acme/*@main" covers main of every acme repo, NOT evil@main or MAIN.
	cfgMain := makeCfg("github:write acme/*@main")
	for _, tgt := range []string{"acme/app@main", "ACME/App@main"} {
		if !cfgMain.IsAutoApprovedPair(mustPair("github:write", tgt)) {
			t.Fatalf("github:write acme/*@main should cover %s", tgt)
		}
	}
	for _, tgt := range []string{"acme/app", "acme/app@MAIN", "acme/app@evil@main", "acme/app@release/prod@main"} {
		if cfgMain.IsAutoApprovedPair(mustPair("github:write", tgt)) {
			t.Fatalf("github:write acme/*@main must not cover %s", tgt)
		}
	}

	// 5. "github:write acme/app@agent/*" covers every branch under agent/ (case-sensitive).
	cfgAgent := makeCfg("github:write acme/app@agent/*")
	for _, tgt := range []string{"acme/app@agent/work", "ACME/App@agent/123/fix", "acme/app@agent/x@y"} {
		if !cfgAgent.IsAutoApprovedPair(mustPair("github:write", tgt)) {
			t.Fatalf("github:write acme/app@agent/* should cover %s", tgt)
		}
	}
	for _, tgt := range []string{"acme/app", "acme/app@Agent/work", "acme/app@main", "acme/other@agent/work"} {
		if cfgAgent.IsAutoApprovedPair(mustPair("github:write", tgt)) {
			t.Fatalf("github:write acme/app@agent/* must not cover %s", tgt)
		}
	}

	// 6. "github:write acme/app@*" covers every branch of acme/app (and not repo-wide or PR).
	cfgAnyBranch := makeCfg("github:write acme/app@*")
	for _, tgt := range []string{"acme/app@main", "acme/app@Release/v1", "acme/app@evil@main"} {
		if !cfgAnyBranch.IsAutoApprovedPair(mustPair("github:write", tgt)) {
			t.Fatalf("github:write acme/app@* should cover %s", tgt)
		}
	}
	for _, tgt := range []string{"acme/app", "acme/app#42", "acme/other@main"} {
		if cfgAnyBranch.IsAutoApprovedPair(mustPair("github:write", tgt)) {
			t.Fatalf("github:write acme/app@* must not cover %s", tgt)
		}
	}
}

func TestACLTokenUseRules_OriginAndSecretMatching(t *testing.T) {
	cat := &grants.Catalog{Secrets: map[string]map[string]struct{}{
		"readonly": {"https://api.example.com": {}},
		"admin":    {"https://api.example.com": {}},
	}}
	roPair, err := grants.ParsePair("token:use", "readonly@https://api.example.com", cat)
	if err != nil {
		t.Fatal(err)
	}
	adminPair, err := grants.ParsePair("token:use", "admin@https://api.example.com", cat)
	if err != nil {
		t.Fatal(err)
	}

	// Origin-only rule covers every secret registered for that origin.
	cfgOrigin := &Config{
		CredentialGroups: map[string][]string{"any-at-origin": {"token:use https://api.example.com"}},
		Access:           map[string]*AccessEntry{"any-at-origin": {None: true}},
	}
	if err := cfgOrigin.validateACL(); err != nil {
		t.Fatal(err)
	}
	if !cfgOrigin.IsAutoApprovedPair(roPair) || !cfgOrigin.IsAutoApprovedPair(adminPair) {
		t.Fatalf("origin-only rule should cover every secret at that origin")
	}

	// Secret-qualified rule covers only the named secret at that origin.
	cfgScoped := &Config{
		CredentialGroups: map[string][]string{"ro-only": {"token:use readonly@https://API.Example.com:443"}},
		Access:           map[string]*AccessEntry{"ro-only": {None: true}},
	}
	if err := cfgScoped.validateACL(); err != nil {
		t.Fatal(err)
	}
	if !cfgScoped.IsAutoApprovedPair(roPair) {
		t.Fatalf("readonly@https://api.example.com should match")
	}
	if cfgScoped.IsAutoApprovedPair(adminPair) {
		t.Fatalf("admin@https://api.example.com must not match readonly@https://api.example.com")
	}
}

type matchesPairCase struct {
	name string
	rule string
	pair grants.Pair
	want bool
}

func ghRepoPair(perm, owner, repo string) grants.Pair {
	return grants.Pair{
		Permission: perm,
		Target:     grants.Target{Kind: grants.TargetRepo, Owner: owner, Repo: repo},
	}
}

func ghBranchPair(perm, owner, repo, branch string) grants.Pair {
	return grants.Pair{
		Permission: perm,
		Target:     grants.Target{Kind: grants.TargetRepoBranch, Owner: owner, Repo: repo, Branch: branch},
	}
}

func ghPRPair(perm, owner, repo string, pr int) grants.Pair {
	return grants.Pair{
		Permission: perm,
		Target:     grants.Target{Kind: grants.TargetRepoPR, Owner: owner, Repo: repo, PR: pr},
	}
}

func sshPair(perm, box string) grants.Pair {
	return grants.Pair{
		Permission: perm,
		Target:     grants.Target{Kind: grants.TargetBox, Box: box},
	}
}

func tokPair(secret, dest string) grants.Pair {
	return grants.Pair{
		Permission: secretpolicy.PermTokenUse,
		Target:     grants.Target{Kind: grants.TargetDestination, Secret: secret, Destination: dest},
	}
}

var matchesPairTable = []matchesPairCase{
	// --- github: wildcard '*' ---
	{"github star covers repo", "github:write *", ghRepoPair("github:write", "acme", "app"), true},
	{"github star covers branch", "github:write *", ghBranchPair("github:write", "other", "repo", "main"), true},
	{"github star covers branch with @", "github:write *", ghBranchPair("github:write", "acme", "app", "evil@main"), true},
	{"github star covers branch with #", "github:write *", ghBranchPair("github:write", "acme", "app", "fix#123"), true},
	{"github star covers PR", "github:write *", ghPRPair("github:write", "other", "repo", 42), true},
	{"github star rejects different perm", "github:write *", ghRepoPair("github:read", "acme", "app"), false},
	{"github:* * covers any github perm", "github:* *", ghBranchPair("github:merge", "acme", "app", "main"), true},
	{"github:* * rejects ssh perm", "github:* *", sshPair("ssh:box1:agent:exec", "box1"), false},
	{"github omitted target covers repo", "github:read", ghRepoPair("github:read", "acme", "app"), true},

	// --- github: owner/* ---
	{"owner/* covers repo", "github:write acme/*", ghRepoPair("github:write", "acme", "app"), true},
	{"owner/* case-folds owner and repo", "github:write acme/*", ghBranchPair("github:write", "ACME", "App", "Feature/X"), true},
	{"owner/* covers PR", "github:write acme/*", ghPRPair("github:write", "acme", "app", 99), true},
	{"owner/* covers branch with @ and #", "github:write acme/*", ghBranchPair("github:write", "acme", "app", "a@b#c/d"), true},
	{"owner/* rejects other owner", "github:write acme/*", ghRepoPair("github:write", "other", "app"), false},
	{"owner/* rejects near-miss owner prefix", "github:write acme/*", ghRepoPair("github:write", "acme-evil", "app"), false},
	{"owner/* rejects different perm", "github:write acme/*", ghRepoPair("github:merge", "acme", "app"), false},

	// --- github: owner/repo ---
	{"owner/repo covers repo", "github:write acme/app", ghRepoPair("github:write", "acme", "app"), true},
	{"owner/repo case-folds owner/repo", "github:write AcMe/ApP", ghRepoPair("github:write", "acme", "app"), true},
	{"owner/repo covers any branch", "github:write acme/app", ghBranchPair("github:write", "ACME", "APP", "Release/V1"), true},
	{"owner/repo covers PR", "github:write acme/app", ghPRPair("github:write", "acme", "app", 123), true},
	{"owner/repo rejects other repo", "github:write acme/app", ghRepoPair("github:write", "acme", "app2"), false},
	{"owner/repo rejects near-miss owner", "github:write acme/app", ghRepoPair("github:write", "acme-evil", "app"), false},

	// --- github: owner/repo@branch ---
	{"owner/repo@branch exact match", "github:write acme/app@main", ghBranchPair("github:write", "acme", "app", "main"), true},
	{"owner/repo@branch folds repo case only", "github:write AcMe/ApP@main", ghBranchPair("github:write", "acme", "app", "main"), true},
	{"owner/repo@branch rejects branch case mismatch", "github:write acme/app@main", ghBranchPair("github:write", "acme", "app", "MAIN"), false},
	{"owner/repo@branch rejects branch case mismatch 2", "github:write acme/app@Release", ghBranchPair("github:write", "acme", "app", "release"), false},
	{"owner/repo@branch rejects repo-wide request", "github:write acme/app@main", ghRepoPair("github:write", "acme", "app"), false},
	{"owner/repo@branch rejects PR request", "github:write acme/app@main", ghPRPair("github:write", "acme", "app", 123), false},
	{"owner/repo@branch rejects branch with @ suffix", "github:write acme/app@main", ghBranchPair("github:write", "acme", "app", "evil@main"), false},
	{"owner/repo@branch rejects branch with #", "github:write acme/app@main", ghBranchPair("github:write", "acme", "app", "main#1"), false},
	{"owner/repo@branch rejects branch with *", "github:write acme/app@main", ghBranchPair("github:write", "acme", "app", "ma*n"), false},
	{"owner/repo@branch exact with @ in branch", "github:write acme/app@a@b", ghBranchPair("github:write", "acme", "app", "a@b"), true},
	{"owner/repo@branch exact with / in branch", "github:write acme/app@agent/work", ghBranchPair("github:write", "acme", "app", "agent/work"), true},
	{"owner/repo@branch rejects near-miss prefix", "github:write acme/app@agent/work", ghBranchPair("github:write", "acme", "app", "agentx/work"), false},

	// --- github: owner/repo@prefix/* ---
	{"owner/repo@prefix/* matches nested", "github:write acme/app@agent/*", ghBranchPair("github:write", "acme", "app", "agent/123/fix"), true},
	{"owner/repo@prefix/* matches branch with @,#,*", "github:write acme/app@agent/*", ghBranchPair("github:write", "ACME", "APP", "agent/x@y#1*2"), true},
	{"owner/repo@prefix/* rejects case mismatch", "github:write acme/app@agent/*", ghBranchPair("github:write", "acme", "app", "Agent/work"), false},
	{"owner/repo@prefix/* rejects near-miss prefix", "github:write acme/app@agent/*", ghBranchPair("github:write", "acme", "app", "agentx/work"), false},
	{"owner/repo@prefix/* rejects bare prefix without slash", "github:write acme/app@agent/*", ghBranchPair("github:write", "acme", "app", "agent"), false},
	{"owner/repo@prefix/* rejects repo-wide", "github:write acme/app@agent/*", ghRepoPair("github:write", "acme", "app"), false},
	{"owner/repo@prefix/* rejects PR", "github:write acme/app@agent/*", ghPRPair("github:write", "acme", "app", 7), false},

	// --- github: owner/repo@* ---
	{"owner/repo@* matches any branch", "github:write acme/app@*", ghBranchPair("github:write", "acme", "app", "Release/v1"), true},
	{"owner/repo@* matches branch with @,#,/,*", "github:write acme/app@*", ghBranchPair("github:write", "acme", "app", "x@y#1/z*"), true},
	{"owner/repo@* rejects repo-wide", "github:write acme/app@*", ghRepoPair("github:write", "acme", "app"), false},
	{"owner/repo@* rejects PR", "github:write acme/app@*", ghPRPair("github:write", "acme", "app", 42), false},
	{"owner/repo@* rejects other repo", "github:write acme/app@*", ghBranchPair("github:write", "acme", "other", "main"), false},

	// --- github: owner/*@branch ---
	{"owner/*@branch matches main on acme repo", "github:write acme/*@main", ghBranchPair("github:write", "ACME", "app", "main"), true},
	{"owner/*@branch rejects evil@main crossing", "github:write acme/*@main", ghBranchPair("github:write", "acme", "app", "evil@main"), false},
	{"owner/*@branch rejects MAIN case mismatch", "github:write acme/*@main", ghBranchPair("github:write", "acme", "app", "MAIN"), false},
	{"owner/*@branch rejects near-miss owner", "github:write acme/*@main", ghBranchPair("github:write", "acme-evil", "app", "main"), false},
	{"owner/*@branch rejects repo-wide", "github:write acme/*@main", ghRepoPair("github:write", "acme", "app"), false},
	{"owner/*@branch rejects PR", "github:write acme/*@main", ghPRPair("github:write", "acme", "app", 12), false},

	// --- github: owner/repo#123 ---
	{"owner/repo#123 matches exact PR", "github:comment acme/app#123", ghPRPair("github:comment", "ACME", "APP", 123), true},
	{"owner/repo#123 rejects other PR", "github:comment acme/app#123", ghPRPair("github:comment", "acme", "app", 124), false},
	{"owner/repo#123 rejects prefix PR", "github:comment acme/app#123", ghPRPair("github:comment", "acme", "app", 1234), false},
	{"owner/repo#123 rejects branch request", "github:comment acme/app#123", ghBranchPair("github:comment", "acme", "app", "123"), false},
	{"owner/repo#123 rejects branch with #123", "github:comment acme/app#123", ghBranchPair("github:comment", "acme", "app", "fix#123"), false},
	{"owner/repo#123 rejects repo-wide", "github:comment acme/app#123", ghRepoPair("github:comment", "acme", "app"), false},
	{"owner/repo#123 rejects other perm", "github:comment acme/app#123", ghPRPair("github:merge", "acme", "app", 123), false},

	// --- github: empty / malformed parts ---
	{"github empty owner rejected by *", "github:write *", ghRepoPair("github:write", "", "app"), false},
	{"github empty repo rejected by *", "github:write *", ghRepoPair("github:write", "acme", ""), false},
	{"github empty branch rejected by @*", "github:write acme/app@*", ghBranchPair("github:write", "acme", "app", ""), false},
	{"github PR 0 rejected by #*", "github:comment acme/app#*", ghPRPair("github:comment", "acme", "app", 0), false},
	{"github repo containing @ rejected by *", "github:write acme/*", ghRepoPair("github:write", "acme", "app@main"), false},
	{"github repo containing # rejected by *", "github:write acme/*", ghRepoPair("github:write", "acme", "app#1"), false},
	{"github owner containing / rejected by *", "github:write acme/*", ghRepoPair("github:write", "acme/sub", "app"), false},

	// --- ssh ---
	{"ssh:* covers exec", "ssh:*", sshPair("ssh:box1:agent:exec", "box1"), true},
	{"ssh:* covers sftp", "ssh:*", sshPair("ssh:box1:agent:sftp", "box1"), true},
	{"ssh:* rejects github", "ssh:*", ghRepoPair("github:read", "acme", "app"), false},
	{"ssh 3-part covers exec", "ssh:box1:agent", sshPair("ssh:box1:agent:exec", "box1"), true},
	{"ssh 3-part covers sftp", "ssh:box1:agent", sshPair("ssh:box1:agent:sftp", "box1"), true},
	{"ssh 3-part covers 3-part", "ssh:box1:agent", sshPair("ssh:box1:agent", "box1"), true},
	{"ssh 3-part rejects other box", "ssh:box1:agent", sshPair("ssh:box2:agent:exec", "box2"), false},
	{"ssh 3-part rejects near-miss box", "ssh:box1:agent", sshPair("ssh:box10:agent:exec", "box10"), false},
	{"ssh 3-part rejects other account", "ssh:box1:agent", sshPair("ssh:box1:root:exec", "box1"), false},
	{"ssh 4-part exec matches exec", "ssh:box1:agent:exec", sshPair("ssh:box1:agent:exec", "box1"), true},
	{"ssh 4-part exec rejects sftp", "ssh:box1:agent:exec", sshPair("ssh:box1:agent:sftp", "box1"), false},
	{"ssh 4-part sftp matches sftp", "ssh:box1:agent:sftp", sshPair("ssh:box1:agent:sftp", "box1"), true},
	{"ssh 4-part sftp rejects exec", "ssh:box1:agent:sftp", sshPair("ssh:box1:agent:exec", "box1"), false},
	{"ssh 4-part * matches both", "ssh:box1:agent:*", sshPair("ssh:box1:agent:sftp", "box1"), true},
	{"ssh empty box rejected", "ssh:*", sshPair("ssh:box1:agent:exec", ""), false},
	{"ssh empty perm parts rejected", "ssh:*", sshPair("ssh::agent:exec", "box1"), false},
	{"ssh empty mode rejected", "ssh:box1:agent", sshPair("ssh:box1:agent:", "box1"), false},

	// --- token:use ---
	{"token:use * covers any secret+origin", "token:use *", tokPair("openai", "https://api.openai.com"), true},
	{"token:use secret covers matching secret", "token:use openai", tokPair("openai", "https://api.openai.com"), true},
	{"token:use secret rejects other secret", "token:use openai", tokPair("anthropic", "https://api.openai.com"), false},
	{"token:use secret rejects near-miss secret", "token:use openai", tokPair("openai-admin", "https://api.openai.com"), false},
	{"token:use secret rejects empty secret", "token:use openai", tokPair("", "https://api.openai.com"), false},
	{"token:use secret@origin matches exact", "token:use openai@https://api.openai.com", tokPair("openai", "https://api.openai.com"), true},
	{"token:use secret@origin canonicalizes port", "token:use openai@https://API.OpenAI.com:443", tokPair("openai", "https://api.openai.com"), true},
	{"token:use secret@origin rejects other secret", "token:use openai@https://api.openai.com", tokPair("admin", "https://api.openai.com"), false},
	{"token:use secret@origin rejects other origin", "token:use openai@https://api.openai.com", tokPair("openai", "https://api.openai.com.evil.com"), false},
	{"token:use origin-only covers any secret at origin", "token:use https://api.openai.com", tokPair("openai", "https://api.openai.com"), true},
	{"token:use origin-only covers second secret at origin", "token:use https://api.openai.com", tokPair("admin", "https://api.openai.com"), true},
	{"token:use origin-only rejects other origin", "token:use https://api.openai.com", tokPair("openai", "https://other.example.com"), false},
	{"token:use empty secret and dest rejected", "token:use *", tokPair("", ""), false},
	{"token:use wrong perm rejected", "token:use *", ghRepoPair("github:read", "acme", "app"), false},

	// --- sign:commit ---
	{"sign:commit matches", "sign:commit", grants.Pair{Permission: sshpolicy.PermSignCommit, Target: grants.Target{Kind: grants.TargetNone}}, true},
	{"sign:commit rejects github", "sign:commit", ghRepoPair("github:read", "acme", "app"), false},
}

func TestCredentialRule_MatchesPairTable(t *testing.T) {
	for _, tc := range matchesPairTable {
		t.Run(tc.name, func(t *testing.T) {
			rule, err := ParseCredentialRule(tc.rule)
			if err != nil {
				t.Fatalf("ParseCredentialRule(%q): %v", tc.rule, err)
			}
			got := rule.MatchesPair(tc.pair)
			if got != tc.want {
				t.Fatalf("(%q).MatchesPair(%+v) = %v, want %v", tc.rule, tc.pair, got, tc.want)
			}
		})
	}
}

func FuzzMatchesPair(f *testing.F) {
	for _, tc := range matchesPairTable {
		f.Add(
			tc.rule,
			tc.pair.Permission,
			tc.pair.Target.Owner,
			tc.pair.Target.Repo,
			tc.pair.Target.Branch,
			tc.pair.Target.PR,
			tc.pair.Target.Box,
			tc.pair.Target.Secret,
			tc.pair.Target.Destination,
			uint8(tc.pair.Target.Kind),
		)
	}

	f.Fuzz(func(t *testing.T, ruleRaw, perm, owner, repo, branch string, pr int, box, secret, dest string, kindByte uint8) {
		rule, err := ParseCredentialRule(ruleRaw)
		if err != nil {
			return
		}
		kind := grants.TargetKind(kindByte % 6)
		pair := grants.Pair{
			Permission: perm,
			Target: grants.Target{
				Kind:        kind,
				Owner:       owner,
				Repo:        repo,
				Branch:      branch,
				PR:          pr,
				Box:         box,
				Secret:      secret,
				Destination: dest,
			},
		}

		matched := rule.MatchesPair(pair)

		// Invariant 1: a rule never matches a pair whose permission differs
		// (accounting for wildcard permissions and 3-part ssh:box:account covering :exec/:sftp).
		if matched {
			switch {
			case rule.Permission == sshpolicy.PermSignCommit:
				if pair.Permission != sshpolicy.PermSignCommit {
					t.Fatalf("rule %q matched different perm %q", ruleRaw, pair.Permission)
				}
			case rule.Permission == secretpolicy.PermTokenUse:
				if pair.Permission != secretpolicy.PermTokenUse {
					t.Fatalf("rule %q matched different perm %q", ruleRaw, pair.Permission)
				}
			case strings.HasPrefix(rule.Permission, "github:"):
				if !strings.HasPrefix(pair.Permission, "github:") {
					t.Fatalf("github rule %q matched non-github perm %q", ruleRaw, pair.Permission)
				}
				if rule.Permission != "github:*" && rule.Permission != pair.Permission {
					t.Fatalf("rule %q matched different perm %q", ruleRaw, pair.Permission)
				}
			case strings.HasPrefix(rule.Permission, "ssh:"):
				if !strings.HasPrefix(pair.Permission, "ssh:") {
					t.Fatalf("ssh rule %q matched non-ssh perm %q", ruleRaw, pair.Permission)
				}
				if !strings.Contains(rule.Permission, "*") && strings.Count(rule.Permission, ":") == 3 && rule.Permission != pair.Permission {
					t.Fatalf("exact 4-part ssh rule %q matched different perm %q", ruleRaw, pair.Permission)
				}
			}
		}

		// Invariant 2: a github rule without '*' matches only a pair with the
		// same repo (case-folded) and exact same branch or PR.
		if matched && strings.HasPrefix(rule.Permission, "github:") && rule.Target != "" && !strings.Contains(rule.Target, "*") {
			gotRepo := strings.ToLower(pair.Target.Owner + "/" + pair.Target.Repo)
			if gotRepo != rule.RepoPattern {
				t.Fatalf("exact rule %q matched different repo %q (want %q)", ruleRaw, gotRepo, rule.RepoPattern)
			}
			if rule.HasBranch {
				if pair.Target.Kind != grants.TargetRepoBranch || pair.Target.Branch != rule.BranchPattern {
					t.Fatalf("exact branch rule %q matched kind=%v branch=%q", ruleRaw, pair.Target.Kind, pair.Target.Branch)
				}
			}
			if rule.HasPR {
				if pair.Target.Kind != grants.TargetRepoPR || strconv.Itoa(pair.Target.PR) != rule.PRPattern {
					t.Fatalf("exact PR rule %q matched kind=%v pr=%d", ruleRaw, pair.Target.Kind, pair.Target.PR)
				}
			}
		}

		// Invariant 3: adding '*' to a rule never makes it match fewer pairs.
		if matched {
			var broadened []string
			switch {
			case strings.HasPrefix(rule.Permission, "github:"):
				broadened = append(broadened, rule.Permission+" *", "github:* *")
				if rule.Target != "" && rule.Target != "*" {
					broadened = append(broadened, rule.Permission+" "+rule.Target+"*")
					if rule.HasBranch {
						broadened = append(broadened, rule.Permission+" "+rule.RepoPattern+"@*")
						mid := len(rule.BranchPattern) / 2
						broadened = append(broadened, rule.Permission+" "+rule.RepoPattern+"@"+rule.BranchPattern[:mid]+"*"+rule.BranchPattern[mid:])
					} else if rule.HasPR {
						broadened = append(broadened, rule.Permission+" "+rule.RepoPattern+"#*")
					} else {
						mid := len(rule.RepoPattern) / 2
						broadened = append(broadened, rule.Permission+" "+rule.RepoPattern[:mid]+"*"+rule.RepoPattern[mid:])
					}
				}
			case rule.Permission == secretpolicy.PermTokenUse:
				broadened = append(broadened, "token:use *")
				if rule.Target != "" && rule.Target != "*" {
					broadened = append(broadened, "token:use "+rule.Target+"*")
				}
			case strings.HasPrefix(rule.Permission, "ssh:"):
				broadened = append(broadened, "ssh:*")
				if rule.Target != "" {
					broadened = append(broadened, rule.Permission+" "+rule.Target+"*")
				}
			}
			for _, rawBroad := range broadened {
				bRule, bErr := ParseCredentialRule(rawBroad)
				if bErr != nil {
					t.Fatalf("broadened rule %q (from %q) failed to parse: %v", rawBroad, ruleRaw, bErr)
				}
				if !bRule.MatchesPair(pair) {
					t.Fatalf("broadened rule %q (from %q) failed to match pair %+v that original rule matched", rawBroad, ruleRaw, pair)
				}
			}
		}
	})
}

func TestReloadApprovalFeasibilityIncludesApprovalFreePairs(t *testing.T) {
	cfg := Config{
		CredentialGroups: map[string][]string{
			"alice-only": {"github:read acme/first"},
			"anyone":     {"github:read acme/second"},
		},
		Access: map[string]*AccessEntry{
			"alice-only": {Principals: []string{"user:alice"}},
			"anyone":     {None: true},
		},
	}
	first, err := grants.ParsePair("github:read", "acme/first", nil)
	if err != nil {
		t.Fatal(err)
	}
	second, err := grants.ParsePair("github:read", "acme/second", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.HasApproverForPairs([]grants.Pair{first, second}) {
		t.Fatal("approval-free pair prevented Alice from approving the combined request")
	}
}
