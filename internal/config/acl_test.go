package config

import (
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/grants"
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
		Permission: grants.PermTokenUse,
		Target:     grants.Target{Kind: grants.TargetDestination, Secret: "openai", Destination: "https://api.openai.com"},
	}
	k3sPair := grants.Pair{
		Permission: grants.PermTokenUse,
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
