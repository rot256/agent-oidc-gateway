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
