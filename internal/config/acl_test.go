package config

import (
	"crypto/mldsa"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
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

	writePair, _ := grants.ParsePair("github:write", "Acme/infra", nil)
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

	// SSH 3-part rule covers :exec variant.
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
			name:    "removed ssh sftp rule",
			replace: `  boxes: ["ssh:box1:agent"]`,
			with:    `  boxes: ["ssh:box1:agent:sftp"]`,
			wantErr: `sftp mode is no longer supported`,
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
			if err == nil || !strings.Contains(errCauseText(err), tc.wantErr) {
				t.Fatalf("ParseStrict error = %v (cause: %s), want substring %q", err, errCauseText(err), tc.wantErr)
			}
		})
	}
}

func TestParseBootstrapStatusPage(t *testing.T) {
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
	if bs.Addr != "127.0.0.1:8444" || bs.Cert != "/tmp/s.crt" || bs.Key.Reveal() != "/tmp/s.key" {
		t.Fatalf("unexpected bootstrap values: %+v", bs)
	}
	if len(bs.UnlockPrincipals) != 2 || bs.UnlockPrincipals[0] != "user:alice" || bs.UnlockPrincipals[1] != "idp:gateway-ops" {
		t.Fatalf("unexpected UnlockPrincipals: %+v", bs.UnlockPrincipals)
	}
	if minimal, err := ParseBootstrapStatusPage([]byte("instance: gw1\nstatus_page:\n  addr: 127.0.0.1:8444\n  cert: /tmp/s.crt\n  key: /tmp/s.key\n")); err != nil || minimal.UIClientID != "gateway-gw1-ui" {
		t.Fatalf("minimal bootstrap = %+v, %v", minimal, err)
	}
	statusOnly := []byte("\nstatus_page:\n  addr: 100.64.0.10:8444\n  cert: /etc/gateway/certs/ui.example.internal.crt\n  key: /etc/gateway/certs/ui.example.internal.key\n")
	if only, err := ParseBootstrapStatusPage(statusOnly); err != nil || only.Addr != "100.64.0.10:8444" || only.Cert != "/etc/gateway/certs/ui.example.internal.crt" || only.Key.Reveal() != "/etc/gateway/certs/ui.example.internal.key" {
		t.Fatalf("status_page-only bootstrap = %+v, %v", only, err)
	}
	withHTTPSBase := append(append([]byte(nil), statusOnly...), []byte("  base_url: https://ui.example.internal:8444/\n")...)
	if bsHTTPS, err := ParseBootstrapStatusPage(withHTTPSBase); err != nil || bsHTTPS.EffectiveBaseURL() != "https://ui.example.internal:8444" {
		t.Fatalf("https status_page.base_url bootstrap = %+v, %v", bsHTTPS, err)
	}

	for name, bad := range map[string]string{
		"encrypted status_page.key":      strings.Replace(string(statusOnly), "/etc/gateway/certs/ui.example.internal.key", "ENC[AES256_GCM,data:xyz,iv:def,tag:ghi,type:str]", 1),
		"encrypted status_page.base_url": string(statusOnly) + "  base_url: ENC[AES256_GCM,data:abc]\n",
		"http status_page.base_url":      string(statusOnly) + "  base_url: http://ui.example.internal\n",
		"path in status_page.base_url":   string(statusOnly) + "  base_url: https://ui.example.internal/ui\n",
		"query in status_page.base_url":  string(statusOnly) + "  base_url: https://ui.example.internal?x=1\n",
		"bare unlock principal":          strings.Replace(string(raw), `"user:alice"`, `"alice"`, 1),
		"encrypted unlock entry":         strings.Replace(string(raw), `"user:alice"`, `"ENC[AES256_GCM,data:abc]"`, 1),
	} {
		if _, err := ParseBootstrapStatusPage([]byte(bad)); err == nil {
			t.Fatalf("expected error for %s", name)
		}
	}
}

func TestParseBootstrapClientCACert(t *testing.T) {
	ca, err := agentpki.GenerateCA("bootstrap test CA", time.Now().UTC(), agentpki.DefaultCAValidity)
	if err != nil {
		t.Fatal(err)
	}
	indent := func(s string) string {
		return "    " + strings.ReplaceAll(strings.TrimRight(s, "\n"), "\n", "\n    ")
	}

	valid := "agent_identity:\n  name_state_dir: ENC[AES256_GCM,data:abc]\n  namespace_id: ENC[AES256_GCM,data:def]\n  # gateway-bootstrap\n  ca_cert: |\n" +
		indent(string(ca.CertPEM)) + "\n  ca_key: ENC[AES256_GCM,data:secret]\n"
	cert, err := ParseBootstrapClientCACert([]byte(valid))
	if err != nil {
		t.Fatalf("ParseBootstrapClientCACert valid: %v", err)
	}
	if agentpki.SPKIDigest(cert.RawSubjectPublicKeyInfo) != ca.SPKIDigest {
		t.Fatalf("parsed cert SPKI = %q, want %q", agentpki.SPKIDigest(cert.RawSubjectPublicKeyInfo), ca.SPKIDigest)
	}

	for name, raw := range map[string]string{
		"omitted agent_identity": "instance: gw1\n",
		"null agent_identity":    "instance: gw1\nagent_identity: null\n",
	} {
		t.Run(name, func(t *testing.T) {
			got, err := ParseBootstrapClientCACert([]byte(raw))
			if err != nil || got != nil {
				t.Fatalf("ParseBootstrapClientCACert(%s) = (%v, %v), want (nil, nil)", name, got, err)
			}
		})
	}

	cases := []struct {
		name      string
		raw       string
		wantErr   error
		wantPath  string
		wantSub   string
		forbidSub string
	}{
		{
			name:    "missing ca_cert",
			raw:     "agent_identity:\n  ca_key: ENC[AES256_GCM,data:secret]\n",
			wantErr: ErrBootstrapCACertMissing,
			wantSub: "# gateway-bootstrap",
		},
		{
			name:    "empty ca_cert",
			raw:     "agent_identity:\n  ca_cert: \"\"\n",
			wantErr: ErrBootstrapCACertMissing,
		},
		{
			name:    "null ca_cert",
			raw:     "agent_identity:\n  ca_cert: null\n",
			wantErr: ErrBootstrapCACertMissing,
		},
		{
			name:    "encrypted ca_cert",
			raw:     "agent_identity:\n  ca_cert: ENC[AES256_GCM,data:xyz,iv:def,tag:ghi,type:str]\n  ca_key: ENC[AES256_GCM,data:secret]\n",
			wantErr: ErrBootstrapCACertEncrypted,
			wantSub: "# gateway-bootstrap",
		},
		{
			name:    "encrypted agent_identity scalar",
			raw:     "agent_identity: ENC[AES256_GCM,data:xyz]\n",
			wantErr: ErrBootstrapCACertEncrypted,
			wantSub: "# gateway-bootstrap",
		},
		{
			name:      "private key pasted into ca_cert",
			raw:       "agent_identity:\n  ca_cert: |\n" + indent(string(ca.KeyPEM)) + "\n",
			wantErr:   ErrBootstrapCACertInvalid,
			forbidSub: "BEGIN PRIVATE KEY",
		},
		{
			name:    "non-PEM ca_cert",
			raw:     "agent_identity:\n  ca_cert: not-a-pem\n",
			wantErr: ErrBootstrapCACertInvalid,
		},
		{
			name:      "cleartext ca_key",
			raw:       "agent_identity:\n  ca_cert: |\n" + indent(string(ca.CertPEM)) + "\n  ca_key: |\n" + indent(string(ca.KeyPEM)) + "\n",
			wantErr:   ErrCleartextValue,
			wantPath:  "agent_identity.ca_key",
			wantSub:   "agent_identity.ca_key must be SOPS-encrypted",
			forbidSub: "BEGIN PRIVATE KEY",
		},
		{
			name:     "non-scalar ca_key",
			raw:      "agent_identity:\n  ca_cert: |\n" + indent(string(ca.CertPEM)) + "\n  ca_key:\n    - secret\n",
			wantErr:  ErrCleartextValue,
			wantPath: "agent_identity.ca_key[0]",
			wantSub:  "agent_identity.ca_key[0] must be SOPS-encrypted",
		},
		{
			name:    "non-mapping agent_identity",
			raw:     "agent_identity:\n  - list-entry\n",
			wantErr: ErrBootstrapCACertInvalid,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseBootstrapClientCACert([]byte(tc.raw))
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ParseBootstrapClientCACert err = %v, want %v", err, tc.wantErr)
			}
			if tc.wantPath != "" {
				var ce *CleartextValueError
				if !errors.As(err, &ce) || ce.Path != tc.wantPath {
					t.Fatalf("ParseBootstrapClientCACert err = %v, want CleartextValueError{Path: %q}", err, tc.wantPath)
				}
			}
			if tc.wantSub != "" && !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("err %q missing %q", err.Error(), tc.wantSub)
			}
			if tc.forbidSub != "" && strings.Contains(err.Error(), tc.forbidSub) {
				t.Fatalf("err %q leaked %q", err.Error(), tc.forbidSub)
			}
		})
	}
}

func TestACLIsAutoApprovedPair_BranchAndTokenUse(t *testing.T) {
	cat := &grants.Catalog{Secrets: map[string]map[string]struct{}{
		"readonly": {"https://api.example.com": {}},
		"admin":    {"https://api.example.com": {}},
	}}
	for _, tc := range []struct {
		rule  string
		perm  string
		allow []string
		deny  []string
	}{
		{
			rule:  "github:write *",
			perm:  "github:write",
			allow: []string{"acme/app", "other/repo#42"},
			deny:  []string{"other/repo@main", "acme/app@evil@main", "acme/app@agent/abc/work"},
		},
		{
			rule:  "github:write acme/*",
			perm:  "github:write",
			allow: []string{"acme/app", "acme/app#42"},
			deny:  []string{"other/app@main", "ACME/Other@main", "acme/app@evil@main"},
		},
		{
			rule:  "github:write acme/app",
			perm:  "github:write",
			allow: []string{"acme/app", "acme/app#7"},
			deny:  []string{"acme/other@main", "ACME/APP@main", "acme/app@Feature/X"},
		},
		{
			rule:  "github:write acme/*@main",
			perm:  "github:write",
			allow: []string{"acme/app@main", "ACME/App@main"},
			deny:  []string{"acme/app", "acme/app@MAIN", "acme/app@evil@main", "acme/app@release/prod@main"},
		},
		{
			rule:  "github:write acme/app@release/*",
			perm:  "github:write",
			allow: []string{"acme/app@release/v1", "ACME/App@release/123/fix", "acme/app@release/x@y"},
			deny:  []string{"acme/app", "acme/app@Release/v1", "acme/app@main", "acme/other@release/v1"},
		},
		{
			rule:  "github:write acme/app@*",
			perm:  "github:write",
			allow: []string{"acme/app@main", "acme/app@Release/v1", "acme/app@evil@main"},
			deny:  []string{"acme/app", "acme/app#42", "acme/other@main", "acme/app@agent/other-2/work", "acme/app@agent"},
		},
		{
			rule:  "token:use https://api.example.com",
			perm:  "token:use",
			allow: []string{"readonly@https://api.example.com", "admin@https://api.example.com"},
		},
		{
			rule:  "token:use readonly@https://API.Example.com:443",
			perm:  "token:use",
			allow: []string{"readonly@https://api.example.com"},
			deny:  []string{"admin@https://api.example.com"},
		},
	} {
		cfg := &Config{
			CredentialGroups: map[string][]string{"g": {tc.rule}},
			Access:           map[string]*AccessEntry{"g": {None: true}},
		}
		if err := cfg.validateACL(); err != nil {
			t.Fatalf("validateACL(%q): %v", tc.rule, err)
		}
		var c *grants.Catalog
		if tc.perm == "token:use" {
			c = cat
		}
		for _, tgt := range tc.allow {
			p, err := grants.ParsePair(tc.perm, tgt, c)
			if err != nil {
				t.Fatalf("ParsePair(%q, %q): %v", tc.perm, tgt, err)
			}
			if !cfg.IsAutoApprovedPair(p) {
				t.Errorf("%q should cover %s", tc.rule, tgt)
			}
		}
		for _, tgt := range tc.deny {
			p, err := grants.ParsePair(tc.perm, tgt, c)
			if err != nil {
				t.Fatalf("ParsePair(%q, %q): %v", tc.perm, tgt, err)
			}
			if cfg.IsAutoApprovedPair(p) {
				t.Errorf("%q must not cover %s", tc.rule, tgt)
			}
		}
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
	{"github star write rejects branch without prefix", "github:write *", ghBranchPair("github:write", "other", "repo", "main"), false},
	{"github star write rejects branch with @ without prefix", "github:write *", ghBranchPair("github:write", "acme", "app", "evil@main"), false},
	{"github star write rejects branch with # without prefix", "github:write *", ghBranchPair("github:write", "acme", "app", "fix#123"), false},
	{"github star read covers branch", "github:read *", ghBranchPair("github:read", "other", "repo", "main"), true},
	{"github star read covers branch with @", "github:read *", ghBranchPair("github:read", "acme", "app", "evil@main"), true},
	{"github star read covers branch with #", "github:read *", ghBranchPair("github:read", "acme", "app", "fix#123"), true},
	{"github star covers PR", "github:write *", ghPRPair("github:write", "other", "repo", 42), true},
	{"github star rejects different perm", "github:write *", ghRepoPair("github:read", "acme", "app"), false},
	{"github:* * covers any github perm", "github:* *", ghBranchPair("github:merge", "acme", "app", "main"), true},
	{"github:* * rejects github:write branch without prefix", "github:* *", ghBranchPair("github:write", "acme", "app", "main"), false},
	{"github:* * rejects ssh perm", "github:* *", sshPair("ssh:box1:agent:exec", "box1"), false},
	{"github omitted target covers repo", "github:read", ghRepoPair("github:read", "acme", "app"), true},

	// --- github: owner/* ---
	{"owner/* covers repo", "github:write acme/*", ghRepoPair("github:write", "acme", "app"), true},
	{"owner/* write rejects non-prefix branch", "github:write acme/*", ghBranchPair("github:write", "ACME", "App", "Feature/X"), false},
	{"owner/* read case-folds owner and repo", "github:read acme/*", ghBranchPair("github:read", "ACME", "App", "Feature/X"), true},
	{"owner/* covers PR", "github:write acme/*", ghPRPair("github:write", "acme", "app", 99), true},
	{"owner/* read covers branch with @ and #", "github:read acme/*", ghBranchPair("github:read", "acme", "app", "a@b#c/d"), true},
	{"owner/* rejects other owner", "github:write acme/*", ghRepoPair("github:write", "other", "app"), false},
	{"owner/* rejects near-miss owner prefix", "github:write acme/*", ghRepoPair("github:write", "acme-evil", "app"), false},
	{"owner/* rejects different perm", "github:write acme/*", ghRepoPair("github:merge", "acme", "app"), false},

	// --- github: owner/repo ---
	{"owner/repo covers repo", "github:write acme/app", ghRepoPair("github:write", "acme", "app"), true},
	{"owner/repo case-folds owner/repo", "github:write AcMe/ApP", ghRepoPair("github:write", "acme", "app"), true},
	{"owner/repo write rejects non-prefix branch", "github:write acme/app", ghBranchPair("github:write", "ACME", "APP", "Release/V1"), false},
	{"owner/repo read covers any branch", "github:read acme/app", ghBranchPair("github:read", "ACME", "APP", "Release/V1"), true},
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
	{"owner/repo@branch exact with / in branch", "github:write acme/app@release/work", ghBranchPair("github:write", "acme", "app", "release/work"), true},
	{"owner/repo@branch rejects near-miss prefix", "github:write acme/app@release/work", ghBranchPair("github:write", "acme", "app", "releasex/work"), false},

	// --- github: owner/repo@prefix/* ---
	{"owner/repo@prefix/* matches nested", "github:write acme/app@release/*", ghBranchPair("github:write", "acme", "app", "release/123/fix"), true},
	{"owner/repo@prefix/* matches branch with @,#,*", "github:write acme/app@release/*", ghBranchPair("github:write", "ACME", "APP", "release/x@y#1*2"), true},
	{"owner/repo@prefix/* rejects case mismatch", "github:write acme/app@release/*", ghBranchPair("github:write", "acme", "app", "Release/work"), false},
	{"owner/repo@prefix/* rejects near-miss prefix", "github:write acme/app@release/*", ghBranchPair("github:write", "acme", "app", "releasex/work"), false},
	{"owner/repo@prefix/* rejects bare prefix without slash", "github:write acme/app@release/*", ghBranchPair("github:write", "acme", "app", "release"), false},
	{"owner/repo@prefix/* rejects repo-wide", "github:write acme/app@release/*", ghRepoPair("github:write", "acme", "app"), false},
	{"owner/repo@prefix/* rejects PR", "github:write acme/app@release/*", ghPRPair("github:write", "acme", "app", 7), false},

	// --- github: owner/repo@* ---
	{"owner/repo@* matches any branch", "github:write acme/app@*", ghBranchPair("github:write", "acme", "app", "Release/v1"), true},
	{"owner/repo@* matches branch with @,#,/,*", "github:write acme/app@*", ghBranchPair("github:write", "acme", "app", "x@y#1/z*"), true},
	{"owner/repo@* rejects foreign agent branch without prefix", "github:write acme/app@*", ghBranchPair("github:write", "acme", "app", "agent/other/work"), false},
	{"owner/repo@* rejects bare agent branch without prefix", "github:write acme/app@*", ghBranchPair("github:write", "acme", "app", "agent"), false},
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
	{"ssh:* rejects github", "ssh:*", ghRepoPair("github:read", "acme", "app"), false},
	{"ssh 3-part covers exec", "ssh:box1:agent", sshPair("ssh:box1:agent:exec", "box1"), true},
	{"ssh 3-part covers 3-part", "ssh:box1:agent", sshPair("ssh:box1:agent", "box1"), true},
	{"ssh 3-part rejects other box", "ssh:box1:agent", sshPair("ssh:box2:agent:exec", "box2"), false},
	{"ssh 3-part rejects near-miss box", "ssh:box1:agent", sshPair("ssh:box10:agent:exec", "box10"), false},
	{"ssh 3-part rejects other account", "ssh:box1:agent", sshPair("ssh:box1:root:exec", "box1"), false},
	{"ssh 4-part exec matches exec", "ssh:box1:agent:exec", sshPair("ssh:box1:agent:exec", "box1"), true},
	{"ssh 4-part * matches exec", "ssh:box1:agent:*", sshPair("ssh:box1:agent:exec", "box1"), true},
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
		// (accounting for wildcard permissions and 3-part ssh:box:account covering :exec).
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
				if pair.Permission == "github:write" && pair.Target.Kind == grants.TargetRepoBranch {
					broadened = append(broadened, rule.Permission+" *@*", "github:* *@*")
				} else {
					broadened = append(broadened, rule.Permission+" *", "github:* *")
				}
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

func testBranchPrefix(t *testing.T, name string) agentpki.BranchPrefix {
	t.Helper()
	now := time.Now().UTC()
	ca, err := agentpki.GenerateCA("acl test CA", now, agentpki.DefaultCAValidity)
	if err != nil {
		t.Fatal(err)
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	_, leaf, err := agentpki.IssueLeaf(ca, agentpki.LeafParams{
		Name: name, PublicKey: key.PublicKey(), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	nonce, err := agentpki.RandomNonce()
	if err != nil {
		t.Fatal(err)
	}
	principal, err := agentpki.VerifyLeafIdentity(leaf, ca.Cert, agentpki.IdentityClaims{
		Name: name, Client: "test", Nonce: nonce, EnrolledAtUnixNano: now.UnixNano(),
		LeafSPKIDigest: agentpki.SPKIDigest(leaf.RawSubjectPublicKeyInfo), IssuerSPKIDigest: ca.SPKIDigest,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	return principal.BranchPrefix()
}

func TestACLGitHubWriteNonAgentBranches(t *testing.T) {
	ownPrefix := testBranchPrefix(t, "bot-2")
	ownBranch := ownPrefix.String() + "work"
	otherAgentBranch := "agent/other-2/work"

	mustPair := func(perm, target string) grants.Pair {
		t.Helper()
		p, err := grants.ParsePair(perm, target, nil)
		if err != nil {
			t.Fatalf("ParsePair(%q, %q): %v", perm, target, err)
		}
		return p
	}

	repoWideRules := []string{
		"github:write *",
		"github:write acme/*",
		"github:write acme/app",
		"github:* *",
		"github:* acme/*",
		"github:* acme/app",
	}
	for _, rule := range repoWideRules {
		t.Run("repo-wide/"+rule, func(t *testing.T) {
			cfgAuto := &Config{
				CredentialGroups: map[string][]string{"g": {rule}},
				Access:           map[string]*AccessEntry{"g": {None: true}},
			}
			cfgManual := &Config{
				CredentialGroups: map[string][]string{"g": {rule}},
				Access:           map[string]*AccessEntry{"g": {Principals: []string{"user:alice"}}},
			}
			for _, cfg := range []*Config{cfgAuto, cfgManual} {
				if err := cfg.validateACL(); err != nil {
					t.Fatalf("validateACL(%q): %v", rule, err)
				}
			}

			repoTarget := ApprovalPair{Pair: mustPair("github:write", "acme/app"), BranchPrefix: ownPrefix}
			ownTarget := ApprovalPair{Pair: mustPair("github:write", "acme/app@"+ownBranch), BranchPrefix: ownPrefix}
			ownNoPrefix := ApprovalPair{Pair: mustPair("github:write", "acme/app@"+ownBranch)}
			mainTarget := ApprovalPair{Pair: mustPair("github:write", "acme/app@main"), BranchPrefix: ownPrefix}
			releaseTarget := ApprovalPair{Pair: mustPair("github:write", "acme/app@release/v1"), BranchPrefix: ownPrefix}
			otherAgentTarget := ApprovalPair{Pair: mustPair("github:write", "acme/app@"+otherAgentBranch), BranchPrefix: ownPrefix}

			for _, allowed := range []ApprovalPair{repoTarget, ownTarget} {
				if !cfgAuto.IsAutoApproved(allowed) {
					t.Errorf("%q should auto-approve %v", rule, allowed.Pair)
				}
				if !cfgManual.CanApprove("alice", nil, allowed) || !cfgManual.HasApprover([]ApprovalPair{allowed}) {
					t.Errorf("%q should allow alice to approve %v", rule, allowed.Pair)
				}
			}
			for _, denied := range []ApprovalPair{ownNoPrefix, mainTarget, releaseTarget, otherAgentTarget} {
				if cfgAuto.IsAutoApproved(denied) {
					t.Errorf("%q must NOT auto-approve %v", rule, denied.Pair)
				}
				if cfgManual.CanApprove("alice", nil, denied) || cfgManual.HasApprover([]ApprovalPair{denied}) {
					t.Errorf("%q must NOT allow alice to approve %v", rule, denied.Pair)
				}
			}
		})
	}

	// Explicit branch rules match the named branches (and wildcards) without covering repo-wide targets.
	cfgExplicit := &Config{
		CredentialGroups: map[string][]string{
			"main-only":    {"github:write acme/app@main"},
			"release-glob": {"github:write acme/*@release/*"},
			"any-branch":   {"github:write acme/other@*"},
		},
		Access: map[string]*AccessEntry{
			"main-only":    {Principals: []string{"user:alice"}},
			"release-glob": {Principals: []string{"user:bob"}},
			"any-branch":   {Principals: []string{"user:carol"}},
		},
	}
	if err := cfgExplicit.validateACL(); err != nil {
		t.Fatal(err)
	}
	if !cfgExplicit.CanApprove("alice", nil, ApprovalPair{Pair: mustPair("github:write", "ACME/APP@main"), BranchPrefix: ownPrefix}) {
		t.Error("alice should approve acme/app@main via explicit branch rule")
	}
	if cfgExplicit.CanApprove("alice", nil, ApprovalPair{Pair: mustPair("github:write", "acme/app@MAIN"), BranchPrefix: ownPrefix}) {
		t.Error("branch rule must remain case-sensitive")
	}
	if cfgExplicit.CanApprove("alice", nil, ApprovalPair{Pair: mustPair("github:write", "acme/app"), BranchPrefix: ownPrefix}) {
		t.Error("branch rule must not match repo-wide target")
	}
	if !cfgExplicit.CanApprove("bob", nil, ApprovalPair{Pair: mustPair("github:write", "acme/app@release/v2"), BranchPrefix: ownPrefix}) {
		t.Error("bob should approve acme/app@release/v2 via branch wildcard rule")
	}
	if cfgExplicit.CanApprove("bob", nil, ApprovalPair{Pair: mustPair("github:write", "acme/app@main"), BranchPrefix: ownPrefix}) {
		t.Error("release/* rule must not match main")
	}
	if !cfgExplicit.CanApprove("carol", nil, ApprovalPair{Pair: mustPair("github:write", "acme/other@main"), BranchPrefix: ownPrefix}) {
		t.Error("carol should approve acme/other@main via @* rule")
	}

	// Even explicit @* or @agent/* rules with access: none must NEVER cover
	// branches under agent/ outside the requesting agent's own prefix.
	cfgAgentGlob := &Config{
		CredentialGroups: map[string][]string{
			"agent-glob": {"github:write acme/*@agent/*", "github:write acme/*@*"},
		},
		Access: map[string]*AccessEntry{
			"agent-glob": {None: true},
		},
	}
	if err := cfgAgentGlob.validateACL(); err != nil {
		t.Fatal(err)
	}
	if !cfgAgentGlob.IsAutoApproved(ApprovalPair{Pair: mustPair("github:write", "acme/app@"+ownBranch), BranchPrefix: ownPrefix}) {
		t.Error("own prefix branch should match explicit branch glob")
	}
	for _, bad := range []string{
		otherAgentBranch,
		"agent/work",
		"agent",
		strings.TrimSuffix(ownPrefix.String(), "/"),
	} {
		ap := ApprovalPair{Pair: mustPair("github:write", "acme/app@"+bad), BranchPrefix: ownPrefix}
		if cfgAgentGlob.IsAutoApproved(ap) || cfgAgentGlob.CanApprove("alice", nil, ap) || cfgAgentGlob.HasApprover([]ApprovalPair{ap}) {
			t.Errorf("agent/* / @* rule must NEVER allow foreign agent branch %q", bad)
		}
	}
}
