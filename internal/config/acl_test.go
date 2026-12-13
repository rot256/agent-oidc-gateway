package config

import (
	"crypto/mldsa"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog/logpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

func TestACLPrefixSeparationAndMatching(t *testing.T) {
	cfg := &Config{
		CredentialGroups: map[string][]string{
			"user-only":    {"github:contents:write acme/*@*"},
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

	writePair, _ := grants.ParsePair("github:contents:write", "Acme/infra@agent/bot-2/work", nil)
	readPair, _ := grants.ParsePair("github:contents:read", "acme/infra", nil)
	otherRepoPair, _ := grants.ParsePair("github:contents:write", "other/repo@main", nil)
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
		t.Errorf("user:ops should approve user-only (github:contents:write acme/*@*)")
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
			name:    "unknown ssh mode rule",
			replace: `  boxes: ["ssh:box1:agent"]`,
			with:    `  boxes: ["ssh:box1:agent:sftp"]`,
			wantErr: `invalid ssh permission mode`,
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
			rule:  "github:contents:write *",
			perm:  "github:contents:write",
			allow: []string{"acme/app@main", "other/repo@agent/abc/work", "acme/app@*"},
			deny:  []string{"acme/app@main delete", "acme/app@tag:v1"},
		},
		{
			rule:  "github:contents:write acme/*",
			perm:  "github:contents:write",
			allow: []string{"acme/app@main", "ACME/Other@release/v1"},
			deny:  []string{"other/app@main", "acme/app@main delete", "acme/app@tag:v1"},
		},
		{
			rule:  "github:contents:write acme/app@main",
			perm:  "github:contents:write",
			allow: []string{"acme/app@main", "ACME/App@main"},
			deny:  []string{"acme/app@MAIN", "acme/app@main delete", "acme/other@main", "acme/app@*"},
		},
		{
			rule:  "github:contents:write acme/app@release/* delete",
			perm:  "github:contents:write",
			allow: []string{"acme/app@release/v1", "ACME/App@release/123/fix", "acme/app@release/* delete"},
			deny:  []string{"acme/app@Release/v1", "acme/app@main", "acme/other@release/v1", "acme/app@tag:release/v1"},
		},
		{
			rule:  "github:contents:write acme/app@tag:v* update",
			perm:  "github:contents:write",
			allow: []string{"acme/app@tag:v1.0", "acme/app@tag:v* update"},
			deny:  []string{"acme/app@tag:v1.0 delete", "acme/app@tag:r1", "acme/app@v1.0"},
		},
		{
			rule:  "github:read acme/*",
			perm:  "github:actions:read",
			allow: []string{"acme/app", "ACME/Other"},
			deny:  []string{"other/app"},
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

func ghTagPair(perm, owner, repo, tag string, del, upd bool) grants.Pair {
	return grants.Pair{
		Permission: perm,
		Target: grants.Target{
			Kind:        grants.TargetRepoTag,
			Owner:       owner,
			Repo:        repo,
			Tag:         tag,
			AllowDelete: del,
			AllowUpdate: upd,
		},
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
	// --- github: wildcard '*' and github:read shorthand ---
	{"github star covers contents:write branch", "github:contents:write *", ghBranchPair("github:contents:write", "other", "repo", "main"), true},
	{"github star rejects tag without @tag rule", "github:contents:write *", ghTagPair("github:contents:write", "other", "repo", "v1", false, false), false},
	{"github star rejects different perm", "github:contents:write *", ghRepoPair("github:contents:read", "acme", "app"), false},
	{"github:* * covers pull-requests:write", "github:* *", ghRepoPair("github:pull-requests:write", "acme", "app"), true},
	{"github:* * covers contents:write branch", "github:* *", ghBranchPair("github:contents:write", "acme", "app", "main"), true},
	{"github:* * rejects tag without @tag rule", "github:* *", ghTagPair("github:contents:write", "acme", "app", "v1", false, false), false},
	{"github:* * rejects ssh perm", "github:* *", sshPair("ssh:box1:agent:exec", "box1"), false},
	{"github omitted target covers repo", "github:read", ghRepoPair("github:contents:read", "acme", "app"), true},
	{"github:read covers all four read perms", "github:read acme/*", ghRepoPair("github:pull-requests:read", "acme", "app"), true},
	{"github:read covers issues:read", "github:read acme/*", ghRepoPair("github:issues:read", "acme", "app"), true},
	{"github:read covers actions:read", "github:read acme/*", ghRepoPair("github:actions:read", "acme", "app"), true},
	{"github:read rejects write perm", "github:read acme/*", ghRepoPair("github:pull-requests:write", "acme", "app"), false},

	// --- github: owner/* ---
	{"owner/* covers repo", "github:pull-requests:write acme/*", ghRepoPair("github:pull-requests:write", "acme", "app"), true},
	{"owner/* case-folds owner and repo", "github:issues:read acme/*", ghRepoPair("github:issues:read", "ACME", "App"), true},
	{"owner/* rejects other owner", "github:pull-requests:write acme/*", ghRepoPair("github:pull-requests:write", "other", "app"), false},
	{"owner/* rejects near-miss owner prefix", "github:pull-requests:write acme/*", ghRepoPair("github:pull-requests:write", "acme-evil", "app"), false},
	{"owner/* rejects different perm", "github:pull-requests:write acme/*", ghRepoPair("github:issues:write", "acme", "app"), false},
	{"owner/* repo-scoped perm rejects branch target", "github:contents:read acme/*", ghBranchPair("github:contents:read", "acme", "app", "main"), false},

	// --- github: owner/repo ---
	{"owner/repo covers repo", "github:actions:write acme/app", ghRepoPair("github:actions:write", "acme", "app"), true},
	{"owner/repo case-folds owner/repo", "github:actions:write AcMe/ApP", ghRepoPair("github:actions:write", "acme", "app"), true},
	{"owner/repo rejects other repo", "github:actions:write acme/app", ghRepoPair("github:actions:write", "acme", "app2"), false},
	{"owner/repo rejects near-miss owner", "github:actions:write acme/app", ghRepoPair("github:actions:write", "acme-evil", "app"), false},

	// --- github: owner/repo@branch ---
	{"owner/repo@branch exact match", "github:contents:write acme/app@main", ghBranchPair("github:contents:write", "acme", "app", "main"), true},
	{"owner/repo@branch folds repo case only", "github:contents:write AcMe/ApP@main", ghBranchPair("github:contents:write", "acme", "app", "main"), true},
	{"owner/repo@branch rejects branch case mismatch", "github:contents:write acme/app@main", ghBranchPair("github:contents:write", "acme", "app", "MAIN"), false},
	{"owner/repo@branch rejects repo-wide target", "github:contents:write acme/app@main", ghRepoPair("github:contents:write", "acme", "app"), false},
	{"owner/repo@branch exact with / in branch", "github:contents:write acme/app@release/work", ghBranchPair("github:contents:write", "acme", "app", "release/work"), true},
	{"owner/repo@branch exact with # in branch", "github:contents:write acme/app@fix#42", ghBranchPair("github:contents:write", "acme", "app", "fix#42"), true},
	{"owner/repo@tag with # in tag", "github:contents:write acme/app@tag:v1#*", ghTagPair("github:contents:write", "acme", "app", "v1#rc1", false, false), true},
	{"owner/repo@branch rejects near-miss prefix", "github:contents:write acme/app@release/work", ghBranchPair("github:contents:write", "acme", "app", "releasex/work"), false},

	// --- github: owner/repo@prefix/* ---
	{"owner/repo@prefix/* matches nested", "github:contents:write acme/app@release/*", ghBranchPair("github:contents:write", "acme", "app", "release/123/fix"), true},
	{"owner/repo@prefix/* matches pattern subset", "github:contents:write acme/app@release/*", ghBranchPair("github:contents:write", "acme", "app", "release/v1/*"), true},
	{"owner/repo@prefix/* rejects broader pattern", "github:contents:write acme/app@release/v1/*", ghBranchPair("github:contents:write", "acme", "app", "release/*"), false},
	{"owner/repo@prefix/* rejects case mismatch", "github:contents:write acme/app@release/*", ghBranchPair("github:contents:write", "acme", "app", "Release/work"), false},
	{"owner/repo@prefix/* rejects bare prefix without slash", "github:contents:write acme/app@release/*", ghBranchPair("github:contents:write", "acme", "app", "release"), false},

	// --- github: owner/repo@* and tags ---
	{"owner/repo@* matches any branch", "github:contents:write acme/app@*", ghBranchPair("github:contents:write", "acme", "app", "Release/v1"), true},
	{"owner/repo@* allows foreign agent branch by policy", "github:contents:write acme/app@*", ghBranchPair("github:contents:write", "acme", "app", "agent/other/work"), true},
	{"owner/repo@* rejects tag", "github:contents:write acme/app@*", ghTagPair("github:contents:write", "acme", "app", "v1", false, false), false},
	{"owner/repo@tag:v* matches tag", "github:contents:write acme/app@tag:v*", ghTagPair("github:contents:write", "acme", "app", "v1.2.3", false, false), true},
	{"owner/repo@tag:v* rejects update unless allowed", "github:contents:write acme/app@tag:v*", ghTagPair("github:contents:write", "acme", "app", "v1.2.3", false, true), false},
	{"owner/repo@tag:v* update matches update", "github:contents:write acme/app@tag:v* update", ghTagPair("github:contents:write", "acme", "app", "v1.2.3", false, true), true},
	{"owner/repo@tag:v* delete matches delete", "github:contents:write acme/app@tag:v* delete", ghTagPair("github:contents:write", "acme", "app", "v1.2.3", true, false), true},
	{"owner/repo@tag:v* rejects branch", "github:contents:write acme/app@tag:v*", ghBranchPair("github:contents:write", "acme", "app", "v1.2.3"), false},

	// --- github: empty / malformed parts ---
	{"github empty owner rejected by *", "github:contents:read *", ghRepoPair("github:contents:read", "", "app"), false},
	{"github empty repo rejected by *", "github:contents:read *", ghRepoPair("github:contents:read", "acme", ""), false},
	{"github empty branch rejected by @*", "github:contents:write acme/app@*", ghBranchPair("github:contents:write", "acme", "app", ""), false},
	{"github repo containing @ rejected by *", "github:contents:read acme/*", ghRepoPair("github:contents:read", "acme", "app@main"), false},
	{"github repo containing # rejected by *", "github:contents:read acme/*", ghRepoPair("github:contents:read", "acme", "app#1"), false},
	{"github owner containing / rejected by *", "github:contents:read acme/*", ghRepoPair("github:contents:read", "acme/sub", "app"), false},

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

	// --- sign:commit & sign:tag ---
	{"sign:commit matches", "sign:commit", grants.Pair{Permission: sshpolicy.PermSignCommit, Target: grants.Target{Kind: grants.TargetNone}}, true},
	{"sign:commit rejects sign:tag", "sign:commit", grants.Pair{Permission: sshpolicy.PermSignTag, Target: grants.Target{Kind: grants.TargetNone}}, false},
	{"sign:commit rejects github", "sign:commit", ghRepoPair("github:read", "acme", "app"), false},
	{"sign:tag matches", "sign:tag", grants.Pair{Permission: sshpolicy.PermSignTag, Target: grants.Target{Kind: grants.TargetNone}}, true},
	{"sign:tag rejects sign:commit", "sign:tag", grants.Pair{Permission: sshpolicy.PermSignCommit, Target: grants.Target{Kind: grants.TargetNone}}, false},
	{"sign:tag rejects github", "sign:tag", ghRepoPair("github:read", "acme", "app"), false},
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
			tc.pair.Target.Tag,
			tc.pair.Target.AllowDelete,
			tc.pair.Target.AllowUpdate,
			tc.pair.Target.Box,
			tc.pair.Target.Secret,
			tc.pair.Target.Destination,
			uint8(tc.pair.Target.Kind),
		)
	}

	f.Fuzz(func(t *testing.T, ruleRaw, perm, owner, repo, branch, tag string, allowDelete, allowUpdate bool, box, secret, dest string, kindByte uint8) {
		rule, err := ParseCredentialRule(ruleRaw)
		if err != nil {
			return
		}
		kind := grants.TargetKind(kindByte % 7)
		pair := grants.Pair{
			Permission: perm,
			Target: grants.Target{
				Kind:        kind,
				Owner:       owner,
				Repo:        repo,
				Branch:      branch,
				Tag:         tag,
				AllowDelete: allowDelete,
				AllowUpdate: allowUpdate,
				Box:         box,
				Secret:      secret,
				Destination: dest,
			},
		}

		matched := rule.MatchesPair(pair)

		// Invariant 1: a rule never matches a pair whose permission differs
		// (accounting for wildcard permissions, github:read covering all reads, and 3-part ssh:box:account covering :exec).
		if matched {
			switch {
			case sshpolicy.IsSignPermission(rule.Permission):
				if pair.Permission != rule.Permission {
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
				if rule.Permission != "github:*" && rule.Permission != "github:read" && rule.Permission != pair.Permission {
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

		// Invariant 2: a github rule without '*' or '{agent}' matches only a pair with the
		// same repo (case-folded) and exact same branch or tag.
		if matched && strings.HasPrefix(rule.Permission, "github:") && rule.Target != "" && !strings.Contains(rule.Target, "*") && !strings.Contains(rule.Target, "{agent}") {
			gotRepo := strings.ToLower(pair.Target.Owner + "/" + pair.Target.Repo)
			if gotRepo != rule.RepoPattern {
				t.Fatalf("exact rule %q matched different repo %q (want %q)", ruleRaw, gotRepo, rule.RepoPattern)
			}
			if rule.HasBranch {
				if pair.Target.Kind != grants.TargetRepoBranch || pair.Target.Branch != rule.BranchPattern {
					t.Fatalf("exact branch rule %q matched kind=%v branch=%q", ruleRaw, pair.Target.Kind, pair.Target.Branch)
				}
			}
			if rule.HasTag {
				if pair.Target.Kind != grants.TargetRepoTag || pair.Target.Tag != rule.TagPattern {
					t.Fatalf("exact tag rule %q matched kind=%v tag=%q", ruleRaw, pair.Target.Kind, pair.Target.Tag)
				}
			}
		}

		// Invariant 3: broadening to wildcard never makes a rule match fewer pairs.
		if matched {
			var broadened []string
			switch {
			case strings.HasPrefix(rule.Permission, "github:"):
				if pair.Permission == "github:contents:write" {
					if pair.Target.Kind == grants.TargetRepoTag {
						broadened = append(broadened, "github:contents:write *@tag:* delete update")
					} else {
						broadened = append(broadened, "github:contents:write *@* delete")
					}
				} else {
					broadened = append(broadened, rule.Permission+" *", "github:* *")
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

func TestACLGitHubContentsWritePolicy(t *testing.T) {
	ownName := "bot-2"
	ownPrefix := testBranchPrefix(t, ownName)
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

	// Typical policy: auto-approve own agent/{agent}/*, manual approval for any branch *.
	cfg := &Config{
		CredentialGroups: map[string][]string{
			"own-branches": {"github:contents:write acme/*@agent/{agent}/*"},
			"any-branch":   {"github:contents:write acme/*@*"},
			"release-tags": {"github:contents:write acme/*@tag:v* update"},
		},
		Access: map[string]*AccessEntry{
			"own-branches": {None: true},
			"any-branch":   {Principals: []string{"user:alice"}},
			"release-tags": {Principals: []string{"user:alice"}},
		},
	}
	if err := cfg.validateACL(); err != nil {
		t.Fatal(err)
	}

	ownTarget := ApprovalPair{Pair: mustPair("github:contents:write", "acme/app@"+ownBranch), AgentName: ownName, BranchPrefix: ownPrefix}
	ownPattern := ApprovalPair{Pair: mustPair("github:contents:write", "acme/app@agent/"+ownName+"/*"), AgentName: ownName, BranchPrefix: ownPrefix}
	ownNoAgent := ApprovalPair{Pair: mustPair("github:contents:write", "acme/app@"+ownBranch)}
	otherAgentTarget := ApprovalPair{Pair: mustPair("github:contents:write", "acme/app@"+otherAgentBranch), AgentName: ownName, BranchPrefix: ownPrefix}
	mainTarget := ApprovalPair{Pair: mustPair("github:contents:write", "acme/app@main"), AgentName: ownName, BranchPrefix: ownPrefix}
	deleteTarget := ApprovalPair{Pair: mustPair("github:contents:write", "acme/app@"+ownBranch+" delete"), AgentName: ownName, BranchPrefix: ownPrefix}
	tagCreate := ApprovalPair{Pair: mustPair("github:contents:write", "acme/app@tag:v1.0"), AgentName: ownName, BranchPrefix: ownPrefix}
	tagUpdate := ApprovalPair{Pair: mustPair("github:contents:write", "acme/app@tag:v* update"), AgentName: ownName, BranchPrefix: ownPrefix}
	tagDelete := ApprovalPair{Pair: mustPair("github:contents:write", "acme/app@tag:v1.0 delete"), AgentName: ownName, BranchPrefix: ownPrefix}
	otherTag := ApprovalPair{Pair: mustPair("github:contents:write", "acme/app@tag:release-1"), AgentName: ownName, BranchPrefix: ownPrefix}

	// Own branches & own wildcard pattern auto-approved via {agent}.
	for _, ap := range []ApprovalPair{ownTarget, ownPattern} {
		if !cfg.IsAutoApproved(ap) {
			t.Errorf("expected %v to be auto-approved by {agent} rule", ap.Pair)
		}
	}
	// Missing AgentName cannot satisfy {agent} rule (though manual @* still covers it).
	if cfg.IsAutoApproved(ownNoAgent) {
		t.Error("{agent} rule must not auto-approve without AgentName")
	}
	// Foreign agent branch and main are NOT auto-approved, but ARE manually approvable by alice via @* (policy-driven takeover).
	for _, ap := range []ApprovalPair{otherAgentTarget, mainTarget} {
		if cfg.IsAutoApproved(ap) {
			t.Errorf("%v must not be auto-approved", ap.Pair)
		}
		if !cfg.CanApprove("alice", nil, ap) {
			t.Errorf("alice should be able to manually approve %v via @* rule", ap.Pair)
		}
	}
	// Delete option is not allowed by either branch rule.
	if cfg.IsAutoApproved(deleteTarget) || cfg.CanApprove("alice", nil, deleteTarget) {
		t.Error("delete option must be denied when rule does not allow delete")
	}
	// Tags match only the @tag: rule with permitted options.
	if cfg.IsAutoApproved(tagCreate) || !cfg.CanApprove("alice", nil, tagCreate) {
		t.Error("tag create should require alice approval")
	}
	if !cfg.CanApprove("alice", nil, tagUpdate) {
		t.Error("tag update should be approvable by alice")
	}
	if cfg.CanApprove("alice", nil, tagDelete) || cfg.CanApprove("alice", nil, otherTag) {
		t.Error("tag delete and unmatched tag prefix must be denied")
	}
}

func TestParseCredentialRuleGitValidContentsRefs(t *testing.T) {
	nested601 := strings.Repeat(strings.Repeat("a", 100)+"/", 5) + strings.Repeat("b", 96)
	for _, branch := range []string{"release\u00a0", "a\u00a0b", "a\u200db", nested601} {
		rawRule := "github:contents:write acme/app@" + branch
		rule, err := ParseCredentialRule(rawRule)
		if err != nil {
			t.Fatalf("ParseCredentialRule(%q): %v", rawRule, err)
		}
		if rule.BranchPattern != branch {
			t.Fatalf("BranchPattern = %q, want %q", rule.BranchPattern, branch)
		}
		pair, err := grants.ParsePair("github:contents:write", "acme/app@"+branch, nil)
		if err != nil {
			t.Fatalf("ParsePair(%q): %v", branch, err)
		}
		if !rule.MatchesPair(pair) {
			t.Fatalf("rule %q did not match exact pair %v", rawRule, pair)
		}
		// Exact match must not normalize away trailing NBSP.
		if trimmed := strings.TrimSpace(branch); trimmed != branch {
			other, err := grants.ParsePair("github:contents:write", "acme/app@"+trimmed, nil)
			if err != nil {
				t.Fatalf("ParsePair(%q): %v", trimmed, err)
			}
			if rule.MatchesPair(other) {
				t.Fatalf("rule %q unexpectedly matched trimmed pair %v", rawRule, other)
			}
		}
	}
}

func TestParseCredentialRuleDisallowedWhitespace(t *testing.T) {
	cases := []struct {
		name      string
		raw       string
		wantRune  rune
		wantWhere string
	}{
		{
			name:      "em_space_between_permission_and_target",
			raw:       "github:read\u2003acme/*",
			wantRune:  '\u2003',
			wantWhere: "permission",
		},
		{
			name:      "em_space_between_contents_write_and_target",
			raw:       "github:contents:write\u2003acme/app@main",
			wantRune:  '\u2003',
			wantWhere: "permission",
		},
		{
			name:      "tab_between_permission_and_target",
			raw:       "github:read\tacme/*",
			wantRune:  '\t',
			wantWhere: "permission",
		},
		{
			name:      "nbsp_in_non_ref_target",
			raw:       "github:read acme/app\u00a0",
			wantRune:  '\u00a0',
			wantWhere: "target",
		},
		{
			name:      "em_space_in_contents_write_repo_part",
			raw:       "github:contents:write acme\u2003/app@main",
			wantRune:  '\u2003',
			wantWhere: "target",
		},
		{
			name:      "tab_in_contents_write_option",
			raw:       "github:contents:write acme/app@main delete\t",
			wantRune:  '\t',
			wantWhere: "option",
		},
		{
			name:      "em_space_in_aws_target",
			raw:       "aws:assume deploy\u2003role",
			wantRune:  '\u2003',
			wantWhere: "target",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseCredentialRule(tc.raw)
			var wsErr *RuleWhitespaceError
			if !errors.As(err, &wsErr) {
				t.Fatalf("ParseCredentialRule(%q) = %v, want *RuleWhitespaceError", tc.raw, err)
			}
			if wsErr.Rune != tc.wantRune || wsErr.Where != tc.wantWhere {
				t.Fatalf("RuleWhitespaceError = {Rune:%U Where:%q}, want {Rune:%U Where:%q}",
					wsErr.Rune, wsErr.Where, tc.wantRune, tc.wantWhere)
			}
		})
	}
}

func TestACLTypedErrors(t *testing.T) {
	// Duplicate write option propagates typed *githubpolicy.WriteOptionError through ParseCredentialRule.
	_, err := ParseCredentialRule("github:contents:write acme/app@main delete delete")
	var optErr *githubpolicy.WriteOptionError
	if !errors.As(err, &optErr) || !errors.Is(err, githubpolicy.ErrInvalidWriteOption) {
		t.Fatalf("ParseCredentialRule(duplicate delete) = %v, want *githubpolicy.WriteOptionError", err)
	}
	if optErr.Reason != githubpolicy.WriteOptionDuplicate || optErr.Option != "delete" {
		t.Fatalf("WriteOptionError = %+v, want duplicate delete", optErr)
	}

	// PrincipalError
	err = ValidatePrincipal("alice")
	var pErr *PrincipalError
	if !errors.As(err, &pErr) || !errors.Is(err, ErrInvalidPrincipal) || pErr.Reason != PrincipalBadPrefix {
		t.Fatalf("ValidatePrincipal(alice) = %v, want *PrincipalError(bad_prefix)", err)
	}

	// CredentialRuleError
	_, err = ParseCredentialRule("openid")
	var crErr *CredentialRuleError
	if !errors.As(err, &crErr) || !errors.Is(err, ErrInvalidCredentialRule) || crErr.Reason != CredentialRuleForbiddenScope {
		t.Fatalf("ParseCredentialRule(openid) = %v, want *CredentialRuleError(forbidden_scope)", err)
	}

	// ACLError
	cfg := &Config{
		CredentialGroups: map[string][]string{"empty": {}},
	}
	err = cfg.validateACL()
	var aclErr *ACLError
	if !errors.As(err, &aclErr) || !errors.Is(err, ErrInvalidACL) || aclErr.Reason != ACLEmptyGroup {
		t.Fatalf("validateACL(empty group) = %v, want *ACLError(empty_group)", err)
	}
}

// gateway:logs takes no target and, like any permission, may be manual or
// approval-free (rule 50).
func TestGatewayLogsRule(t *testing.T) {
	rule, err := ParseCredentialRule(logpolicy.PermLogs)
	if err != nil || rule.Permission != logpolicy.PermLogs || !rule.MatchesPair(logpolicy.Pair()) {
		t.Fatalf("ParseCredentialRule(gateway:logs) = %+v, %v", rule, err)
	}
	var crErr *CredentialRuleError
	if _, err := ParseCredentialRule(logpolicy.PermLogs + " x"); !errors.As(err, &crErr) || crErr.Reason != CredentialRuleUnexpectedTarget {
		t.Fatalf("gateway:logs with a target = %v, want unexpected_target", err)
	}

	cfg := &Config{
		CredentialGroups: map[string][]string{"logs": {logpolicy.PermLogs}},
		Access:           map[string]*AccessEntry{"logs": {Principals: []string{"user:alice"}}},
	}
	if err := cfg.validateACL(); err != nil {
		t.Fatalf("gateway:logs with an approver: %v", err)
	}
	if cfg.IsAutoApprovedPair(logpolicy.Pair()) || !cfg.CanApprovePair("alice", nil, logpolicy.Pair()) {
		t.Fatal("gateway:logs is not a manual approval for alice")
	}
}

// An operator may make gateway:logs approval-free with "access: none".
func TestGatewayLogsApprovalFree(t *testing.T) {
	cfg := &Config{
		CredentialGroups: map[string][]string{"open": {"sign:commit", logpolicy.PermLogs}},
		Access:           map[string]*AccessEntry{"open": {None: true}},
	}
	if err := cfg.validateACL(); err != nil {
		t.Fatalf("access: none for gateway:logs: %v", err)
	}
	if !cfg.IsAutoApprovedPair(logpolicy.Pair()) || !cfg.IsAutoApproved(ApprovalPair{Pair: logpolicy.Pair(), AgentName: "a"}) {
		t.Fatal("gateway:logs in an access: none group is not approval-free")
	}
	// gateway:logs is never standing access (rule 21): gw add grants it at once.
	standing, instant := cfg.StandingRules()
	if !slices.Equal(standing, []RuleSummary{{Permission: "sign:commit"}}) ||
		!slices.Equal(instant, []RuleSummary{{Permission: logpolicy.PermLogs}}) {
		t.Fatalf("StandingRules() = %v, %v, want sign:commit standing and gateway:logs instant", standing, instant)
	}
	if _, ok := cfg.StandingAccess(ApprovalPair{Pair: logpolicy.Pair(), AgentName: "a"}); ok {
		t.Fatal("StandingAccess(gateway:logs) = true, want false")
	}
}
