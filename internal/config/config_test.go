package config

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"
	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/aes"
	sopsage "github.com/getsops/sops/v3/age"
	sopsconfig "github.com/getsops/sops/v3/config"
	"github.com/getsops/sops/v3/keys"
	"github.com/getsops/sops/v3/keyservice"
	sopsyaml "github.com/getsops/sops/v3/stores/yaml"
	"github.com/rot256/age-plugin-sym/sym"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
)

type testAgeKey struct {
	identity  string
	recipient string
}

func generateTestAgeKey(t *testing.T) testAgeKey {
	t.Helper()
	id := agekey.NewX25519(t)
	return testAgeKey{
		identity:  id.String(),
		recipient: id.Recipient().String(),
	}
}

func encryptSOPSFixture(t *testing.T, plaintext []byte, groups [][]string, threshold int) []byte {
	t.Helper()
	store := sopsyaml.NewStore(&sopsconfig.YAMLStoreConfig{})
	branches, err := store.LoadPlainFile(plaintext)
	if err != nil {
		t.Fatalf("load plain yaml: %v", err)
	}

	keyGroups := make([]sops.KeyGroup, 0, len(groups))
	for _, g := range groups {
		var kg sops.KeyGroup
		for _, rec := range g {
			mk, err := sopsage.MasterKeyFromRecipient(rec)
			if err != nil {
				t.Fatalf("age master key %s: %v", rec, err)
			}
			kg = append(kg, mk)
		}
		keyGroups = append(keyGroups, kg)
	}

	tree := sops.Tree{
		Branches: branches,
		Metadata: sops.Metadata{
			KeyGroups:       keyGroups,
			ShamirThreshold: threshold,
			LastModified:    time.Now().UTC(),
			Version:         "3.13.3",
		},
	}

	dataKey, errs := tree.GenerateDataKey()
	if len(errs) > 0 {
		t.Fatalf("generate data key: %v", errs)
	}
	cipher := aes.NewCipher()
	unencryptedMAC, err := tree.Encrypt(dataKey, cipher)
	if err != nil {
		t.Fatalf("encrypt tree: %v", err)
	}
	tree.Metadata.LastModified = time.Now().UTC()
	tree.Metadata.MessageAuthenticationCode, err = cipher.Encrypt(
		unencryptedMAC,
		dataKey,
		tree.Metadata.LastModified.Format(time.RFC3339),
	)
	if err != nil {
		t.Fatalf("encrypt MAC: %v", err)
	}

	out, err := store.EmitEncryptedFile(tree)
	if err != nil {
		t.Fatalf("emit encrypted yaml: %v", err)
	}
	return out
}

func testSSHPrivateKeyPEM(t *testing.T) (string, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "test-key")
	if err != nil {
		t.Fatalf("marshal ssh private key: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("new ssh public key: %v", err)
	}
	return string(pem.EncodeToMemory(block)), ssh.FingerprintSHA256(sshPub)
}

func sampleConfigYAML(t *testing.T, githubKeyPEM, signKeyPEM string) []byte {
	t.Helper()
	indent := func(s string) string {
		lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
		for i := range lines {
			lines[i] = "    " + lines[i]
		}
		return strings.Join(lines, "\n")
	}

	return []byte(`instance: gw1
listen:
  addr: 100.64.0.10:8443
  cert: /etc/gateway/tls/cert.pem
  key: test-tls-private-key-pem
status_page:
  addr: 100.64.0.10:8444
  cert: /etc/gateway/certs/ui.example.internal.crt
  key: /etc/gateway/certs/ui.example.internal.key
idp:
  issuer: https://idp.example.com
  client_id: gateway-gw1
  client_secret: test-idp-secret
clients:
  claude:
    token_hash: "` + HashClientToken("gwc_sample_config_test_token_0123456789") + `"
unlock:
  - "user:alice"
credential_groups:
  all-github: ["github:* acme/*"]
  boxes: ["ssh:box1:agent"]
  inference: ["token:use openai"]
access:
  "gateway:sessions": ["user:alice"]
  "gateway:revoke": ["user:alice"]
  all-github: ["user:alice"]
  boxes: ["user:alice"]
  inference: ["user:alice"]
lifetimes:
  idle: 12h
github:
  token: ghp_test_token_value
  ssh_key: |
` + indent(githubKeyPEM) + `
  host_keys:
    - "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
  identity:
    name: Alice Example
    email: alice@example.com
  repos:
    acme/infra:
      allowed_bases: [main]
signing:
  key: |
` + indent(signKeyPEM) + `
boxes:
  box1:
    host: box1.example.internal:22
    host_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBox1HostKey"
    accounts:
      agent:
        key: test-box-agent-ssh-key
secrets:
  openai:
    value: sk-proj-test-openai
    destinations: [https://api.openai.com]
    inject:
      header: "Authorization: Bearer {}"
  openrouter:
    value: sk-or-test-openrouter
    destinations: [https://openrouter.ai]
    inject:
      header: "Authorization: Bearer {}"
`)
}

func TestDecryptAndLoad_SingleAgeKey(t *testing.T) {
	ghKey, ghFP := testSSHPrivateKeyPEM(t)
	signKey, signFP := testSSHPrivateKeyPEM(t)
	plain := sampleConfigYAML(t, ghKey, signKey)
	k := generateTestAgeKey(t)

	enc := encryptSOPSFixture(t, plain, [][]string{{k.recipient}}, 0)

	// Write identity to a temp file to exercise AgeIdentityFiles too.
	idFile := filepath.Join(t.TempDir(), "age.key")
	if err := os.WriteFile(idFile, []byte("# comment\n"+k.identity+"\n"), 0o600); err != nil {
		t.Fatalf("write identity file: %v", err)
	}

	// Poison SOPS_* env vars to verify they are cleared before decrypt.
	t.Setenv("SOPS_AGE_KEY_CMD", "false")
	t.Setenv("SOPS_AGE_KEY_FILE", "/nonexistent/poison")
	t.Setenv("SOPS_AGE_KEY", "AGE-SECRET-KEY-INVALID")

	cfg, err := DecryptAndLoad(enc, LoadOptions{
		Policy: LoadPolicy{
			AllowedKeyTypes:   []string{"age"},
			AllowedRecipients: []string{k.recipient},
		},
		AgeIdentityFiles: []string{idFile},
	})
	if err != nil {
		t.Fatalf("DecryptAndLoad failed: %v", err)
	}

	if cfg.Instance != "gw1" {
		t.Errorf("instance = %q, want gw1", cfg.Instance)
	}
	if cfg.Lifetimes.Idle.Std() != 12*time.Hour {
		t.Errorf("access lifetime = %v, want 12h", cfg.Lifetimes.Idle.Std())
	}

	if _, ok := os.LookupEnv("SOPS_AGE_KEY"); ok {
		t.Errorf("SOPS_AGE_KEY leaked into environment after DecryptAndLoad")
	}
	if _, ok := os.LookupEnv("SOPS_AGE_KEY_CMD"); ok {
		t.Errorf("SOPS_AGE_KEY_CMD was not cleared")
	}

	// Verify credential summaries expose fingerprints without secrets.
	summaries := cfg.CredentialSummaries()
	var sawGH, sawSign bool
	for _, s := range summaries {
		if s.Name == "github_ssh_key" {
			sawGH = true
			if s.Fingerprint != ghFP {
				t.Errorf("github_ssh_key fingerprint = %q, want %q", s.Fingerprint, ghFP)
			}
		}
		if s.Name == "signing_key" {
			sawSign = true
			if s.Fingerprint != signFP {
				t.Errorf("signing_key fingerprint = %q, want %q", s.Fingerprint, signFP)
			}
		}
	}
	if !sawGH || !sawSign {
		t.Fatalf("missing expected credential summaries: sawGH=%v sawSign=%v", sawGH, sawSign)
	}
}

func TestDecryptAndLoad_TwoOfTwoKeyGroups(t *testing.T) {
	ghKey, _ := testSSHPrivateKeyPEM(t)
	signKey, _ := testSSHPrivateKeyPEM(t)
	plain := sampleConfigYAML(t, ghKey, signKey)

	tpmKey := generateTestAgeKey(t)
	volKey := generateTestAgeKey(t)
	ownerKey := generateTestAgeKey(t)

	// Per §12a: Group A = {TPM, owner}, Group B = {container volume, owner}, threshold = 2.
	enc := encryptSOPSFixture(t, plain, [][]string{
		{tpmKey.recipient, ownerKey.recipient},
		{volKey.recipient, ownerKey.recipient},
	}, 2)

	policy := LoadPolicy{
		AllowedKeyTypes:    []string{"age"},
		AllowedRecipients:  []string{tpmKey.recipient, volKey.recipient, ownerKey.recipient},
		MinKeyGroups:       2,
		MinShamirThreshold: 2,
	}

	// 1. Both instance keys (TPM + container volume) succeed.
	if _, err := DecryptAndLoad(enc, LoadOptions{
		Policy:        policy,
		AgeIdentities: []string{tpmKey.identity, volKey.identity},
	}); err != nil {
		t.Fatalf("2-of-2 with TPM + volume keys failed: %v", err)
	}

	// 2. Owner key alone (present in both groups) succeeds.
	if _, err := DecryptAndLoad(enc, LoadOptions{
		Policy:        policy,
		AgeIdentities: []string{ownerKey.identity},
	}); err != nil {
		t.Fatalf("2-of-2 with owner key alone failed: %v", err)
	}

	// 3. Only one instance key (TPM alone) MUST fail.
	if _, err := DecryptAndLoad(enc, LoadOptions{
		Policy:        policy,
		AgeIdentities: []string{tpmKey.identity},
	}); err == nil {
		t.Fatalf("2-of-2 with only TPM key unexpectedly succeeded")
	}

	// 4. Only container volume key MUST fail.
	if _, err := DecryptAndLoad(enc, LoadOptions{
		Policy:        policy,
		AgeIdentities: []string{volKey.identity},
	}); err == nil {
		t.Fatalf("2-of-2 with only volume key unexpectedly succeeded")
	}
}

func TestDecryptAndLoad_TamperedValueAndTamperedMAC(t *testing.T) {
	ghKey, _ := testSSHPrivateKeyPEM(t)
	signKey, _ := testSSHPrivateKeyPEM(t)
	plain := sampleConfigYAML(t, ghKey, signKey)
	k := generateTestAgeKey(t)
	enc := encryptSOPSFixture(t, plain, [][]string{{k.recipient}}, 0)

	opts := LoadOptions{
		Policy: LoadPolicy{
			AllowedKeyTypes:   []string{"age"},
			AllowedRecipients: []string{k.recipient},
		},
		AgeIdentities: []string{k.identity},
	}

	// Tamper with an encrypted value's ciphertext payload.
	encStr := string(enc)
	idx := strings.Index(encStr, "ENC[AES256_GCM,data:")
	if idx < 0 {
		t.Fatalf("expected ENC[AES256_GCM,data: in fixture")
	}
	tamperedVal := []byte(encStr)
	flipPos := idx + len("ENC[AES256_GCM,data:") + 2
	if tamperedVal[flipPos] == 'A' {
		tamperedVal[flipPos] = 'B'
	} else {
		tamperedVal[flipPos] = 'A'
	}
	if _, err := DecryptAndLoad(tamperedVal, opts); err == nil {
		t.Fatalf("tampered encrypted value unexpectedly succeeded")
	}

	// Tamper with the SOPS MAC specifically.
	macIdx := strings.Index(encStr, "mac: ENC[AES256_GCM,data:")
	if macIdx < 0 {
		t.Fatalf("expected mac: ENC[AES256_GCM,data: in fixture")
	}
	tamperedMAC := []byte(encStr)
	macFlipPos := macIdx + len("mac: ENC[AES256_GCM,data:") + 2
	if tamperedMAC[macFlipPos] == 'A' {
		tamperedMAC[macFlipPos] = 'B'
	} else {
		tamperedMAC[macFlipPos] = 'A'
	}
	if _, err := DecryptAndLoad(tamperedMAC, opts); err == nil {
		t.Fatalf("tampered MAC unexpectedly succeeded")
	}
}

func TestValidateSOPSMetadata_RejectsDisallowedRecipientAndBackend(t *testing.T) {
	ghKey, _ := testSSHPrivateKeyPEM(t)
	signKey, _ := testSSHPrivateKeyPEM(t)
	plain := sampleConfigYAML(t, ghKey, signKey)
	allowedKey := generateTestAgeKey(t)
	rogueKey := generateTestAgeKey(t)

	enc := encryptSOPSFixture(t, plain, [][]string{{allowedKey.recipient, rogueKey.recipient}}, 0)

	// Policy allows only allowedKey; rogueKey must be rejected before decryption.
	err := ValidateSOPSMetadata(enc, LoadPolicy{
		AllowedKeyTypes:   []string{"age"},
		AllowedRecipients: []string{allowedKey.recipient},
	})
	if err == nil || !strings.Contains(errCauseText(err), "disallowed recipient") {
		t.Fatalf("expected disallowed recipient error, got: %v (cause: %s)", err, errCauseText(err))
	}

	// Inject a disallowed KMS backend into the sops metadata; must fail before decryption.
	withKMS := strings.Replace(
		string(enc),
		"sops:\n",
		"sops:\n    kms:\n        - arn: arn:aws:kms:us-east-1:123456789012:key/deadbeef\n          enc: fake\n",
		1,
	)
	err = ValidateSOPSMetadata([]byte(withKMS), LoadPolicy{
		AllowedKeyTypes:   []string{"age"},
		AllowedRecipients: []string{allowedKey.recipient, rogueKey.recipient},
	})
	if err == nil || !strings.Contains(errCauseText(err), "disallowed key backend") {
		t.Fatalf("expected disallowed key backend error, got: %v (cause: %s)", err, errCauseText(err))
	}

	// Ensure unused keys package import check: verify MasterKey type identifier is "age".
	mk, err := sopsage.MasterKeyFromRecipient(allowedKey.recipient)
	if err != nil {
		t.Fatal(err)
	}
	var iface keys.MasterKey = mk
	if iface.TypeToIdentifier() != "age" {
		t.Fatalf("expected age identifier, got %q", iface.TypeToIdentifier())
	}
}

func TestParseStrictDerivedTTL(t *testing.T) {
	ghKey, _ := testSSHPrivateKeyPEM(t)
	signKey, _ := testSSHPrivateKeyPEM(t)
	base := string(sampleConfigYAML(t, ghKey, signKey))
	for _, test := range []struct {
		value string
		want  time.Duration
	}{
		{"", 2 * time.Hour},
		{"30m", 30 * time.Minute},
		{"2h", 2 * time.Hour},
		{"2h1s", 0},
		{"0s", 0},
		{"-1s", 0},
		{"null", 0},
		{"~", 0},
		{"invalid", 0},
		{"''", 0},
		{"[]", 0},
		{"{}", 0},
		{"true", 0},
		{"42", 0},
		{"999999999999999999999999h", 0},
		{"!custom 30m", 0},
	} {
		t.Run(test.value, func(t *testing.T) {
			raw := base
			if test.value != "" {
				raw = strings.Replace(base, "lifetimes:\n", "lifetimes:\n  derived_ttl: "+test.value+"\n", 1)
			}
			cfg, err := ParseStrict([]byte(raw))
			if test.want == 0 {
				if !errors.Is(err, ErrInvalidDerivedTTL) {
					t.Fatalf("derived TTL error = %v, want errors.Is(_, ErrInvalidDerivedTTL)", err)
				}
				if diag := cfgval.Diagnostic(err, "fallback").Error(); diag == "fallback" || !strings.Contains(diag, "derived bearer") {
					t.Fatalf("derived TTL diagnostic = %q, want typed derived bearer diagnostic", diag)
				}
			} else if err != nil || cfg.Lifetimes.EffectiveDerivedTTL() != test.want {
				t.Fatalf("derived TTL differs from %v: %v", test.want, err)
			}
		})
	}
}

func TestCloudflareTokenLifetimeValidation(t *testing.T) {
	ghKey, _ := testSSHPrivateKeyPEM(t)
	signKey, _ := testSSHPrivateKeyPEM(t)
	base := string(sampleConfigYAML(t, ghKey, signKey)) + `
cloudflare:
  account_id: 0123456789abcdef0123456789abcdef
  api_token: cfat-minting-token
  egress_ips:
    - 192.0.2.10
  scopes:
    dns:
      permission_groups: ["DNS Write"]
`

	for _, tc := range []struct {
		value string
		want  time.Duration
	}{
		{"", cloudflare.DefaultTokenLifetime},
		{"2m", 2 * time.Minute},
		{"10m", 10 * time.Minute},
		{"45m", 45 * time.Minute},
		{"12h", 12 * time.Hour},
		{"1m59s", 0},
		{"1m", 0},
		{"0s", 0},
		{"-5m", 0},
		{"12h1s", 0},
		{"1d", 0},
		{"null", 0},
		{"~", 0},
		{"''", 0},
		{"invalid", 0},
		{"[]", 0},
		{"{}", 0},
		{"true", 0},
		{"42", 0},
		{"999999999999999999999999h", 0},
		{"!custom 10m", 0},
	} {
		t.Run(tc.value, func(t *testing.T) {
			raw := base
			if tc.value != "" {
				raw = strings.Replace(base, "cloudflare:\n", "cloudflare:\n  token_lifetime: "+tc.value+"\n", 1)
			}
			cfg, err := ParseStrict([]byte(raw))
			if tc.want == 0 {
				if !errors.Is(err, cloudflare.ErrInvalidTokenLifetime) {
					t.Fatalf("token_lifetime=%q error = %v, want errors.Is(_, cloudflare.ErrInvalidTokenLifetime)", tc.value, err)
				}
				if diag := cfgval.Diagnostic(err, "fallback").Error(); diag == "fallback" || !strings.Contains(diag, "cloudflare.token_lifetime") {
					t.Fatalf("token_lifetime=%q diagnostic = %q, want typed cloudflare.token_lifetime diagnostic", tc.value, diag)
				}
			} else if err != nil || cfg.Cloudflare.EffectiveTokenLifetime() != tc.want {
				t.Fatalf("token_lifetime=%q got %v, err=%v, want %v", tc.value, cfg, err, tc.want)
			}
		})
	}
}

func TestParseStrict_RejectsUnknownDuplicateAndMissingFields(t *testing.T) {
	ghKey, _ := testSSHPrivateKeyPEM(t)
	signKey, _ := testSSHPrivateKeyPEM(t)
	valid := string(sampleConfigYAML(t, ghKey, signKey))

	if _, err := ParseStrict([]byte(valid)); err != nil {
		t.Fatalf("valid config failed ParseStrict: %v", err)
	}

	// Unknown top-level key.
	if _, err := ParseStrict([]byte(valid + "\nextra_unknown_field: true\n")); err == nil {
		t.Fatalf("unknown field unexpectedly passed ParseStrict")
	}

	unknownLifetime := strings.Replace(valid, "lifetimes:\n", "lifetimes:\n  refresh_window: 24h\n", 1)
	if _, err := ParseStrict([]byte(unknownLifetime)); err == nil {
		t.Fatalf("unknown lifetimes.refresh_window unexpectedly passed ParseStrict")
	}

	unknownSecretLifetime := strings.Replace(valid, "  openai:\n", "  openai:\n    lifetime: 1h\n", 1)
	if _, err := ParseStrict([]byte(unknownSecretLifetime)); err == nil {
		t.Fatalf("unknown secret lifetime unexpectedly passed ParseStrict")
	}
	unknownSecretRefresh := strings.Replace(valid, "  openai:\n", "  openai:\n    refresh: true\n", 1)
	if _, err := ParseStrict([]byte(unknownSecretRefresh)); err == nil {
		t.Fatalf("unknown secret refresh unexpectedly passed ParseStrict")
	}
	unknownHetznerTimeout := valid + "\nhetzner:\n  dispatch_timeout: 1m\n"
	if _, err := ParseStrict([]byte(unknownHetznerTimeout)); err == nil {
		t.Fatalf("unknown hetzner.dispatch_timeout unexpectedly passed ParseStrict")
	}

	// Duplicate key keeps line number in safe diagnostic without echoing key name.
	dupYAML := valid + "\ninstance: gw2\n"
	wantLine := strings.Count(valid, "\n") + 2
	_, dupErr := ParseStrict([]byte(dupYAML))
	if dupErr == nil || !strings.Contains(dupErr.Error(), fmt.Sprintf("duplicate key at line %d", wantLine)) {
		t.Fatalf("expected duplicate key with line %d, got: %v", wantLine, dupErr)
	}
	if strings.Contains(dupErr.Error(), "instance") {
		t.Fatalf("duplicate key safe diagnostic should not echo key name: %v", dupErr)
	}

	// Missing required field (idp.client_id).
	missing := strings.Replace(valid, "  client_id: gateway-gw1\n", "", 1)
	if _, err := ParseStrict([]byte(missing)); err == nil || !strings.Contains(err.Error(), "idp.client_id") {
		t.Fatalf("expected missing idp.client_id error, got: %v", err)
	}

	// Default GitHub API base URL and strict validation of overrides.
	cfgDefault, err := ParseStrict([]byte(valid))
	if err != nil {
		t.Fatalf("ParseStrict default: %v", err)
	}
	if cfgDefault.GitHub.EffectiveAPIBaseURL() != githubpolicy.DefaultGitHubAPIBaseURL {
		t.Fatalf("EffectiveAPIBaseURL = %q, want %q", cfgDefault.GitHub.EffectiveAPIBaseURL(), githubpolicy.DefaultGitHubAPIBaseURL)
	}
	withBase := strings.Replace(valid, "  token: ghp_test_token_value\n", "  token: ghp_test_token_value\n  api_base_url: https://api.github.example.internal\n", 1)
	cfgOverride, err := ParseStrict([]byte(withBase))
	if err != nil {
		t.Fatalf("ParseStrict with valid api_base_url failed: %v", err)
	}
	if cfgOverride.GitHub.EffectiveAPIBaseURL() != "https://api.github.example.internal" {
		t.Fatalf("EffectiveAPIBaseURL override = %q", cfgOverride.GitHub.EffectiveAPIBaseURL())
	}
	badBase := strings.Replace(valid, "  token: ghp_test_token_value\n", "  token: ghp_test_token_value\n  api_base_url: http://api.github.example.internal\n", 1)
	if _, err := ParseStrict([]byte(badBase)); err == nil {
		t.Fatalf("expected non-HTTPS github.api_base_url to fail ParseStrict")
	}
}

// symEncryptKeyService encrypts SOPS data keys for the real age1sym1...
// recipient using github.com/rot256/age-plugin-sym/sym.NewRecipient in-process.
type symEncryptKeyService struct {
	keyservice.Server
	symPassphrases map[string]string
}

func (s *symEncryptKeyService) Encrypt(ctx context.Context, req *keyservice.EncryptRequest) (*keyservice.EncryptResponse, error) {
	if ak, ok := req.Key.KeyType.(*keyservice.Key_AgeKey); ok {
		if pass, found := s.symPassphrases[ak.AgeKey.Recipient]; found {
			p := sym.NewPassphrase([]byte(pass))
			defer p.Wipe()
			var buf bytes.Buffer
			aw := armor.NewWriter(&buf)
			w, err := age.Encrypt(aw, sym.NewRecipient(p))
			if err != nil {
				return nil, err
			}
			if _, err := w.Write(req.Plaintext); err != nil {
				return nil, err
			}
			if err := w.Close(); err != nil {
				return nil, err
			}
			if err := aw.Close(); err != nil {
				return nil, err
			}
			return &keyservice.EncryptResponse{Ciphertext: buf.Bytes()}, nil
		}
	}
	return s.Server.Encrypt(ctx, req)
}

func realSymRecipient() string {
	return testSymRecipient
}

func encryptSOPSWithSym(t *testing.T, plainYAML []byte, groups [][]string, threshold int, symPassphrases map[string]string) []byte {
	t.Helper()
	store := sopsyaml.NewStore(&sopsconfig.YAMLStoreConfig{})
	branches, err := store.LoadPlainFile(plainYAML)
	if err != nil {
		t.Fatalf("LoadPlainFile: %v", err)
	}
	keyGroups := make([]sops.KeyGroup, 0, len(groups))
	for _, g := range groups {
		var kg sops.KeyGroup
		for _, rec := range g {
			if _, isSym := symPassphrases[rec]; isSym {
				kg = append(kg, &sopsage.MasterKey{Recipient: rec})
				continue
			}
			mk, err := sopsage.MasterKeyFromRecipient(rec)
			if err != nil {
				t.Fatalf("MasterKeyFromRecipient(%q): %v", rec, err)
			}
			kg = append(kg, mk)
		}
		keyGroups = append(keyGroups, kg)
	}
	tree := sops.Tree{
		Branches: branches,
		Metadata: sops.Metadata{
			KeyGroups:       keyGroups,
			ShamirThreshold: threshold,
			LastModified:    time.Now().UTC(),
			Version:         "3.13.3",
		},
	}
	ks := keyservice.NewCustomLocalClient(&symEncryptKeyService{symPassphrases: symPassphrases})
	dataKey, errs := tree.GenerateDataKeyWithKeyServices([]keyservice.KeyServiceClient{ks})
	if len(errs) > 0 {
		t.Fatalf("GenerateDataKeyWithKeyServices: %v", errs)
	}
	cipher := aes.NewCipher()
	mac, err := tree.Encrypt(dataKey, cipher)
	if err != nil {
		t.Fatalf("tree.Encrypt: %v", err)
	}
	tree.Metadata.MessageAuthenticationCode, err = cipher.Encrypt(
		mac,
		dataKey,
		tree.Metadata.LastModified.Format(time.RFC3339),
	)
	if err != nil {
		t.Fatalf("encrypt mac: %v", err)
	}
	out, err := store.EmitEncryptedFile(tree)
	if err != nil {
		t.Fatalf("EmitEncryptedFile: %v", err)
	}
	return out
}

func TestDecryptAndLoad_TwoOfTwoFileAndPassphraseIdentity(t *testing.T) {
	ghKey, _ := testSSHPrivateKeyPEM(t)
	signKey, _ := testSSHPrivateKeyPEM(t)
	plain := sampleConfigYAML(t, ghKey, signKey)

	fileKey := generateTestAgeKey(t)
	ownerKey := generateTestAgeKey(t)

	const passphrase = "correct-horse-battery-staple-passphrase"
	symRecipient := realSymRecipient()
	if !strings.HasPrefix(symRecipient, "age1sym1") {
		t.Fatalf("unexpected real sym recipient: %q", symRecipient)
	}

	// 2-of-2 policy: Group A = {file key (TPM), owner}, Group B = {age-plugin-sym, owner}.
	enc := encryptSOPSWithSym(t, plain, [][]string{
		{fileKey.recipient, ownerKey.recipient},
		{symRecipient, ownerKey.recipient},
	}, 2, map[string]string{symRecipient: passphrase})

	hasSym, err := HasSymRecipient(enc)
	if err != nil || !hasSym {
		t.Fatalf("HasSymRecipient = (%v, %v), want (true, nil)", hasSym, err)
	}

	dir := t.TempDir()
	plainIDPath := filepath.Join(dir, "tpm.agekey")
	if err := os.WriteFile(plainIDPath, []byte(fileKey.identity+"\n"), 0o600); err != nil {
		t.Fatalf("write plain age key: %v", err)
	}

	baseOpts := LoadOptions{
		Policy: LoadPolicy{
			AllowedKeyTypes:    []string{"age"},
			AllowedRecipients:  []string{fileKey.recipient, symRecipient, ownerKey.recipient},
			MinKeyGroups:       2,
			MinShamirThreshold: 2,
		},
		Providers: []IdentityProvider{
			FileIdentityProvider{Path: plainIDPath},
			PassphraseIdentityProvider{},
		},
	}

	// 1. Without a passphrase, returns ErrPassphraseRequired (gateway starts locked).
	if _, err := DecryptAndLoad(enc, baseOpts); !errors.Is(err, ErrPassphraseRequired) {
		t.Fatalf("expected ErrPassphraseRequired without passphrase, got: %v", err)
	}

	// 2. Wrong passphrase fails unlock in-process without running any plugin binary.
	wrongOpts := baseOpts
	wrongOpts.Passphrase = "wrong-passphrase"
	if _, err := DecryptAndLoad(enc, wrongOpts); err == nil {
		t.Fatalf("wrong passphrase unexpectedly succeeded")
	}

	// 3. Correct passphrase unlocks via real sym.NewIdentity + ApplyToMasterKey (no SOPS_AGE_KEY env).
	t.Setenv("SOPS_AGE_KEY", ownerKey.identity)
	goodOpts := baseOpts
	goodOpts.Passphrase = passphrase
	cfg, err := DecryptAndLoad(enc, goodOpts)
	if err != nil {
		t.Fatalf("correct passphrase failed: %v", err)
	}
	if cfg.Instance != "gw1" {
		t.Fatalf("instance = %q, want gw1", cfg.Instance)
	}
	if v := os.Getenv("SOPS_AGE_KEY"); v != "" {
		t.Fatalf("SOPS_AGE_KEY remained set in environment after DecryptAndLoad")
	}
}

func TestDecryptAndLoad_MissingFileIdentityFallsBackToPassphrase(t *testing.T) {
	ghKey, _ := testSSHPrivateKeyPEM(t)
	signKey, _ := testSSHPrivateKeyPEM(t)
	plain := sampleConfigYAML(t, ghKey, signKey)

	fileKey := generateTestAgeKey(t)
	const passphrase = "fallback-passphrase"
	symRecipient := realSymRecipient()

	// OR policy: either file key OR age-plugin-sym passphrase key can decrypt.
	enc := encryptSOPSWithSym(t, plain, [][]string{{fileKey.recipient, symRecipient}}, 0, map[string]string{symRecipient: passphrase})

	opts := LoadOptions{
		Policy: LoadPolicy{
			AllowedKeyTypes:   []string{"age"},
			AllowedRecipients: []string{fileKey.recipient, symRecipient},
		},
		Providers: []IdentityProvider{
			FileIdentityProvider{Path: "/nonexistent/missing-tpm-key.age"},
			PassphraseIdentityProvider{},
		},
	}

	// Without passphrase: missing file must NOT exit fatally; returns ErrPassphraseRequired.
	if _, err := DecryptAndLoad(enc, opts); !errors.Is(err, ErrPassphraseRequired) {
		t.Fatalf("expected ErrPassphraseRequired on missing file with passphrase fallback, got: %v", err)
	}

	// With passphrase: unlocks cleanly despite missing file identity.
	opts.Passphrase = passphrase
	cfg, err := DecryptAndLoad(enc, opts)
	if err != nil {
		t.Fatalf("passphrase fallback unlock failed: %v", err)
	}
	if cfg.Instance != "gw1" {
		t.Fatalf("instance = %q, want gw1", cfg.Instance)
	}
}

func TestParseStrict_CredentialGroupsAndAccessList(t *testing.T) {
	ghKey, _ := testSSHPrivateKeyPEM(t)
	signKey, _ := testSSHPrivateKeyPEM(t)
	raw := string(sampleConfigYAML(t, ghKey, signKey))
	raw = strings.Replace(raw,
		`credential_groups:
  all-github: ["github:* acme/*"]
  boxes: ["ssh:box1:agent"]
  inference: ["token:use openai"]
access:
  "gateway:sessions": ["user:alice"]
  "gateway:revoke": ["user:alice"]
  all-github: ["user:alice"]
  boxes: ["user:alice"]
  inference: ["user:alice"]`,
		`credential_groups:
  github-write: ["github:contents:write acme/*@agent/{agent}/*", "github:pull-requests:write acme/*"]
  boxes: ["ssh:box1:agent"]
  inference: ["token:use openai"]
access:
  "gateway:sessions": ["user:alice", "idp:gateway-ops"]
  "gateway:revoke": ["user:alice"]
  github-write: ["user:alice", "idp:gateway-github"]
  boxes: ["idp:gateway-ops"]
  inference: none`,
		1,
	)

	cfg, err := ParseStrict([]byte(raw))
	if err != nil {
		t.Fatalf("ParseStrict with credential_groups and access failed: %v", err)
	}
	if !cfg.HasBuiltinPermission(BuiltinPermSessions, "alice", nil) || !cfg.HasBuiltinPermission(BuiltinPermSessions, "bob", []string{"gateway-ops"}) {
		t.Errorf("expected gateway:sessions for alice and idp:gateway-ops")
	}
	if cfg.HasBuiltinPermission(BuiltinPermRevoke, "bob", []string{"gateway-ops"}) {
		t.Errorf("bob in gateway-ops should not have gateway:revoke")
	}
	if !cfg.CanAccessUI("bob", []string{"gateway-github"}) || cfg.CanAccessUI("stranger", nil) {
		t.Errorf("unexpected CanAccessUI results")
	}
	if cfg.Access["inference"] == nil || !cfg.Access["inference"].None {
		t.Errorf("expected inference access: none")
	}
}

func TestPassphraseIdentityProvider_WipesAndPreservesNewlines(t *testing.T) {
	ghKey, _ := testSSHPrivateKeyPEM(t)
	signKey, _ := testSSHPrivateKeyPEM(t)
	plain := sampleConfigYAML(t, ghKey, signKey)

	const passphrase = "leading space and trailing newline\n"
	symRecipient := realSymRecipient()
	enc := encryptSOPSWithSym(t, plain, [][]string{{symRecipient}}, 0, map[string]string{symRecipient: passphrase})

	opts := LoadOptions{
		Policy: LoadPolicy{
			AllowedKeyTypes:   []string{"age"},
			AllowedRecipients: []string{symRecipient},
		},
		Providers: []IdentityProvider{PassphraseIdentityProvider{}},
	}

	// Stripped passphrase must NOT unlock a fixture encrypted with the trailing newline.
	stripped := opts
	stripped.Passphrase = strings.TrimSpace(passphrase)
	if _, err := DecryptAndLoad(enc, stripped); err == nil {
		t.Fatalf("trimmed passphrase unexpectedly unlocked fixture with newline")
	}

	// Exact passphrase with newline unlocks cleanly.
	exact := opts
	exact.Passphrase = passphrase
	cfg, err := DecryptAndLoad(enc, exact)
	if err != nil {
		t.Fatalf("exact passphrase with newline failed: %v", err)
	}
	if cfg.Instance != "gw1" {
		t.Fatalf("instance = %q, want gw1", cfg.Instance)
	}

	// Verify symWipeIdentity wipes the underlying *sym.Passphrase buffer.
	ids, err := (PassphraseIdentityProvider{}).Identities(UnlockInput{Passphrase: secret.New(passphrase)})
	if err != nil || len(ids) != 1 {
		t.Fatalf("Identities = (%d, %v)", len(ids), err)
	}
	wi, ok := ids[0].(interface{ Wipe() })
	if !ok {
		t.Fatalf("expected wipeable identity, got %T", ids[0])
	}
	wi.Wipe()
	// After Wipe(), unwrapping a valid sym stanza must fail.
	p := sym.NewPassphrase([]byte(passphrase))
	stanzas, err := sym.NewRecipient(p).Wrap(make([]byte, 16))
	p.Wipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ids[0].Unwrap(stanzas); err == nil {
		t.Fatalf("wiped identity unexpectedly unwrapped stanza")
	}
}

func TestEmptyPassphraseUnlockAndRepoCaseDuplicates(t *testing.T) {
	ghKey, _ := testSSHPrivateKeyPEM(t)
	signKey, _ := testSSHPrivateKeyPEM(t)
	plain := sampleConfigYAML(t, ghKey, signKey)

	// 1. Sample config parses cleanly and allows user:alice.
	cfg, err := ParseStrict(plain)
	if err != nil {
		t.Fatalf("ParseStrict: %v", err)
	}
	if !cfg.CanAccessUI("alice", nil) {
		t.Fatalf("user:alice rejected by CanAccessUI")
	}

	// 2. Mixed-case github.repos key is canonicalized to lowercase; case-equivalent duplicates are rejected.
	mixedCase := strings.Replace(string(plain), "acme/infra:", "Acme/Infra:", 1)
	cfgMixed, err := ParseStrict([]byte(mixedCase))
	if err != nil {
		t.Fatalf("mixed-case repo policy failed: %v", err)
	}
	if _, ok := cfgMixed.GitHub.Repos["acme/infra"]; !ok {
		t.Fatalf("expected canonical lowercase key acme/infra, got %v", cfgMixed.GitHub.Repos)
	}
	dupCase := strings.Replace(string(plain),
		"    acme/infra:\n",
		"    Acme/Infra:\n      allowed_bases: [main]\n    acme/infra:\n",
		1,
	)
	if _, err := ParseStrict([]byte(dupCase)); err == nil || !strings.Contains(errCauseText(err), "duplicate github.repos") {
		t.Fatalf("expected duplicate github.repos error for case-equivalent keys, got %v (cause: %s)", err, errCauseText(err))
	}

	// 3. Empty passphrase ("") is a valid sym passphrase when HasPassphrase is true.
	symRecipient := realSymRecipient()
	encEmpty := encryptSOPSWithSym(t, plain, [][]string{{symRecipient}}, 0, map[string]string{symRecipient: ""})
	baseOpts := LoadOptions{
		Policy: LoadPolicy{
			AllowedKeyTypes:   []string{"age"},
			AllowedRecipients: []string{symRecipient},
		},
		Providers: []IdentityProvider{PassphraseIdentityProvider{}},
	}
	// Startup without submission still returns ErrPassphraseRequired.
	if _, err := DecryptAndLoad(encEmpty, baseOpts); !errors.Is(err, ErrPassphraseRequired) {
		t.Fatalf("expected ErrPassphraseRequired before submission, got %v", err)
	}
	// Explicit empty passphrase submission unlocks cleanly.
	submitEmpty := baseOpts
	submitEmpty.Unlock = UnlockInput{HasPassphrase: true, Passphrase: secret.New("")}
	if _, err := DecryptAndLoad(encEmpty, submitEmpty); err != nil {
		t.Fatalf("empty passphrase unlock failed: %v", err)
	}
}

func TestIDPConfigValidation(t *testing.T) {
	ghKey, _ := testSSHPrivateKeyPEM(t)
	signKey, _ := testSSHPrivateKeyPEM(t)
	plain := string(sampleConfigYAML(t, ghKey, signKey))

	// Public client (no client_secret), path-based issuer, custom groups_claim and unique username_claim.
	publicYAML := strings.Replace(plain,
		"idp:\n  issuer: https://idp.example.com\n  client_id: gateway-gw1\n  client_secret: test-idp-secret",
		"idp:\n  issuer: https://idp.example.com/realms/gateway\n  client_id: gateway-gw1\n  groups_claim: roles\n  username_claim: preferred_username\n  username_claim_unique: true",
		1,
	)
	cfg, err := ParseStrict([]byte(publicYAML))
	if err != nil {
		t.Fatalf("public idp config failed: %v", err)
	}
	if cfg.IDP.EffectiveGroupsClaim() != "roles" || cfg.IDP.EffectiveUsernameClaim() != "preferred_username" {
		t.Fatalf("unexpected idp config: %+v", cfg.IDP)
	}
	for _, cs := range cfg.CredentialSummaries() {
		if cs.Name == "idp_client_secret" {
			t.Fatalf("public client should not report idp_client_secret")
		}
	}

	// username_claim != sub without username_claim_unique: true is refused.
	unsafeYAML := strings.Replace(publicYAML, "  username_claim_unique: true\n", "", 1)
	if _, err := ParseStrict([]byte(unsafeYAML)); err == nil || !strings.Contains(err.Error(), "username_claim_unique") {
		t.Fatalf("expected username_claim_unique error, got %v", err)
	}
}

func TestSSHConfigAndBoxPortValidation(t *testing.T) {
	ghKey, _ := testSSHPrivateKeyPEM(t)
	signKey, _ := testSSHPrivateKeyPEM(t)
	hostKey, hostFP := testSSHPrivateKeyPEM(t)
	caKey, caFP := testSSHPrivateKeyPEM(t)

	indent := func(s string) string {
		lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
		for i := range lines {
			lines[i] = "    " + lines[i]
		}
		return strings.Join(lines, "\n")
	}

	base := string(sampleConfigYAML(t, ghKey, signKey))
	withSSH := base + "\nssh:\n  addr: 127.0.0.1:2222\n  host_key: |\n" + indent(hostKey) + "\n  ca_key: |\n" + indent(caKey) + "\n"
	withSSH = strings.Replace(withSSH,
		"    host: box1.example.internal:22\n",
		"    host: box1.example.internal\n    port: 2222\n",
		1,
	)

	cfg, err := ParseStrict([]byte(withSSH))
	if err != nil {
		t.Fatalf("ParseStrict with ssh config: %v", err)
	}
	if cfg.SSH.Addr != "127.0.0.1:2222" {
		t.Fatalf("ssh.addr = %q, want 127.0.0.1:2222", cfg.SSH.Addr)
	}
	if got := cfg.Boxes["box1"].DialAddr(); got != "box1.example.internal:2222" {
		t.Fatalf("box1 DialAddr = %q, want box1.example.internal:2222", got)
	}

	var foundHost, foundCA bool
	for _, s := range cfg.CredentialSummaries() {
		if s.Name == "ssh_host_key" && s.Fingerprint == hostFP {
			foundHost = true
		}
		if s.Name == "ssh_ca_key" && s.Fingerprint == caFP {
			foundCA = true
		}
	}
	if !foundHost || !foundCA {
		t.Fatalf("expected ssh_host_key and ssh_ca_key fingerprints in CredentialSummaries")
	}

	// Non-Ed25519 host key must be rejected.
	ecdsaPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecdsaBlock, err := ssh.MarshalPrivateKey(ecdsaPriv, "ecdsa")
	if err != nil {
		t.Fatal(err)
	}
	ecdsaPEM := string(pem.EncodeToMemory(ecdsaBlock))
	badHostKey := base + "\nssh:\n  addr: 127.0.0.1:2222\n  host_key: |\n" + indent(ecdsaPEM) + "\n  ca_key: |\n" + indent(caKey) + "\n"
	if _, err := ParseStrict([]byte(badHostKey)); err == nil || !strings.Contains(errCauseText(err), "Ed25519") {
		t.Fatalf("expected Ed25519 host key error, got %v (cause: %s)", err, errCauseText(err))
	}

	// Partial ssh block missing ca_key must be rejected.
	missingCA := base + "\nssh:\n  addr: 127.0.0.1:2222\n  host_key: |\n" + indent(hostKey) + "\n"
	if _, err := ParseStrict([]byte(missingCA)); err == nil || !strings.Contains(errCauseText(err), "ssh.ca_key") {
		t.Fatalf("expected missing ssh.ca_key error, got %v (cause: %s)", err, errCauseText(err))
	}
}

func TestSigningConfigOptionalAndValidated(t *testing.T) {
	ghKey, _ := testSSHPrivateKeyPEM(t)
	signKey, _ := testSSHPrivateKeyPEM(t)
	base := string(sampleConfigYAML(t, ghKey, signKey))

	// Removing the signing block entirely must succeed and omit signing_key summary.
	start := strings.Index(base, "signing:\n")
	end := strings.Index(base, "boxes:\n")
	if start < 0 || end < 0 || end <= start {
		t.Fatalf("unexpected sampleConfigYAML layout")
	}
	noSigning := base[:start] + base[end:]
	cfg, err := ParseStrict([]byte(noSigning))
	if err != nil {
		t.Fatalf("ParseStrict without signing block failed: %v", err)
	}
	if !cfg.Signing.Key.IsEmpty() {
		t.Fatalf("expected empty signing.key, got non-empty")
	}
	for _, s := range cfg.CredentialSummaries() {
		if s.Name == "signing_key" {
			t.Fatalf("unexpected signing_key summary when signing is not configured")
		}
	}

	// Malformed signing.key must be rejected without echoing key bytes.
	badKey := noSigning + "\nsigning:\n  key: not-a-private-key-secret-value\n"
	if _, err := ParseStrict([]byte(badKey)); err == nil || strings.Contains(err.Error(), "secret-value") {
		t.Fatalf("expected invalid signing.key error without echoing value, got: %v", err)
	}

	// An ECDSA commit-signing key must be accepted by strict config loading.
	ecdsaPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecdsaBlock, err := ssh.MarshalPrivateKey(ecdsaPriv, "ecdsa")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseStrict(sampleConfigYAML(t, ghKey, string(pem.EncodeToMemory(ecdsaBlock)))); err != nil {
		t.Fatalf("ParseStrict with ECDSA signing key: %v", err)
	}
}

func TestSigningKeyConfigDiagnostics(t *testing.T) {
	githubKey, _ := testSSHPrivateKeyPEM(t)
	shortRSA, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	shortRSAKey, err := ssh.MarshalPrivateKey(shortRSA, "")
	if err != nil {
		t.Fatal(err)
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	lockedKey, err := ssh.MarshalPrivateKeyWithPassphrase(edPriv, "", []byte("test key passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	// This is an OpenSSH security-key envelope with a public key and no
	// usable private key. The diagnostic only needs its public key type.
	skPublic := ssh.Marshal(struct {
		Type        string
		Key         []byte
		Application string
	}{ssh.KeyAlgoSKED25519, edPub, "ssh:"})
	skHeader := ssh.Marshal(struct {
		Cipher, KDF, Options string
		NumKeys              uint32
		Public, Private      []byte
	}{"none", "none", "", 1, skPublic, nil})
	skKey := &pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: append([]byte("openssh-key-v1\x00"), skHeader...)}
	dsaKey := &pem.Block{Type: "DSA PRIVATE KEY", Bytes: []byte("test key fixture")}

	recipient := generateTestAgeKey(t)
	opts := LoadOptions{
		Policy:        LoadPolicy{AllowedKeyTypes: []string{"age"}, AllowedRecipients: []string{recipient.recipient}},
		AgeIdentities: []string{recipient.identity},
	}
	var retained ReloadIdentities
	defer retained.Close()
	for _, tc := range []struct {
		name string
		key  *pem.Block
		want string
	}{
		{"short-RSA", shortRSAKey, "ssh-rsa key must be at least 3072 bits (got 2048)"},
		{"DSA", dsaKey, `unsupported key type "ssh-dss"`},
		{"security-key", skKey, `unsupported key type "sk-ssh-ed25519@openssh.com"`},
		{"passphrase-protected", lockedKey, "passphrase-protected private keys are not supported"},
		{"encrypted-PKCS8", &pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte("test key fixture")}, "passphrase-protected private keys are not supported"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plain := sampleConfigYAML(t, githubKey, string(pem.EncodeToMemory(tc.key)))
			want := "config: signing.key: " + tc.want
			if _, err := ParseStrict(plain); err == nil || err.Error() != want {
				t.Fatalf("ParseStrict error = %v, want %q", err, want)
			}
			// Reload runs the error through the public diagnostic filter. An
			// exact match also ensures the error doesn't contain any key data.
			enc := encryptSOPSFixture(t, plain, [][]string{{recipient.recipient}}, 0)
			if _, _, err := retained.Reload(enc, opts); err == nil || err.Error() != want {
				t.Fatalf("Reload error = %v, want %q", err, want)
			}
		})
	}
}

func TestCandidateStartupOnlyAllowsFailedFilesWithCandidateInteractiveProvider(t *testing.T) {
	githubKey, _ := testSSHPrivateKeyPEM(t)
	signingKey, _ := testSSHPrivateKeyPEM(t)
	plain := sampleConfigYAML(t, githubKey, signingKey)
	recipient := generateTestAgeKey(t)
	sym := realSymRecipient()
	path := filepath.Join(t.TempDir(), "missing.age")
	opts := LoadOptions{
		AutoSymRecipient: true,
		Policy:           LoadPolicy{AllowedKeyTypes: []string{"age"}, AllowedRecipients: []string{recipient.recipient, sym}},
		AgeIdentities:    []string{recipient.identity},
		AgeIdentityFiles: []string{path},
	}
	alternative := encryptSOPSWithSym(t, plain, [][]string{{recipient.recipient, sym}}, 0, map[string]string{sym: "test-password"})
	if _, err := DecryptAndLoad(alternative, opts); err != nil {
		t.Fatalf("startup with the candidate's interactive fallback: %v", err)
	}
	var retained ReloadIdentities
	if _, unattended, err := retained.Reload(alternative, opts); err != nil || !unattended {
		t.Fatalf("reload disagrees with unattended startup: %v", err)
	}
	fileOnly := encryptSOPSFixture(t, plain, [][]string{{recipient.recipient}}, 0)
	if _, err := DecryptAndLoad(fileOnly, opts); err == nil {
		t.Fatal("file-only candidate started without its configured file")
	}
	if _, _, err := retained.Reload(fileOnly, opts); err == nil {
		t.Fatal("reload used a fallback provider absent from the candidate")
	}
}

func TestAWSSourceIPsStrictYAMLAndReloadValidation(t *testing.T) {
	githubKey, _ := testSSHPrivateKeyPEM(t)
	signingKey, _ := testSSHPrivateKeyPEM(t)
	base := string(sampleConfigYAML(t, githubKey, signingKey))
	policy := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`

	withAWS := func(extra string) []byte {
		return []byte(base + "\naws:\n  region: us-east-1\n  templates:\n    read:\n      role_arn: arn:aws:iam::123456789012:role/read\n      session_policy: '" + policy + "'\n" + extra)
	}

	valid := withAWS("      source_ips: [\"2606:2800:0220:0000::/48\", \"93.184.216.0/24\"]\n      source_ip_from_agent: true\n")
	cfg, err := ParseStrict(valid)
	if err != nil {
		t.Fatalf("ParseStrict valid aws source_ips: %v", err)
	}
	tmpl := cfg.AWS.Templates["read"]
	if !tmpl.EffectiveSourceIPFromAgent() || strings.Join(tmpl.SourceIPs, ",") != "93.184.216.0/24,2606:2800:220::/48" {
		t.Fatalf("parsed template = %+v", tmpl)
	}

	recipient := generateTestAgeKey(t)
	opts := LoadOptions{
		Policy:        LoadPolicy{AllowedKeyTypes: []string{"age"}, AllowedRecipients: []string{recipient.recipient}},
		AgeIdentities: []string{recipient.identity},
	}
	_, retained, err := DecryptForReload(encryptSOPSFixture(t, valid, [][]string{{recipient.recipient}}, 0), opts)
	if err != nil {
		t.Fatalf("DecryptForReload: %v", err)
	}
	defer retained.Close()

	for name, extra := range map[string]string{
		"empty entry":         "      source_ips: [\"\"]\n",
		"slash zero ipv4":     "      source_ips: [\"0.0.0.0/0\"]\n",
		"slash zero ipv6":     "      source_ips: [\"::/0\"]\n",
		"host bits set":       "      source_ips: [\"93.184.216.5/24\"]\n",
		"canonical duplicate": "      source_ips: [\"2606:2800:0220::/48\", \"2606:2800:220::/48\"]\n",
		"private ipv4":        "      source_ips: [\"10.0.0.0/8\"]\n",
		"cgnat":               "      source_ips: [\"100.64.0.0/10\"]\n",
		"documentation":       "      source_ips: [\"203.0.113.0/24\"]\n",
	} {
		t.Run(name, func(t *testing.T) {
			bad := withAWS(extra)
			if _, err := ParseStrict(bad); err == nil {
				t.Fatalf("ParseStrict accepted %s", name)
			}
			enc := encryptSOPSFixture(t, bad, [][]string{{recipient.recipient}}, 0)
			if _, _, err := retained.Reload(enc, opts); err == nil {
				t.Fatalf("Reload accepted %s", name)
			}
		})
	}

	// Default source_ip_from_agent tri-state: omitted -> true, explicit true -> true, explicit false -> false.
	for _, tc := range []struct {
		name      string
		extra     string
		wantAgent bool
		wantLock  bool
	}{
		{name: "unset defaults to bound", extra: "", wantAgent: true, wantLock: true},
		{name: "explicit true", extra: "      source_ip_from_agent: true\n", wantAgent: true, wantLock: true},
		{name: "explicit false without source_ips is unbound", extra: "      source_ip_from_agent: false\n", wantAgent: false, wantLock: false},
		{name: "explicit false with source_ips is fixed locked", extra: "      source_ip_from_agent: false\n      source_ips: [\"93.184.216.0/24\"]\n", wantAgent: false, wantLock: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := ParseStrict(withAWS(tc.extra))
			if err != nil {
				t.Fatalf("ParseStrict: %v", err)
			}
			tmpl := cfg.AWS.Templates["read"]
			if tmpl.EffectiveSourceIPFromAgent() != tc.wantAgent || tmpl.IsIPLocked() != tc.wantLock {
				t.Fatalf("template = %+v: effective=%v locked=%v, want %v %v", tmpl, tmpl.EffectiveSourceIPFromAgent(), tmpl.IsIPLocked(), tc.wantAgent, tc.wantLock)
			}
		})
	}

	// Oversized policy on a default (bound) template must fail both load and reload
	// with a diagnostic naming the template and the fix.
	bigPolicy := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/` + strings.Repeat("a", 2000) + `"}]}`
	bigYAML := []byte(base + "\naws:\n  region: us-east-1\n  templates:\n    oversized-role:\n      role_arn: arn:aws:iam::123456789012:role/oversized\n      session_policy: '" + bigPolicy + "'\n")
	if _, err := ParseStrict(bigYAML); err == nil {
		t.Fatal("ParseStrict accepted oversized default-bound AWS template")
	} else if !strings.Contains(err.Error(), "oversized-role") || !strings.Contains(err.Error(), "shorten the policy") {
		t.Fatalf("ParseStrict oversized error = %q, want template name and fix", err.Error())
	}
	encBig := encryptSOPSFixture(t, bigYAML, [][]string{{recipient.recipient}}, 0)
	if _, _, err := retained.Reload(encBig, opts); err == nil {
		t.Fatal("Reload accepted oversized default-bound AWS template")
	} else if !strings.Contains(err.Error(), "oversized-role") || !strings.Contains(err.Error(), "shorten the policy") {
		t.Fatalf("Reload oversized error = %q, want template name and fix", err.Error())
	}

	// Setting source_ip_from_agent: false allows the oversized unlocked template to load.
	bigUnbound := append(append([]byte(nil), bigYAML...), []byte("      source_ip_from_agent: false\n")...)
	if _, err := ParseStrict(bigUnbound); err != nil {
		t.Fatalf("ParseStrict rejected oversized explicitly unbound template: %v", err)
	}
}

func TestUnknownConfigKeysAndRulesRejected(t *testing.T) {
	ghKey, _ := testSSHPrivateKeyPEM(t)
	signKey, _ := testSSHPrivateKeyPEM(t)
	base := string(sampleConfigYAML(t, ghKey, signKey))

	cases := []struct {
		name   string
		mutate func(string) string
	}{
		{
			name:   "limits_mirror_disk",
			mutate: func(s string) string { return s + "\nlimits:\n  mirror_disk: 10GiB\n" },
		},
		{
			name:   "limits_mirror_repo_disk",
			mutate: func(s string) string { return s + "\nlimits:\n  mirror_repo_disk: 2GiB\n" },
		},
		{
			name:   "limits_max_pack_size",
			mutate: func(s string) string { return s + "\nlimits:\n  max_pack_size: 256MiB\n" },
		},
		{
			name:   "limits_empty",
			mutate: func(s string) string { return s + "\nlimits: {}\n" },
		},
		{
			name: "github_push_force_own_prefix",
			mutate: func(s string) string {
				return strings.Replace(s, "signing:\n", "  push:\n    force_own_prefix: true\nsigning:\n", 1)
			},
		},
		{
			name: "github_push_deny_github_dir",
			mutate: func(s string) string {
				return strings.Replace(s, "signing:\n", "  push:\n    deny_github_dir: true\nsigning:\n", 1)
			},
		},
		{
			name: "github_push_empty",
			mutate: func(s string) string {
				return strings.Replace(s, "signing:\n", "  push: {}\nsigning:\n", 1)
			},
		},
		{
			name: "github_repos_protected_paths",
			mutate: func(s string) string {
				return strings.Replace(s, "      allowed_bases: [main]\n", "      protected_paths: [secrets/]\n      allowed_bases: [main]\n", 1)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mutated := tc.mutate(base)
			if mutated == base {
				t.Fatalf("test mutation did not change base config")
			}
			if _, err := ParseStrict([]byte(mutated)); err == nil {
				t.Fatalf("ParseStrict unexpectedly accepted unknown key %s", tc.name)
			}
		})
	}

	for _, rule := range []string{
		"github:contents:write acme/*@* force",
		"github:write acme/*",
		"github:pr acme/*",
		"github:workflows:write acme/*",
	} {
		mutated := strings.Replace(base, `all-github: ["github:* acme/*"]`, `all-github: ["`+rule+`"]`, 1)
		if _, err := ParseStrict([]byte(mutated)); err == nil {
			t.Fatalf("ParseStrict unexpectedly accepted invalid rule %q", rule)
		}
	}
}

func TestConfigCredentialSummariesIncludesAWS(t *testing.T) {
	ghKey, _ := testSSHPrivateKeyPEM(t)
	signKey, _ := testSSHPrivateKeyPEM(t)
	raw := append(sampleConfigYAML(t, ghKey, signKey), []byte(`aws:
  region: us-east-1
  access_key_id: AKIAEXAMPLE
  secret_access_key: test-secret
  templates:
    read:
      role_arn: arn:aws:iam::123456789012:role/read
      session_policy: '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}'
`)...)
	cfg, err := ParseStrict(raw)
	if err != nil {
		t.Fatalf("ParseStrict: %v", err)
	}
	found := false
	for _, s := range cfg.CredentialSummaries() {
		if s.Name == "aws_access_key" && s.Type == "aws-access-key" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("CredentialSummaries() missing aws_access_key: %+v", cfg.CredentialSummaries())
	}
}

func errCauseText(err error) string {
	if err == nil {
		return ""
	}
	if u := errors.Unwrap(err); u != nil {
		return u.Error()
	}
	return err.Error()
}

func TestParseStrictErrorsNeverEchoDecryptedValues(t *testing.T) {
	ghKey, _ := testSSHPrivateKeyPEM(t)
	signKey, _ := testSSHPrivateKeyPEM(t)
	base := string(sampleConfigYAML(t, ghKey, signKey))
	const secretCanary = "super-secret-value-never-echo-987654"

	cases := []struct {
		name string
		raw  string
	}{
		{
			name: "invalid_duration",
			raw:  strings.Replace(base, "lifetimes:\n", "lifetimes:\n  derived_ttl: "+secretCanary+"\n", 1),
		},
		{
			name: "invalid_cloudflare_token_lifetime",
			raw:  base + "\ncloudflare:\n  account_id: 0123456789abcdef0123456789abcdef\n  api_token: tok\n  egress_ips: [192.0.2.10]\n  token_lifetime: " + secretCanary + "\n  scopes:\n    dns:\n      permission_groups: [\"DNS Write\"]\n",
		},
		{
			name: "invalid_agent_port",
			raw:  base + "\nagent:\n  ssh_port: " + secretCanary + "\n",
		},
		{
			name: "yaml_type_mismatch",
			raw:  strings.Replace(base, "instance: gw1", "instance:\n  nested: "+secretCanary, 1),
		},
		{
			name: "yaml_syntax_error",
			raw:  "instance: [unterminated " + secretCanary,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseStrict([]byte(tc.raw))
			if err == nil {
				t.Fatalf("ParseStrict unexpectedly succeeded for %s", tc.name)
			}
			if strings.Contains(err.Error(), secretCanary) {
				t.Fatalf("ParseStrict error leaked decrypted value: %q", err.Error())
			}
			diag := cfgval.Diagnostic(err, "fallback")
			if strings.Contains(diag.Error(), secretCanary) {
				t.Fatalf("cfgval.Diagnostic leaked decrypted value: %q", diag.Error())
			}
		})
	}
}

func TestParseStrictEmptyAllowedBasesRejected(t *testing.T) {
	ghKey, _ := testSSHPrivateKeyPEM(t)
	signKey, _ := testSSHPrivateKeyPEM(t)
	base := string(sampleConfigYAML(t, ghKey, signKey))

	for _, tc := range []struct {
		name        string
		replacement string
	}{
		{name: "empty_list", replacement: "    Acme/Infra:\n      allowed_bases: []\n"},
		{name: "null_value", replacement: "    Acme/Infra:\n      allowed_bases: null\n"},
		{name: "bare_null", replacement: "    Acme/Infra:\n      allowed_bases:\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mutated := strings.Replace(base, "    acme/infra:\n      allowed_bases: [main]\n", tc.replacement, 1)
			if mutated == base {
				t.Fatal("mutation did not change base config")
			}
			_, err := ParseStrict([]byte(mutated))
			var emptyErr *githubpolicy.EmptyAllowedBasesError
			if !errors.As(err, &emptyErr) {
				t.Fatalf("ParseStrict(%s) = %v, want *githubpolicy.EmptyAllowedBasesError", tc.name, err)
			}
			if emptyErr.Repo != "acme/infra" {
				t.Fatalf("EmptyAllowedBasesError.Repo = %q, want %q", emptyErr.Repo, "acme/infra")
			}
		})
	}

	// Omitting allowed_bases remains valid and leaves AllowedBases nil.
	omitted := strings.Replace(base, "    acme/infra:\n      allowed_bases: [main]\n", "    acme/infra: {}\n", 1)
	cfg, err := ParseStrict([]byte(omitted))
	if err != nil {
		t.Fatalf("ParseStrict(omitted allowed_bases) = %v, want nil", err)
	}
	if cfg.GitHub.Repos["acme/infra"].AllowedBases != nil {
		t.Fatalf("AllowedBases = %#v, want nil", cfg.GitHub.Repos["acme/infra"].AllowedBases)
	}
}

func TestParseStrictInvalidGitHubRepoKeysRejected(t *testing.T) {
	ghKey, _ := testSSHPrivateKeyPEM(t)
	signKey, _ := testSSHPrivateKeyPEM(t)
	base := string(sampleConfigYAML(t, ghKey, signKey))

	for _, tc := range []struct {
		name string
		key  string
	}{
		{name: "dot_git_suffix", key: "acme/infra.git"},
		{name: "wildcard", key: "acme/*"},
		{name: "zwj_rune", key: "acme/in\u200dfra"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			replacement := "    \"" + tc.key + "\":\n      allowed_bases: [main]\n"
			mutated := strings.Replace(base, "    acme/infra:\n      allowed_bases: [main]\n", replacement, 1)
			if mutated == base {
				t.Fatal("mutation did not change base config")
			}
			_, err := ParseStrict([]byte(mutated))
			var keyErr *githubpolicy.InvalidRepoKeyError
			if !errors.As(err, &keyErr) || !errors.Is(err, githubpolicy.ErrInvalidRepoKey) {
				t.Fatalf("ParseStrict(%q) = %v, want *githubpolicy.InvalidRepoKeyError", tc.key, err)
			}
			if keyErr.Key != tc.key {
				t.Fatalf("InvalidRepoKeyError.Key = %q, want %q", keyErr.Key, tc.key)
			}
		})
	}
}
