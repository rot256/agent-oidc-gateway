package config

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"
	"filippo.io/age/plugin"
	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/aes"
	sopsage "github.com/getsops/sops/v3/age"
	sopsconfig "github.com/getsops/sops/v3/config"
	"github.com/getsops/sops/v3/keys"
	"github.com/getsops/sops/v3/keyservice"
	sopsyaml "github.com/getsops/sops/v3/stores/yaml"
	"github.com/rot256/age-plugin-sym/sym"
	"golang.org/x/crypto/ssh"
)

type testAgeKey struct {
	identity  string
	recipient string
}

func generateTestAgeKey(t *testing.T) testAgeKey {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatalf("generate age x25519 identity: %v", err)
	}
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
  mode: authorization-server
  issuer: https://idp.example.com
  api: https://gateway.example.internal
  client_id: gateway-gw1
  client_secret: test-idp-secret
  approver_sub: 6f1c0000-0000-0000-0000-000000000001
lifetimes:
  access: 12h
  refresh_window: 24h
  session_idle: 60m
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
      protected_paths: [deploy/gateway/, deploy/idp/, .sops.yaml, secrets/]
      allowed_bases: [main]
  push:
    force_own_prefix: false
    deny_github_dir: true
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
      header: Authorization
      format: "Bearer {}"
    profile: inference
    models: [gpt-6.2-sol, gpt-6-luna]
  openrouter:
    value: sk-or-test-openrouter
    destinations: [https://openrouter.ai]
    inject:
      header: Authorization
      format: "Bearer {}"
    profile: inference
limits:
  mirror_disk: 50GiB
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
	if cfg.Lifetimes.Access.Std() != 12*time.Hour {
		t.Errorf("access lifetime = %v, want 12h", cfg.Lifetimes.Access.Std())
	}
	if cfg.Lifetimes.RefreshWindow.Std() != 24*time.Hour {
		t.Errorf("refresh window = %v, want 24h", cfg.Lifetimes.RefreshWindow.Std())
	}
	if cfg.Lifetimes.SessionIdle.Std() != 60*time.Minute {
		t.Errorf("session idle = %v, want 60m", cfg.Lifetimes.SessionIdle.Std())
	}
	if cfg.Limits.MirrorDisk != 50*(1<<30) {
		t.Errorf("mirror_disk = %d, want %d", cfg.Limits.MirrorDisk, uint64(50*(1<<30)))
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
	if err == nil || !strings.Contains(err.Error(), "disallowed recipient") {
		t.Fatalf("expected disallowed recipient error, got: %v", err)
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
	if err == nil || !strings.Contains(err.Error(), "disallowed key backend") {
		t.Fatalf("expected disallowed key backend error, got: %v", err)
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

	// Duplicate key.
	if _, err := ParseStrict([]byte(valid + "\ninstance: gw2\n")); err == nil || !strings.Contains(err.Error(), "duplicate key") {
		t.Fatalf("expected duplicate key error, got: %v", err)
	}

	// Missing required field (approver_sub).
	missing := strings.Replace(valid, "  approver_sub: 6f1c0000-0000-0000-0000-000000000001\n", "", 1)
	if _, err := ParseStrict([]byte(missing)); err == nil || !strings.Contains(err.Error(), "approver_sub") {
		t.Fatalf("expected missing approver_sub error, got: %v", err)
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
	return plugin.EncodeRecipient(sym.PluginName, []byte(sym.RecipientData))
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

func TestParseBootstrapStatusPage(t *testing.T) {
	raw := []byte(`
status_page:
  addr: 100.64.0.10:8444
  cert: /etc/gateway/certs/ui.example.internal.crt
  key: /etc/gateway/certs/ui.example.internal.key
`)
	bs, err := ParseBootstrapStatusPage(raw)
	if err != nil {
		t.Fatalf("ParseBootstrapStatusPage failed: %v", err)
	}
	if bs.Addr != "100.64.0.10:8444" || bs.Cert != "/etc/gateway/certs/ui.example.internal.crt" || bs.Key != "/etc/gateway/certs/ui.example.internal.key" {
		t.Fatalf("unexpected bootstrap values: %+v", bs)
	}

	// Encrypted status_page.key must be rejected.
	encKey := strings.Replace(string(raw), "/etc/gateway/certs/ui.example.internal.key", "ENC[AES256_GCM,data:xyz,iv:def,tag:ghi,type:str]", 1)
	if _, err := ParseBootstrapStatusPage([]byte(encKey)); err == nil {
		t.Fatalf("expected error when status_page.key is SOPS-encrypted")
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

func TestParseStrict_ApproversAndPerCredentialPolicies(t *testing.T) {
	ghKey, _ := testSSHPrivateKeyPEM(t)
	signKey, _ := testSSHPrivateKeyPEM(t)
	raw := string(sampleConfigYAML(t, ghKey, signKey)) + `
ui:
  owners: ["owner-1"]
  group: gateway-ui
approvals:
  "github:write": ["owner-1", "reviewer-2"]
`
	raw = strings.Replace(raw, "    profile: inference\n", "    profile: inference\n    approval: none\n", 1)
	raw = strings.Replace(raw, "        key: test-box-agent-ssh-key\n", "        key: test-box-agent-ssh-key\n        approval: [\"ops-3\"]\n", 1)

	cfg, err := ParseStrict([]byte(raw))
	if err != nil {
		t.Fatalf("ParseStrict with approval policies failed: %v", err)
	}
	if !cfg.IsOwner("owner-1") || cfg.IsOwner("reviewer-2") {
		t.Errorf("unexpected owner role checks")
	}
	if !cfg.IsConfiguredApprover("reviewer-2", nil) || !cfg.IsConfiguredApprover("ops-3", nil) || cfg.IsConfiguredApprover("stranger", nil) {
		t.Errorf("unexpected configured approver checks")
	}
	if cfg.Secrets["openai"].Approval == nil || !cfg.Secrets["openai"].Approval.None {
		t.Errorf("expected openai approval: none")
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
	ids, err := (PassphraseIdentityProvider{}).Identities(UnlockInput{Passphrase: passphrase})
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

func TestEmptyPassphraseUnlockOwnerFallbackAndRepoCaseDuplicates(t *testing.T) {
	ghKey, _ := testSSHPrivateKeyPEM(t)
	signKey, _ := testSSHPrivateKeyPEM(t)
	plain := sampleConfigYAML(t, ghKey, signKey)

	// 1. Default owner with NO explicit approval lists must satisfy IsConfiguredApprover.
	cfg, err := ParseStrict(plain)
	if err != nil {
		t.Fatalf("ParseStrict: %v", err)
	}
	if !cfg.IsConfiguredApprover(cfg.IDP.ApproverSub, nil) {
		t.Fatalf("default owner %q rejected by IsConfiguredApprover when no explicit approval lists exist", cfg.IDP.ApproverSub)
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
	if _, err := ParseStrict([]byte(dupCase)); err == nil || !strings.Contains(err.Error(), "duplicate github.repos") {
		t.Fatalf("expected duplicate github.repos error for case-equivalent keys, got %v", err)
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
	submitEmpty.Unlock = UnlockInput{HasPassphrase: true, Passphrase: ""}
	if _, err := DecryptAndLoad(encEmpty, submitEmpty); err != nil {
		t.Fatalf("empty passphrase unlock failed: %v", err)
	}
}

func TestIDPModesAndGroupsClaimValidation(t *testing.T) {
	ghKey, _ := testSSHPrivateKeyPEM(t)
	signKey, _ := testSSHPrivateKeyPEM(t)
	plain := string(sampleConfigYAML(t, ghKey, signKey))

	// login mode does not require idp.api or idp.client_secret and supports
	// path-based issuers, custom groups_claim, require_amr, and require_acr.
	loginYAML := strings.Replace(plain,
		"idp:\n  mode: authorization-server\n  issuer: https://idp.example.com\n  api: https://gateway.example.internal\n  client_id: gateway-gw1\n  client_secret: test-idp-secret\n  approver_sub: 6f1c0000-0000-0000-0000-000000000001",
		"idp:\n  mode: login\n  issuer: https://idp.example.com/realms/gateway\n  client_id: gateway-gw1\n  approver_sub: alice\n  groups_claim: roles\n  max_auth_age: 45s\n  require_amr: [\"hwk\", \"user\"]\n  require_acr: phr",
		1,
	)
	cfg, err := ParseStrict([]byte(loginYAML))
	if err != nil {
		t.Fatalf("login config failed validation: %v", err)
	}
	if cfg.IDP.EffectiveMode() != IDPModeLogin || cfg.IDP.EffectiveGroupsClaim() != "roles" || cfg.IDP.MaxAuthAge.Std() != 45*time.Second {
		t.Fatalf("unexpected idp config: %+v", cfg.IDP)
	}
	if len(cfg.IDP.RequireAMR) != 2 || cfg.IDP.RequireAMR[0] != "hwk" || cfg.IDP.RequireAMR[1] != "user" {
		t.Fatalf("unexpected require_amr: %+v", cfg.IDP.RequireAMR)
	}
	if len(cfg.IDP.RequireACR) != 1 || cfg.IDP.RequireACR[0] != "phr" {
		t.Fatalf("unexpected require_acr: %+v", cfg.IDP.RequireACR)
	}
	for _, cs := range cfg.CredentialSummaries() {
		if cs.Name == "idp_client_secret" {
			t.Fatalf("public login config should not list idp_client_secret")
		}
	}

	// Bootstrap parser picks up unencrypted require_amr and require_acr.
	bs, err := ParseBootstrapStatusPage([]byte(loginYAML))
	if err != nil {
		t.Fatalf("ParseBootstrapStatusPage: %v", err)
	}
	if len(bs.RequireAMR) != 2 || len(bs.RequireACR) != 1 || bs.RequireACR[0] != "phr" {
		t.Fatalf("unexpected bootstrap amr/acr: %+v", bs)
	}

	// Unknown mode is rejected.
	badMode := strings.Replace(plain, "mode: authorization-server", "mode: saml", 1)
	if _, err := ParseStrict([]byte(badMode)); err == nil || !strings.Contains(err.Error(), "idp.mode") {
		t.Fatalf("expected idp.mode error, got %v", err)
	}

	// Whitespace in require_acr is rejected.
	badACR := strings.Replace(loginYAML, "require_acr: phr", "require_acr: \"phr extra\"", 1)
	if _, err := ParseStrict([]byte(badACR)); err == nil || !strings.Contains(err.Error(), "require_acr") {
		t.Fatalf("expected require_acr error, got %v", err)
	}
}
