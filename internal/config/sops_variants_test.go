package config

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/aes"
	sopsage "github.com/getsops/sops/v3/age"
	sopsconfig "github.com/getsops/sops/v3/config"
	"github.com/getsops/sops/v3/keyservice"
	sopsyaml "github.com/getsops/sops/v3/stores/yaml"

	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
)

func encryptWithMetadata(t *testing.T, plainYAML []byte, recipient string, meta sops.Metadata) []byte {
	t.Helper()
	store := sopsyaml.NewStore(&sopsconfig.YAMLStoreConfig{})
	branches, err := store.LoadPlainFile(plainYAML)
	if err != nil {
		t.Fatalf("LoadPlainFile: %v", err)
	}
	mk, err := sopsage.MasterKeyFromRecipient(recipient)
	if err != nil {
		t.Fatalf("MasterKeyFromRecipient: %v", err)
	}
	meta.KeyGroups = []sops.KeyGroup{{mk}}
	meta.LastModified = time.Now().UTC()
	if meta.Version == "" {
		meta.Version = "3.13.3"
	}
	tree := sops.Tree{Branches: branches, Metadata: meta}
	dataKey, errs := tree.GenerateDataKeyWithKeyServices([]keyservice.KeyServiceClient{keyservice.NewLocalClient()})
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
		t.Fatalf("encrypt MAC: %v", err)
	}
	out, err := store.EmitEncryptedFile(tree)
	if err != nil {
		t.Fatalf("EmitEncryptedFile: %v", err)
	}
	return out
}

func loadFilledExampleWithArmoredAgeIdentity(t *testing.T, id testAgeKey, passphrase string) []byte {
	t.Helper()
	filled := loadFilledExampleGatewayYAML(t)
	blob := agekey.ArmorWithWorkFactor(t, id.identity, passphrase, 10)
	replaced := strings.Replace(string(filled), `  -----BEGIN AGE ENCRYPTED FILE-----
  REPLACE_ME_PASSPHRASE_ENCRYPTED_AGE_IDENTITY
  -----END AGE ENCRYPTED FILE-----`, indentBlock(blob, "  "), 1)
	if replaced == string(filled) {
		t.Fatal("examples/gateway.yaml missing age_identity placeholder")
	}
	return []byte(replaced)
}

func loadExampleBootstrapRule(t *testing.T, recipient string) sops.Metadata {
	t.Helper()
	rawSOPS, err := os.ReadFile(filepath.Join("..", "..", "examples", ".sops.yaml"))
	if err != nil {
		t.Fatalf("read examples/.sops.yaml: %v", err)
	}
	sopsYAML := strings.Replace(string(rawSOPS), "age1REPLACE_ME_GATEWAY_AGE_PUBLIC_KEY", recipient, 1)
	tmpDir := t.TempDir()
	sopsConfPath := filepath.Join(tmpDir, ".sops.yaml")
	if err := os.WriteFile(sopsConfPath, []byte(sopsYAML), 0o600); err != nil {
		t.Fatalf("write temp .sops.yaml: %v", err)
	}
	rule, err := sopsconfig.LoadCreationRuleForFile(sopsConfPath, filepath.Join(tmpDir, "gateway.sops.yaml"), nil)
	if err != nil {
		t.Fatalf("LoadCreationRuleForFile: %v", err)
	}
	return sops.Metadata{
		ShamirThreshold:         rule.ShamirThreshold,
		UnencryptedRegex:        rule.UnencryptedRegex,
		UnencryptedCommentRegex: rule.UnencryptedCommentRegex,
		EncryptedRegex:          rule.EncryptedRegex,
	}
}

// cleartextPolicyRegex leaves policy, the agent identity CA key and the
// bootstrap sections unencrypted: SOPS encrypts only what an operator asks
// it to, and the gateway forces nothing (rule 80).
const cleartextPolicyRegex = "^(instance|listen|status_page|idp|unlock|age_identity|ca_cert|lifetimes|access|credential_groups|ca_key)$"

// TestCleartextConfigLoads loads a SOPS config whose lifetimes, access,
// credential_groups and agent_identity.ca_key are cleartext on every path
// that reads it: locked startup (metadata and bootstrap parsing),
// unattended load, and reload.
func TestCleartextConfigLoads(t *testing.T) {
	testCleartextConfigLoads(t, sops.Metadata{UnencryptedRegex: cleartextPolicyRegex})
}

// TestMACOnlyEncryptedConfigLoads is TestCleartextConfigLoads with SOPS's
// mac_only_encrypted, which the gateway supports (rule 81): the MAC then
// covers only the encrypted values.
func TestMACOnlyEncryptedConfigLoads(t *testing.T) {
	testCleartextConfigLoads(t, sops.Metadata{UnencryptedRegex: cleartextPolicyRegex, MACOnlyEncrypted: true})
}

func testCleartextConfigLoads(t *testing.T, meta sops.Metadata) {
	k := generateTestAgeKey(t)
	policy := LoadPolicy{AllowedKeyTypes: []string{"age"}, AllowedRecipients: []string{k.recipient}}
	opts := LoadOptions{Policy: policy, AgeIdentities: []string{k.identity}}
	plain := loadFilledExampleWithArmoredAgeIdentity(t, k, "cleartext-pass")
	enc := encryptWithMetadata(t, plain, k.recipient, meta)
	if meta.MACOnlyEncrypted && !bytes.Contains(enc, []byte("mac_only_encrypted: true")) {
		t.Fatal("encrypted config does not set mac_only_encrypted")
	}
	for _, cleartext := range []string{"\nlifetimes:\n", "\naccess:\n", "\ncredential_groups:\n", "  ca_key: |"} {
		i := bytes.Index(enc, []byte(cleartext))
		if i < 0 {
			t.Fatalf("encrypted config has no cleartext %q", cleartext)
		}
		if line, _, _ := bytes.Cut(enc[i+len(cleartext):], []byte("\n")); bytes.Contains(line, []byte("ENC[")) {
			t.Fatalf("%q is encrypted, want cleartext", cleartext)
		}
	}

	// Locked startup.
	if err := ValidateSOPSMetadata(enc, policy); err != nil {
		t.Fatalf("ValidateSOPSMetadata: %v", err)
	}
	if _, err := ParseBootstrapStatusPage(enc); err != nil {
		t.Fatalf("ParseBootstrapStatusPage: %v", err)
	}
	if _, err := ParseBootstrapClientCACert(enc); err != nil {
		t.Fatalf("ParseBootstrapClientCACert: %v", err)
	}
	// Unattended load.
	cfg, err := DecryptAndLoad(enc, opts)
	if err != nil {
		t.Fatalf("DecryptAndLoad: %v", err)
	}
	if cfg.AgentIdentity == nil || cfg.AgentIdentity.CAKey == "" {
		t.Fatal("DecryptAndLoad lost agent_identity.ca_key")
	}
	// Reload.
	_, retained, err := DecryptForReload(enc, opts)
	if err != nil {
		t.Fatalf("DecryptForReload: %v", err)
	}
	defer retained.Close()
	if _, _, err := retained.Reload(enc, opts); err != nil {
		t.Fatalf("Reload: %v", err)
	}
}

// TestSOPSRuleVariantsLoad encrypts the example config with each SOPS rule
// variant an operator may use, leaving different values cleartext; every
// result loads.
func TestSOPSRuleVariantsLoad(t *testing.T) {
	k := generateTestAgeKey(t)
	opts := LoadOptions{
		Policy:        LoadPolicy{AllowedKeyTypes: []string{"age"}, AllowedRecipients: []string{k.recipient}},
		AgeIdentities: []string{k.identity},
	}
	basePlain := loadFilledExampleWithArmoredAgeIdentity(t, k, "variant-pass")
	bootstrapRegex := loadExampleBootstrapRule(t, k.recipient).UnencryptedCommentRegex
	marked := strings.Replace(string(basePlain), "  token: ghp_REPLACE_ME_GITHUB_TOKEN", "  # encrypt-me\n  token: ghp_REPLACE_ME_GITHUB_TOKEN", 1)
	// Variants that also encrypt age_identity pass the metadata checks but
	// cannot load with it: the unlock page needs age_identity readable while
	// the config is locked (a readability requirement, not forced
	// encryption).
	for _, tc := range []struct {
		name           string
		plain          string
		meta           sops.Metadata
		encryptsUnlock bool
	}{
		{"bootstrap comments, mac_only_encrypted", string(basePlain), sops.Metadata{UnencryptedCommentRegex: bootstrapRegex, MACOnlyEncrypted: true}, false},
		{"secrets section cleartext", strings.Replace(string(basePlain), "\nsecrets:\n", "\n# gateway-bootstrap\nsecrets:\n", 1), sops.Metadata{UnencryptedCommentRegex: bootstrapRegex}, false},
		{"unencrypted_suffix", strings.Replace(string(basePlain), "  example-api:\n", "  example-api_unencrypted:\n", 1), sops.Metadata{UnencryptedSuffix: "_unencrypted"}, true},
		{"encrypted_regex for a few keys", string(basePlain), sops.Metadata{EncryptedRegex: "^(token|ca_key|value)$"}, false},
		{"encrypted_regex for everything", string(basePlain), sops.Metadata{EncryptedRegex: ".*"}, true},
		{"unencrypted_regex", string(basePlain), sops.Metadata{UnencryptedRegex: "^(instance|ca_cert|age_identity)$"}, false},
		{"encrypted_comment_regex for one key", marked, sops.Metadata{EncryptedCommentRegex: `^\s*encrypt-me\s*$`}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			enc := encryptWithMetadata(t, []byte(tc.plain), k.recipient, tc.meta)
			if err := ValidateSOPSMetadata(enc, opts.Policy); err != nil {
				t.Fatalf("ValidateSOPSMetadata: %v", err)
			}
			if tc.encryptsUnlock {
				return
			}
			if _, err := DecryptAndLoad(enc, opts); err != nil {
				t.Fatalf("DecryptAndLoad: %v", err)
			}
		})
	}
}

// TestAgeIdentityMustBeArmoredAgeFile checks age_identity's format: the
// unlock page decrypts it with the passphrase while the config is locked,
// so it must be a readable armored age file; anything else cannot be used
// and is refused with that format error.
func TestAgeIdentityMustBeArmoredAgeFile(t *testing.T) {
	for _, value := range []string{"not an age file", "-----BEGIN AGE ENCRYPTED FILE-----\n-----END AGE ENCRYPTED FILE-----"} {
		raw := []byte("instance: gw1\nage_identity: |\n  " + strings.ReplaceAll(value, "\n", "\n  ") + "\n")
		if _, err := readEncryptedAgeIdentity(raw); err == nil || !strings.Contains(err.Error(), "armored age file") {
			t.Errorf("age_identity %q: %v, want the armored age file error", value, err)
		}
	}
}

func TestSOPSYAMLReferencesRejected(t *testing.T) {
	k := generateTestAgeKey(t)
	policy := LoadPolicy{AllowedKeyTypes: []string{"age"}, AllowedRecipients: []string{k.recipient}}
	opts := LoadOptions{Policy: policy, AgeIdentities: []string{k.identity}}

	basePlain := loadFilledExampleWithArmoredAgeIdentity(t, k, "yaml-ref-pass")
	baseMeta := loadExampleBootstrapRule(t, k.recipient)
	validEnc := encryptWithMetadata(t, basePlain, k.recipient, baseMeta)
	_, retained, err := DecryptForReload(validEnc, opts)
	if err != nil {
		t.Fatalf("DecryptForReload valid: %v", err)
	}
	defer retained.Close()

	const secretCanary = "SUPER_SECRET_ALIAS_BYPASS_VALUE"
	sopsBlockIdx := strings.Index(string(validEnc), "\nsops:\n")
	if sopsBlockIdx < 0 {
		t.Fatal("validEnc missing sops block")
	}
	sopsBlock := string(validEnc)[sopsBlockIdx:]

	cases := []struct {
		name     string
		doc      string
		wantKind string
	}{
		{
			name: "top-level anchor and alias for agent_identity",
			doc: "instance: gw1\nstatus_page:\n  addr: 127.0.0.1:8444\n  cert: /tmp/c\n  key: /tmp/k\n" +
				"x: &ai\n  ca_key: " + secretCanary + "\nagent_identity: *ai\n" + sopsBlock,
			wantKind: "anchor",
		},
		{
			name: "merge key with alias inside agent_identity",
			doc: "instance: gw1\nstatus_page:\n  addr: 127.0.0.1:8444\n  cert: /tmp/c\n  key: /tmp/k\n" +
				"base: &b\n  ca_key: " + secretCanary + "\nagent_identity:\n  <<: *b\n" + sopsBlock,
			wantKind: "anchor",
		},
		{
			name: "merge key with inline mapping (no anchor)",
			doc: "instance: gw1\nstatus_page:\n  addr: 127.0.0.1:8444\n  cert: /tmp/c\n  key: /tmp/k\n" +
				"agent_identity:\n  <<:\n    ca_key: " + secretCanary + "\n" + sopsBlock,
			wantKind: "merge key",
		},
		{
			name: "aliased mapping key name",
			doc: "instance: &k ca_key\nstatus_page:\n  addr: 127.0.0.1:8444\n  cert: /tmp/c\n  key: /tmp/k\n" +
				"agent_identity:\n  *k: " + secretCanary + "\n" + sopsBlock,
			wantKind: "anchor",
		},
		{
			name:     "unreferenced anchor in bootstrap section",
			doc:      "instance: &inst gw1\nstatus_page:\n  addr: 127.0.0.1:8444\n  cert: /tmp/c\n  key: /tmp/k\n" + sopsBlock,
			wantKind: "anchor",
		},
		{
			name:     "anchor inside sops metadata block",
			doc:      strings.Replace(string(validEnc), "    version: ", "    version: &v ", 1),
			wantKind: "anchor",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(tc.doc)
			check := func(caller string, err error) {
				t.Helper()
				if !errors.Is(err, ErrYAMLReference) {
					t.Fatalf("%s = %v, want ErrYAMLReference", caller, err)
				}
				var re *YAMLReferenceError
				if !errors.As(err, &re) {
					t.Fatalf("%s error %T does not unwrap to *YAMLReferenceError", caller, err)
				}
				if re.Kind != tc.wantKind {
					t.Fatalf("%s YAMLReferenceError.Kind = %q, want %q", caller, re.Kind, tc.wantKind)
				}
				if strings.Contains(err.Error(), secretCanary) {
					t.Fatalf("%s leaked secret canary: %v", caller, err)
				}
			}

			check("ValidateSOPSMetadata", ValidateSOPSMetadata(raw, policy))
			_, err := ParseBootstrapStatusPage(raw)
			check("ParseBootstrapStatusPage", err)
			_, err = ParseBootstrapClientCACert(raw)
			check("ParseBootstrapClientCACert", err)
			_, err = StartupLoadOptions(raw, opts)
			check("StartupLoadOptions", err)
			_, err = DecryptAndLoad(raw, opts)
			check("DecryptAndLoad", err)
			_, _, err = retained.Reload(raw, opts)
			check("Reload", err)
			_, err = ParseStrict(raw)
			check("ParseStrict", err)
		})
	}

	t.Run("non-scalar mapping key rejected", func(t *testing.T) {
		raw := []byte("instance: gw1\n[a, b]: " + secretCanary + "\n" + sopsBlock)
		for _, err := range []error{
			ValidateSOPSMetadata(raw, policy),
			func() error { _, e := ParseBootstrapStatusPage(raw); return e }(),
			func() error { _, e := ParseBootstrapClientCACert(raw); return e }(),
		} {
			if !errors.Is(err, ErrNonScalarYAMLKey) {
				t.Fatalf("got %v, want ErrNonScalarYAMLKey", err)
			}
			if strings.Contains(err.Error(), secretCanary) {
				t.Fatalf("error leaked secret: %v", err)
			}
		}
	})
}

func TestSOPSCommentInEncryptedSequenceLoads(t *testing.T) {
	k := generateTestAgeKey(t)
	plain := loadFilledExampleWithArmoredAgeIdentity(t, k, "comment-seq-pass")
	marker := "    destinations:\n      - origin: https://k8s.example.internal:6443"
	if !bytes.Contains(plain, []byte(marker)) {
		t.Fatal("example no longer has the internal-k8s destinations list")
	}
	plain = bytes.Replace(plain, []byte(marker), []byte("    destinations:\n      # cluster API\n      - origin: https://k8s.example.internal:6443"), 1)
	enc := encryptWithMetadata(t, plain, k.recipient, loadExampleBootstrapRule(t, k.recipient))
	opts := LoadOptions{
		Policy:        LoadPolicy{AllowedKeyTypes: []string{"age"}, AllowedRecipients: []string{k.recipient}},
		AgeIdentities: []string{k.identity},
	}
	if _, err := DecryptAndLoad(enc, opts); err != nil {
		t.Fatalf("DecryptAndLoad with a comment in an encrypted list of mappings: %v", err)
	}
}
