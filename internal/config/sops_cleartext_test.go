package config

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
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

func TestSOPSCleartextAllowlist_MisplacedBootstrapMarkersRejected(t *testing.T) {
	k := generateTestAgeKey(t)
	const passphrase = "misplaced-marker-test-pass"
	basePlain := loadFilledExampleWithArmoredAgeIdentity(t, k, passphrase)
	baseMeta := loadExampleBootstrapRule(t, k.recipient)

	validEnc := encryptWithMetadata(t, basePlain, k.recipient, baseMeta)
	opts := LoadOptions{
		Policy:        LoadPolicy{AllowedKeyTypes: []string{"age"}, AllowedRecipients: []string{k.recipient}},
		AgeIdentities: []string{k.identity},
	}
	if err := ValidateSOPSMetadata(validEnc, opts.Policy); err != nil {
		t.Fatalf("ValidateSOPSMetadata valid example: %v", err)
	}
	_, retained, err := DecryptForReload(validEnc, opts)
	if err != nil {
		t.Fatalf("DecryptForReload valid example: %v", err)
	}
	defer retained.Close()

	cases := []struct {
		name           string
		sectionHeader  string
		wantPathPrefix string
		forbidLeaks    []string
	}{
		{
			name:           "secrets",
			sectionHeader:  "\nsecrets:\n",
			wantPathPrefix: "secrets.",
			forbidLeaks:    []string{"sk-REPLACE_ME_EXAMPLE_API_KEY", "REPLACE_ME_K8S_BEARER_TOKEN", "qk-REPLACE_ME_SEARCH_API_KEY"},
		},
		{
			name:           "github",
			sectionHeader:  "\ngithub:\n",
			wantPathPrefix: "github.",
			forbidLeaks:    []string{"ghp_REPLACE_ME_GITHUB_TOKEN", "BEGIN OPENSSH PRIVATE KEY"},
		},
		{
			name:           "clients",
			sectionHeader:  "\nclients:\n",
			wantPathPrefix: "clients.",
			forbidLeaks:    []string{"sha256:0000000000000000000000000000000000000000000000000000000000000001"},
		},
		{
			name:           "aws",
			sectionHeader:  "\naws:\n",
			wantPathPrefix: "aws.",
			forbidLeaks:    []string{"us-east-1", "arn:aws:iam::123456789012:role/example-role"},
		},
		{
			name:           "hetzner",
			sectionHeader:  "\nhetzner:\n",
			wantPathPrefix: "hetzner.",
			forbidLeaks:    []string{"REPLACE_ME_HCLOUD_STAGING_TOKEN", "REPLACE_ME_HCLOUD_PROD_TOKEN"},
		},
		{
			name:           "cloudflare",
			sectionHeader:  "\ncloudflare:\n",
			wantPathPrefix: "cloudflare.",
			forbidLeaks:    []string{"REPLACE_ME_CLOUDFLARE_MINTING_TOKEN"},
		},
		{
			name:           "boxes",
			sectionHeader:  "\nboxes:\n",
			wantPathPrefix: "boxes.",
			forbidLeaks:    []string{"BEGIN OPENSSH PRIVATE KEY", "box1.example.internal"},
		},
		{
			name:           "ssh",
			sectionHeader:  "\nssh:\n",
			wantPathPrefix: "ssh.",
			forbidLeaks:    []string{"BEGIN OPENSSH PRIVATE KEY"},
		},
		{
			name:           "signing",
			sectionHeader:  "\nsigning:\n",
			wantPathPrefix: "signing.",
			forbidLeaks:    []string{"BEGIN OPENSSH PRIVATE KEY"},
		},
		{
			name:           "agent_identity",
			sectionHeader:  "\nagent_identity:\n",
			wantPathPrefix: "agent_identity.",
			forbidLeaks:    []string{"BEGIN PRIVATE KEY", "/var/lib/gateway/names", "ns_0123456789abcdef0123456789abcdef"},
		},
		{
			name:           "credential_groups",
			sectionHeader:  "\ncredential_groups:\n",
			wantPathPrefix: "credential_groups.",
			forbidLeaks:    []string{"github:contents:write acme/*@agent/{agent}/*"},
		},
		{
			name:           "access",
			sectionHeader:  "\naccess:\n",
			wantPathPrefix: "access.",
			forbidLeaks:    []string{"user:alice"},
		},
		{
			name:           "lifetimes",
			sectionHeader:  "\nlifetimes:\n",
			wantPathPrefix: "lifetimes.",
			forbidLeaks:    []string{"12h"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			misplaced := strings.Replace(string(basePlain), tc.sectionHeader, "\n# gateway-bootstrap"+tc.sectionHeader, 1)
			if misplaced == string(basePlain) {
				t.Fatalf("failed to inject # gateway-bootstrap above %q", tc.sectionHeader)
			}
			enc := encryptWithMetadata(t, []byte(misplaced), k.recipient, baseMeta)

			checkErr := func(caller string, err error) {
				t.Helper()
				if !errors.Is(err, ErrCleartextValue) {
					t.Fatalf("%s = %v, want ErrCleartextValue", caller, err)
				}
				var ce *CleartextValueError
				if !errors.As(err, &ce) {
					t.Fatalf("%s error %T does not unwrap to *CleartextValueError", caller, err)
				}
				if !strings.HasPrefix(ce.Path, tc.wantPathPrefix) {
					t.Fatalf("%s CleartextValueError.Path = %q, want prefix %q", caller, ce.Path, tc.wantPathPrefix)
				}
				for _, secret := range tc.forbidLeaks {
					if strings.Contains(err.Error(), secret) {
						t.Fatalf("%s leaked secret %q in error %q", caller, secret, err.Error())
					}
				}
			}

			checkErr("ValidateSOPSMetadata", ValidateSOPSMetadata(enc, opts.Policy))
			_, err := ParseBootstrapStatusPage(enc)
			checkErr("ParseBootstrapStatusPage", err)
			_, err = ParseBootstrapClientCACert(enc)
			checkErr("ParseBootstrapClientCACert", err)
			_, err = DecryptAndLoad(enc, opts)
			checkErr("DecryptAndLoad", err)
			_, _, err = retained.Reload(enc, opts)
			checkErr("Reload", err)
		})
	}
}

func TestSOPSCleartextAllowlist_EdgeCases(t *testing.T) {
	k := generateTestAgeKey(t)
	policy := LoadPolicy{AllowedKeyTypes: []string{"age"}, AllowedRecipients: []string{k.recipient}}
	basePlain := loadFilledExampleWithArmoredAgeIdentity(t, k, "edge-case-pass")
	baseMeta := loadExampleBootstrapRule(t, k.recipient)

	t.Run("idp.client_secret cleartext rejected without leaking value", func(t *testing.T) {
		const secret = "oidc-super-secret-value-98765"
		withSecret := strings.Replace(string(basePlain), "  client_id: gateway-main\n", "  client_id: gateway-main\n  client_secret: "+secret+"\n", 1)
		enc := encryptWithMetadata(t, []byte(withSecret), k.recipient, baseMeta)
		err := ValidateSOPSMetadata(enc, policy)
		var ce *CleartextValueError
		if !errors.Is(err, ErrCleartextValue) || !errors.As(err, &ce) || ce.Path != "idp.client_secret" {
			t.Fatalf("got %v, want CleartextValueError{Path: idp.client_secret}", err)
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("error leaked client_secret: %v", err)
		}
	})

	t.Run("idp.client_secret encrypted accepted", func(t *testing.T) {
		withSecret := strings.Replace(
			string(basePlain),
			"# gateway-bootstrap\nidp:\n",
			"idp:\n",
			1,
		)
		withSecret = strings.Replace(
			withSecret,
			"  issuer: https://idp.example.com\n",
			"  # gateway-bootstrap\n  issuer: https://idp.example.com\n",
			1,
		)
		withSecret = strings.Replace(
			withSecret,
			"  client_id: gateway-main\n",
			"  # gateway-bootstrap\n  client_id: gateway-main\n  client_secret: oidc-encrypted-secret\n",
			1,
		)
		enc := encryptWithMetadata(t, []byte(withSecret), k.recipient, baseMeta)
		if err := ValidateSOPSMetadata(enc, policy); err != nil {
			t.Fatalf("ValidateSOPSMetadata with encrypted idp.client_secret: %v", err)
		}
		if _, err := ParseBootstrapStatusPage(enc); err != nil {
			t.Fatalf("ParseBootstrapStatusPage with encrypted idp.client_secret: %v", err)
		}
	})

	t.Run("inline PEM in cleartext listen and status_page cert and key rejected", func(t *testing.T) {
		const secretMarker = "INLINE-TLS-KEY-MATERIAL-DO-NOT-LEAK"
		inlinePEM := "|\n    -----BEGIN EC PRIVATE KEY-----\n    " + secretMarker + "\n    -----END EC PRIVATE KEY-----\n"

		for _, tc := range []struct {
			name     string
			oldLine  string
			newLine  string
			wantPath string
		}{
			{"listen.cert", "  cert: /etc/gateway/tls/gateway.crt\n", "  cert: " + inlinePEM, "listen.cert"},
			{"listen.key", "  key: /etc/gateway/tls/gateway.key\n", "  key: " + inlinePEM, "listen.key"},
			{"status_page.cert", "  cert: /etc/gateway/tls/ui.crt\n", "  cert: " + inlinePEM, "status_page.cert"},
			{"status_page.key", "  key: /etc/gateway/tls/ui.key\n", "  key: " + inlinePEM, "status_page.key"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				modified := strings.Replace(string(basePlain), tc.oldLine, tc.newLine, 1)
				if modified == string(basePlain) {
					t.Fatalf("placeholder %q not found", tc.oldLine)
				}
				enc := encryptWithMetadata(t, []byte(modified), k.recipient, baseMeta)
				for _, caller := range []struct {
					name string
					err  error
				}{
					{"ValidateSOPSMetadata", ValidateSOPSMetadata(enc, policy)},
					{"ParseBootstrapStatusPage", func() error { _, e := ParseBootstrapStatusPage(enc); return e }()},
				} {
					var ce *CleartextValueError
					if !errors.Is(caller.err, ErrCleartextValue) || !errors.As(caller.err, &ce) || ce.Path != tc.wantPath {
						t.Fatalf("%s got %v, want CleartextValueError{Path: %s}", caller.name, caller.err, tc.wantPath)
					}
					if strings.Contains(caller.err.Error(), secretMarker) || strings.Contains(caller.err.Error(), "BEGIN EC PRIVATE KEY") {
						t.Fatalf("%s error leaked inline PEM: %v", caller.name, caller.err)
					}
				}
			})
		}
	})

	t.Run("age_identity requires armored age header and rejects plaintext secret keys", func(t *testing.T) {
		const (
			rawAgeKey   = "AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ"
			rawPQAgeKey = "AGE-SECRET-KEY-PQ-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ"
			plainCanary = "ARBITRARY-AGE-IDENTITY-SECRET-CANARY"
			armorHeader = "-----BEGIN AGE ENCRYPTED FILE-----"
			armorFooter = "-----END AGE ENCRYPTED FILE-----"
		)
		cases := []struct {
			name   string
			val    string
			canary string
		}{
			{
				name:   "plaintext X25519 age secret key",
				val:    rawAgeKey + "\n",
				canary: rawAgeKey,
			},
			{
				name:   "plaintext hybrid PQ age secret key",
				val:    rawPQAgeKey + "\n",
				canary: rawPQAgeKey,
			},
			{
				name:   "armored header smuggling AGE-SECRET-KEY",
				val:    "|\n  " + armorHeader + "\n  " + rawAgeKey + "\n  " + armorFooter + "\n",
				canary: rawAgeKey,
			},
			{
				name:   "arbitrary cleartext scalar without armor header",
				val:    plainCanary + "\n",
				canary: plainCanary,
			},
			{
				name:   "non-string scalar",
				val:    "12345\n",
				canary: "12345",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				// Replace the armored age_identity block in basePlain with the bad value.
				idx := strings.Index(string(basePlain), "\nage_identity:")
				if idx < 0 {
					t.Fatal("basePlain missing age_identity")
				}
				nextSection := strings.Index(string(basePlain)[idx+1:], "\n# Named sets")
				if nextSection < 0 {
					t.Fatal("basePlain missing section after age_identity")
				}
				modified := string(basePlain)[:idx] + "\nage_identity: " + tc.val + string(basePlain)[idx+1+nextSection:]
				enc := encryptWithMetadata(t, []byte(modified), k.recipient, baseMeta)
				for _, caller := range []struct {
					name string
					err  error
				}{
					{"ValidateSOPSMetadata", ValidateSOPSMetadata(enc, policy)},
					{"ParseBootstrapStatusPage", func() error { _, e := ParseBootstrapStatusPage(enc); return e }()},
				} {
					var ce *CleartextValueError
					if !errors.Is(caller.err, ErrCleartextValue) || !errors.As(caller.err, &ce) || ce.Path != "age_identity" {
						t.Fatalf("%s got %v, want CleartextValueError{Path: age_identity}", caller.name, caller.err)
					}
					if strings.Contains(caller.err.Error(), tc.canary) {
						t.Fatalf("%s leaked %q: %v", caller.name, tc.canary, caller.err)
					}
				}
			})
		}
	})

	t.Run("structural scalars, dot-key spoofing, fake ENC, and tagged null", func(t *testing.T) {
		const leaked = "SENSITIVE_CANARY_VALUE_42"
		badCases := []struct {
			name     string
			yaml     string
			wantPath string
		}{
			{
				name:     "cleartext boolean outside allowlist",
				yaml:     "instance: gw1\ngithub:\n  push:\n    deny_github_dir: true\n",
				wantPath: "github.push.deny_github_dir",
			},
			{
				name:     "cleartext number outside allowlist",
				yaml:     "instance: gw1\nboxes:\n  box1:\n    port: 22\n",
				wantPath: "boxes.box1.port",
			},
			{
				name:     "dot-in-key spoofing agent_identity.ca_cert",
				yaml:     "\"agent_identity.ca_cert\": " + leaked + "\n",
				wantPath: `"agent_identity.ca_cert"`,
			},
			{
				name:     "bracket-in-key spoofing unlock[0]",
				yaml:     "\"unlock[0]\": " + leaked + "\n",
				wantPath: `"unlock[0]"`,
			},
			{
				name:     "nested keys containing dot and bracket are quoted",
				yaml:     "secrets:\n  \"api.example.com\":\n    - \"token[0]\": " + leaked + "\n",
				wantPath: `secrets."api.example.com"[0]."token[0]"`,
			},
			{
				name:     "nested mapping inside unlock list",
				yaml:     "unlock:\n  - secret: " + leaked + "\n",
				wantPath: "unlock[0].secret",
			},
			{
				name:     "unknown key under idp",
				yaml:     "idp:\n  extra: " + leaked + "\n",
				wantPath: "idp.extra",
			},
			{
				name:     "fake ENC without data field",
				yaml:     "github:\n  token: ENC[" + leaked + "]\n",
				wantPath: "github.token",
			},
			{
				name:     "fake ENC with trailing secret inside brackets",
				yaml:     "github:\n  token: \"ENC[AES256_GCM,data:x] " + leaked + " ]\"\n",
				wantPath: "github.token",
			},
			{
				name:     "explicit !!null tag hiding cleartext payload",
				yaml:     "github:\n  token: !!null \"" + leaked + "\"\n",
				wantPath: "github.token",
			},
		}

		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := ParseBootstrapStatusPage([]byte(tc.yaml))
				var ce *CleartextValueError
				if !errors.Is(err, ErrCleartextValue) || !errors.As(err, &ce) || ce.Path != tc.wantPath {
					t.Fatalf("ParseBootstrapStatusPage(%s) = %v, want CleartextValueError{Path: %q}", tc.name, err, tc.wantPath)
				}
				if strings.Contains(err.Error(), leaked) {
					t.Fatalf("error leaked secret %q: %v", leaked, err)
				}
			})
		}

		// Standard null, empty string, and empty containers outside allowlist are accepted
		// because SOPS leaves nil/""/empty containers unencrypted and they hold no secrets.
		okYAML := []byte(`instance: gw1
status_page:
  addr: 127.0.0.1:8444
  cert: /etc/gateway/ui.crt
  key: /etc/gateway/ui.key
idp:
  issuer: https://idp.example.com
  client_id: gw1
  username_claim_unique: true
github:
  token: ""
  api_base_url: null
  host_keys: []
  push: {}
secrets: ~
`)
		if _, err := ParseBootstrapStatusPage(okYAML); err != nil {
			t.Fatalf("ParseBootstrapStatusPage valid null/empty/bool = %v", err)
		}
	})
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

func TestSOPSRuleVariantsEvaluatedOnResultingFile(t *testing.T) {
	k := generateTestAgeKey(t)
	opts := LoadOptions{
		Policy:        LoadPolicy{AllowedKeyTypes: []string{"age"}, AllowedRecipients: []string{k.recipient}},
		AgeIdentities: []string{k.identity},
	}
	basePlain := loadFilledExampleWithArmoredAgeIdentity(t, k, "variant-pass")
	bootstrapRegex := loadExampleBootstrapRule(t, k.recipient).UnencryptedCommentRegex

	t.Run("mac_only_encrypted accepted when only allowlisted fields are cleartext", func(t *testing.T) {
		enc := encryptWithMetadata(t, basePlain, k.recipient, sops.Metadata{
			UnencryptedCommentRegex: bootstrapRegex,
			MACOnlyEncrypted:        true,
		})
		if err := ValidateSOPSMetadata(enc, opts.Policy); err != nil {
			t.Fatalf("ValidateSOPSMetadata(mac_only_encrypted): %v", err)
		}
		if _, err := DecryptAndLoad(enc, opts); err != nil {
			t.Fatalf("DecryptAndLoad(mac_only_encrypted): %v", err)
		}
	})

	t.Run("mac_only_encrypted rejected when secret is cleartext", func(t *testing.T) {
		misplaced := strings.Replace(string(basePlain), "\nsecrets:\n", "\n# gateway-bootstrap\nsecrets:\n", 1)
		enc := encryptWithMetadata(t, []byte(misplaced), k.recipient, sops.Metadata{
			UnencryptedCommentRegex: bootstrapRegex,
			MACOnlyEncrypted:        true,
		})
		if err := ValidateSOPSMetadata(enc, opts.Policy); !errors.Is(err, ErrCleartextValue) {
			t.Fatalf("got %v, want ErrCleartextValue", err)
		}
	})

	t.Run("unencrypted_suffix accepted when no non-bootstrap key uses it", func(t *testing.T) {
		enc := encryptWithMetadata(t, basePlain, k.recipient, sops.Metadata{
			UnencryptedSuffix: "_unencrypted",
		})
		if err := ValidateSOPSMetadata(enc, opts.Policy); err != nil {
			t.Fatalf("ValidateSOPSMetadata(unencrypted_suffix clean): %v", err)
		}
	})

	t.Run("unencrypted_suffix rejected when non-bootstrap key matches suffix", func(t *testing.T) {
		withSuffix := strings.Replace(string(basePlain), "  example-api:\n", "  example-api_unencrypted:\n", 1)
		enc := encryptWithMetadata(t, []byte(withSuffix), k.recipient, sops.Metadata{
			UnencryptedSuffix: "_unencrypted",
		})
		var ce *CleartextValueError
		err := ValidateSOPSMetadata(enc, opts.Policy)
		if !errors.Is(err, ErrCleartextValue) || !errors.As(err, &ce) || !strings.HasPrefix(ce.Path, "secrets.example-api_unencrypted.") {
			t.Fatalf("got %v, want CleartextValueError under secrets.example-api_unencrypted", err)
		}
		if strings.Contains(err.Error(), "sk-REPLACE_ME_EXAMPLE_API_KEY") {
			t.Fatalf("error leaked secret: %v", err)
		}
	})

	t.Run("encrypted_regex leaving non-bootstrap keys cleartext rejected", func(t *testing.T) {
		enc := encryptWithMetadata(t, basePlain, k.recipient, sops.Metadata{
			EncryptedRegex: "^(token|ca_key|value)$",
		})
		if err := ValidateSOPSMetadata(enc, opts.Policy); !errors.Is(err, ErrCleartextValue) {
			t.Fatalf("got %v, want ErrCleartextValue", err)
		}
	})

	t.Run("encrypted_regex encrypting everything outside allowlist accepted", func(t *testing.T) {
		enc := encryptWithMetadata(t, basePlain, k.recipient, sops.Metadata{
			EncryptedRegex: ".*",
		})
		if err := ValidateSOPSMetadata(enc, opts.Policy); err != nil {
			t.Fatalf("ValidateSOPSMetadata(encrypted_regex .*): %v", err)
		}
	})

	t.Run("unencrypted_regex matching only allowlisted keys accepted", func(t *testing.T) {
		enc := encryptWithMetadata(t, basePlain, k.recipient, sops.Metadata{
			UnencryptedRegex: "^(instance|ca_cert|age_identity)$",
		})
		if err := ValidateSOPSMetadata(enc, opts.Policy); err != nil {
			t.Fatalf("ValidateSOPSMetadata(unencrypted_regex safe): %v", err)
		}
	})

	t.Run("unencrypted_regex colliding with secret named idp rejected", func(t *testing.T) {
		colliding := strings.NewReplacer(
			"  example-api:\n", "  idp:\n",
			"token:use example-api", "token:use idp",
		).Replace(string(basePlain))
		enc := encryptWithMetadata(t, []byte(colliding), k.recipient, sops.Metadata{
			UnencryptedRegex: "^(instance|listen|status_page|idp|unlock|age_identity|ca_cert)$",
		})
		var ce *CleartextValueError
		err := ValidateSOPSMetadata(enc, opts.Policy)
		if !errors.Is(err, ErrCleartextValue) || !errors.As(err, &ce) || !strings.HasPrefix(ce.Path, "secrets.idp.") {
			t.Fatalf("got %v, want CleartextValueError under secrets.idp", err)
		}
		if strings.Contains(err.Error(), "sk-REPLACE_ME_EXAMPLE_API_KEY") {
			t.Fatalf("error leaked secret: %v", err)
		}
	})

	t.Run("encrypted_comment_regex leaving non-bootstrap keys cleartext rejected", func(t *testing.T) {
		marked := strings.Replace(string(basePlain), "  token: ghp_REPLACE_ME_GITHUB_TOKEN", "  # encrypt-me\n  token: ghp_REPLACE_ME_GITHUB_TOKEN", 1)
		enc := encryptWithMetadata(t, []byte(marked), k.recipient, sops.Metadata{
			EncryptedCommentRegex: `^\s*encrypt-me\s*$`,
		})
		if err := ValidateSOPSMetadata(enc, opts.Policy); !errors.Is(err, ErrCleartextValue) {
			t.Fatalf("got %v, want ErrCleartextValue", err)
		}
	})

	t.Run("encrypted_comment_regex encrypting all non-bootstrap sections accepted", func(t *testing.T) {
		minimalPlain := []byte(`instance: main
listen:
  addr: 127.0.0.1:8443
  cert: /etc/gateway/tls/gateway.crt
  key: /etc/gateway/tls/gateway.key
status_page:
  addr: 127.0.0.1:8444
  cert: /etc/gateway/tls/ui.crt
  key: /etc/gateway/tls/ui.key
idp:
  issuer: https://idp.example.com
  client_id: gateway-main
# encrypt-me
lifetimes:
  access: 12h
# encrypt-me
github:
  token: ghp_secret
`)
		enc := encryptWithMetadata(t, minimalPlain, k.recipient, sops.Metadata{
			EncryptedCommentRegex: `^\s*encrypt-me\s*$`,
		})
		if err := ValidateSOPSMetadata(enc, opts.Policy); err != nil {
			t.Fatalf("ValidateSOPSMetadata(encrypted_comment_regex clean): %v", err)
		}
	})
}

func TestSOPSCleartextAllowlist_MatchesBootstrapStructs(t *testing.T) {
	// Ensure every YAML field in ListenConfig, StatusPageConfig, and IDPConfig
	// (except the explicitly excluded idp.client_secret) is listed in
	// sopsCleartextAllowlist so new bootstrap fields cannot silently drift.
	checkStruct := func(section string, typ reflect.Type, excluded map[string]bool) {
		for i := range typ.NumField() {
			tag := strings.Split(typ.Field(i).Tag.Get("yaml"), ",")[0]
			if tag == "" || tag == "-" {
				continue
			}
			kind := lookupCleartextAllowlist([]yamlPathSegment{{key: section}, {key: tag}})
			if excluded[tag] {
				if kind != cleartextDisallowed {
					t.Errorf("%s.%s must be excluded from sopsCleartextAllowlist", section, tag)
				}
				continue
			}
			if kind == cleartextDisallowed {
				t.Errorf("%s.%s missing from sopsCleartextAllowlist", section, tag)
			}
		}
	}

	checkStruct("listen", reflect.TypeFor[ListenConfig](), nil)
	checkStruct("status_page", reflect.TypeFor[StatusPageConfig](), nil)
	checkStruct("idp", reflect.TypeFor[IDPConfig](), map[string]bool{"client_secret": true})
}

func TestSOPSCleartextAllowlist_ForgedENCScalarRejectedAfterDecrypt(t *testing.T) {
	k := generateTestAgeKey(t)
	basePlain := loadFilledExampleWithArmoredAgeIdentity(t, k, "forged-enc-pass")
	baseMeta := loadExampleBootstrapRule(t, k.recipient)
	opts := LoadOptions{
		Policy:        LoadPolicy{AllowedKeyTypes: []string{"age"}, AllowedRecipients: []string{k.recipient}},
		AgeIdentities: []string{k.identity},
	}

	validEnc := encryptWithMetadata(t, basePlain, k.recipient, baseMeta)
	_, retained, err := DecryptForReload(validEnc, opts)
	if err != nil {
		t.Fatalf("DecryptForReload valid example: %v", err)
	}
	defer retained.Close()

	const forgedSecret = "ghp_REALTOKEN"
	const forgedValue = "ENC[AES256_GCM,data:" + forgedSecret + ",iv:a,tag:b,type:str]"

	// A misplaced # gateway-bootstrap marker above github.token with a value shaped
	// like SOPS ENC[...] passes pre-decryption shape checks, but post-decryption
	// verification must reject it on every decrypt/reload path without leaking it.
	forgedPlain := strings.Replace(
		string(basePlain),
		"  token: ghp_REPLACE_ME_GITHUB_TOKEN\n",
		"  # gateway-bootstrap\n  token: \""+forgedValue+"\"\n",
		1,
	)
	if forgedPlain == string(basePlain) {
		t.Fatal("failed to inject forged ENC github.token")
	}
	forgedEnc := encryptWithMetadata(t, []byte(forgedPlain), k.recipient, baseMeta)
	if !strings.Contains(string(forgedEnc), forgedSecret) {
		t.Fatal("expected SOPS to leave forged ENC value unencrypted in fixture")
	}

	checkRejected := func(caller string, err error) {
		t.Helper()
		var ce *CleartextValueError
		if !errors.Is(err, ErrCleartextValue) || !errors.As(err, &ce) || ce.Path != "github.token" {
			t.Fatalf("%s = %v, want CleartextValueError{Path: github.token}", caller, err)
		}
		if strings.Contains(err.Error(), forgedSecret) || strings.Contains(err.Error(), forgedValue) {
			t.Fatalf("%s leaked forged secret: %v", caller, err)
		}
	}

	_, err = DecryptAndLoad(forgedEnc, opts)
	checkRejected("DecryptAndLoad", err)

	_, r2, err := DecryptForReload(forgedEnc, opts)
	r2.Close()
	checkRejected("DecryptForReload", err)

	_, _, err = retained.Reload(forgedEnc, opts)
	checkRejected("Reload", err)

	// Even when genuinely encrypted by SOPS, a non-allowlisted scalar whose
	// decrypted plaintext still starts with ENC[ must also be rejected.
	encryptedENCPlain := strings.Replace(
		string(basePlain),
		"  token: ghp_REPLACE_ME_GITHUB_TOKEN\n",
		"  token: \""+forgedValue+"\"\n",
		1,
	)
	encryptedENCEnc := encryptWithMetadata(t, []byte(encryptedENCPlain), k.recipient, baseMeta)
	if strings.Contains(string(encryptedENCEnc), forgedSecret) {
		t.Fatal("expected SOPS to encrypt github.token without bootstrap marker")
	}
	_, err = DecryptAndLoad(encryptedENCEnc, opts)
	checkRejected("DecryptAndLoad(encrypted ENC plaintext)", err)
	_, _, err = retained.Reload(encryptedENCEnc, opts)
	checkRejected("Reload(encrypted ENC plaintext)", err)

	// An encrypted inline PEM in listen.key is not allowed in cleartext, but must
	// still succeed after SOPS actually decrypts it.
	inlineKey := "|\n    -----BEGIN EC PRIVATE KEY-----\n    MHcCAQEEIExampleEncryptedListenKeyMaterial\n    -----END EC PRIVATE KEY-----\n"
	withEncryptedInlineKey := strings.Replace(
		string(basePlain),
		"# gateway-bootstrap\nlisten:\n",
		"listen:\n",
		1,
	)
	withEncryptedInlineKey = strings.Replace(
		withEncryptedInlineKey,
		"  key: /etc/gateway/tls/gateway.key\n",
		"  key: "+inlineKey,
		1,
	)
	encInlineKey := encryptWithMetadata(t, []byte(withEncryptedInlineKey), k.recipient, baseMeta)
	if _, err := DecryptAndLoad(encInlineKey, opts); err != nil {
		t.Fatalf("DecryptAndLoad with encrypted inline listen.key: %v", err)
	}
}

// SOPS stores an encrypted comment inside a sequence as an extra item and
// restores it on decrypt; a comment above a list-of-mappings item must not make
// a valid config look like it holds cleartext.
func TestSOPSCleartextAllowlist_CommentInEncryptedSequenceLoads(t *testing.T) {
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
