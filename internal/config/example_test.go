package config

import (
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
	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

func loadFilledExampleGatewayYAML(t *testing.T) []byte {
	t.Helper()

	raw, err := os.ReadFile(filepath.Join("..", "..", "examples", "gateway.yaml"))
	if err != nil {
		t.Fatalf("read examples/gateway.yaml: %v", err)
	}

	sshHostKey, _ := testSSHPrivateKeyPEM(t)
	sshCAKey, _ := testSSHPrivateKeyPEM(t)
	githubSSHKey, _ := testSSHPrivateKeyPEM(t)
	signingKey, _ := testSSHPrivateKeyPEM(t)
	box1AgentKey, _ := testSSHPrivateKeyPEM(t)
	k8sCAPEM := testSelfSignedCAPEM(t)

	replacements := []struct {
		placeholder string
		value       string
	}{
		{"    REPLACE_ME_SSH_HOST_ED25519_PRIVATE_KEY", indentBlock(sshHostKey, "    ")},
		{"    REPLACE_ME_SSH_CA_ED25519_PRIVATE_KEY", indentBlock(sshCAKey, "    ")},
		{"    REPLACE_ME_GITHUB_SSH_PRIVATE_KEY", indentBlock(githubSSHKey, "    ")},
		{"    REPLACE_ME_SIGNING_ED25519_PRIVATE_KEY", indentBlock(signingKey, "    ")},
		{"          REPLACE_ME_BOX1_AGENT_SSH_PRIVATE_KEY", indentBlock(box1AgentKey, "          ")},
		{"          REPLACE_ME_K8S_CA_CERT_PEM", indentBlock(k8sCAPEM, "          ")},
	}

	filled := string(raw)
	for _, r := range replacements {
		if !strings.Contains(filled, r.placeholder) {
			t.Fatalf("examples/gateway.yaml missing expected placeholder %q", strings.TrimSpace(r.placeholder))
		}
		filled = strings.Replace(filled, r.placeholder, r.value, 1)
	}
	return []byte(filled)
}

func indentBlock(pemText, prefix string) string {
	lines := strings.Split(strings.TrimRight(pemText, "\n"), "\n")
	for i := range lines {
		lines[i] = prefix + lines[i]
	}
	return strings.Join(lines, "\n")
}

func TestExampleGatewayConfigValid(t *testing.T) {
	filled := loadFilledExampleGatewayYAML(t)

	cfg, err := ParseStrict(filled)
	if err != nil {
		t.Fatalf("ParseStrict(examples/gateway.yaml) failed: %v", err)
	}

	if cfg.Instance != "main" {
		t.Errorf("instance = %q, want main", cfg.Instance)
	}
	if cfg.SSH.Addr == "" || cfg.SSH.HostKey == "" || cfg.SSH.CAKey == "" {
		t.Errorf("expected ssh section to be populated")
	}
	if len(cfg.Clients) < 2 {
		t.Errorf("expected multiple example clients, got %d", len(cfg.Clients))
	}
	if len(cfg.Unlock) == 0 {
		t.Errorf("expected unlock principals to be populated")
	}
	if cfg.Signing.Key == "" {
		t.Errorf("expected signing.key to be populated")
	}
	if len(cfg.Boxes) == 0 {
		t.Errorf("expected boxes to be populated")
	}
	for name, box := range cfg.Boxes {
		if _, _, _, _, err := ssh.ParseAuthorizedKey([]byte(box.HostKey)); err != nil {
			t.Errorf("boxes.%s.host_key is not a valid SSH public key: %v", name, err)
		}
	}
	for i, hk := range cfg.GitHub.HostKeys {
		if _, _, _, _, err := ssh.ParseAuthorizedKey([]byte(hk)); err != nil {
			t.Errorf("github.host_keys[%d] is not a valid SSH public key: %v", i, err)
		}
	}
	if len(cfg.Secrets) < 3 {
		t.Errorf("expected at least 3 example secrets, got %d", len(cfg.Secrets))
	}

	// Verify example ACL rules: auto-approved blanket read and scoped agent branch write.
	readPair, err := grants.ParsePair("github:read", "other/repo", nil)
	if err != nil {
		t.Fatalf("parse read pair: %v", err)
	}
	if !cfg.IsAutoApprovedPair(readPair) {
		t.Errorf("expected github:read * group to auto-approve other/repo")
	}

	writePair, err := grants.ParsePair("github:write", "acme/widgets@agent/sess1/fix", nil)
	if err != nil {
		t.Fatalf("parse write pair: %v", err)
	}
	if cfg.IsAutoApprovedPair(writePair) {
		t.Errorf("expected github:write acme/widgets@agent/... to require approval")
	}
	if !cfg.CanApprovePair("alice", nil, writePair) {
		t.Errorf("expected user:alice to be allowed to approve acme/widgets@agent/...")
	}

	k8sPair, err := grants.ParsePair("token:use", "internal-k8s@https://k8s.example.internal:6443", nil)
	if err != nil {
		t.Fatalf("parse internal-k8s pair: %v", err)
	}
	if cfg.IsAutoApprovedPair(k8sPair) || !cfg.CanApprovePair("alice", nil, k8sPair) {
		t.Error("internal-k8s must require approval and allow Alice to approve")
	}

	// Verify per-project Hetzner Cloud and per-scope Cloudflare ACL rules.
	hcloudCat := &grants.Catalog{HetznerProjects: map[string][]string{"staging": nil, "prod": nil}}
	hcloudStagingPair, err := grants.ParsePair("hcloud:read", "staging", hcloudCat)
	if err != nil {
		t.Fatalf("parse hcloud-staging pair: %v", err)
	}
	if !cfg.IsAutoApprovedPair(hcloudStagingPair) {
		t.Errorf("expected hcloud:read staging to be auto-approved")
	}

	hcloudProdPair, err := grants.ParsePair("hcloud:write", "prod", hcloudCat)
	if err != nil {
		t.Fatalf("parse hcloud-prod pair: %v", err)
	}
	if cfg.IsAutoApprovedPair(hcloudProdPair) {
		t.Errorf("expected hcloud:write prod to require approval")
	}
	if !cfg.CanApprovePair("alice", nil, hcloudProdPair) {
		t.Errorf("expected user:alice to be allowed to approve hcloud-prod")
	}

	if cfg.Cloudflare == nil || len(cfg.Cloudflare.Scopes) != 2 || len(cfg.Cloudflare.EgressIPs) == 0 {
		t.Fatalf("expected a cloudflare section with two scopes, got %+v", cfg.Cloudflare)
	}
	cfCat := &grants.Catalog{CloudflareScopes: map[string]struct{}{"dns-edit": {}, "workers": {}}}
	for _, pair := range [][2]string{
		{"cloudflare:dns-edit", "example.com"},
		{"cloudflare:workers", "account"},
	} {
		cfPair, err := grants.ParsePair(pair[0], pair[1], cfCat)
		if err != nil {
			t.Fatalf("parse %s pair: %v", pair, err)
		}
		if cfg.IsAutoApprovedPair(cfPair) {
			t.Errorf("expected %s to require approval", pair)
		}
		if !cfg.CanApprovePair("alice", nil, cfPair) {
			t.Errorf("expected user:alice to be allowed to approve %s", pair)
		}
	}
	otherZone, err := grants.ParsePair("cloudflare:dns-edit", "example.org", cfCat)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.CanApprovePair("alice", nil, otherZone) {
		t.Errorf("expected cloudflare:dns-edit example.org to be outside every rule")
	}
}

func TestExampleSOPSRulesBootstrapAndDecrypt(t *testing.T) {
	// A secret name can collide with a top-level bootstrap key.
	filled := []byte(strings.NewReplacer(
		"  example-api:\n", "  idp:\n",
		"token:use example-api", "token:use idp",
	).Replace(string(loadFilledExampleGatewayYAML(t))))

	rawSOPS, err := os.ReadFile(filepath.Join("..", "..", "examples", ".sops.yaml"))
	if err != nil {
		t.Fatalf("read examples/.sops.yaml: %v", err)
	}

	instKey := generateTestAgeKey(t)
	symRecipient := realSymRecipient()
	const passphrase = "example-test-unlock-passphrase"

	sopsYAML := string(rawSOPS)
	const agePlaceholder = "age1REPLACE_ME_INSTANCE_AGE_PUBLIC_KEY"
	const symPlaceholder = "age1sym1REPLACE_ME_PASSPHRASE_SYM_RECIPIENT"
	if !strings.Contains(sopsYAML, agePlaceholder) {
		t.Fatalf("examples/.sops.yaml missing %q", agePlaceholder)
	}
	if !strings.Contains(sopsYAML, symPlaceholder) {
		t.Fatalf("examples/.sops.yaml missing %q", symPlaceholder)
	}
	sopsYAML = strings.Replace(sopsYAML, agePlaceholder, instKey.recipient, 1)
	sopsYAML = strings.Replace(sopsYAML, symPlaceholder, symRecipient, 1)

	tmpDir := t.TempDir()
	sopsConfPath := filepath.Join(tmpDir, ".sops.yaml")
	if err := os.WriteFile(sopsConfPath, []byte(sopsYAML), 0o600); err != nil {
		t.Fatalf("write temp .sops.yaml: %v", err)
	}

	rule, err := sopsconfig.LoadCreationRuleForFile(sopsConfPath, filepath.Join(tmpDir, "gateway.sops.yaml"), nil)
	if err != nil {
		t.Fatalf("LoadCreationRuleForFile(examples/.sops.yaml): %v", err)
	}
	if len(rule.KeyGroups) != 2 || rule.ShamirThreshold != 2 {
		t.Fatalf("got %d key groups with threshold %d, want 2 groups with threshold 2", len(rule.KeyGroups), rule.ShamirThreshold)
	}

	// Build a SOPS tree using the exact rule from examples/.sops.yaml.
	store := sopsyaml.NewStore(&sopsconfig.YAMLStoreConfig{})
	branches, err := store.LoadPlainFile(filled)
	if err != nil {
		t.Fatalf("LoadPlainFile: %v", err)
	}

	// Replace sym MasterKey with Recipient-only MasterKey so symEncryptKeyService encrypts it in-process.
	keyGroups := make([]sops.KeyGroup, len(rule.KeyGroups))
	for i, grp := range rule.KeyGroups {
		for _, mk := range grp {
			if mk.ToString() == symRecipient {
				keyGroups[i] = append(keyGroups[i], &sopsage.MasterKey{Recipient: symRecipient})
			} else {
				keyGroups[i] = append(keyGroups[i], mk)
			}
		}
	}

	tree := sops.Tree{
		Branches: branches,
		Metadata: sops.Metadata{
			KeyGroups:               keyGroups,
			ShamirThreshold:         rule.ShamirThreshold,
			UnencryptedRegex:        rule.UnencryptedRegex,
			UnencryptedCommentRegex: rule.UnencryptedCommentRegex,
			EncryptedRegex:          rule.EncryptedRegex,
			LastModified:            time.Now().UTC(),
			Version:                 "3.13.3",
		},
	}

	ks := keyservice.NewCustomLocalClient(&symEncryptKeyService{
		symPassphrases: map[string]string{symRecipient: passphrase},
	})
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
		t.Fatalf("encrypt MAC: %v", err)
	}
	encryptedYAML, err := store.EmitEncryptedFile(tree)
	if err != nil {
		t.Fatalf("EmitEncryptedFile: %v", err)
	}

	// 1. Pre-unlock bootstrap fields must remain readable without decryption.
	bs, err := ParseBootstrapStatusPage(encryptedYAML)
	if err != nil {
		t.Fatalf("ParseBootstrapStatusPage failed on SOPS-encrypted example: %v", err)
	}
	if bs.Instance != "main" {
		t.Errorf("bootstrap instance = %q, want main", bs.Instance)
	}
	if bs.ListenAddr == "" || bs.ListenCert == "" || bs.ListenKey == "" {
		t.Errorf("bootstrap listen fields incomplete: %+v", bs)
	}
	if bs.Addr == "" || bs.Cert == "" || bs.Key == "" || bs.BaseURL == "" || bs.UIClientID == "" {
		t.Errorf("bootstrap status_page fields incomplete: %+v", bs)
	}
	if bs.Issuer == "" || bs.GroupsClaim == "" || bs.GroupsScope == "" || bs.UsernameClaim == "" || !bs.UsernameClaimUnique {
		t.Errorf("bootstrap idp fields incomplete: %+v", bs)
	}
	if len(bs.UnlockPrincipals) == 0 {
		t.Errorf("bootstrap unlock principals empty")
	}

	hasSym, err := HasSymRecipient(encryptedYAML)
	if err != nil || !hasSym {
		t.Fatalf("HasSymRecipient = (%v, %v), want (true, nil)", hasSym, err)
	}

	// 2. Secrets, private keys, client hashes, and ACLs must be encrypted.
	encText := string(encryptedYAML)
	mustBeEncrypted := []string{
		"ghp_REPLACE_ME_GITHUB_TOKEN",
		"sk-REPLACE_ME_EXAMPLE_API_KEY",
		"REPLACE_ME_K8S_BEARER_TOKEN",
		"qk-REPLACE_ME_SEARCH_API_KEY",
		"REPLACE_ME_HCLOUD_STAGING_TOKEN",
		"REPLACE_ME_HCLOUD_PROD_TOKEN",
		"REPLACE_ME_HCLOUD_PROD_RO_TOKEN",
		"REPLACE_ME_CF_DNS_EXAMPLE_COM_TOKEN",
		"REPLACE_ME_CF_WORKERS_TOKEN",
		"sha256:0000000000000000000000000000000000000000000000000000000000000001",
		"BEGIN OPENSSH PRIVATE KEY",
		"BEGIN CERTIFICATE",
		"github:write acme/*@agent/*",
	}
	for _, secret := range mustBeEncrypted {
		if strings.Contains(encText, secret) {
			t.Errorf("encrypted example unexpectedly contains plaintext %q", secret)
		}
	}

	// 3. Instance age key alone triggers locked startup (ErrPassphraseRequired).
	policy := LoadPolicy{
		AllowedKeyTypes:    []string{"age"},
		AllowedRecipients:  []string{instKey.recipient, symRecipient},
		MinKeyGroups:       2,
		MinShamirThreshold: 2,
	}
	_, err = DecryptAndLoad(encryptedYAML, LoadOptions{
		Policy:        policy,
		AgeIdentities: []string{instKey.identity},
		Providers:     []IdentityProvider{PassphraseIdentityProvider{}},
	})
	if !errors.Is(err, ErrPassphraseRequired) {
		t.Fatalf("expected ErrPassphraseRequired with age key only, got: %v", err)
	}

	// 4. Instance age key + passphrase decrypts and validates cleanly.
	cfg, err := DecryptAndLoad(encryptedYAML, LoadOptions{
		Policy:        policy,
		AgeIdentities: []string{instKey.identity},
		Providers:     []IdentityProvider{PassphraseIdentityProvider{}},
		Passphrase:    passphrase,
	})
	if err != nil {
		t.Fatalf("DecryptAndLoad with age key + passphrase failed: %v", err)
	}
	if cfg.Instance != "main" {
		t.Errorf("decrypted instance = %q, want main", cfg.Instance)
	}
	if got := cfg.Secrets["idp"].Value; got != "sk-REPLACE_ME_EXAMPLE_API_KEY" {
		t.Errorf("decrypted secret named idp = %q, want example API key", got)
	}
}
