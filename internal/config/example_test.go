package config

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/aes"
	sopsconfig "github.com/getsops/sops/v3/config"
	"github.com/getsops/sops/v3/keyservice"
	sopsyaml "github.com/getsops/sops/v3/stores/yaml"
	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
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

	clientCA, err := agentpki.GenerateCA("example client CA", time.Now(), agentpki.DefaultCAValidity)
	if err != nil {
		t.Fatal(err)
	}

	replacements := []struct {
		placeholder string
		value       string
	}{
		{"    REPLACE_ME_CLIENT_CA_CERT_PEM", indentBlock(string(clientCA.CertPEM), "    ")},
		{"    REPLACE_ME_CLIENT_CA_KEY_PEM", indentBlock(string(clientCA.KeyPEM), "    ")},
		{"    REPLACE_ME_SSH_HOST_ED25519_PRIVATE_KEY", indentBlock(sshHostKey, "    ")},
		{"    REPLACE_ME_SSH_CA_ED25519_PRIVATE_KEY", indentBlock(sshCAKey, "    ")},
		{"    REPLACE_ME_GITHUB_SSH_PRIVATE_KEY", indentBlock(githubSSHKey, "    ")},
		{"    REPLACE_ME_SIGNING_PRIVATE_KEY", indentBlock(signingKey, "    ")},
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
	if cfg.SSH.Addr == "" || cfg.SSH.HostKey.IsEmpty() || cfg.SSH.CAKey.IsEmpty() {
		t.Errorf("expected ssh section to be populated")
	}
	if cfg.Agent.HTTPSOrigin == "" || cfg.Agent.SSHHost == "" || cfg.Agent.KnownHostsPath == "" {
		t.Errorf("expected agent section to be populated, got %+v", cfg.Agent)
	}
	if len(cfg.Clients) < 2 {
		t.Errorf("expected multiple example clients, got %d", len(cfg.Clients))
	}
	if len(cfg.Unlock) == 0 {
		t.Errorf("expected unlock principals to be populated")
	}
	if cfg.Signing.Key.IsEmpty() {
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
	readPair, err := grants.ParsePair("github:contents:read", "other/repo", nil)
	if err != nil {
		t.Fatalf("parse read pair: %v", err)
	}
	if !cfg.IsAutoApprovedPair(readPair) {
		t.Errorf("expected github:read * group to auto-approve other/repo")
	}

	ownName := "sess1-2"
	ownPrefix := testBranchPrefix(t, ownName)
	writePair, err := grants.ParsePair("github:contents:write", "acme/widgets@"+ownPrefix.String()+"fix", nil)
	if err != nil {
		t.Fatalf("parse write pair: %v", err)
	}
	writeApproval := ApprovalPair{Pair: writePair, AgentName: ownName, BranchPrefix: ownPrefix}
	if !cfg.IsAutoApproved(writeApproval) {
		t.Errorf("expected github:contents:write acme/widgets@agent/<own>/... to be auto-approved")
	}
	foreignWrite, err := grants.ParsePair("github:contents:write", "acme/widgets@agent/other-2/fix", nil)
	if err != nil {
		t.Fatalf("parse foreign write pair: %v", err)
	}
	foreignApproval := ApprovalPair{Pair: foreignWrite, AgentName: ownName, BranchPrefix: ownPrefix}
	if cfg.IsAutoApproved(foreignApproval) || !cfg.CanApprove("alice", nil, foreignApproval) {
		t.Errorf("example policy should require manual approval by alice for another agent's prefix")
	}
	bareWrite, err := grants.ParsePair("github:contents:write", "acme/widgets", nil)
	if err != nil {
		t.Fatalf("parse bare write pair: %v", err)
	}
	bareApproval := ApprovalPair{Pair: bareWrite, AgentName: ownName, BranchPrefix: ownPrefix}
	if cfg.IsAutoApproved(bareApproval) || !cfg.CanApprove("alice", nil, bareApproval) {
		t.Errorf("example policy should require manual approval by alice for bare acme/widgets (@*)")
	}
	mainWrite, err := grants.ParsePair("github:contents:write", "acme/widgets@main", nil)
	if err != nil {
		t.Fatalf("parse main write pair: %v", err)
	}
	mainApproval := ApprovalPair{Pair: mainWrite, AgentName: ownName, BranchPrefix: ownPrefix}
	if cfg.IsAutoApproved(mainApproval) || !cfg.CanApprove("alice", nil, mainApproval) {
		t.Errorf("example policy should require manual approval by alice for acme/widgets@main")
	}
	tagWrite, err := grants.ParsePair("github:contents:write", "acme/widgets@tag:v1", nil)
	if err != nil {
		t.Fatalf("parse tag write pair: %v", err)
	}
	if cfg.CanApprove("alice", nil, ApprovalPair{Pair: tagWrite, AgentName: ownName, BranchPrefix: ownPrefix}) {
		t.Errorf("example policy must not allow approving tags without an explicit @tag: rule")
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

	// Run the documented age-keygen command with its default options.
	generated, err := exec.Command("go", "run", "-p", "4", "filippo.io/age/cmd/age-keygen").Output()
	if err != nil {
		t.Fatalf("age-keygen: %v", err)
	}
	identities, err := parseAgeIdentities(string(generated))
	if err != nil || len(identities) != 1 {
		t.Fatalf("parse generated age identity: %v", err)
	}
	defer wipeIdentities(identities)
	recipient := identityRecipient(identities[0])
	if !strings.HasPrefix(recipient, "age1pq1") {
		t.Fatal("default age-keygen did not generate a hybrid recipient")
	}
	const passphrase = "example-test-unlock-passphrase"
	blob := agekey.ArmorWithWorkFactor(t, string(generated), passphrase, maxIdentityWorkFactor)
	filled = []byte(strings.Replace(string(filled), `  -----BEGIN AGE ENCRYPTED FILE-----
  REPLACE_ME_PASSPHRASE_ENCRYPTED_AGE_IDENTITY
  -----END AGE ENCRYPTED FILE-----`, indentBlock(blob, "  "), 1))

	const placeholder = "age1REPLACE_ME_GATEWAY_AGE_PUBLIC_KEY"
	sopsYAML := strings.Replace(string(rawSOPS), placeholder, recipient, 1)
	tmpDir := t.TempDir()
	sopsConfPath := filepath.Join(tmpDir, ".sops.yaml")
	if err := os.WriteFile(sopsConfPath, []byte(sopsYAML), 0o600); err != nil {
		t.Fatalf("write temp .sops.yaml: %v", err)
	}

	rule, err := sopsconfig.LoadCreationRuleForFile(sopsConfPath, filepath.Join(tmpDir, "gateway.sops.yaml"), nil)
	if err != nil {
		t.Fatalf("LoadCreationRuleForFile(examples/.sops.yaml): %v", err)
	}
	if len(rule.KeyGroups) != 1 || len(rule.KeyGroups[0]) != 1 || rule.KeyGroups[0][0].ToString() != recipient {
		t.Fatal("expected one hybrid recipient")
	}

	// Build a SOPS tree using the exact rule from examples/.sops.yaml.
	store := sopsyaml.NewStore(&sopsconfig.YAMLStoreConfig{})
	branches, err := store.LoadPlainFile(filled)
	if err != nil {
		t.Fatalf("LoadPlainFile: %v", err)
	}

	tree := sops.Tree{
		Branches: branches,
		Metadata: sops.Metadata{
			KeyGroups:               rule.KeyGroups,
			ShamirThreshold:         rule.ShamirThreshold,
			UnencryptedRegex:        rule.UnencryptedRegex,
			UnencryptedCommentRegex: rule.UnencryptedCommentRegex,
			EncryptedRegex:          rule.EncryptedRegex,
			LastModified:            time.Now().UTC(),
			Version:                 "3.13.3",
		},
	}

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
	if bs.ListenAddr == "" || bs.ListenCert == "" || bs.ListenKey.IsEmpty() {
		t.Errorf("bootstrap listen fields incomplete: %+v", bs)
	}
	if bs.Addr == "" || bs.Cert == "" || bs.Key.IsEmpty() || bs.BaseURL == "" || bs.UIClientID == "" {
		t.Errorf("bootstrap status_page fields incomplete: %+v", bs)
	}
	if bs.Issuer == "" || bs.GroupsClaim == "" || bs.GroupsScope == "" || bs.UsernameClaim == "" || !bs.UsernameClaimUnique {
		t.Errorf("bootstrap idp fields incomplete: %+v", bs)
	}
	if len(bs.UnlockPrincipals) == 0 {
		t.Errorf("bootstrap unlock principals empty")
	}
	bootstrapCA, err := ParseBootstrapClientCACert(encryptedYAML)
	if err != nil {
		t.Fatalf("ParseBootstrapClientCACert failed on SOPS-encrypted example: %v", err)
	}

	gotBlob, err := readEncryptedAgeIdentity(encryptedYAML)
	if err != nil || gotBlob != strings.TrimSpace(blob) {
		t.Fatalf("armored identity did not survive the example's SOPS rule: %v", err)
	}

	// 2. Secrets, private keys, client hashes, namespace metadata, and ACLs must be encrypted.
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
		"BEGIN PRIVATE KEY",
		"/var/lib/gateway/names",
		"ns_0123456789abcdef0123456789abcdef",
		"github:contents:write acme/*@agent/{agent}/*",
	}
	for _, secret := range mustBeEncrypted {
		if strings.Contains(encText, secret) {
			t.Errorf("encrypted example unexpectedly contains plaintext %q", secret)
		}
	}
	// Only agent_identity.ca_cert (1 certificate) may appear in plaintext; upstream CAs stay encrypted.
	if got := strings.Count(encText, "BEGIN CERTIFICATE"); got != 1 {
		t.Errorf("encrypted example has %d plaintext certificates, want exactly 1 (agent_identity.ca_cert)", got)
	}

	opts := LoadOptions{
		Policy:     LoadPolicy{AllowedKeyTypes: []string{"age"}, AllowedRecipients: []string{recipient}},
		Passphrase: passphrase,
	}
	cfg, err := DecryptAndLoad(encryptedYAML, opts)
	if err != nil {
		t.Fatalf("decrypt example with armored identity: %v", err)
	}
	if cfg.Instance != "main" {
		t.Errorf("decrypted instance = %q, want main", cfg.Instance)
	}
	if got := agentpki.SPKIDigest(bootstrapCA.RawSubjectPublicKeyInfo); got != cfg.AgentIdentity.SPKIDigest() {
		t.Errorf("bootstrap CA SPKI = %q, want decrypted %q", got, cfg.AgentIdentity.SPKIDigest())
	}
	if got := cfg.Secrets["idp"].Value.Reveal(); got != "sk-REPLACE_ME_EXAMPLE_API_KEY" {
		t.Errorf("decrypted secret named idp = %q, want example API key", got)
	}

	// Misplacing # gateway-bootstrap above agent_identity: causes SOPS to leave
	// ca_key, name_state_dir, and namespace_id in cleartext. Every load/reload
	// and bootstrap path must reject it with ErrCleartextValue.
	misplaced := strings.Replace(string(filled), "agent_identity:\n", "# gateway-bootstrap\nagent_identity:\n", 1)
	if misplaced == string(filled) {
		t.Fatal("failed to inject misplaced # gateway-bootstrap above agent_identity")
	}
	misplacedBranches, err := store.LoadPlainFile([]byte(misplaced))
	if err != nil {
		t.Fatalf("LoadPlainFile misplaced: %v", err)
	}
	misplacedTree := sops.Tree{
		Branches: misplacedBranches,
		Metadata: sops.Metadata{
			KeyGroups:               rule.KeyGroups,
			ShamirThreshold:         rule.ShamirThreshold,
			UnencryptedRegex:        rule.UnencryptedRegex,
			UnencryptedCommentRegex: rule.UnencryptedCommentRegex,
			EncryptedRegex:          rule.EncryptedRegex,
			LastModified:            time.Now().UTC(),
			Version:                 "3.13.3",
		},
	}
	misplacedKey, errs := misplacedTree.GenerateDataKeyWithKeyServices([]keyservice.KeyServiceClient{keyservice.NewLocalClient()})
	if len(errs) > 0 {
		t.Fatalf("GenerateDataKeyWithKeyServices misplaced: %v", errs)
	}
	misplacedMAC, err := misplacedTree.Encrypt(misplacedKey, cipher)
	if err != nil {
		t.Fatalf("tree.Encrypt misplaced: %v", err)
	}
	misplacedTree.Metadata.MessageAuthenticationCode, err = cipher.Encrypt(
		misplacedMAC,
		misplacedKey,
		misplacedTree.Metadata.LastModified.Format(time.RFC3339),
	)
	if err != nil {
		t.Fatalf("encrypt MAC misplaced: %v", err)
	}
	misplacedEnc, err := store.EmitEncryptedFile(misplacedTree)
	if err != nil {
		t.Fatalf("EmitEncryptedFile misplaced: %v", err)
	}
	if !strings.Contains(string(misplacedEnc), "BEGIN PRIVATE KEY") {
		t.Fatal("expected SOPS with # gateway-bootstrap above agent_identity to leave ca_key in cleartext")
	}
	checkCleartextAgentIdentity := func(caller string, err error) {
		t.Helper()
		var ce *CleartextValueError
		if !errors.Is(err, ErrCleartextValue) || !errors.As(err, &ce) || !strings.HasPrefix(ce.Path, "agent_identity.") || strings.Contains(err.Error(), "BEGIN PRIVATE KEY") {
			t.Fatalf("%s(misplaced) = %v, want CleartextValueError under agent_identity without key leak", caller, err)
		}
	}
	_, err = ParseBootstrapClientCACert(misplacedEnc)
	checkCleartextAgentIdentity("ParseBootstrapClientCACert", err)
	checkCleartextAgentIdentity("ValidateSOPSMetadata", ValidateSOPSMetadata(misplacedEnc, opts.Policy))
	_, err = DecryptAndLoad(misplacedEnc, opts)
	checkCleartextAgentIdentity("DecryptAndLoad", err)
	startupOpts, err := StartupLoadOptions(encryptedYAML, opts)
	if err != nil {
		t.Fatalf("StartupLoadOptions valid: %v", err)
	}
	_, retained, err := DecryptForReload(encryptedYAML, startupOpts)
	if err != nil {
		t.Fatalf("DecryptForReload valid: %v", err)
	}
	defer retained.Close()
	_, _, err = retained.Reload(misplacedEnc, opts)
	checkCleartextAgentIdentity("Reload", err)
}

// Every pair that the in-binary recipes tell an agent to request must be
// approvable (or pre-approved) under the shipped example policy; the repo-wide
// github:contents:write must not be, which is why the push recipe requests the branch.
func TestExampleRecipePairsAreApprovable(t *testing.T) {
	cfg, err := ParseStrict(loadFilledExampleGatewayYAML(t))
	if err != nil {
		t.Fatal(err)
	}
	// Build the catalog from the parsed example, as production does, so that
	// renaming the template, box account or secret destination breaks this test.
	cat := &grants.Catalog{
		AWSTemplates: aws.CatalogTemplates(cfg.AWS),
		Boxes:        sshpolicy.CatalogBoxes(cfg.Boxes),
		Secrets:      secretpolicy.CatalogSecrets(cfg.Secrets),
	}
	ownName := "sess1-2"
	ownPrefix := testBranchPrefix(t, ownName)
	type pairCase struct {
		perm, target string
		auto         bool
		approvable   bool
	}
	for _, tc := range []pairCase{
		// push a branch and open a PR
		{"github:contents:read", "acme/widgets", true, true},
		{"github:pull-requests:read", "acme/widgets", true, true},
		{"github:issues:read", "acme/widgets", true, true},
		{"github:actions:read", "acme/widgets", true, true},
		{"github:contents:write", "acme/widgets@agent/" + ownName + "/*", true, true},
		{"github:contents:write", "acme/widgets@" + ownPrefix.String() + "fix-typo", true, true},
		{"github:contents:write", "acme/widgets", false, true},
		{"github:contents:write", "acme/widgets@release/v1", false, true},
		{"github:contents:write", "acme/widgets@agent/other-00000002/fix-typo", false, true},
		{"github:pull-requests:write", "acme/widgets", false, true},
		{"github:issues:write", "acme/widgets", false, true},
		{"github:actions:write", "acme/widgets", false, true},
		{"github:contents:write", "acme/widgets@main", false, true},
		{"sign:commit", "", false, true},
		// run a command on a box, AWS, API through the proxy
		{"ssh:box1:agent", "box1", false, true},
		{"ssh:box1:agent:exec", "box1", false, true},
		{"aws:assume", "example-role", false, true},
		{"aws:assume", "example-role@arn:aws:s3:::example-bucket/config/widgets.json", false, true},
		{"token:use", "example-api@https://api.example.com", false, true},
		// deletions and tags are not approvable under the default example policy
		{"github:contents:write", "acme/widgets@agent/" + ownName + "/fix-typo delete", false, false},
		{"github:contents:write", "acme/widgets@tag:v1", false, false},
	} {
		pair, err := grants.ParsePair(tc.perm, tc.target, cat)
		if err != nil {
			t.Errorf("parse %s %q: %v", tc.perm, tc.target, err)
			continue
		}
		ap := ApprovalPair{Pair: pair, AgentName: ownName, BranchPrefix: ownPrefix}
		auto := cfg.IsAutoApproved(ap)
		approvable := auto || cfg.CanApprove("alice", []string{"gateway-ops", "gateway-github"}, ap)
		if auto != tc.auto || approvable != tc.approvable {
			t.Errorf("%s %q: auto=%v approvable=%v, want auto=%v approvable=%v", tc.perm, tc.target, auto, approvable, tc.auto, tc.approvable)
		}
	}
}
