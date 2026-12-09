//go:build e2e

package e2e_test

// Real-GitHub end-to-end test for an ephemeral gateway and the gw CLI.
//
// This test starts an ephemeral gateway process configured against real
// github.com:22 (SSH) and https://api.github.com (REST/GraphQL) using a
// dedicated private canary repository. It catches GitHub-side protocol,
// authentication, and refusal behaviour that local stand-ins do not model.
//
// The test is skipped unless GW_E2E_REAL_GITHUB=1 and all required credential
// environment variables are set, so normal test runs never touch GitHub.
//
// Required environment variables:
//   - GW_E2E_REAL_GITHUB=1        Explicit opt-in to contact real GitHub.
//   - GW_E2E_GITHUB_SSH_KEY       PEM private key of a read/write deploy key on
//                                 the canary repository (gateway github.ssh_key).
//   - GW_E2E_SIGNING_KEY          PEM private key for commit signing (gateway
//                                 signing.key; registered as an SSH signing
//                                 key on gw-test-user).
//   - GW_E2E_GITHUB_TOKEN         Fine-grained GitHub token on gw-test-user
//                                 scoped to gw-canary (Contents, Pull
//                                 requests, Issues, Actions read/write).
//                                 Required both for gw gh verification and
//                                 because the gateway resolves
//                                 GET /repos/{owner}/{repo} to pin the private
//                                 repository's numeric ID on every github:*
//                                 grant request.
//
// Optional environment variables:
//   - GW_E2E_GITHUB_REPO          Target private repo in owner/repo form
//                                 (defaults to gw-test-user/gw-canary).
//   - GW_E2E_COMMIT_NAME          Commit author/committer name (defaults to
//                                 the repository owner, e.g. gw-test-user).
//   - GW_E2E_COMMIT_EMAIL         Commit author/committer email (defaults to
//                                 <owner>@users.noreply.github.com).
//
// Running locally:
//
//	GW_E2E_REAL_GITHUB=1 \
//	GW_E2E_GITHUB_SSH_KEY="$(cat /path/to/deploy_key)" \
//	GW_E2E_SIGNING_KEY="$(cat /path/to/signing_key)" \
//	GW_E2E_GITHUB_TOKEN="github_pat_..." \
//	go test -race -v -tags=e2e -run '^TestRealGitHubE2E$' -timeout 5m ./e2e
//
// To target a different owner/repo locally, also set GW_E2E_GITHUB_REPO="owner/repo".
//
// GitHub SSH host keys are pinned from GitHub's published ssh_keys list at
// https://api.github.com/meta (and documented at
// https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints),
// matching internal/gitgw.DefaultGitHubHostKeys.

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/gitgw"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/gitident"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

const defaultRealGitHubRepo = "gw-test-user/gw-canary"

// realGitHubHostKeys pins GitHub's published SSH host keys from
// https://api.github.com/meta ("ssh_keys") /
// https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints.
var realGitHubHostKeys = []string{
	"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
	"ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEmKSENjQEezOmxkZMy7opKgwFB9nkt5YRrYMjNuG5N87uRgg6CLrbo5wAdT/y6v0mKV0U2w0WZ2YB/++Tpockg=",
	"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQCj7ndNxQowgcQnjshcLrqPEiiphnt+VTTvDP6mHBL9j1aNUkY4Ue1gvwnGLVlOhGeYrnZaMgRK6+PKCUXaDbC7qtbW8gIkhL7aGCsOr/C56SJMy/BCZfxd1nWzAOxSDPgVsmerOBYfNqltV9/hWCqBywINIR+5dIg6JTJ72pcEpEjcYgXkE2YEFXV1JHnsKgbLWNlhScqb2UmyRkQyytRLtL+38TGxkxCflmO+5Z8CSSNY7GidjMIZ7Q4zMjA2n1nGrlTDkzwDCsw+wqFPGQA179cnfGWOWRVruj16z6XyvxvjJwbz0wQZ75XK5tKSb7FNyeIEs4TT4jk+S4dhPeAUC5y+bDYirYgM4GC7uEnztnZyaVWQ7B381AK4Qdrwt51ZqExKbQpTUNn+EjqoTwvqNj4kqx5QUCI0ThS/YkOxJCXmPUWZbhjpCg56i+2aB6CmK2JGhn57K5mj0MNdBXA4/WnwH6XoPWJzK5Nyu2zB3nAZp+S5hpQs+p1vN1/wsjk=",
}

type realGitHubGatewayParams struct {
	lifecycle      lifecycle
	sshAddr        string
	sshPort        int
	knownHostsPath string
	gwHostPrivPEM  string
	gwCAPrivPEM    string
	signingKeyPEM  string
	githubToken    string
	githubSSHKey   string
	commitName     string
	commitEmail    string
	repoSlug       string
	issuerURL      string
	clientToken    string
	ca             *config.AgentIdentityConfig
}

func renderRealGitHubGatewayConfig(p realGitHubGatewayParams) string {
	var hostKeysYAML strings.Builder
	for _, k := range realGitHubHostKeys {
		fmt.Fprintf(&hostKeysYAML, "    - %q\n", k)
	}
	return fmt.Sprintf(`# gateway-bootstrap
instance: real-github-e2e
# gateway-bootstrap
listen: {addr: %q, cert: %q, key: %q}
# gateway-bootstrap
status_page: {addr: %q, cert: %q, key: %q, base_url: %q}
agent:
  https_origin: %q
  ssh_host: 127.0.0.1
  ssh_port: %d
  known_hosts_path: %q
lifetimes: {access: 15m}
ssh:
  addr: %q
  host_key: %q
  ca_key: %q
signing:
  key: %q
github:
  token: %q
  ssh_key: %q
  host_keys:
%s  identity: {name: %q, email: %q}
# gateway-bootstrap
idp:
  issuer: %q
  client_id: gateway-enrollment
  groups_claim: groups
  groups_scope: groups
  username_claim: preferred_username
  username_claim_unique: true
credential_groups:
  canary:
    - "github:read %s"
    - "github:write %s@agent/canary*/*"
    - "github:pr %s"
    - "sign:commit"
access:
  "gateway:sessions": ["idp:ops"]
  "gateway:revoke": ["idp:ops"]
  canary: none
clients:
  canary-agent:
    token_hash: %q
`,
		strings.TrimPrefix(p.lifecycle.agentOrigin, "https://"), p.lifecycle.pki.leafCertFn, p.lifecycle.pki.leafKeyFn,
		strings.TrimPrefix(p.lifecycle.uiOrigin, "https://"), p.lifecycle.pki.leafCertFn, p.lifecycle.pki.leafKeyFn, p.lifecycle.uiOrigin,
		p.lifecycle.agentOrigin, p.sshPort, p.knownHostsPath,
		p.sshAddr, p.gwHostPrivPEM, p.gwCAPrivPEM,
		p.signingKeyPEM,
		p.githubToken, p.githubSSHKey,
		hostKeysYAML.String(), p.commitName, p.commitEmail,
		p.issuerURL,
		p.repoSlug, p.repoSlug, p.repoSlug,
		config.HashClientToken(p.clientToken),
	) + enrolled.YAML(p.ca)
}

var systemCABundleCandidates = []string{
	"/etc/ssl/certs/ca-certificates.crt",
	"/etc/pki/tls/certs/ca-bundle.crt",
	"/etc/ssl/ca-bundle.pem",
	"/etc/pki/tls/cacert.pem",
	"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
	"/etc/ssl/cert.pem",
}

// buildCombinedCABundle writes a temporary PEM bundle combining the system CA
// roots (so the gateway trusts https://api.github.com) with extraCAPEM (so the
// gateway also trusts the local ephemeral OIDC issuer at startup).
func buildCombinedCABundle(t *testing.T, dir string, extraCAPEM []byte) string {
	t.Helper()
	var buf bytes.Buffer
	foundSystem := false
	if envCA := strings.TrimSpace(os.Getenv("SSL_CERT_FILE")); envCA != "" && envCA != "/dev/null" {
		if raw, err := os.ReadFile(envCA); err == nil && len(bytes.TrimSpace(raw)) > 0 {
			buf.Write(raw)
			if !bytes.HasSuffix(raw, []byte("\n")) {
				buf.WriteByte('\n')
			}
			foundSystem = true
		}
	}
	if !foundSystem {
		for _, candidate := range systemCABundleCandidates {
			raw, err := os.ReadFile(candidate)
			if err != nil || len(bytes.TrimSpace(raw)) == 0 {
				continue
			}
			buf.Write(raw)
			if !bytes.HasSuffix(raw, []byte("\n")) {
				buf.WriteByte('\n')
			}
			foundSystem = true
			break
		}
	}
	if !foundSystem {
		t.Fatal("step setup: could not locate system CA bundle to combine with test CA for https://api.github.com")
	}
	buf.Write(extraCAPEM)
	if !bytes.HasSuffix(extraCAPEM, []byte("\n")) {
		buf.WriteByte('\n')
	}
	outPath := filepath.Join(dir, "combined-ca.pem")
	if err := os.WriteFile(outPath, buf.Bytes(), 0o600); err != nil {
		t.Fatalf("step setup: write combined CA bundle: %v", err)
	}
	return outPath
}

func normalizePEMSecret(raw string) string {
	return strings.TrimSpace(raw) + "\n"
}

func randomHexToken(t *testing.T, nBytes int) string {
	t.Helper()
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("generate random nonce: %v", err)
	}
	return hex.EncodeToString(b)
}

func TestRealGitHubConfigHelper(t *testing.T) {
	if !slices.Equal(realGitHubHostKeys, gitgw.DefaultGitHubHostKeys) {
		t.Fatalf("realGitHubHostKeys diverged from gitgw.DefaultGitHubHostKeys")
	}
	root := t.TempDir()
	pki := newE2EPKI(t, root)
	f := newLifecycle(t, pki)
	gwHost := makeSSHKeyPair(t)
	gwCA := makeSSHKeyPair(t)
	signKey := makeSSHKeyPair(t)
	upKey := makeSSHKeyPair(t)
	ca := enrolled.Namespace(t, time.Now())
	khPath := filepath.Join(root, "known_hosts")
	enrolled.WritePrivateFile(t, khPath, []byte(fmt.Sprintf("[127.0.0.1]:2222 %s\n", gwHost.pubAuth)))

	plainYAML := renderRealGitHubGatewayConfig(realGitHubGatewayParams{
		lifecycle:      f,
		sshAddr:        "127.0.0.1:2222",
		sshPort:        2222,
		knownHostsPath: khPath,
		gwHostPrivPEM:  gwHost.privPEM,
		gwCAPrivPEM:    gwCA.privPEM,
		signingKeyPEM:  signKey.privPEM,
		githubToken:    "ghp_offline_config_check_only",
		githubSSHKey:   upKey.privPEM,
		commitName:     "gw-test-user",
		commitEmail:    "gw-test-user@users.noreply.github.com",
		repoSlug:       defaultRealGitHubRepo,
		issuerURL:      "https://issuer.example.test",
		clientToken:    enrolled.Token,
		ca:             ca,
	})
	cfg, err := config.ParseStrict([]byte(plainYAML))
	if err != nil {
		t.Fatalf("ParseStrict real-GitHub config: %v", err)
	}
	if err := gitgw.ValidateUpstream(cfg.GitHub); err != nil {
		t.Fatalf("ValidateUpstream real-GitHub config: %v", err)
	}
	if cfg.GitHub.EffectiveAPIBaseURL() != githubpolicy.DefaultGitHubAPIBaseURL {
		t.Fatalf("EffectiveAPIBaseURL = %q, want %q", cfg.GitHub.EffectiveAPIBaseURL(), githubpolicy.DefaultGitHubAPIBaseURL)
	}
	if cfg.GitHub.SSHUpstreamAddr != "" {
		t.Fatalf("SSHUpstreamAddr = %q, want empty (default github.com:22)", cfg.GitHub.SSHUpstreamAddr)
	}

	readPair, err := grants.ParsePair("github:read", defaultRealGitHubRepo, nil)
	if err != nil || !cfg.IsAutoApprovedPair(readPair) {
		t.Fatalf("expected github:read to be auto-approved (err=%v)", err)
	}
	prPair, err := grants.ParsePair("github:pr", defaultRealGitHubRepo, nil)
	if err != nil || !cfg.IsAutoApprovedPair(prPair) {
		t.Fatalf("expected github:pr to be auto-approved (err=%v)", err)
	}
	signPair, err := grants.ParsePair("sign:commit", "", nil)
	if err != nil || !cfg.IsAutoApprovedPair(signPair) {
		t.Fatalf("expected sign:commit to be auto-approved (err=%v)", err)
	}
	mainWrite, err := grants.ParsePair("github:write", defaultRealGitHubRepo+"@main", nil)
	if err != nil || cfg.IsAutoApprovedPair(mainWrite) {
		t.Fatalf("expected github:write on main to be denied (err=%v)", err)
	}
	if !grantval.MatchGlob("agent/canary*/*", "agent/canary-00000000/heartbeat") ||
		!grantval.MatchGlob("agent/canary*/*", "agent/canary/heartbeat") ||
		grantval.MatchGlob("agent/canary*/*", "main") ||
		grantval.MatchGlob("agent/canary*/*", "agent/other-00000000/heartbeat") {
		t.Fatal("unexpected branch glob matching for canary write rule")
	}

	combinedPath := buildCombinedCABundle(t, root, pki.caPEM)
	raw, err := os.ReadFile(combinedPath)
	if err != nil {
		t.Fatalf("read combined CA bundle: %v", err)
	}
	var count int
	for rest := raw; len(rest) > 0; {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type == "CERTIFICATE" {
			count++
		}
	}
	if count < 2 || !bytes.Contains(raw, pki.caPEM) {
		t.Fatalf("combined CA bundle expected system CAs plus test CA, got %d certificates", count)
	}
}

func TestRealGitHubE2E(t *testing.T) {
	if strings.TrimSpace(os.Getenv("GW_E2E_REAL_GITHUB")) != "1" {
		t.Skip("real-GitHub e2e test skipped; set GW_E2E_REAL_GITHUB=1 to opt in")
	}

	repoSlug := strings.TrimSpace(os.Getenv("GW_E2E_GITHUB_REPO"))
	if repoSlug == "" {
		repoSlug = defaultRealGitHubRepo
	}
	rawSSHKey := strings.TrimSpace(os.Getenv("GW_E2E_GITHUB_SSH_KEY"))
	rawSignKey := strings.TrimSpace(os.Getenv("GW_E2E_SIGNING_KEY"))
	ghToken := strings.TrimSpace(os.Getenv("GW_E2E_GITHUB_TOKEN"))

	var missing []string
	if rawSSHKey == "" {
		missing = append(missing, "GW_E2E_GITHUB_SSH_KEY")
	}
	if rawSignKey == "" {
		missing = append(missing, "GW_E2E_SIGNING_KEY")
	}
	if ghToken == "" {
		missing = append(missing, "GW_E2E_GITHUB_TOKEN")
	}
	if len(missing) > 0 {
		t.Skipf("real-GitHub e2e test skipped; missing required env var(s): %s (GW_E2E_GITHUB_TOKEN is required by the gateway to resolve private repository IDs on grant requests and for gw gh)", strings.Join(missing, ", "))
	}

	parsedRepo, err := githubpolicy.ParseRepoTarget(repoSlug)
	if err != nil || parsedRepo.Kind != grantval.TargetRepo {
		t.Fatalf("step config: invalid GW_E2E_GITHUB_REPO %q: must be owner/repo", repoSlug)
	}
	repoOwner, _, _ := strings.Cut(repoSlug, "/")

	githubSSHKeyPEM := normalizePEMSecret(rawSSHKey)
	if _, err := ssh.ParsePrivateKey([]byte(githubSSHKeyPEM)); err != nil {
		t.Fatalf("step config: GW_E2E_GITHUB_SSH_KEY is not a valid unencrypted SSH private key")
	}
	signingKeyPEM := normalizePEMSecret(rawSignKey)
	if _, err := ssh.ParsePrivateKey([]byte(signingKeyPEM)); err != nil {
		t.Fatalf("step config: GW_E2E_SIGNING_KEY is not a valid unencrypted SSH private key")
	}

	commitName := strings.TrimSpace(os.Getenv("GW_E2E_COMMIT_NAME"))
	if commitName == "" {
		commitName = repoOwner
	}
	commitEmail := strings.TrimSpace(os.Getenv("GW_E2E_COMMIT_EMAIL"))
	if commitEmail == "" {
		commitEmail = repoOwner + "@users.noreply.github.com"
	}
	if err := gitident.Valid(commitName, commitEmail); err != nil {
		t.Fatalf("step config: invalid commit identity (%q <%s>): %v", commitName, commitEmail, err)
	}

	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Fatalf("step setup: git not found in PATH: %v", err)
	}
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Fatalf("step setup: ssh-keygen not found in PATH: %v", err)
	}

	root := t.TempDir()
	homeDir := filepath.Join(root, "home")
	wsDir := filepath.Join(root, "ws")
	gwStateDir := filepath.Join(root, "gw-state")
	for _, d := range []string{homeDir, wsDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatalf("step setup: mkdir %s: %v", d, err)
		}
	}

	// Build ephemeral gateway and gw binaries.
	gatewayBin := buildGatewayBinary(t)
	gwBin := buildRunGW(t, root)

	// Start ephemeral gateway configured against real github.com:22 and https://api.github.com.
	pki := newE2EPKI(t, root)
	combinedCA := buildCombinedCABundle(t, root, pki.caPEM)
	f := newLifecycle(t, pki)
	issuer := integrationIssuer(t, pki)

	sshPort := reserveTCPPort(t)
	sshAddr := fmt.Sprintf("127.0.0.1:%d", sshPort)
	gwHost := makeSSHKeyPair(t)
	gwCA := makeSSHKeyPair(t)
	ca := enrolled.Namespace(t, time.Now())

	knownHostsPath := filepath.Join(root, "known_hosts")
	enrolled.WritePrivateFile(t, knownHostsPath, []byte(fmt.Sprintf("[127.0.0.1]:%d %s\n", sshPort, gwHost.pubAuth)))

	plainYAML := renderRealGitHubGatewayConfig(realGitHubGatewayParams{
		lifecycle:      f,
		sshAddr:        sshAddr,
		sshPort:        sshPort,
		knownHostsPath: knownHostsPath,
		gwHostPrivPEM:  gwHost.privPEM,
		gwCAPrivPEM:    gwCA.privPEM,
		signingKeyPEM:  signingKeyPEM,
		githubToken:    ghToken,
		githubSSHKey:   githubSSHKeyPEM,
		commitName:     commitName,
		commitEmail:    commitEmail,
		repoSlug:       repoSlug,
		issuerURL:      issuer,
		clientToken:    enrolled.Token,
		ca:             ca,
	})
	if _, err := config.ParseStrict([]byte(plainYAML)); err != nil {
		t.Fatalf("step setup: ParseStrict gateway config: %v", err)
	}

	ageIdent := agekey.NewX25519(t)
	ageKeyPath := filepath.Join(root, "identity.age")
	enrolled.WritePrivateFile(t, ageKeyPath, []byte(ageIdent.String()+"\n"))
	recipient := ageIdent.Recipient().String()
	cfgPath := filepath.Join(root, "gateway.sops.yaml")
	enrolled.WritePrivateFile(t, cfgPath, encryptSOPSConfig(t, []byte(plainYAML), []string{recipient}, nil))

	gwPKI := *pki
	gwPKI.caFile = combinedCA
	proc := startGatewayProcess(t, gatewayBin, &gwPKI, cfgPath, []string{recipient}, ageKeyPath)
	f.wait(t)
	waitForTCPAddr(t, sshAddr)

	baseEnv := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + homeDir,
		"TMPDIR=" + root,
		"LC_ALL=C",
		"TZ=UTC",
		"TERM=dumb",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_TERMINAL_PROMPT=0",
		"GW_DIR=" + gwStateDir,
		"GW_ORIGIN=" + f.agentOrigin,
		"GW_SERVER_CERT=" + pki.leafCertFn,
		"GW_CA_FILE=" + pki.caFile,
	}
	runGW := func(dir string, extra []string, args ...string) commandResult {
		t.Helper()
		return runCommand(t, dir, append(slices.Clone(baseEnv), extra...), gwBin, args...)
	}
	mustGW := func(step, dir string, extra []string, args ...string) commandResult {
		t.Helper()
		res := runGW(dir, extra, args...)
		if res.code != 0 {
			t.Fatalf("step %s: gw %v failed (exit %d)\nstdout:\n%s\nstderr:\n%s", step, args, res.code, res.out, res.err)
		}
		return res
	}
	mustGit := func(step, dir string, args ...string) commandResult {
		t.Helper()
		res := runCommand(t, dir, baseEnv, gitBin, args...)
		if res.code != 0 {
			t.Fatalf("step %s: git %v failed (exit %d)\nstdout:\n%s\nstderr:\n%s", step, args, res.code, res.out, res.err)
		}
		return res
	}

	// Step 1: Enroll agent named "canary" and read its allocated branch prefix.
	mustGW("enroll", wsDir, []string{"GW_CLIENT_TOKEN=" + enrolled.Token}, "init", "--name", "canary")
	capsRes := mustGW("capabilities", wsDir, nil, "caps", "--json")
	var caps gwclient.CapabilitiesResponse
	if err := json.Unmarshal([]byte(capsRes.out), &caps); err != nil {
		t.Fatalf("step capabilities: decode gw caps --json: %v\n%s", err, capsRes.out)
	}
	if !strings.HasPrefix(caps.BranchPrefix, "agent/canary") || !strings.HasSuffix(caps.BranchPrefix, "/") {
		t.Fatalf("step capabilities: unexpected branch_prefix %q", caps.BranchPrefix)
	}
	if caps.SigningPublicKey == "" || caps.CommitIdentity == nil {
		t.Fatalf("step capabilities: gateway did not advertise signing key and commit identity")
	}
	// On a fresh namestore, "canary" always allocates the same deterministic
	// name, so only one branch is ever created and fast-forwarded on GitHub.
	heartbeatBranch := caps.BranchPrefix + "heartbeat"
	t.Logf("enrolled agent=%s branch=%s", caps.Name, heartbeatBranch)

	// Step 2: Request auto-approved grants for read, heartbeat branch write, PR, and commit signing.
	mustGW("request-grants", wsDir, nil, "request",
		"github:read="+repoSlug,
		"github:write="+repoSlug+"@"+heartbeatBranch,
		"github:pr="+repoSlug,
		"sign:commit",
	)

	// Step 3: Clone the canary repository through the gateway.
	cloneDir := filepath.Join(wsDir, "canary-repo")
	cloneURL := "https://github.com/" + repoSlug + ".git"
	mustGW("clone", wsDir, nil, "git", "clone", cloneURL, cloneDir)

	// Step 4: Fetch heartbeatBranch if present so every run is a fast-forward;
	// otherwise create it from HEAD (main) or as an orphan branch if the repo is empty.
	lsBefore := mustGW("fetch-heartbeat", cloneDir, nil, "git", "ls-remote", "--heads", "origin", "refs/heads/"+heartbeatBranch)
	if strings.TrimSpace(lsBefore.out) != "" {
		mustGW("fetch-heartbeat", cloneDir, nil, "git", "fetch", "origin", "refs/heads/"+heartbeatBranch+":refs/remotes/origin/"+heartbeatBranch)
		mustGit("checkout-heartbeat", cloneDir, "checkout", "-B", heartbeatBranch, "refs/remotes/origin/"+heartbeatBranch)
	} else {
		headCheck := runCommand(t, cloneDir, baseEnv, gitBin, "rev-parse", "--verify", "HEAD")
		if headCheck.code == 0 {
			mustGit("checkout-heartbeat", cloneDir, "checkout", "-B", heartbeatBranch, "HEAD")
		} else {
			mustGit("checkout-heartbeat", cloneDir, "checkout", "--orphan", heartbeatBranch)
		}
	}

	// Step 5: Create a gateway-signed heartbeat commit and verify its SSH signature locally.
	// Writing README.md also lets step 7 verify the pushed branch content via `gw gh repo view --branch`.
	nonce := randomHexToken(t, 8)
	marker := fmt.Sprintf("gw-canary-heartbeat %s %s", time.Now().UTC().Format(time.RFC3339), nonce)
	readmeBody := "# gw-canary\n\n" + marker + "\n"
	if err := os.WriteFile(filepath.Join(cloneDir, "README.md"), []byte(readmeBody), 0o600); err != nil {
		t.Fatalf("step commit: write README.md: %v", err)
	}
	mustGit("commit", cloneDir, "add", "README.md")
	mustGW("commit", cloneDir, nil, "git", "commit", "-m", "canary heartbeat "+nonce)
	pushedOID := strings.TrimSpace(mustGit("commit", cloneDir, "rev-parse", "HEAD").out)
	if len(pushedOID) < 40 {
		t.Fatalf("step commit: unexpected HEAD SHA %q", pushedOID)
	}

	allowedSigners := filepath.Join(root, "allowed_signers")
	enrolled.WritePrivateFile(t, allowedSigners, []byte(caps.CommitIdentity.Email+" "+caps.SigningPublicKey+"\n"))
	mustGit("verify-signature", cloneDir, "-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "verify-commit", "HEAD")
	mustGW("verify-signature", cloneDir, nil, "git", "-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "verify-commit", "HEAD")

	// Step 6: Push fast-forward to heartbeatBranch through the gateway.
	mustGW("push", cloneDir, nil, "git", "push", "origin", "HEAD:refs/heads/"+heartbeatBranch)

	// Step 7: Verify remote ref points at the pushed commit (SSH ls-remote + gateway gw gh API).
	lsAfter := mustGW("verify-remote-ref", cloneDir, nil, "git", "ls-remote", "--heads", "origin", "refs/heads/"+heartbeatBranch)
	fields := strings.Fields(lsAfter.out)
	if len(fields) < 2 || fields[0] != pushedOID || fields[1] != "refs/heads/"+heartbeatBranch {
		t.Fatalf("step verify-remote-ref: ls-remote = %q, want %s refs/heads/%s", strings.TrimSpace(lsAfter.out), pushedOID, heartbeatBranch)
	}

	repoJSON := mustGW("verify-gh-repo-meta", wsDir, nil, "gh", "repo", "view", repoSlug, "--json", "nameWithOwner,isPrivate")
	var repoMeta struct {
		NameWithOwner string `json:"nameWithOwner"`
		IsPrivate     bool   `json:"isPrivate"`
	}
	if err := json.Unmarshal([]byte(repoJSON.out), &repoMeta); err != nil {
		t.Fatalf("step verify-gh-repo-meta: decode JSON: %v\n%s", err, repoJSON.out)
	}
	if !strings.EqualFold(repoMeta.NameWithOwner, repoSlug) {
		t.Fatalf("step verify-gh-repo-meta: unexpected repo metadata %+v (want %q)", repoMeta, repoSlug)
	}
	t.Logf("verified repo=%s private=%v", repoMeta.NameWithOwner, repoMeta.IsPrivate)

	var lastBranchView commandResult
	verifiedBranchContent := false
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(1 * time.Second) {
		lastBranchView = runGW(wsDir, nil, "gh", "repo", "view", repoSlug, "--branch", heartbeatBranch)
		if lastBranchView.code == 0 && strings.Contains(lastBranchView.out, marker) {
			verifiedBranchContent = true
			break
		}
	}
	if !verifiedBranchContent {
		t.Fatalf("step verify-gh-branch: gw gh repo view %s --branch %s did not return pushed heartbeat marker %q (last exit %d)\nstdout:\n%s\nstderr:\n%s",
			repoSlug, heartbeatBranch, marker, lastBranchView.code, lastBranchView.out, lastBranchView.err)
	}

	// Step 8: Attempt refused pushes (main, tag, foreign agent prefix) and assert
	// clean `[remote rejected] ... (gateway: ...)` diagnostics.
	refusedTargets := []struct {
		name      string
		refspec   string
		extraText string
	}{
		{name: "main", refspec: "HEAD:refs/heads/main"},
		{name: "tag", refspec: "HEAD:refs/tags/canary-refused-" + nonce, extraText: "pushing tags is not allowed"},
		{name: "foreign-agent-branch", refspec: "HEAD:refs/heads/agent/other-00000000/heartbeat"},
	}
	for _, tc := range refusedTargets {
		res := runGW(cloneDir, nil, "git", "push", "origin", tc.refspec)
		combined := res.out + "\n" + res.err
		if res.code == 0 {
			t.Fatalf("step refused-push(%s): push to %s unexpectedly succeeded:\n%s", tc.name, tc.refspec, combined)
		}
		if !strings.Contains(combined, "[remote rejected]") || !strings.Contains(combined, "(gateway:") {
			t.Fatalf("step refused-push(%s): missing clean [remote rejected] ... (gateway: ...) output:\n%s", tc.name, combined)
		}
		if tc.extraText != "" && !strings.Contains(combined, tc.extraText) {
			t.Fatalf("step refused-push(%s): missing expected reason %q:\n%s", tc.name, tc.extraText, combined)
		}
	}

	// Step 9: Release all grants and verify revocation blocks further GitHub access.
	mustGW("release-grants", wsDir, nil, "release", "--all")
	afterReleaseCaps := mustGW("verify-release", wsDir, nil, "caps", "--json")
	var releasedCaps gwclient.CapabilitiesResponse
	if err := json.Unmarshal([]byte(afterReleaseCaps.out), &releasedCaps); err != nil {
		t.Fatalf("step verify-release: decode caps: %v\n%s", err, afterReleaseCaps.out)
	}
	if len(releasedCaps.LiveGrants) != 0 {
		t.Fatalf("step verify-release: expected 0 live grants after release --all, got %d", len(releasedCaps.LiveGrants))
	}
	postRelease := runGW(cloneDir, nil, "git", "ls-remote", "--heads", "origin", "refs/heads/"+heartbeatBranch)
	if postRelease.code == 0 {
		t.Fatalf("step verify-release: git ls-remote succeeded after releasing all grants")
	}

	// Step 10: Shut down gateway and assert no secrets leaked into logs.
	proc.stop()
	logOutput := proc.logs.String()
	for _, secretVal := range []string{
		ghToken,
		githubSSHKeyPEM,
		signingKeyPEM,
		enrolled.Token,
		"BEGIN OPENSSH PRIVATE KEY",
		"BEGIN PRIVATE KEY",
	} {
		if strings.Contains(logOutput, secretVal) {
			t.Fatalf("step log-check: gateway log leaked a secret")
		}
	}
}
