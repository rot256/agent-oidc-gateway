//go:build e2e

package e2e_test

// Real-GitHub end-to-end test for an ephemeral gateway and the gw CLI.
//
// This test starts an ephemeral gateway process configured against real
// github.com:22 (SSH) and https://api.github.com (REST/GraphQL) using a
// dedicated private canary repository. It catches GitHub-side protocol,
// authentication, signing verification, and refusal behaviour that local
// stand-ins do not model.
//
// The test skips cleanly when GW_E2E_REAL_GITHUB is not "1", so normal runs
// never touch GitHub. When GW_E2E_REAL_GITHUB=1 is set, any missing or
// invalid credential fails the test rather than skipping so CI cannot pass
// silently on misconfigured secrets.
//
// Required environment variables (when GW_E2E_REAL_GITHUB=1):
//   - GW_E2E_REAL_GITHUB=1        Explicit opt-in to contact real GitHub.
//   - GW_E2E_GITHUB_SSH_KEY       PEM private key of a read/write deploy key on
//                                 the canary repository (gateway github.ssh_key).
//   - GW_E2E_SIGNING_KEY          PEM private key for commit signing (gateway
//                                 signing.key; registered as an SSH signing
//                                 key on gw-test-user).
//   - GW_E2E_GITHUB_TOKEN         Fine-grained GitHub token on gw-test-user
//                                 scoped to GW-Canary (Contents, Pull
//                                 requests, Issues, Actions read/write).
//                                 Required for gateway repository-ID pinning,
//                                 gw gh verification, and GitHub commit
//                                 signature verification.
//   - GW_E2E_GITHUB_PAT           Classic personal access token on
//                                 gw-test-user with broad scopes: repo,
//                                 read:org (or discussion alternative) and
//                                 project or read:project.
//   - GW_E2E_GITHUB_PAT_NOPROJECT Classic personal access token on
//                                 gw-test-user with exact scopes repo and
//                                 workflow only (no project, read:project,
//                                 read:org, or extra scopes), as a
//                                 production gateway token may be.
//   - GW_E2E_GITHUB_COLLAB_REPO   Private collaborator repo in owner/repo
//                                 form owned by another account (e.g.
//                                 rot256/GW-Canary-Private).
//   - GW_GH_ORACLE                Absolute path to the pinned gh 2.107.0
//                                 binary used for side-by-side read diffs.
//
// The fine-grained token runs the whole test; each classic token runs its
// own gateway for side-by-side read parity diffs on both GW_E2E_GITHUB_REPO
// and GW_E2E_GITHUB_COLLAB_REPO, and the fine-grained and no-project tokens
// also merge a throwaway pull request without --match-head-commit.
//
// Optional environment variables:
//   - GW_E2E_GITHUB_REPO          Target private repo in owner/repo form
//                                 (defaults to gw-test-user/GW-Canary).
//   - GW_E2E_COMMIT_NAME          Commit author/committer name (defaults to
//                                 the repository owner, e.g. gw-test-user).
//   - GW_E2E_COMMIT_EMAIL         Commit author/committer email (defaults to
//                                 GitHub's <owner_id>+<owner>@users.noreply.github.com
//                                 for User-owned repositories, else
//                                 <owner>@users.noreply.github.com).
//
// Running locally:
//
//	GW_E2E_REAL_GITHUB=1 \
//	GW_E2E_GITHUB_SSH_KEY="$(cat /path/to/deploy_key)" \
//	GW_E2E_SIGNING_KEY="$(cat /path/to/signing_key)" \
//	GW_E2E_GITHUB_TOKEN="github_pat_..." \
//	GW_E2E_GITHUB_PAT="ghp_..." \
//	GW_E2E_GITHUB_PAT_NOPROJECT="ghp_..." \
//	GW_E2E_GITHUB_COLLAB_REPO="rot256/GW-Canary-Private" \
//	GW_GH_ORACLE="/abs/path/to/gh" \
//	go test -race -v -count=1 -tags=e2e -run '^TestRealGitHubE2E$' -timeout 15m ./e2e
//
// To target a different owner/repo locally, also set GW_E2E_GITHUB_REPO="owner/repo".
//
// Besides the heartbeat push, the test reads the agent-facing gw gh surface
// (repo, issue, pr and run commands, text and --json) through the gateway. It
// keeps long-lived probe objects in the canary repository, found or created
// on each run so later runs reuse them: the issue titled canaryIssueTitle, the
// branch realGitHubProbeBranch (a probe file and a push-triggered workflow),
// and one open pull request from that branch. A stub gh first on PATH makes
// any fallback to native gh fail the test.
//
// GitHub SSH host keys are pinned from GitHub's published ssh_keys list at
// https://api.github.com/meta (and documented at
// https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints),
// matching internal/gitgw.DefaultGitHubHostKeys.

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/gitgw"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/gitident"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

const (
	// The canary repository's name has capitals on purpose: GitHub matches
	// owner and repository names case-insensitively, while the gateway
	// lowercases grant targets, so every run exercises that path.
	defaultRealGitHubRepo = "gw-test-user/GW-Canary"

	// Literal heartbeat destination. The gateway chooses the canary agent's
	// name, so the canary config grants the fixed agent/canary/ prefix by a
	// literal rule rather than through {agent}.
	expectedCanaryBranchPrefix    = "agent/canary/"
	expectedCanaryHeartbeatBranch = "agent/canary/heartbeat"
	// canaryRuleAgentName stands in for whatever name the gateway hands out
	// when checking that the canary rules do not depend on it.
	canaryRuleAgentName = "brisk-otter"
)

// realGitHubHostKeys pins GitHub's published SSH host keys from
// https://api.github.com/meta ("ssh_keys") /
// https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints.
var realGitHubHostKeys = []string{
	"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
	"ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEmKSENjQEezOmxkZMy7opKgwFB9nkt5YRrYMjNuG5N87uRgg6CLrbo5wAdT/y6v0mKV0U2w0WZ2YB/++Tpockg=",
	"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQCj7ndNxQowgcQnjshcLrqPEiiphnt+VTTvDP6mHBL9j1aNUkY4Ue1gvwnGLVlOhGeYrnZaMgRK6+PKCUXaDbC7qtbW8gIkhL7aGCsOr/C56SJMy/BCZfxd1nWzAOxSDPgVsmerOBYfNqltV9/hWCqBywINIR+5dIg6JTJ72pcEpEjcYgXkE2YEFXV1JHnsKgbLWNlhScqb2UmyRkQyytRLtL+38TGxkxCflmO+5Z8CSSNY7GidjMIZ7Q4zMjA2n1nGrlTDkzwDCsw+wqFPGQA179cnfGWOWRVruj16z6XyvxvjJwbz0wQZ75XK5tKSb7FNyeIEs4TT4jk+S4dhPeAUC5y+bDYirYgM4GC7uEnztnZyaVWQ7B381AK4Qdrwt51ZqExKbQpTUNn+EjqoTwvqNj4kqx5QUCI0ThS/YkOxJCXmPUWZbhjpCg56i+2aB6CmK2JGhn57K5mj0MNdBXA4/WnwH6XoPWJzK5Nyu2zB3nAZp+S5hpQs+p1vN1/wsjk=",
}

type realGitHubEnvConfig struct {
	repoSlug        string
	repoOwner       string
	collabRepoSlug  string
	ghOracleBin     string
	githubSSHKeyPEM string
	signingKeyPEM   string
	githubToken     string
	// broadPAT and noProjectPAT are the classic tokens.
	broadPAT     string
	noProjectPAT string
	commitName   string
	commitEmail  string
}

// allSecrets returns every canary credential and key marker so every gateway
// stack verifies its logs against all canary secrets before emitting them.
func (c realGitHubEnvConfig) allSecrets() []string {
	return []string{
		c.githubToken,
		c.broadPAT,
		c.noProjectPAT,
		c.githubSSHKeyPEM,
		c.signingKeyPEM,
		enrolled.Token,
		"BEGIN OPENSSH PRIVATE KEY",
		"BEGIN PRIVATE KEY",
	}
}

func loadRealGitHubEnv(getenv func(string) string) (cfg realGitHubEnvConfig, optedIn bool, err error) {
	if strings.TrimSpace(getenv("GW_E2E_REAL_GITHUB")) != "1" {
		return realGitHubEnvConfig{}, false, nil
	}
	optedIn = true

	repoSlug := strings.TrimSpace(getenv("GW_E2E_GITHUB_REPO"))
	if repoSlug == "" {
		repoSlug = defaultRealGitHubRepo
	}
	rawSSHKey := strings.TrimSpace(getenv("GW_E2E_GITHUB_SSH_KEY"))
	rawSignKey := strings.TrimSpace(getenv("GW_E2E_SIGNING_KEY"))
	ghToken := strings.TrimSpace(getenv("GW_E2E_GITHUB_TOKEN"))
	broadPAT := strings.TrimSpace(getenv("GW_E2E_GITHUB_PAT"))
	noProjectPAT := strings.TrimSpace(getenv("GW_E2E_GITHUB_PAT_NOPROJECT"))
	collabRepoSlug := strings.TrimSpace(getenv("GW_E2E_GITHUB_COLLAB_REPO"))
	ghOracleBin := strings.TrimSpace(getenv("GW_GH_ORACLE"))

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
	if broadPAT == "" {
		missing = append(missing, "GW_E2E_GITHUB_PAT")
	}
	if noProjectPAT == "" {
		missing = append(missing, "GW_E2E_GITHUB_PAT_NOPROJECT")
	}
	if collabRepoSlug == "" {
		missing = append(missing, "GW_E2E_GITHUB_COLLAB_REPO")
	}
	if ghOracleBin == "" {
		missing = append(missing, "GW_GH_ORACLE")
	}
	if len(missing) > 0 {
		return realGitHubEnvConfig{}, true, fmt.Errorf("GW_E2E_REAL_GITHUB=1 is set but required env var(s) are missing: %s", strings.Join(missing, ", "))
	}

	parsedRepo, err := githubpolicy.ParseRepoTarget(repoSlug)
	if err != nil || parsedRepo.Kind != grantval.TargetRepo {
		return realGitHubEnvConfig{}, true, fmt.Errorf("invalid GW_E2E_GITHUB_REPO %q: must be owner/repo", repoSlug)
	}
	repoOwner, _, _ := strings.Cut(repoSlug, "/")

	parsedCollab, err := githubpolicy.ParseRepoTarget(collabRepoSlug)
	if err != nil || parsedCollab.Kind != grantval.TargetRepo {
		return realGitHubEnvConfig{}, true, fmt.Errorf("invalid GW_E2E_GITHUB_COLLAB_REPO %q: must be owner/repo", collabRepoSlug)
	}
	if strings.EqualFold(collabRepoSlug, repoSlug) {
		return realGitHubEnvConfig{}, true, fmt.Errorf("GW_E2E_GITHUB_COLLAB_REPO %q must differ from GW_E2E_GITHUB_REPO %q", collabRepoSlug, repoSlug)
	}
	if !filepath.IsAbs(ghOracleBin) {
		return realGitHubEnvConfig{}, true, fmt.Errorf("GW_GH_ORACLE %q must be an absolute path", ghOracleBin)
	}

	githubSSHKeyPEM := normalizePEMSecret(rawSSHKey)
	if _, err := ssh.ParsePrivateKey([]byte(githubSSHKeyPEM)); err != nil {
		return realGitHubEnvConfig{}, true, errors.New("GW_E2E_GITHUB_SSH_KEY is not a valid unencrypted SSH private key")
	}
	signingKeyPEM := normalizePEMSecret(rawSignKey)
	if _, err := ssh.ParsePrivateKey([]byte(signingKeyPEM)); err != nil {
		return realGitHubEnvConfig{}, true, errors.New("GW_E2E_SIGNING_KEY is not a valid unencrypted SSH private key")
	}

	return realGitHubEnvConfig{
		repoSlug:        repoSlug,
		repoOwner:       repoOwner,
		collabRepoSlug:  collabRepoSlug,
		ghOracleBin:     ghOracleBin,
		githubSSHKeyPEM: githubSSHKeyPEM,
		signingKeyPEM:   signingKeyPEM,
		githubToken:     ghToken,
		broadPAT:        broadPAT,
		noProjectPAT:    noProjectPAT,
		commitName:      strings.TrimSpace(getenv("GW_E2E_COMMIT_NAME")),
		commitEmail:     strings.TrimSpace(getenv("GW_E2E_COMMIT_EMAIL")),
	}, true, nil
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
	extraReadRepos []string
	branchPrefix   string
	issuerURL      string
	clientToken    string
	ca             *config.AgentIdentityConfig
	// extraRules are further canary rules (approval-free), such as the
	// project rules of TestRealGitHubProjectsE2E.
	extraRules []string
}

func renderRealGitHubGatewayConfig(p realGitHubGatewayParams) string {
	var hostKeysYAML strings.Builder
	for _, k := range realGitHubHostKeys {
		fmt.Fprintf(&hostKeysYAML, "    - %q\n", k)
	}
	var extraReadRules strings.Builder
	for _, r := range p.extraReadRepos {
		fmt.Fprintf(&extraReadRules, "    - \"github:contents:read %s\"\n", r)
		fmt.Fprintf(&extraReadRules, "    - \"github:pull-requests:read %s\"\n", r)
		fmt.Fprintf(&extraReadRules, "    - \"github:issues:read %s\"\n", r)
		fmt.Fprintf(&extraReadRules, "    - \"github:actions:read %s\"\n", r)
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
lifetimes: {idle: 15m}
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
    - "github:contents:read %s"
    - "github:contents:write %s@%s*"
    - "github:contents:write %s@%s* delete"
    - "github:contents:write %s@tag:%s* delete"
    - "github:pull-requests:write %s"
    - "github:issues:write %s"
    - "github:actions:write %s"
    - "sign:commit"
    - "sign:tag"
%saccess:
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
		p.repoSlug, p.repoSlug, p.branchPrefix, p.repoSlug, canaryWriteBranchPrefix, p.repoSlug, canaryTagPrefix, p.repoSlug, p.repoSlug, p.repoSlug,
		extraRulesYAML(p.extraRules)+extraReadRules.String(),
		config.HashClientToken(p.clientToken),
	) + enrolled.YAML(p.ca)
}

func extraRulesYAML(rules []string) string {
	var b strings.Builder
	for _, r := range rules {
		fmt.Fprintf(&b, "    - %q\n", r)
	}
	return b.String()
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

// realGitHubGatewayEnv constructs a minimal environment for a real-GitHub
// gateway subprocess so it never inherits CI secrets (GW_E2E_GITHUB_*,
// GH_TOKEN, GITHUB_TOKEN, etc.) from the parent test process.
func realGitHubGatewayEnv(homeDir, tmpDir, combinedCAFile string) []string {
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + homeDir,
		"TMPDIR=" + tmpDir,
		"LC_ALL=C",
		"TZ=UTC",
		"SSL_CERT_FILE=" + combinedCAFile,
		"GORACE=halt_on_error=1 exitcode=66",
		"SOPS_AGE_KEY=",
		"SOPS_AGE_KEY_FILE=",
		"E2E_LOG_DIR=",
	}
	for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy"} {
		if v := os.Getenv(key); v != "" {
			env = append(env, key+"="+v)
		}
	}
	return env
}

// startRealGitHubGateway launches the gateway without raw log-file export on
// failure (never honoring E2E_LOG_DIR) and without inheriting parent secrets
// so secret-bearing runs stay isolated.
func startRealGitHubGateway(t *testing.T, binPath string, f lifecycle, homeDir, tmpDir, combinedCAFile, cfgPath string, allowedRecips []string, ageKeyFile string) *gatewayProc {
	t.Helper()
	args := []string{
		"-config", cfgPath,
		"-allowed-key-types", "age",
		"-allowed-recipients", strings.Join(allowedRecips, ","),
		"-age-key-file", ageKeyFile,
	}
	logs := &syncBuffer{}
	fdArgs, files := f.listeners.inherit(t)
	cmd := exec.Command(binPath, append(fdArgs, args...)...)
	cmd.Env = realGitHubGatewayEnv(homeDir, tmpDir, combinedCAFile)
	cmd.ExtraFiles = files
	cmd.Stdout = logs
	cmd.Stderr = logs
	err := cmd.Start()
	for _, file := range files {
		_ = file.Close()
	}
	if err != nil {
		t.Fatalf("step setup: start gateway: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	stop := sync.OnceFunc(func() {
		_ = cmd.Process.Signal(os.Interrupt)
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("gateway exited unsuccessfully: %v", err)
			}
		case <-time.After(15 * time.Second):
			_ = cmd.Process.Kill()
			<-done
			t.Error("gateway did not shut down after SIGINT")
		}
		if strings.Contains(logs.String(), "WARNING: DATA RACE") {
			t.Error("gateway reported a data race")
		}
	})
	t.Cleanup(stop)
	return &gatewayProc{logs: logs, stop: stop, signal: cmd.Process.Signal}
}

// wipeAndRemoveFile overwrites a small secret file with zero bytes and removes
// it from disk. Missing files are ignored.
func wipeAndRemoveFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.Mode().IsRegular() && info.Size() > 0 && info.Size() <= 1<<20 {
		if f, oerr := os.OpenFile(path, os.O_WRONLY, 0); oerr == nil {
			_, _ = f.Write(make([]byte, info.Size()))
			_ = f.Close()
		}
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

type githubRepoPreflight struct {
	FullName      string `json:"full_name"`
	Private       bool   `json:"private"`
	DefaultBranch string `json:"default_branch"`
	Owner         struct {
		Login string `json:"login"`
		ID    int64  `json:"id"`
		Type  string `json:"type"`
	} `json:"owner"`
}

func (r githubRepoPreflight) defaultCommitEmail(fallbackOwner string) string {
	if r.Owner.Type == "User" && r.Owner.ID > 0 && r.Owner.Login != "" {
		return fmt.Sprintf("%d+%s@users.noreply.github.com", r.Owner.ID, r.Owner.Login)
	}
	return fallbackOwner + "@users.noreply.github.com"
}

func newGitHubAPIClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = tlsutil.OutboundClientConfig()
	return &http.Client{
		Transport: tr,
		Timeout:   15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func githubAPIGetJSON(ctx context.Context, client *http.Client, apiBaseURL, token, path string, out any) (int, error) {
	return githubAPIJSON(ctx, client, http.MethodGet, apiBaseURL, token, path, nil, http.StatusOK, out)
}

func githubAPIJSON(ctx context.Context, client *http.Client, method, apiBaseURL, token, path string, in any, wantStatus int, out any) (int, error) {
	var body io.Reader
	if in != nil {
		payload, err := json.Marshal(in)
		if err != nil {
			return 0, err
		}
		body = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(apiBaseURL, "/")+path, body)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "agent-oidc-gateway-e2e")

	resp, err := client.Do(req)
	if err != nil {
		return 0, errors.New("GitHub API transport error")
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, fmt.Errorf("read GitHub API response (HTTP %d): %w", resp.StatusCode, err)
	}
	if resp.StatusCode != wantStatus {
		return resp.StatusCode, fmt.Errorf("GitHub API returned HTTP %d", resp.StatusCode)
	}
	if out == nil {
		return resp.StatusCode, nil
	}
	if err := json.Unmarshal(respBody, out); err != nil {
		return resp.StatusCode, fmt.Errorf("decode GitHub API JSON: %w", err)
	}
	return resp.StatusCode, nil
}

func fetchGitHubRepoPreflight(ctx context.Context, client *http.Client, apiBaseURL, token, repoSlug string) (githubRepoPreflight, error) {
	owner, repo, ok := strings.Cut(repoSlug, "/")
	if !ok || owner == "" || repo == "" {
		return githubRepoPreflight{}, fmt.Errorf("invalid repo slug %q", repoSlug)
	}
	var out githubRepoPreflight
	path := "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo)
	if _, err := githubAPIGetJSON(ctx, client, apiBaseURL, token, path, &out); err != nil {
		return githubRepoPreflight{}, err
	}
	if !strings.EqualFold(out.FullName, repoSlug) {
		return githubRepoPreflight{}, fmt.Errorf("GitHub returned repo %q, want %q", out.FullName, repoSlug)
	}
	return out, nil
}

// canaryIssueTitle names the one issue the canary keeps in its repository
// for `gw gh issue view`; it is created once and reused by later runs.
const canaryIssueTitle = "gw-canary issue view probe"

// canaryIssueBody is the canary issue's body, as the first run created it.
const canaryIssueBody = "Read by the real-GitHub e2e test through gw gh issue view."

// ensureCanaryIssue returns the number of the canary issue, creating it on
// the first run and reopening it if it was closed: the test lists open
// issues, so the per-run write probe issues it closes never push it out of
// the listing. It lists issues oldest first, so the original canary issue
// is found however many issues and pull requests later runs created.
func ensureCanaryIssue(ctx context.Context, client *http.Client, apiBaseURL, token, repoSlug string) (int, error) {
	owner, repo, ok := strings.Cut(repoSlug, "/")
	if !ok || owner == "" || repo == "" {
		return 0, fmt.Errorf("invalid repo slug %q", repoSlug)
	}
	base := "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo) + "/issues"
	type issue struct {
		Number      int             `json:"number"`
		Title       string          `json:"title"`
		State       string          `json:"state"`
		PullRequest json.RawMessage `json:"pull_request"`
	}
	for page := 1; ; page++ {
		var issues []issue
		if _, err := githubAPIGetJSON(ctx, client, apiBaseURL, token, fmt.Sprintf("%s?state=all&sort=created&direction=asc&per_page=100&page=%d", base, page), &issues); err != nil {
			return 0, err
		}
		for _, is := range issues {
			if is.PullRequest == nil && is.Title == canaryIssueTitle {
				if is.State == "closed" {
					if _, err := githubAPIJSON(ctx, client, http.MethodPatch, apiBaseURL, token, fmt.Sprintf("%s/%d", base, is.Number),
						map[string]string{"state": "open"}, http.StatusOK, nil); err != nil {
						return 0, fmt.Errorf("reopen canary issue #%d: %w", is.Number, err)
					}
				}
				return is.Number, nil
			}
		}
		if len(issues) < 100 {
			break
		}
	}
	var created issue
	if _, err := githubAPIJSON(ctx, client, http.MethodPost, apiBaseURL, token, base,
		map[string]string{"title": canaryIssueTitle, "body": canaryIssueBody},
		http.StatusCreated, &created); err != nil {
		return 0, err
	}
	if created.Number <= 0 || created.Title != canaryIssueTitle {
		return 0, fmt.Errorf("GitHub created issue %+v, want %q", created, canaryIssueTitle)
	}
	return created.Number, nil
}

// Probe objects the test keeps in the canary repository and reuses across
// runs: a branch under the canary agent's prefix holding a probe file and a
// push-triggered workflow, and one open pull request from it.
const (
	realGitHubProbeBranch       = expectedCanaryBranchPrefix + "probe"
	realGitHubProbeFile         = "gw-canary-probe.md"
	realGitHubProbeFileBody     = "gw-canary probe file, read through gw gh pr diff\n"
	realGitHubProbeWorkflowPath = ".github/workflows/gw-canary-probe.yml"
	realGitHubProbeWorkflowName = "gw canary probe"
	realGitHubProbeJobName      = "probe"
	realGitHubProbePRTitle      = "gw-canary pr probe"
	realGitHubProbePRBody       = "Read by the real-GitHub e2e test through gw gh pr list, view, diff and checks. Keep it open."
	// realGitHubProbeLogMarker is what the probe job prints; the workflow
	// computes it, so only the job's output contains it, not the script.
	realGitHubProbeLogMarker = "gw-canary-probe-42"
	// probeMaxAge keeps the probe run inside the window in which GitHub
	// re-runs a workflow run (30 days after the initial run; the run is
	// created after its commit, so the commit's age bounds the run's), with
	// margin for a test run that starts just before the limit, and well
	// inside GitHub's log retention (90 days by default for private
	// repositories).
	probeMaxAge = 25 * 24 * time.Hour
	// probeMaxAttempt is the run attempt from which the probe tip is
	// refreshed instead of re-run again. GitHub re-runs a workflow run at
	// most 50 times; every test run adds one attempt, and the margin
	// leaves room for manual re-runs and test runs in flight.
	probeMaxAttempt = 40
	// probeRunListGrace is how long after a push GitHub may take to list
	// the push's workflow run.
	probeRunListGrace = 10 * time.Minute
)

const realGitHubProbeWorkflow = `name: ` + realGitHubProbeWorkflowName + `
on:
  push:
    branches: ["` + realGitHubProbeBranch + `"]
permissions: {}
jobs:
  ` + realGitHubProbeJobName + `:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo "gw-canary-probe-$((6*7))"
`

// ghAnnotationsForbiddenNote is what gh 2.107.0 prints under ANNOTATIONS
// when GitHub refuses the token a run's check-run annotations.
const ghAnnotationsForbiddenNote = "requesting annotations returned 403 Forbidden as the token does not have sufficient permissions. Note that it is not currently possible to create a fine-grained PAT with the `checks:read` permission."

// logLeaksSecret reports whether the gateway log contains any of secrets.
func logLeaksSecret(log string, secrets []string) bool {
	return slices.ContainsFunc(secrets, func(s string) bool { return s != "" && strings.Contains(log, s) })
}

// probeRunNeedsRefresh reports whether a new commit is needed for a passing
// probe run to read and re-run: the probe tip committed at committed has a
// run that ended without success or has reached probeMaxAttempt attempts
// (GitHub would soon refuse to re-run it), or GitHub lists no run for it
// although the tip is
// older than probeRunListGrace (it was pushed while Actions was off, so no
// run will start). A tip younger than that may still get its run listed; it
// is left alone, so each test run pushes at most one refresh commit and a
// refresh is not pushed again before its own run had time to appear.
func probeRunNeedsRefresh(run probeRun, found bool, committed, now time.Time) bool {
	if !found {
		return now.Sub(committed) > probeRunListGrace
	}
	if run.RunAttempt >= probeMaxAttempt {
		return true
	}
	return run.Status == "completed" && run.Conclusion != "success"
}

// probeNeedsRefresh reports whether the probe tip committed at committed is
// old enough that the test pushes a fresh commit to start a new run.
func probeNeedsRefresh(committed, now time.Time) bool {
	return now.Sub(committed) > probeMaxAge
}

// nativeGHStubExit is the exit status of the native gh stub the test puts
// first on PATH.
const nativeGHStubExit = 97

// writeNativeGHStub writes a gh into dir that prints its arguments on one
// stderr line ("native gh stub: <args>") and exits nativeGHStubExit.
func writeNativeGHStub(t *testing.T, dir string) {
	t.Helper()
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatalf("step setup: mkdir %s: %v", dir, err)
	}
	script := fmt.Sprintf("#!/bin/sh\nprintf 'native gh stub:' >&2\nfor a in \"$@\"; do printf ' %%s' \"$a\" >&2; done\nprintf '\\n' >&2\nexit %d\n", nativeGHStubExit)
	if err := os.WriteFile(filepath.Join(dir, "gh"), []byte(script), 0o700); err != nil {
		t.Fatalf("step setup: write native gh stub: %v", err)
	}
}

// ghListedItem holds the gh --json fields the test reads from issue and
// pull request lists and views.
type ghListedItem struct {
	Number      int    `json:"number"`
	Title       string `json:"title"`
	State       string `json:"state"`
	URL         string `json:"url"`
	Body        string `json:"body"`
	HeadRefName string `json:"headRefName"`
	BaseRefName string `json:"baseRefName"`
}

func findListedItem(items []ghListedItem, number int) (ghListedItem, bool) {
	i := slices.IndexFunc(items, func(it ghListedItem) bool { return it.Number == number })
	if i < 0 {
		return ghListedItem{}, false
	}
	return items[i], true
}

// ghListedRun holds the gh run list --json fields the test reads.
type ghListedRun struct {
	DatabaseID   int64  `json:"databaseId"`
	HeadBranch   string `json:"headBranch"`
	HeadSha      string `json:"headSha"`
	WorkflowName string `json:"workflowName"`
	Event        string `json:"event"`
	Status       string `json:"status"`
	Conclusion   string `json:"conclusion"`
	URL          string `json:"url"`
}

// tsvRow returns the first row of gh's non-terminal (tab-separated) table
// output whose column col equals value.
func tsvRow(out string, col int, value string) ([]string, bool) {
	for line := range strings.SplitSeq(out, "\n") {
		row := strings.Split(line, "\t")
		if col < len(row) && row[col] == value {
			return row, true
		}
	}
	return nil, false
}

// parsePRURLNumber returns the number of the pull request whose URL in
// repoSlug gh pr create printed as its last line.
func parsePRURLNumber(out, repoSlug string) (int, error) {
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	last := lines[len(lines)-1]
	prefix := "https://github.com/" + repoSlug + "/pull/"
	if len(last) <= len(prefix) || !strings.EqualFold(last[:len(prefix)], prefix) {
		return 0, fmt.Errorf("gh pr create printed %q, want a pull request URL in %s", last, repoSlug)
	}
	n, err := strconv.Atoi(last[len(prefix):])
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("gh pr create printed %q, want a pull request URL in %s", last, repoSlug)
	}
	return n, nil
}

// probeRun is a workflow run as GitHub's REST API lists it.
type probeRun struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	HeadBranch string `json:"head_branch"`
	HeadSHA    string `json:"head_sha"`
	Event      string `json:"event"`
	Status     string `json:"status"`
	Conclusion string `json:"conclusion"`
	HTMLURL    string `json:"html_url"`
	// RunAttempt is the run's latest attempt, 1 before any re-run.
	RunAttempt int `json:"run_attempt"`
}

var (
	// errProbeRunMissing: GitHub lists no probe workflow run for the commit.
	errProbeRunMissing = errors.New("no probe workflow run")
	// errProbeRunIncomplete: the probe run did not complete in time.
	errProbeRunIncomplete = errors.New("probe workflow run did not complete")
)

// findProbeRun returns the newest push run of the probe workflow for sha on
// branch, read directly from GitHub's REST API.
func findProbeRun(ctx context.Context, client *http.Client, apiBaseURL, token, repoSlug, branch, sha string) (probeRun, bool, error) {
	owner, repo, ok := strings.Cut(repoSlug, "/")
	if !ok || owner == "" || repo == "" {
		return probeRun{}, false, fmt.Errorf("invalid repo slug %q", repoSlug)
	}
	q := url.Values{"branch": {branch}, "head_sha": {sha}, "event": {"push"}, "per_page": {"50"}}
	var resp struct {
		WorkflowRuns []probeRun `json:"workflow_runs"`
	}
	path := "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo) + "/actions/runs?" + q.Encode()
	if _, err := githubAPIGetJSON(ctx, client, apiBaseURL, token, path, &resp); err != nil {
		return probeRun{}, false, err
	}
	var newest probeRun
	for _, r := range resp.WorkflowRuns {
		if r.Name == realGitHubProbeWorkflowName && r.HeadSHA == sha && r.HeadBranch == branch && r.ID > newest.ID {
			newest = r
		}
	}
	return newest, newest.ID > 0, nil
}

// tokenReadsChecks reports whether token may read the check runs of sha,
// asking GitHub's REST API directly: 200 yes, 403 no.
func tokenReadsChecks(ctx context.Context, client *http.Client, apiBaseURL, token, repoSlug, sha string) (bool, error) {
	owner, repo, ok := strings.Cut(repoSlug, "/")
	if !ok || owner == "" || repo == "" {
		return false, fmt.Errorf("invalid repo slug %q", repoSlug)
	}
	var out struct {
		TotalCount int `json:"total_count"`
	}
	status, err := githubAPIGetJSON(ctx, client, apiBaseURL, token, "/repos/"+url.PathEscape(owner)+"/"+url.PathEscape(repo)+"/commits/"+url.PathEscape(sha)+"/check-runs", &out)
	switch {
	case status == http.StatusForbidden:
		return false, nil
	case err != nil:
		return false, fmt.Errorf("check runs of %s: %w", sha, err)
	}
	return true, nil
}

// probeStepLogFile matches a per-step log file of the probe job in a run's
// log archive.
var probeStepLogFile = regexp.MustCompile(`^` + regexp.QuoteMeta(realGitHubProbeJobName) + `/\d+_.*\.txt$`)

// probeRunHasStepLogs reports whether GitHub's log archive of run runID
// still has per-step files for the probe job. GitHub drops them about an
// hour after the run ends, leaving only the whole-job log, so gh (and gw)
// print the probe's lines under its step's name for a fresh run and under
// "UNKNOWN STEP" for an older one.
func probeRunHasStepLogs(ctx context.Context, client *http.Client, apiBaseURL, token, repoSlug string, runID int64) (bool, error) {
	owner, repo, ok := strings.Cut(repoSlug, "/")
	if !ok || owner == "" || repo == "" {
		return false, fmt.Errorf("invalid repo slug %q", repoSlug)
	}
	get := func(target string, auth bool) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return nil, err
		}
		if auth {
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("Accept", "application/vnd.github+json")
			req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		}
		req.Header.Set("User-Agent", "agent-oidc-gateway-e2e")
		resp, err := client.Do(req)
		if err != nil {
			return nil, errors.New("GitHub API transport error")
		}
		return resp, nil
	}
	resp, err := get(strings.TrimRight(apiBaseURL, "/")+"/repos/"+url.PathEscape(owner)+"/"+url.PathEscape(repo)+"/actions/runs/"+strconv.FormatInt(runID, 10)+"/logs", true)
	if err != nil {
		return false, err
	}
	_ = resp.Body.Close()
	loc := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusFound || loc == "" {
		return false, fmt.Errorf("log archive of run %d: HTTP %d, want a redirect", runID, resp.StatusCode)
	}
	// The archive lives on another host; like gh, send it no credentials.
	resp, err = get(loc, false)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil || resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("log archive of run %d: HTTP %d (%v)", runID, resp.StatusCode, err)
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return false, fmt.Errorf("log archive of run %d: %w", runID, err)
	}
	return slices.ContainsFunc(zr.File, func(f *zip.File) bool { return probeStepLogFile.MatchString(f.Name) }), nil
}

// checkProbeRunLog checks `gw gh run view <probe run> --log` output as gh
// 2.107.0 prints it: every line is "probe\t<step>\t<log line>", and the
// lines name the job's steps when the archive has per-step files
// (stepLogs) and "UNKNOWN STEP" when it has only the whole-job log.
func checkProbeRunLog(out string, stepLogs bool, stepNames []string) error {
	if out == "" || !strings.HasSuffix(out, "\n") {
		return errors.New("no complete log lines")
	}
	marker := false
	for line := range strings.SplitSeq(strings.TrimSuffix(out, "\n"), "\n") {
		fields := strings.SplitN(line, "\t", 3)
		if len(fields) != 3 || fields[0] != realGitHubProbeJobName {
			return fmt.Errorf("line %q is not %q, a step and a log line", line, realGitHubProbeJobName)
		}
		if stepLogs != (fields[1] != "UNKNOWN STEP") || stepLogs && !slices.Contains(stepNames, fields[1]) {
			return fmt.Errorf("line %q names step %q; archive has per-step files: %v, steps %q", line, fields[1], stepLogs, stepNames)
		}
		marker = marker || strings.HasSuffix(fields[2], " "+realGitHubProbeLogMarker)
	}
	if !marker {
		return fmt.Errorf("no line ends in %q", realGitHubProbeLogMarker)
	}
	return nil
}

// waitForProbeRun waits up to maxWait for the probe run of sha to complete.
// It fails with errProbeRunMissing when GitHub lists none by then and with
// errProbeRunIncomplete when the run is still going.
func waitForProbeRun(ctx context.Context, client *http.Client, apiBaseURL, token, repoSlug, branch, sha string, maxWait, interval time.Duration) (probeRun, error) {
	deadline := time.Now().Add(maxWait)
	for {
		run, found, err := findProbeRun(ctx, client, apiBaseURL, token, repoSlug, branch, sha)
		switch {
		case err != nil:
			return probeRun{}, err
		case found && run.Status == "completed":
			return run, nil
		case time.Now().After(deadline) && found:
			return probeRun{}, fmt.Errorf("%w: run %d is %s after %s", errProbeRunIncomplete, run.ID, run.Status, maxWait)
		case time.Now().After(deadline):
			return probeRun{}, fmt.Errorf("%w for %s at %s after %s", errProbeRunMissing, branch, sha, maxWait)
		}
		select {
		case <-ctx.Done():
			return probeRun{}, ctx.Err()
		case <-time.After(interval):
		}
	}
}

func validatePreflightRepo(pre githubRepoPreflight, expectedPrefix, expectedHeartbeat string) error {
	if !pre.Private {
		return fmt.Errorf("refusing to write to non-private repository %q", pre.FullName)
	}
	if strings.TrimSpace(pre.DefaultBranch) == "" {
		return fmt.Errorf("repository %q has no default branch", pre.FullName)
	}
	if pre.DefaultBranch == "agent" || strings.HasPrefix(pre.DefaultBranch, "agent/") {
		return fmt.Errorf("repository %q default branch %q is inside reserved agent/ namespace", pre.FullName, pre.DefaultBranch)
	}
	if pre.DefaultBranch == expectedHeartbeat || strings.HasPrefix(pre.DefaultBranch, expectedPrefix) {
		return fmt.Errorf("repository %q default branch %q overlaps canary heartbeat prefix %q", pre.FullName, pre.DefaultBranch, expectedPrefix)
	}
	return nil
}

type githubCommitVerificationResp struct {
	SHA    string `json:"sha"`
	Commit struct {
		Verification struct {
			Verified bool   `json:"verified"`
			Reason   string `json:"reason"`
		} `json:"verification"`
	} `json:"commit"`
}

func verifyGitHubCommitSignature(ctx context.Context, client *http.Client, apiBaseURL, token, repoSlug, oid string, maxWait, interval time.Duration) error {
	owner, repo, ok := strings.Cut(repoSlug, "/")
	if !ok || owner == "" || repo == "" {
		return fmt.Errorf("invalid repo slug %q", repoSlug)
	}
	path := "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo) + "/commits/" + url.PathEscape(oid)
	deadline := time.Now().Add(maxWait)
	var lastErr error
	for attempt := 0; ; attempt++ {
		var resp githubCommitVerificationResp
		status, err := githubAPIGetJSON(ctx, client, apiBaseURL, token, path, &resp)
		switch {
		case err != nil:
			lastErr = fmt.Errorf("GET commit %s failed (status %d): %w", oid, status, err)
		case resp.SHA != oid:
			lastErr = fmt.Errorf("GitHub commit SHA = %q, want %q", resp.SHA, oid)
		case !resp.Commit.Verification.Verified:
			reason := resp.Commit.Verification.Reason
			if reason == "" {
				reason = "unknown"
			}
			lastErr = fmt.Errorf("commit %s not verified on GitHub (verification.verified=false, verification.reason=%q)", oid, reason)
		default:
			return nil
		}
		if time.Now().After(deadline) {
			return lastErr
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval):
		}
	}
}

type githubTagVerificationResp struct {
	SHA    string `json:"sha"`
	Tag    string `json:"tag"`
	Object struct {
		SHA  string `json:"sha"`
		Type string `json:"type"`
	} `json:"object"`
	Verification struct {
		Verified bool   `json:"verified"`
		Reason   string `json:"reason"`
	} `json:"verification"`
}

func verifyGitHubTagSignature(ctx context.Context, client *http.Client, apiBaseURL, token, repoSlug, tagOID, targetOID string, maxWait, interval time.Duration) error {
	owner, repo, ok := strings.Cut(repoSlug, "/")
	if !ok || owner == "" || repo == "" {
		return fmt.Errorf("invalid repo slug %q", repoSlug)
	}
	path := "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo) + "/git/tags/" + url.PathEscape(tagOID)
	deadline := time.Now().Add(maxWait)
	var lastErr error
	for attempt := 0; ; attempt++ {
		var resp githubTagVerificationResp
		status, err := githubAPIGetJSON(ctx, client, apiBaseURL, token, path, &resp)
		switch {
		case err != nil:
			lastErr = fmt.Errorf("GET git tag %s failed (status %d): %w", tagOID, status, err)
		case resp.SHA != tagOID:
			lastErr = fmt.Errorf("GitHub tag SHA = %q, want %q", resp.SHA, tagOID)
		case targetOID != "" && resp.Object.SHA != targetOID:
			lastErr = fmt.Errorf("GitHub tag target SHA = %q, want %q", resp.Object.SHA, targetOID)
		case !resp.Verification.Verified:
			reason := resp.Verification.Reason
			if reason == "" {
				reason = "unknown"
			}
			lastErr = fmt.Errorf("tag %s not verified on GitHub (verification.verified=false, verification.reason=%q)", tagOID, reason)
		default:
			return nil
		}
		if time.Now().After(deadline) {
			return lastErr
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval):
		}
	}
}

// canaryRefusal is a pair the canary agent lacks together with the policy
// advice the canary gateway config gives for it. TestCanaryRefusalAdvice
// checks each advice against the config; the gateway's own formatter turns
// it into the exact diagnostic line.
type canaryRefusal struct {
	pair   grants.Pair
	advice credservice.PairAdvice
}

// message is the gateway's diagnostic line for the refusal, as git prints
// it (`gateway: access denied: ...`).
func (r canaryRefusal) message() string {
	return credservice.MissingGrantMessage(r.pair, r.advice)
}

// canaryRefusedBranchWrite is Contents write on a branch outside the canary
// agent's prefix: policy refuses it and offers the agent's own branches,
// which the canary rule makes standing access.
func canaryRefusedBranchWrite(repoSlug, branch string) (canaryRefusal, error) {
	pair, err := grants.ParsePair(githubpolicy.PermContentsWrite, repoSlug+"@"+branch, nil)
	if err != nil {
		return canaryRefusal{}, err
	}
	alt, err := grants.ParsePair(githubpolicy.PermContentsWrite, repoSlug+"@"+expectedCanaryBranchPrefix+"*", nil)
	if err != nil {
		return canaryRefusal{}, err
	}
	return spelledRefusal(repoSlug, pair, credservice.PairAdvice{Refused: true, Alternative: alt, AlternativeStanding: true}), nil
}

// spelledRefusal names the repository as the agent spelled it (target is
// owner/repo, optionally followed by @...), as the gateway does in its
// diagnostics; parsed pairs are lowercased.
func spelledRefusal(target string, pair grants.Pair, advice credservice.PairAdvice) canaryRefusal {
	slug, _, _ := strings.Cut(target, "@")
	owner, repo, _ := strings.Cut(slug, "/")
	pair, advice = credservice.WithRepoSpelling(pair, advice, owner, repo)
	return canaryRefusal{pair: pair, advice: advice}
}

// canaryRefusedPair is a pair policy refuses with no alternative: a tag
// write, or a read of a repository the canary rule does not name.
func canaryRefusedPair(permission, target string) (canaryRefusal, error) {
	pair, err := grants.ParsePair(permission, target, nil)
	if err != nil {
		return canaryRefusal{}, err
	}
	return spelledRefusal(target, pair, credservice.PairAdvice{Refused: true}), nil
}

// canaryUnconfiguredRepo names a repository next to the canary that the
// canary rule does not cover; the test only reads it, and the gateway
// refuses before contacting GitHub.
func canaryUnconfiguredRepo(repoSlug string) string {
	return repoSlug + "-unconfigured"
}

// matchRemoteRejectedLine reports whether output contains the exact git push
// status line ` ! [remote rejected] <srcName> -> <destName> (<wantMessage>)`
// (allowing only Git's status-column space padding after `[remote rejected]`),
// where wantMessage is the gateway's whole `gateway: ...` diagnostic.
func matchRemoteRejectedLine(output, srcName, destName, wantMessage string) bool {
	wantTail := srcName + " -> " + destName + " (" + wantMessage + ")"
	for line := range strings.SplitSeq(output, "\n") {
		line = strings.TrimRight(line, "\r")
		rest, ok := strings.CutPrefix(line, " ! [remote rejected] ")
		if !ok {
			continue
		}
		if strings.TrimLeft(rest, " ") == wantTail {
			return true
		}
	}
	return false
}

func containsExactLine(output, wantLine string) bool {
	for line := range strings.SplitSeq(output, "\n") {
		if strings.TrimRight(line, "\r") == wantLine {
			return true
		}
	}
	return false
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
	if expectedCanaryHeartbeatBranch != expectedCanaryBranchPrefix+"heartbeat" {
		t.Fatalf("inconsistent literal canary constants: prefix=%q heartbeat=%q",
			expectedCanaryBranchPrefix, expectedCanaryHeartbeatBranch)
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
		commitEmail:    "12345+gw-test-user@users.noreply.github.com",
		repoSlug:       defaultRealGitHubRepo,
		branchPrefix:   expectedCanaryBranchPrefix,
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

	readPair, err := grants.ParsePair("github:contents:read", defaultRealGitHubRepo, nil)
	if err != nil || !cfg.IsAutoApprovedPair(readPair) {
		t.Fatalf("expected github:contents:read to be auto-approved (err=%v)", err)
	}
	prPair, err := grants.ParsePair("github:pull-requests:write", defaultRealGitHubRepo, nil)
	if err != nil || !cfg.IsAutoApprovedPair(prPair) {
		t.Fatalf("expected github:pull-requests:write to be auto-approved (err=%v)", err)
	}
	issuePair, err := grants.ParsePair("github:issues:write", defaultRealGitHubRepo, nil)
	if err != nil || !cfg.IsAutoApprovedPair(issuePair) {
		t.Fatalf("expected github:issues:write to be auto-approved (err=%v)", err)
	}
	actionsPair, err := grants.ParsePair("github:actions:write", defaultRealGitHubRepo, nil)
	if err != nil || !cfg.IsAutoApprovedPair(actionsPair) {
		t.Fatalf("expected github:actions:write to be auto-approved (err=%v)", err)
	}
	// Write implies read: the reads are standing access under the write rules.
	for _, perm := range []string{"github:issues:read", "github:actions:read"} {
		readPair, err := grants.ParsePair(perm, defaultRealGitHubRepo, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, standing := cfg.StandingAccess(config.ApprovalPair{Pair: readPair, AgentName: canaryRuleAgentName}); !standing {
			t.Fatalf("expected %s to be standing access", perm)
		}
	}
	signPair, err := grants.ParsePair("sign:commit", "", nil)
	if err != nil || !cfg.IsAutoApprovedPair(signPair) {
		t.Fatalf("expected sign:commit to be auto-approved (err=%v)", err)
	}
	signTagPair, err := grants.ParsePair("sign:tag", "", nil)
	if err != nil || !cfg.IsAutoApprovedPair(signTagPair) {
		t.Fatalf("expected sign:tag to be auto-approved (err=%v)", err)
	}
	mainWrite, err := grants.ParsePair("github:contents:write", defaultRealGitHubRepo+"@main", nil)
	if err != nil || cfg.IsAutoApprovedPair(mainWrite) {
		t.Fatalf("expected github:contents:write on main to be denied (err=%v)", err)
	}
	if !grantval.MatchGlob(expectedCanaryBranchPrefix+"*", expectedCanaryHeartbeatBranch) ||
		grantval.MatchGlob(expectedCanaryBranchPrefix+"*", "main") ||
		grantval.MatchGlob(expectedCanaryBranchPrefix+"*", "agent/other/heartbeat") {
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

	secretFile := filepath.Join(root, "ephemeral-secret")
	enrolled.WritePrivateFile(t, secretFile, []byte("secret-bytes\n"))
	if err := wipeAndRemoveFile(secretFile); err != nil {
		t.Fatalf("wipeAndRemoveFile: %v", err)
	}
	if _, err := os.Stat(secretFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("secret file still exists after wipeAndRemoveFile: %v", err)
	}
	if err := wipeAndRemoveFile(secretFile); err != nil {
		t.Fatalf("wipeAndRemoveFile on missing file: %v", err)
	}
}

func TestRealGitHubEnvValidation(t *testing.T) {
	kp := makeSSHKeyPair(t)
	mapEnv := func(m map[string]string) func(string) string {
		return func(k string) string { return m[k] }
	}

	if _, optedIn, err := loadRealGitHubEnv(mapEnv(nil)); optedIn || err != nil {
		t.Fatalf("unset opt-in = (optedIn=%v, err=%v), want (false, nil)", optedIn, err)
	}
	if _, optedIn, err := loadRealGitHubEnv(mapEnv(map[string]string{"GW_E2E_REAL_GITHUB": "0"})); optedIn || err != nil {
		t.Fatalf("zero opt-in = (optedIn=%v, err=%v), want (false, nil)", optedIn, err)
	}

	// Opted in with missing secrets must return an error (FAIL, not SKIP).
	_, optedIn, err := loadRealGitHubEnv(mapEnv(map[string]string{"GW_E2E_REAL_GITHUB": "1"}))
	if !optedIn || err == nil {
		t.Fatalf("opted-in missing creds = (optedIn=%v, err=%v), want (true, error)", optedIn, err)
	}
	for _, name := range []string{
		"GW_E2E_GITHUB_SSH_KEY", "GW_E2E_SIGNING_KEY", "GW_E2E_GITHUB_TOKEN",
		"GW_E2E_GITHUB_PAT", "GW_E2E_GITHUB_PAT_NOPROJECT", "GW_E2E_GITHUB_COLLAB_REPO", "GW_GH_ORACLE",
	} {
		if !strings.Contains(err.Error(), name) {
			t.Fatalf("missing-creds error %q did not name %s", err.Error(), name)
		}
	}

	// Partial credentials must fail naming only the missing vars.
	_, optedIn, err = loadRealGitHubEnv(mapEnv(map[string]string{
		"GW_E2E_REAL_GITHUB":        "1",
		"GW_E2E_GITHUB_SSH_KEY":     kp.privPEM,
		"GW_E2E_SIGNING_KEY":        kp.privPEM,
		"GW_E2E_GITHUB_PAT":         "classic",
		"GW_E2E_GITHUB_COLLAB_REPO": "rot256/GW-Canary-Private",
		"GW_GH_ORACLE":              "/usr/local/bin/gh",
	}))
	if !optedIn || err == nil || !strings.Contains(err.Error(), "GW_E2E_GITHUB_TOKEN, GW_E2E_GITHUB_PAT_NOPROJECT") || strings.Contains(err.Error(), "GW_E2E_GITHUB_PAT,") {
		t.Fatalf("missing tokens = (optedIn=%v, err=%v), want error naming GW_E2E_GITHUB_TOKEN and GW_E2E_GITHUB_PAT_NOPROJECT only", optedIn, err)
	}

	// Invalid key must fail without echoing key contents.
	_, optedIn, err = loadRealGitHubEnv(mapEnv(map[string]string{
		"GW_E2E_REAL_GITHUB":          "1",
		"GW_E2E_GITHUB_SSH_KEY":       "not-a-valid-secret-key-sentinel",
		"GW_E2E_SIGNING_KEY":          kp.privPEM,
		"GW_E2E_GITHUB_TOKEN":         "tok",
		"GW_E2E_GITHUB_PAT":           "classic",
		"GW_E2E_GITHUB_PAT_NOPROJECT": "classic-noproject",
		"GW_E2E_GITHUB_COLLAB_REPO":   "rot256/GW-Canary-Private",
		"GW_GH_ORACLE":                "/usr/local/bin/gh",
	}))
	if !optedIn || err == nil || strings.Contains(err.Error(), "sentinel") {
		t.Fatalf("invalid ssh key = (optedIn=%v, err=%v), want safe error", optedIn, err)
	}

	// Collab repo matching primary repo or relative GW_GH_ORACLE must fail.
	for _, tc := range []struct {
		name, collab, oracle string
	}{
		{"collab same as primary", "GW-Test-User/gw-canary", "/usr/local/bin/gh"},
		{"relative gh oracle", "rot256/GW-Canary-Private", "gh"},
	} {
		if _, optedIn, err = loadRealGitHubEnv(mapEnv(map[string]string{
			"GW_E2E_REAL_GITHUB":          "1",
			"GW_E2E_GITHUB_SSH_KEY":       kp.privPEM,
			"GW_E2E_SIGNING_KEY":          kp.privPEM,
			"GW_E2E_GITHUB_TOKEN":         "tok",
			"GW_E2E_GITHUB_PAT":           "classic",
			"GW_E2E_GITHUB_PAT_NOPROJECT": "classic-noproject",
			"GW_E2E_GITHUB_COLLAB_REPO":   tc.collab,
			"GW_GH_ORACLE":                tc.oracle,
		})); !optedIn || err == nil {
			t.Fatalf("%s: got err=nil, want error", tc.name)
		}
	}

	// Valid config uses default repo when GW_E2E_GITHUB_REPO is omitted.
	cfg, optedIn, err := loadRealGitHubEnv(mapEnv(map[string]string{
		"GW_E2E_REAL_GITHUB":          "1",
		"GW_E2E_GITHUB_SSH_KEY":       kp.privPEM,
		"GW_E2E_SIGNING_KEY":          kp.privPEM,
		"GW_E2E_GITHUB_TOKEN":         "tok",
		"GW_E2E_GITHUB_PAT":           "classic",
		"GW_E2E_GITHUB_PAT_NOPROJECT": "classic-noproject",
		"GW_E2E_GITHUB_COLLAB_REPO":   "rot256/GW-Canary-Private",
		"GW_GH_ORACLE":                "/usr/local/bin/gh",
	}))
	if !optedIn || err != nil || cfg.repoSlug != defaultRealGitHubRepo || cfg.repoOwner != "gw-test-user" ||
		cfg.collabRepoSlug != "rot256/GW-Canary-Private" || cfg.ghOracleBin != "/usr/local/bin/gh" ||
		cfg.githubToken != "tok" || cfg.broadPAT != "classic" || cfg.noProjectPAT != "classic-noproject" {
		t.Fatalf("valid default env = (%+v, %v, %v)", cfg, optedIn, err)
	}
}

func TestRealGitHubAPIVerifiers(t *testing.T) {
	const (
		token = "ghp_secret_unit_test_token_do_not_echo"
		repo  = "gw-test-user/GW-Canary"
		oid   = "0123456789abcdef0123456789abcdef01234567"
	)

	var (
		mu       sync.Mutex
		private  = true
		attempts = 0
		verified = true
		reason   = "valid"
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/repos/" + repo:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"full_name":      repo,
				"private":        private,
				"default_branch": "main",
				"owner": map[string]any{
					"login": "gw-test-user",
					"id":    424242,
					"type":  "User",
				},
			})
		case "/repos/" + repo + "/commits/" + oid:
			attempts++
			if attempts == 1 && verified {
				// Simulate brief indexing delay on first attempt.
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sha": oid,
				"commit": map[string]any{
					"verification": map[string]any{
						"verified": verified,
						"reason":   reason,
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	pre, err := fetchGitHubRepoPreflight(t.Context(), srv.Client(), srv.URL, token, repo)
	if err != nil || !pre.Private || pre.DefaultBranch != "main" {
		t.Fatalf("fetchGitHubRepoPreflight = (%+v, %v), want private main", pre, err)
	}
	if err := validatePreflightRepo(pre, expectedCanaryBranchPrefix, expectedCanaryHeartbeatBranch); err != nil {
		t.Fatalf("validatePreflightRepo valid = %v", err)
	}
	for _, tc := range []struct {
		name string
		pre  githubRepoPreflight
	}{
		{"public", githubRepoPreflight{FullName: repo, Private: false, DefaultBranch: "main"}},
		{"empty-default", githubRepoPreflight{FullName: repo, Private: true, DefaultBranch: ""}},
		{"default-named-agent", githubRepoPreflight{FullName: repo, Private: true, DefaultBranch: "agent"}},
		{"default-under-agent-namespace", githubRepoPreflight{FullName: repo, Private: true, DefaultBranch: "agent/other/main"}},
		{"default-equals-heartbeat", githubRepoPreflight{FullName: repo, Private: true, DefaultBranch: expectedCanaryHeartbeatBranch}},
		{"default-under-prefix", githubRepoPreflight{FullName: repo, Private: true, DefaultBranch: expectedCanaryBranchPrefix + "other"}},
	} {
		if err := validatePreflightRepo(tc.pre, expectedCanaryBranchPrefix, expectedCanaryHeartbeatBranch); err == nil {
			t.Fatalf("validatePreflightRepo(%s) unexpectedly succeeded", tc.name)
		}
	}
	if got := pre.defaultCommitEmail("gw-test-user"); got != "424242+gw-test-user@users.noreply.github.com" {
		t.Fatalf("defaultCommitEmail = %q", got)
	}

	if err := verifyGitHubCommitSignature(t.Context(), srv.Client(), srv.URL, token, repo, oid, time.Second, 5*time.Millisecond); err != nil {
		t.Fatalf("verifyGitHubCommitSignature verified = %v", err)
	}

	mu.Lock()
	verified = false
	reason = "unverified_email"
	mu.Unlock()
	err = verifyGitHubCommitSignature(t.Context(), srv.Client(), srv.URL, token, repo, oid, 10*time.Millisecond, 5*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "unverified_email") || strings.Contains(err.Error(), token) {
		t.Fatalf("unverified commit error = %v, want reason unverified_email without token", err)
	}
}

func TestVerifyGitHubTagSignature(t *testing.T) {
	const (
		token     = "ghp_secret_tag_verify_token_should_not_leak"
		repo      = "gw-test-user/gw-canary"
		tagOID    = "1111111111111111111111111111111111111111"
		targetOID = "2222222222222222222222222222222222222222"
	)
	var (
		mu       sync.Mutex
		attempts = 0
		verified = true
		reason   = "valid"
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path != "/repos/"+repo+"/git/tags/"+tagOID {
			http.NotFound(w, r)
			return
		}
		attempts++
		if attempts == 1 && verified {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"sha": tagOID,
			"tag": "canary-probe/test",
			"object": map[string]any{
				"sha":  targetOID,
				"type": "commit",
			},
			"verification": map[string]any{
				"verified": verified,
				"reason":   reason,
			},
		})
	}))
	defer srv.Close()

	if err := verifyGitHubTagSignature(t.Context(), srv.Client(), srv.URL, token, repo, tagOID, targetOID, time.Second, 5*time.Millisecond); err != nil {
		t.Fatalf("verifyGitHubTagSignature verified = %v", err)
	}

	mu.Lock()
	verified = false
	reason = "unsigned"
	mu.Unlock()
	err := verifyGitHubTagSignature(t.Context(), srv.Client(), srv.URL, token, repo, tagOID, targetOID, 10*time.Millisecond, 5*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "unsigned") || strings.Contains(err.Error(), token) {
		t.Fatalf("unverified tag error = %v, want reason unsigned without token", err)
	}
}

// canaryTestConfig parses the real-GitHub gateway config the test renders,
// with offline stand-ins for every secret.
func canaryTestConfig(t *testing.T) *config.Config {
	t.Helper()
	root := t.TempDir()
	pki := newE2EPKI(t, root)
	f := newLifecycle(t, pki)
	gwHost := makeSSHKeyPair(t)
	khPath := filepath.Join(root, "known_hosts")
	enrolled.WritePrivateFile(t, khPath, []byte(fmt.Sprintf("[127.0.0.1]:2222 %s\n", gwHost.pubAuth)))
	cfg, err := config.ParseStrict([]byte(renderRealGitHubGatewayConfig(realGitHubGatewayParams{
		lifecycle:      f,
		sshAddr:        "127.0.0.1:2222",
		sshPort:        2222,
		knownHostsPath: khPath,
		gwHostPrivPEM:  gwHost.privPEM,
		gwCAPrivPEM:    makeSSHKeyPair(t).privPEM,
		signingKeyPEM:  makeSSHKeyPair(t).privPEM,
		githubToken:    "ghp_offline_config_check_only",
		githubSSHKey:   makeSSHKeyPair(t).privPEM,
		commitName:     "gw-test-user",
		commitEmail:    "12345+gw-test-user@users.noreply.github.com",
		repoSlug:       defaultRealGitHubRepo,
		branchPrefix:   expectedCanaryBranchPrefix,
		issuerURL:      "https://issuer.example.test",
		clientToken:    enrolled.Token,
		ca:             enrolled.Namespace(t, time.Now()),
	})))
	if err != nil {
		t.Fatalf("ParseStrict real-GitHub config: %v", err)
	}
	return cfg
}

// TestCanaryRefusalAdvice checks the advice each expected refusal carries
// against the canary gateway config: the pair is neither standing access,
// approval-free nor approvable, and an alternative is standing access.
func TestCanaryRefusalAdvice(t *testing.T) {
	cfg := canaryTestConfig(t)
	terms := func(p grants.Pair) config.ApprovalPair {
		return config.ApprovalPair{Pair: p, AgentName: canaryRuleAgentName}
	}
	mustRefusal := func(r canaryRefusal, err error) canaryRefusal {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	for _, tc := range []struct {
		name    string
		refusal canaryRefusal
		want    string
	}{
		{"default_branch", mustRefusal(canaryRefusedBranchWrite(defaultRealGitHubRepo, "main")),
			"gateway: access denied: missing github:contents:write gw-test-user/GW-Canary@main; gateway policy does not allow it: ask the human, or use github:contents:write gw-test-user/GW-Canary@agent/canary/* instead (standing access: no gw add needed)"},
		{"foreign_branch", mustRefusal(canaryRefusedBranchWrite(defaultRealGitHubRepo, "agent/other/heartbeat")),
			"gateway: access denied: missing github:contents:write gw-test-user/GW-Canary@agent/other/heartbeat; gateway policy does not allow it: ask the human, or use github:contents:write gw-test-user/GW-Canary@agent/canary/* instead (standing access: no gw add needed)"},
		{"tag", mustRefusal(canaryRefusedPair(githubpolicy.PermContentsWrite, defaultRealGitHubRepo+"@tag:canary-refused-abcd")),
			"gateway: access denied: missing github:contents:write gw-test-user/GW-Canary@tag:canary-refused-abcd; gateway policy does not allow it: ask the human"},
		{"unconfigured_repo_read", mustRefusal(canaryRefusedPair(githubpolicy.PermContentsRead, canaryUnconfiguredRepo(defaultRealGitHubRepo))),
			"gateway: access denied: missing github:contents:read gw-test-user/GW-Canary-unconfigured; gateway policy does not allow it: ask the human"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := terms(tc.refusal.pair)
			if _, standing := cfg.StandingAccess(p); standing || cfg.IsAutoApproved(p) || cfg.HasApprover([]config.ApprovalPair{p}) {
				t.Fatalf("canary config allows %s, want it refused", tc.refusal.pair)
			}
			if !tc.refusal.advice.Refused {
				t.Fatal("advice does not mark the pair refused")
			}
			if tc.refusal.advice.HasAlternative() {
				if _, standing := cfg.StandingAccess(terms(tc.refusal.advice.Alternative)); standing != tc.refusal.advice.AlternativeStanding {
					t.Fatalf("alternative %s standing = %v, advice says %v", tc.refusal.advice.Alternative, standing, tc.refusal.advice.AlternativeStanding)
				}
			}
			if got := tc.refusal.message(); got != tc.want {
				t.Fatalf("message = %q\nwant      %q", got, tc.want)
			}
		})
	}
	// Every pair the canary agent uses is standing access, so releasing its
	// grants leaves them usable.
	for _, s := range []string{
		"github:contents:read=" + defaultRealGitHubRepo,
		"github:contents:write=" + defaultRealGitHubRepo + "@" + realGitHubProbeBranch,
		"github:contents:write=" + defaultRealGitHubRepo + "@" + canaryMergeBaseBranch,
		"github:contents:write=" + defaultRealGitHubRepo + "@" + canaryWriteBranchPrefix + "* delete",
		"github:contents:write=" + defaultRealGitHubRepo + "@tag:" + canaryTagPrefix + "* delete",
		"github:pull-requests:write=" + defaultRealGitHubRepo,
		"github:issues:write=" + defaultRealGitHubRepo,
		"github:actions:write=" + defaultRealGitHubRepo,
		"sign:commit",
		"sign:tag",
	} {
		perm, target, _ := strings.Cut(s, "=")
		pair, err := grants.ParsePair(perm, target, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, standing := cfg.StandingAccess(terms(pair)); !standing {
			t.Fatalf("%s is not standing access in the canary config", s)
		}
	}
	// Only the per-run write branches and probe tags are deleted; the
	// long-lived canary branches keep write without delete.
	for _, branch := range []string{expectedCanaryHeartbeatBranch, realGitHubProbeBranch, canaryMergeBaseBranch, canarySubmoduleBranch, expectedCanaryBranchPrefix + "other"} {
		pair, err := grants.ParsePair("github:contents:write", defaultRealGitHubRepo+"@"+branch+" delete", nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, standing := cfg.StandingAccess(terms(pair)); standing {
			t.Fatalf("%s with delete is standing access in the canary config", branch)
		}
	}
}

func TestMatchRemoteRejectedLine(t *testing.T) {
	const mainOID = "0123456789abcdef0123456789abcdef01234567"
	const mainReason = "gateway: access denied: missing github:contents:write gw-test-user/GW-Canary@main; gateway policy does not allow it: ask the human, or use github:contents:write gw-test-user/GW-Canary@agent/canary/* instead (standing access: no gw add needed)"
	mainOut := "To ssh://git@gw.invalid/gw-test-user/GW-Canary.git\n" +
		" ! [remote rejected] " + mainOID + " -> main (" + mainReason + ")\n" +
		"error: failed to push some refs\n"
	if !matchRemoteRejectedLine(mainOut, mainOID, "main", mainReason) {
		t.Fatalf("expected exact main refusal line to match:\n%s", mainOut)
	}
	// Column-padded status line must also match.
	paddedOut := " ! [remote rejected]     " + mainOID + " -> main (" + mainReason + ")\n"
	if !matchRemoteRejectedLine(paddedOut, mainOID, "main", mainReason) {
		t.Fatalf("expected padded refusal line to match:\n%s", paddedOut)
	}
	if matchRemoteRejectedLine(mainOut, mainOID, "other", mainReason) {
		t.Fatal("matched wrong destination ref")
	}
	if matchRemoteRejectedLine(mainOut, "HEAD", "main", mainReason) {
		t.Fatal("matched wrong source ref")
	}
	if matchRemoteRejectedLine(mainOut, mainOID, "main", "gateway: access denied: missing github:contents:write gw-test-user/GW-Canary@main") {
		t.Fatal("matched partial reason instead of exact complete reason")
	}
	if matchRemoteRejectedLine(mainOut+" ! [remote rejected] "+mainOID+" -> main ("+mainReason+") extra\n", mainOID, "main", mainReason+" extra") {
		t.Fatal("matched trailing text outside parentheses")
	}

	const tagReason = "gateway: access denied: missing github:contents:write gw-test-user/GW-Canary@tag:canary-refused-abcd; gateway policy does not allow it: ask the human"
	tagOut := " ! [remote rejected] " + mainOID + " -> canary-refused-abcd (" + tagReason + ")\n"
	if !matchRemoteRejectedLine(tagOut, mainOID, "canary-refused-abcd", tagReason) {
		t.Fatalf("expected tag refusal line to match:\n%s", tagOut)
	}

	splitLines := " ! [remote rejected] HEAD -> main (non-fast-forward)\nremote: (" + tagReason + ")\n"
	if matchRemoteRejectedLine(splitLines, "HEAD", "main", tagReason) {
		t.Fatal("matched destination ref and gateway reason across different lines")
	}

	localReject := " ! [rejected] HEAD -> main (non-fast-forward)\n"
	if matchRemoteRejectedLine(localReject, "HEAD", "main", "non-fast-forward") {
		t.Fatal("matched local non-fast-forward rejection as remote gateway refusal")
	}

	const readReason = "gateway: access denied: missing github:contents:read gw-test-user/GW-Canary-unconfigured; gateway policy does not allow it: ask the human"
	if !containsExactLine("remote: hello\n"+readReason+"\nfatal: Could not read\n", readReason) {
		t.Fatal("containsExactLine failed to match exact diagnostic line")
	}
	if containsExactLine("prefix gateway: access denied\n", "gateway: access denied") {
		t.Fatal("containsExactLine matched a substring instead of a complete line")
	}
}

func TestRealGitHubE2E(t *testing.T) {
	envCfg, optedIn, err := loadRealGitHubEnv(os.Getenv)
	if !optedIn {
		t.Skip("real-GitHub e2e test skipped; set GW_E2E_REAL_GITHUB=1 to opt in")
	}
	if err != nil {
		t.Fatalf("step config: %v", err)
	}

	// Never export raw gateway logs to disk from a secret-bearing test run.
	t.Setenv("E2E_LOG_DIR", "")

	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Fatalf("step setup: git not found in PATH: %v", err)
	}
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Fatalf("step setup: ssh-keygen not found in PATH: %v", err)
	}
	if err := verifyPinnedGHOracle(envCfg.ghOracleBin); err != nil {
		t.Fatalf("step setup: %v", err)
	}

	// Preflight against GitHub API before starting the gateway or making any
	// write: confirm the target repository is private, has a default branch
	// distinct from the canary heartbeat branch/prefix, and derive the
	// account's verified GitHub noreply email when GW_E2E_COMMIT_EMAIL is unset.
	ghAPIClient := newGitHubAPIClient()
	preflight, err := fetchGitHubRepoPreflight(t.Context(), ghAPIClient, githubpolicy.DefaultGitHubAPIBaseURL, envCfg.githubToken, envCfg.repoSlug)
	if err != nil {
		t.Fatalf("step preflight: inspect %s on GitHub: %v", envCfg.repoSlug, err)
	}
	if err := validatePreflightRepo(preflight, expectedCanaryBranchPrefix, expectedCanaryHeartbeatBranch); err != nil {
		t.Fatalf("step preflight: %v", err)
	}
	defaultBranch := preflight.DefaultBranch

	commitName := envCfg.commitName
	if commitName == "" {
		commitName = envCfg.repoOwner
	}
	commitEmail := envCfg.commitEmail
	if commitEmail == "" {
		commitEmail = preflight.defaultCommitEmail(envCfg.repoOwner)
	}
	if err := gitident.Valid(commitName, commitEmail); err != nil {
		t.Fatalf("step config: invalid commit identity (%q <%s>): %v", commitName, commitEmail, err)
	}

	root := t.TempDir()

	// Build ephemeral gateway and gw binaries.
	gatewayBin := buildGatewayBinary(t)
	gwBin := buildRunGW(t, root)
	stack := startRealGitHubStack(t, root, envCfg, envCfg.githubToken, nil, commitName, commitEmail, gatewayBin, gwBin)
	wsDir, proc, gatewaySecrets, baseEnv := stack.wsDir, stack.proc, stack.secrets, stack.env
	runGW, mustGW := stack.run, stack.must
	mustGWJSON := func(t *testing.T, step, dir string, out any, args ...string) {
		t.Helper()
		res := mustGW(t, step, dir, nil, args...)
		if err := json.Unmarshal([]byte(res.out), out); err != nil {
			t.Fatalf("step %s: decode gw %v: %v\n%s", step, args, err, res.out)
		}
	}
	mustGit := func(t *testing.T, step, dir string, args ...string) commandResult {
		t.Helper()
		res := runCommand(t, dir, baseEnv, gitBin, args...)
		if res.code != 0 {
			t.Fatalf("step %s: git %v failed (exit %d)\nstdout:\n%s\nstderr:\n%s", step, args, res.code, res.out, res.err)
		}
		return res
	}
	repoSlug := envCfg.repoSlug

	// Step 1: Enroll (the gateway chooses the name) and check the literal
	// heartbeat destination before any write.
	mustGW(t, "enroll", wsDir, []string{"GW_CLIENT_TOKEN=" + enrolled.Token}, "init")
	capsRes := mustGW(t, "capabilities", wsDir, nil, "caps", "--full", "--json")
	var caps gwclient.CapabilitiesResponse
	if err := json.Unmarshal([]byte(capsRes.out), &caps); err != nil {
		t.Fatalf("step capabilities: decode gw caps --json: %v\n%s", err, capsRes.out)
	}
	if caps.Name == "" || caps.BranchPrefix != "agent/"+caps.Name+"/" {
		t.Fatalf("step capabilities: name = %q, branch_prefix = %q", caps.Name, caps.BranchPrefix)
	}
	if caps.SigningPublicKey == "" || caps.CommitIdentity == nil {
		t.Fatalf("step capabilities: gateway did not advertise signing key and commit identity")
	}
	heartbeatBranch := expectedCanaryHeartbeatBranch
	t.Logf("enrolled agent=%s branch=%s", caps.Name, heartbeatBranch)

	// Step 2: Add grants for everything the test uses. The canary rule makes
	// them standing access, so gw add approves at once.
	mustGW(t, "add-grants", wsDir, nil, "add",
		"github:contents:read="+repoSlug,
		"github:contents:write="+repoSlug+"@"+heartbeatBranch,
		"github:contents:write="+repoSlug+"@"+realGitHubProbeBranch,
		"github:contents:write="+repoSlug+"@"+canaryWriteBranchPrefix+"* delete",
		"github:contents:write="+repoSlug+"@tag:"+canaryTagPrefix+"* delete",
		"github:pull-requests:write="+repoSlug,
		"github:issues:write="+repoSlug,
		"github:actions:write="+repoSlug,
		"sign:commit",
		"sign:tag",
	)

	// Step 3: Confirm via gw gh (through the gateway) that the target repo is
	// private BEFORE making any write, and read it in both output forms.
	var repoMeta struct {
		NameWithOwner    string `json:"nameWithOwner"`
		IsPrivate        bool   `json:"isPrivate"`
		Visibility       string `json:"visibility"`
		URL              string `json:"url"`
		DefaultBranchRef struct {
			Name string `json:"name"`
		} `json:"defaultBranchRef"`
	}
	mustGWJSON(t, "repo-view", wsDir, &repoMeta, "gh", "repo", "view", repoSlug, "--json", "nameWithOwner,isPrivate,visibility,url,defaultBranchRef")
	if !strings.EqualFold(repoMeta.NameWithOwner, repoSlug) || !repoMeta.IsPrivate || repoMeta.Visibility != "PRIVATE" {
		t.Fatalf("step repo-view: unexpected repo metadata %+v (want private %q)", repoMeta, repoSlug)
	}
	if repoMeta.DefaultBranchRef.Name != defaultBranch || !strings.EqualFold(repoMeta.URL, "https://github.com/"+repoSlug) {
		t.Fatalf("step repo-view: defaultBranchRef %q url %q, want %q https://github.com/%s", repoMeta.DefaultBranchRef.Name, repoMeta.URL, defaultBranch, repoSlug)
	}
	// The repository spelled in lowercase, as gw git and the gateway's
	// grant targets name it, is the same repository on GitHub.
	var lowerMeta struct {
		NameWithOwner string `json:"nameWithOwner"`
	}
	mustGWJSON(t, "repo-view-lowercase", wsDir, &lowerMeta, "gh", "repo", "view", strings.ToLower(repoSlug), "--json", "nameWithOwner")
	if !strings.EqualFold(lowerMeta.NameWithOwner, repoSlug) {
		t.Fatalf("step repo-view-lowercase: nameWithOwner %q, want %q", lowerMeta.NameWithOwner, repoSlug)
	}
	repoText := mustGW(t, "repo-view", wsDir, nil, "gh", "repo", "view", repoSlug)
	if !strings.HasPrefix(repoText.out, "name:\t"+repoSlug+"\ndescription:\t") {
		t.Fatalf("step repo-view: gw gh repo view %s text output:\n%s", repoSlug, repoText.out)
	}

	// Step 4: List and view the canary issue through the gateway, which sends
	// GitHub the gateway's list and issue view queries (relations included)
	// for real.
	issueNumber, err := ensureCanaryIssue(t.Context(), ghAPIClient, githubpolicy.DefaultGitHubAPIBaseURL, envCfg.githubToken, repoSlug)
	if err != nil {
		t.Fatalf("step issue: find or create the canary issue: %v", err)
	}
	issueNum := strconv.Itoa(issueNumber)
	var issueList []ghListedItem
	mustGWJSON(t, "issue-list", wsDir, &issueList, "gh", "issue", "list", "-R", repoSlug, "--state", "open", "--limit", "100", "--json", "number,title,state,url")
	listedIssue, ok := findListedItem(issueList, issueNumber)
	if !ok || listedIssue.Title != canaryIssueTitle || listedIssue.State != "OPEN" || !strings.HasSuffix(listedIssue.URL, "/issues/"+issueNum) {
		t.Fatalf("step issue-list: --json lacks #%d %q: %+v", issueNumber, canaryIssueTitle, issueList)
	}
	issueListText := mustGW(t, "issue-list", wsDir, nil, "gh", "issue", "list", "-R", repoSlug, "--state", "open", "--limit", "100")
	if row, ok := tsvRow(issueListText.out, 0, issueNum); !ok || len(row) < 3 || row[1] != listedIssue.State || row[2] != canaryIssueTitle {
		t.Fatalf("step issue-list: text output lacks row %s\t%s\t%s:\n%s", issueNum, listedIssue.State, canaryIssueTitle, issueListText.out)
	}
	issueView := mustGW(t, "issue-view", wsDir, nil, "gh", "issue", "view", issueNum, "-R", repoSlug)
	for _, want := range []string{"title:\t" + canaryIssueTitle + "\n", "state:\t" + listedIssue.State + "\n", "number:\t" + issueNum + "\n", "parent:\t", "sub-issues:\t", "blocked-by:\t", "blocking:\t", "--\n" + canaryIssueBody + "\n"} {
		if !strings.Contains(issueView.out, want) {
			t.Fatalf("step issue-view: gw gh issue view %d lacks %q:\n%s", issueNumber, want, issueView.out)
		}
	}
	var issueMeta ghListedItem
	mustGWJSON(t, "issue-view", wsDir, &issueMeta, "gh", "issue", "view", issueNum, "-R", repoSlug, "--json", "number,title,state,url,body")
	if issueMeta != (ghListedItem{Number: issueNumber, Title: canaryIssueTitle, State: listedIssue.State, URL: listedIssue.URL, Body: canaryIssueBody}) {
		t.Fatalf("step issue-view: --json = %+v, want #%d %q %s", issueMeta, issueNumber, canaryIssueTitle, listedIssue.URL)
	}

	// Step 5: Clone the canary repository through the gateway.
	cloneDir := filepath.Join(wsDir, "canary-repo")
	cloneURL := "https://github.com/" + repoSlug + ".git"
	mustGW(t, "clone", wsDir, nil, "git", "clone", cloneURL, cloneDir)

	// Step 6: Verify the remote default branch exists before any write (an empty
	// repository must fail here rather than creating an orphan branch), then
	// fetch heartbeatBranch if present so every run is a fast-forward or create
	// it from the fetched default branch tip.
	lsDefault := mustGW(t, "verify-default-branch", cloneDir, nil, "git", "ls-remote", "--heads", "origin", "refs/heads/"+defaultBranch)
	if strings.TrimSpace(lsDefault.out) == "" {
		t.Fatalf("step verify-default-branch: remote default branch refs/heads/%s does not exist (refusing to write to an empty repository)", defaultBranch)
	}
	mustGW(t, "verify-default-branch", cloneDir, nil, "git", "fetch", "origin", "refs/heads/"+defaultBranch+":refs/remotes/origin/"+defaultBranch)

	lsBefore := mustGW(t, "fetch-heartbeat", cloneDir, nil, "git", "ls-remote", "--heads", "origin", "refs/heads/"+heartbeatBranch)
	if strings.TrimSpace(lsBefore.out) != "" {
		mustGW(t, "fetch-heartbeat", cloneDir, nil, "git", "fetch", "origin", "refs/heads/"+heartbeatBranch+":refs/remotes/origin/"+heartbeatBranch)
		mustGit(t, "checkout-heartbeat", cloneDir, "checkout", "-B", heartbeatBranch, "refs/remotes/origin/"+heartbeatBranch)
	} else {
		mustGit(t, "checkout-heartbeat", cloneDir, "checkout", "-B", heartbeatBranch, "refs/remotes/origin/"+defaultBranch)
	}

	// Step 7: Opt the cloned repo into gateway commit signing, create a
	// gateway-signed heartbeat commit, and verify its SSH signature locally.
	// Writing README.md also lets step 9 verify the pushed branch content via `gw gh repo view --branch`.
	mustGit(t, "configure-signing", cloneDir, "config", "gpg.format", "ssh")
	mustGit(t, "configure-signing", cloneDir, "config", "user.signingKey", gwclient.GitSigningKeySentinel)
	mustGit(t, "configure-signing", cloneDir, "config", "commit.gpgSign", "true")
	mustGit(t, "configure-signing", cloneDir, "config", "user.name", commitName)
	mustGit(t, "configure-signing", cloneDir, "config", "user.email", commitEmail)
	nonce := randomHexToken(t, 8)
	marker := fmt.Sprintf("gw-canary-heartbeat %s %s", time.Now().UTC().Format(time.RFC3339), nonce)
	readmeBody := "# gw-canary\n\n" + marker + "\n"
	if err := os.WriteFile(filepath.Join(cloneDir, "README.md"), []byte(readmeBody), 0o600); err != nil {
		t.Fatalf("step commit: write README.md: %v", err)
	}
	mustGit(t, "commit", cloneDir, "add", "README.md")
	mustGW(t, "commit", cloneDir, nil, "git", "commit", "-m", "canary heartbeat "+nonce)
	pushedOID := strings.TrimSpace(mustGit(t, "commit", cloneDir, "rev-parse", "HEAD").out)
	if len(pushedOID) < 40 {
		t.Fatalf("step commit: unexpected HEAD SHA %q", pushedOID)
	}

	allowedSigners := filepath.Join(root, "allowed_signers")
	enrolled.WritePrivateFile(t, allowedSigners, []byte(caps.CommitIdentity.Email+" "+caps.SigningPublicKey+"\n"))
	mustGit(t, "verify-signature-local", cloneDir, "-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "verify-commit", "HEAD")
	mustGW(t, "verify-signature-local", cloneDir, nil, "git", "-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "verify-commit", "HEAD")

	// Step 8: Push fast-forward to heartbeatBranch through the gateway.
	mustGW(t, "push", cloneDir, nil, "git", "push", "origin", "HEAD:refs/heads/"+heartbeatBranch)

	// Step 9: Verify remote ref, branch content via gw gh, and GitHub's own
	// commit signature verification (commit.verification.verified == true).
	lsAfter := mustGW(t, "verify-remote-ref", cloneDir, nil, "git", "ls-remote", "--heads", "origin", "refs/heads/"+heartbeatBranch)
	fields := strings.Fields(lsAfter.out)
	if len(fields) < 2 || fields[0] != pushedOID || fields[1] != "refs/heads/"+heartbeatBranch {
		t.Fatalf("step verify-remote-ref: ls-remote = %q, want %s refs/heads/%s", strings.TrimSpace(lsAfter.out), pushedOID, heartbeatBranch)
	}

	var lastBranchView commandResult
	verifiedBranchContent := false
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(1 * time.Second) {
		lastBranchView = runGW(t, wsDir, nil, "gh", "repo", "view", repoSlug, "--branch", heartbeatBranch)
		if lastBranchView.code == 0 && strings.Contains(lastBranchView.out, marker) {
			verifiedBranchContent = true
			break
		}
	}
	if !verifiedBranchContent {
		t.Fatalf("step verify-gh-branch: gw gh repo view %s --branch %s did not return pushed heartbeat marker %q (last exit %d)\nstdout:\n%s\nstderr:\n%s",
			repoSlug, heartbeatBranch, marker, lastBranchView.code, lastBranchView.out, lastBranchView.err)
	}

	if err := verifyGitHubCommitSignature(t.Context(), ghAPIClient, githubpolicy.DefaultGitHubAPIBaseURL, envCfg.githubToken, repoSlug, pushedOID, 15*time.Second, 1*time.Second); err != nil {
		t.Fatalf("step verify-signature-github: %v", err)
	}

	// Step 10: Find or create the long-lived probe branch (a probe file and a
	// push-triggered workflow on top of the default branch) and the open probe
	// pull request from it. Later runs reuse both; a probe tip older than
	// probeMaxAge, whose run did not succeed or has probeMaxAttempt
	// attempts, or that has no run listed past probeRunListGrace, gets an
	// empty commit so a passing run and its logs are there to read and
	// GitHub still re-runs it (step run-rerun).
	probeTip := ""
	lsProbe := mustGW(t, "probe-branch", cloneDir, nil, "git", "ls-remote", "--heads", "origin", "refs/heads/"+realGitHubProbeBranch)
	if strings.TrimSpace(lsProbe.out) == "" {
		mustGit(t, "probe-branch", cloneDir, "checkout", "-B", realGitHubProbeBranch, "refs/remotes/origin/"+defaultBranch)
		if err := os.MkdirAll(filepath.Join(cloneDir, filepath.Dir(realGitHubProbeWorkflowPath)), 0o700); err != nil {
			t.Fatalf("step probe-branch: %v", err)
		}
		for path, body := range map[string]string{realGitHubProbeFile: realGitHubProbeFileBody, realGitHubProbeWorkflowPath: realGitHubProbeWorkflow} {
			if err := os.WriteFile(filepath.Join(cloneDir, path), []byte(body), 0o600); err != nil {
				t.Fatalf("step probe-branch: write %s: %v", path, err)
			}
		}
		mustGit(t, "probe-branch", cloneDir, "add", realGitHubProbeFile, realGitHubProbeWorkflowPath)
		mustGW(t, "probe-branch", cloneDir, nil, "git", "commit", "-m", "gw-canary probe")
		mustGW(t, "probe-branch", cloneDir, nil, "git", "push", "origin", "HEAD:refs/heads/"+realGitHubProbeBranch)
	} else {
		mustGW(t, "probe-branch", cloneDir, nil, "git", "fetch", "origin", "refs/heads/"+realGitHubProbeBranch+":refs/remotes/origin/"+realGitHubProbeBranch)
		committed, err := strconv.ParseInt(strings.TrimSpace(mustGit(t, "probe-branch", cloneDir, "log", "-1", "--format=%ct", "refs/remotes/origin/"+realGitHubProbeBranch).out), 10, 64)
		if err != nil {
			t.Fatalf("step probe-branch: probe tip commit time: %v", err)
		}
		refresh := probeNeedsRefresh(time.Unix(committed, 0), time.Now())
		if !refresh {
			tip := strings.TrimSpace(mustGit(t, "probe-branch", cloneDir, "rev-parse", "refs/remotes/origin/"+realGitHubProbeBranch).out)
			run, found, err := findProbeRun(t.Context(), ghAPIClient, githubpolicy.DefaultGitHubAPIBaseURL, envCfg.githubToken, repoSlug, realGitHubProbeBranch, tip)
			if err != nil {
				t.Fatalf("step probe-branch: probe run of %s: %v", tip, err)
			}
			refresh = probeRunNeedsRefresh(run, found, time.Unix(committed, 0), time.Now())
		}
		if refresh {
			mustGit(t, "probe-branch", cloneDir, "checkout", "-B", realGitHubProbeBranch, "refs/remotes/origin/"+realGitHubProbeBranch)
			mustGW(t, "probe-branch", cloneDir, nil, "git", "commit", "--allow-empty", "-m", "gw-canary probe refresh")
			mustGW(t, "probe-branch", cloneDir, nil, "git", "push", "origin", "HEAD:refs/heads/"+realGitHubProbeBranch)
		}
	}
	lsProbe = mustGW(t, "probe-branch", cloneDir, nil, "git", "ls-remote", "--heads", "origin", "refs/heads/"+realGitHubProbeBranch)
	if probeFields := strings.Fields(lsProbe.out); len(probeFields) == 2 && probeFields[1] == "refs/heads/"+realGitHubProbeBranch {
		probeTip = probeFields[0]
	} else {
		t.Fatalf("step probe-branch: ls-remote = %q", lsProbe.out)
	}

	listProbePRs := func(t *testing.T) []ghListedItem {
		t.Helper()
		var prs []ghListedItem
		mustGWJSON(t, "pr-list", wsDir, &prs, "gh", "pr", "list", "-R", repoSlug, "--head", realGitHubProbeBranch, "--state", "open", "--json", "number,title,state,url,headRefName,baseRefName")
		return prs
	}
	probePRs := listProbePRs(t)
	if len(probePRs) == 0 {
		created := mustGW(t, "pr-create", wsDir, nil, "gh", "pr", "create", "-R", repoSlug,
			"--head", realGitHubProbeBranch, "--base", defaultBranch, "--title", realGitHubProbePRTitle, "--body", realGitHubProbePRBody)
		createdNumber, err := parsePRURLNumber(created.out, repoSlug)
		if err != nil {
			t.Fatalf("step pr-create: %v\n%s", err, created.out)
		}
		for deadline := time.Now().Add(30 * time.Second); len(probePRs) == 0 && time.Now().Before(deadline); time.Sleep(2 * time.Second) {
			probePRs = listProbePRs(t)
		}
		if len(probePRs) != 1 || probePRs[0].Number != createdNumber {
			t.Fatalf("step pr-create: pr list --head %s = %+v, want the created #%d", realGitHubProbeBranch, probePRs, createdNumber)
		}
	}
	if len(probePRs) != 1 {
		t.Fatalf("step pr-list: %d open probe pull requests from %s, want 1: %+v", len(probePRs), realGitHubProbeBranch, probePRs)
	}
	probePR := probePRs[0]
	prNum := strconv.Itoa(probePR.Number)
	if probePR.Title != realGitHubProbePRTitle || probePR.State != "OPEN" || probePR.HeadRefName != realGitHubProbeBranch ||
		probePR.BaseRefName != defaultBranch || !strings.HasSuffix(probePR.URL, "/pull/"+prNum) {
		t.Fatalf("step pr-list: probe pull request %+v, want %q OPEN %s -> %s", probePR, realGitHubProbePRTitle, realGitHubProbeBranch, defaultBranch)
	}

	// Step 11: Read the probe pull request through every gateway-routed form.
	// GW_E2E_GITHUB_TOKEN is a fine-grained token without Checks read access,
	// so plain pr view and pr view -c fail with checks_forbidden (matching gh
	// 2.107.0); --json reads without statusCheckRollup succeed.
	prListText := mustGW(t, "pr-list", wsDir, nil, "gh", "pr", "list", "-R", repoSlug, "--head", realGitHubProbeBranch)
	if row, ok := tsvRow(prListText.out, 0, prNum); !ok || len(row) < 4 || row[1] != realGitHubProbePRTitle || row[2] != realGitHubProbeBranch || row[3] != "OPEN" {
		t.Fatalf("step pr-list: text output lacks row %s\t%s\t%s\tOPEN:\n%s", prNum, realGitHubProbePRTitle, realGitHubProbeBranch, prListText.out)
	}
	for _, args := range [][]string{
		{"gh", "pr", "view", prNum, "-R", repoSlug},
		{"gh", "pr", "view", prNum, "-R", repoSlug, "-c"},
	} {
		expectGHRefusal(t, "pr-view", "GW_E2E_GITHUB_TOKEN", args, runGW(t, wsDir, nil, args...), ghChecksRefusal)
	}
	var prMeta struct {
		ghListedItem
		HeadRefOid   string `json:"headRefOid"`
		IsDraft      bool   `json:"isDraft"`
		ChangedFiles int    `json:"changedFiles"`
	}
	// GitHub updates a pull request's head shortly after a push.
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(2 * time.Second) {
		mustGWJSON(t, "pr-view", wsDir, &prMeta, "gh", "pr", "view", prNum, "-R", repoSlug, "--json", "number,title,state,url,headRefName,baseRefName,headRefOid,isDraft,changedFiles")
		if prMeta.HeadRefOid == probeTip || time.Now().After(deadline) {
			break
		}
	}
	if prMeta.ghListedItem != probePR || prMeta.HeadRefOid != probeTip || prMeta.IsDraft || prMeta.ChangedFiles != 2 {
		t.Fatalf("step pr-view: --json = %+v, want %+v at %s, not draft, 2 changed files", prMeta, probePR, probeTip)
	}
	prDiff := mustGW(t, "pr-diff", wsDir, nil, "gh", "pr", "diff", prNum, "-R", repoSlug)
	for _, want := range []string{
		"diff --git a/" + realGitHubProbeFile + " b/" + realGitHubProbeFile + "\n",
		"diff --git a/" + realGitHubProbeWorkflowPath + " b/" + realGitHubProbeWorkflowPath + "\n",
		"\n+" + strings.TrimSuffix(realGitHubProbeFileBody, "\n") + "\n",
	} {
		if !strings.Contains(prDiff.out, want) {
			t.Fatalf("step pr-diff: gw gh pr diff %s lacks %q:\n%s", prNum, want, prDiff.out)
		}
	}
	prDiffNames := mustGW(t, "pr-diff", wsDir, nil, "gh", "pr", "diff", prNum, "-R", repoSlug, "--name-only")
	if got, want := strings.Fields(prDiffNames.out), []string{realGitHubProbeWorkflowPath, realGitHubProbeFile}; !slices.Equal(got, want) {
		t.Fatalf("step pr-diff: --name-only = %q, want %q", got, want)
	}

	// Step 12: Read the probe branch's workflow run, its log and the pull
	// request's checks. GitHub's API, read directly, says which run to
	// expect and whether the gateway's token may read checks.
	var probeRunID int64
	t.Run("actions", func(t *testing.T) {
		run, err := waitForProbeRun(t.Context(), ghAPIClient, githubpolicy.DefaultGitHubAPIBaseURL, envCfg.githubToken, repoSlug, realGitHubProbeBranch, probeTip, 4*time.Minute, 5*time.Second)
		if errors.Is(err, errProbeRunMissing) {
			t.Fatalf("step run: GitHub started no %q run for %s at %s: enable Actions on %s (%v)",
				realGitHubProbeWorkflowName, realGitHubProbeBranch, probeTip, repoSlug, err)
		}
		if err != nil {
			t.Fatalf("step run: %v", err)
		}
		probeRunID = run.ID
		if run.Conclusion != "success" {
			t.Fatalf("step run: probe run %d concluded %q, want success (%s)", run.ID, run.Conclusion, run.HTMLURL)
		}
		runID := strconv.FormatInt(run.ID, 10)

		var runs []ghListedRun
		mustGWJSON(t, "run-list", wsDir, &runs, "gh", "run", "list", "-R", repoSlug, "--branch", realGitHubProbeBranch, "--commit", probeTip, "--limit", "20",
			"--json", "databaseId,headBranch,headSha,workflowName,event,status,conclusion,url")
		listed := slices.IndexFunc(runs, func(r ghListedRun) bool { return r.DatabaseID == run.ID })
		if listed < 0 {
			t.Fatalf("step run-list: --json lacks run %d: %+v", run.ID, runs)
		}
		if r := runs[listed]; r.HeadBranch != realGitHubProbeBranch || r.HeadSha != probeTip || r.WorkflowName != realGitHubProbeWorkflowName ||
			r.Event != "push" || r.Status != "completed" || r.Conclusion != "success" || r.URL != run.HTMLURL {
			t.Fatalf("step run-list: run %+v, want %+v", r, run)
		}
		runListText := mustGW(t, "run-list", wsDir, nil, "gh", "run", "list", "-R", repoSlug, "--branch", realGitHubProbeBranch, "--commit", probeTip, "--limit", "20")
		if row, ok := tsvRow(runListText.out, 6, runID); !ok || row[0] != "completed" || row[1] != "success" ||
			row[3] != realGitHubProbeWorkflowName || row[4] != realGitHubProbeBranch || row[5] != "push" {
			t.Fatalf("step run-list: text output lacks completed successful push run %s on %s:\n%s", runID, realGitHubProbeBranch, runListText.out)
		}

		var runMeta struct {
			DatabaseID   int64  `json:"databaseId"`
			HeadSha      string `json:"headSha"`
			WorkflowName string `json:"workflowName"`
			Conclusion   string `json:"conclusion"`
			Jobs         []struct {
				DatabaseID int64  `json:"databaseId"`
				Name       string `json:"name"`
				Conclusion string `json:"conclusion"`
				Steps      []struct {
					Name string `json:"name"`
				} `json:"steps"`
			} `json:"jobs"`
		}
		mustGWJSON(t, "run-view", wsDir, &runMeta, "gh", "run", "view", runID, "-R", repoSlug, "--json", "databaseId,headSha,workflowName,conclusion,jobs")
		if runMeta.DatabaseID != run.ID || runMeta.HeadSha != probeTip || runMeta.WorkflowName != realGitHubProbeWorkflowName ||
			runMeta.Conclusion != "success" || len(runMeta.Jobs) != 1 || runMeta.Jobs[0].Name != realGitHubProbeJobName || runMeta.Jobs[0].Conclusion != "success" {
			t.Fatalf("step run-view: --json = %+v, want run %d with one successful %q job", runMeta, run.ID, realGitHubProbeJobName)
		}
		// GitHub serves check runs and their annotations only to tokens
		// with Checks read access, which a fine-grained token (as rule 33
		// configures the canary) cannot have.
		readable, err := tokenReadsChecks(t.Context(), ghAPIClient, githubpolicy.DefaultGitHubAPIBaseURL, envCfg.githubToken, repoSlug, probeTip)
		if err != nil {
			t.Fatalf("step run-view: %v", err)
		}
		runView := mustGW(t, "run-view", wsDir, nil, "gh", "run", "view", runID, "-R", repoSlug)
		for _, want := range []string{
			"\nJOBS\n",
			fmt.Sprintf("For more information about the job, try: gh run view --job=%d\n", runMeta.Jobs[0].DatabaseID),
			"View this run on GitHub: " + run.HTMLURL + "\n",
		} {
			if !strings.Contains(runView.out, want) {
				t.Fatalf("step run-view: gw gh run view %s lacks %q:\n%s", runID, want, runView.out)
			}
		}
		// Like gh 2.107.0, a refused annotations read is a note under
		// ANNOTATIONS, not an error.
		if hasNote := strings.Contains(runView.out, "\nANNOTATIONS\n"+ghAnnotationsForbiddenNote+"\n"); hasNote == readable {
			t.Fatalf("step run-view: token reads checks: %v, but gw gh run view %s notes refused annotations: %v:\n%s", readable, runID, hasNote, runView.out)
		}
		// The probe run is often older than the hour GitHub keeps per-step
		// log files for; gw must print what gh prints either way. The
		// archive is inspected before and after, in case the run ages past
		// that hour in between.
		stepLogsBefore, err := probeRunHasStepLogs(t.Context(), ghAPIClient, githubpolicy.DefaultGitHubAPIBaseURL, envCfg.githubToken, repoSlug, run.ID)
		if err != nil {
			t.Fatalf("step run-log: %v", err)
		}
		runLog := mustGW(t, "run-log", wsDir, nil, "gh", "run", "view", runID, "-R", repoSlug, "--log")
		stepLogsAfter, err := probeRunHasStepLogs(t.Context(), ghAPIClient, githubpolicy.DefaultGitHubAPIBaseURL, envCfg.githubToken, repoSlug, run.ID)
		if err != nil {
			t.Fatalf("step run-log: %v", err)
		}
		var stepNames []string
		for _, step := range runMeta.Jobs[0].Steps {
			stepNames = append(stepNames, step.Name)
		}
		if err := checkProbeRunLog(runLog.out, stepLogsBefore, stepNames); err != nil && (stepLogsBefore == stepLogsAfter || checkProbeRunLog(runLog.out, stepLogsAfter, stepNames) != nil) {
			t.Fatalf("step run-log: gw gh run view %s --log (archive has per-step files: %v, then %v): %v:\n%s", runID, stepLogsBefore, stepLogsAfter, err, runLog.out)
		}
		// The run succeeded, so gh prints nothing for its failed steps.
		if failedLog := mustGW(t, "run-log", wsDir, nil, "gh", "run", "view", runID, "-R", repoSlug, "--log-failed"); failedLog.out != "" {
			t.Fatalf("step run-log: gw gh run view %s --log-failed printed logs of a successful run:\n%s", runID, failedLog.out)
		}

		// A token that cannot read checks makes gw refuse the reads that
		// need them with checks_forbidden.
		if readable {
			prChecks := mustGW(t, "pr-checks", wsDir, nil, "gh", "pr", "checks", prNum, "-R", repoSlug)
			if row, ok := tsvRow(prChecks.out, 0, realGitHubProbeJobName); !ok || len(row) < 2 || row[1] != "pass" {
				t.Fatalf("step pr-checks: gw gh pr checks %s lacks a passing %q check:\n%s", prNum, realGitHubProbeJobName, prChecks.out)
			}
			return
		}
		for _, args := range [][]string{
			{"gh", "pr", "checks", prNum, "-R", repoSlug},
			{"gh", "pr", "view", prNum, "-R", repoSlug, "--json", "statusCheckRollup"},
		} {
			expectGHRefusal(t, "pr-checks", "GW_E2E_GITHUB_TOKEN", args, runGW(t, wsDir, nil, args...), ghChecksRefusal)
		}
	})

	// Step 13: gw does not route `gh api` through the gateway; it hands the
	// command to native gh unchanged (here the stub, which records it).
	apiRes := runGW(t, wsDir, nil, "gh", "api", "repos/"+repoSlug)
	if apiRes.code != nativeGHStubExit || apiRes.out != "" || !containsExactLine(apiRes.err, "native gh stub: api repos/"+repoSlug) {
		t.Fatalf("step gh-api: gw gh api did not hand off to native gh unchanged (exit %d)\nstdout:\n%s\nstderr:\n%s", apiRes.code, apiRes.out, apiRes.err)
	}

	// Step 13b: Writes through gw gh and gw git, checked with GitHub's REST
	// API directly: a pull request from creation to merge (force push,
	// edit, comment, reviews, ready, close, reopen, merge, branch delete),
	// an issue (create, comment, close, reopen), a workflow rerun and
	// watch, and pull, shallow, partial, tag and submodule git operations.
	writes := realGitHubWrites{
		repoSlug:        repoSlug,
		defaultBranch:   defaultBranch,
		heartbeatBranch: heartbeatBranch,
		pushedOID:       pushedOID,
		readmeBody:      readmeBody,
		nonce:           nonce,
		root:            root,
		wsDir:           wsDir,
		cloneDir:        cloneDir,
		allowedSigners:  allowedSigners,
		probeTip:        probeTip,
		api:             ghAPIClient,
		token:           envCfg.githubToken,
		gw: func(t *testing.T, step, dir string, args ...string) commandResult {
			t.Helper()
			return mustGW(t, step, dir, nil, args...)
		},
		gwRun: func(t *testing.T, dir string, args ...string) commandResult {
			t.Helper()
			return runGW(t, dir, nil, args...)
		},
		git: mustGit,
	}
	writes.cleanLeftovers(t)
	t.Run("pr-writes", writes.pullRequestWrites)
	t.Run("issue-writes", writes.issueWrites)
	t.Run("run-rerun", writes.rerunAndWatch)
	t.Run("git-shapes", writes.gitShapes)

	// Step 13c: Validate every token slot strictly (fine-grained, broad classic,
	// and restricted classic repo+workflow), then diff every gateway-routed read
	// command side-by-side against pinned native gh 2.107.0 run with the same
	// token on GW_E2E_GITHUB_REPO (all 3 tokens) and GW_E2E_GITHUB_COLLAB_REPO
	// (both classic tokens). Also merge a throwaway PR without
	// --match-head-commit with the fine-grained and restricted classic tokens.
	t.Run("tokens", func(t *testing.T) {
		t.Run("fine-grained", func(t *testing.T) {
			if err := validateFineGrainedTokenSlot(t.Context(), ghAPIClient, githubpolicy.DefaultGitHubAPIBaseURL, envCfg.githubToken, repoSlug, probeTip); err != nil {
				t.Fatalf("step fine-grained: %v", err)
			}
			parity := realGitHubTokenParity{
				tokenName:      "GW_E2E_GITHUB_TOKEN",
				token:          envCfg.githubToken,
				ghOracleBin:    envCfg.ghOracleBin,
				repoSlug:       repoSlug,
				issueNumber:    issueNumber,
				pr:             probePR,
				probeBranch:    realGitHubProbeBranch,
				probeRunID:     probeRunID,
				checksReadable: false,
				orgReadable:    true,
				runGW: func(t *testing.T, args ...string) commandResult {
					t.Helper()
					return runGW(t, wsDir, nil, args...)
				},
			}
			parity.diffPrimaryReads(t)
			writes.mergeWithoutHeadSHA(t, "fine-grained", parity.runGW)
		})
		for _, tc := range []struct {
			name, secret, token string
			exactScopes         []string
			project, org, merge bool
		}{
			{name: "classic", secret: "GW_E2E_GITHUB_PAT", token: envCfg.broadPAT, project: true, org: true},
			{name: "classic-no-project", secret: "GW_E2E_GITHUB_PAT_NOPROJECT", token: envCfg.noProjectPAT, exactScopes: []string{"repo", "workflow"}, merge: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				stack := classicTokenStack(t, envCfg, tc.name, tc.token, probeTip, tc.exactScopes, tc.project, tc.org, commitName, commitEmail, gatewayBin, gwBin)
				parity := realGitHubTokenParity{
					tokenName:      tc.secret,
					token:          tc.token,
					ghOracleBin:    envCfg.ghOracleBin,
					repoSlug:       repoSlug,
					collabRepoSlug: envCfg.collabRepoSlug,
					issueNumber:    issueNumber,
					pr:             probePR,
					probeBranch:    realGitHubProbeBranch,
					probeRunID:     probeRunID,
					checksReadable: true,
					orgReadable:    tc.org,
					runGW: func(t *testing.T, args ...string) commandResult {
						t.Helper()
						return stack.run(t, stack.wsDir, nil, args...)
					},
				}
				parity.diffPrimaryReads(t)
				parity.diffCollabReads(t)
				if tc.merge {
					writes.mergeWithoutHeadSHA(t, tc.name, parity.runGW)
				}
				for deadline := time.Now().Add(10 * time.Second); !strings.Contains(stack.proc.logs.String(), `"msg":"github_token_scopes"`); time.Sleep(50 * time.Millisecond) {
					if time.Now().After(deadline) {
						break
					}
				}
				stack.proc.stop()
				logs := stack.proc.logs.String()
				if logLeaksSecret(logs, stack.secrets) {
					t.Fatalf("step %s: gateway log leaked a secret", tc.name)
				}
				// The gateway's startup scope check warns about read:org
				// exactly when the token lacks it.
				const orgWarning = `"level":"WARN","msg":"github_token_scope_missing","scope":"read:org"`
				if !strings.Contains(logs, `"msg":"github_token_scopes","classic":true`) || strings.Contains(logs, orgWarning) == tc.org {
					t.Fatalf("step %s: gateway log of the token scope check (read:org granted: %v):\n%s", tc.name, tc.org, logs)
				}
			})
		}
	})

	// Step 14: Attempt refused pushes and assert exact complete `[remote rejected]`
	// status lines (` ! [remote rejected] <src> -> <dst> (<gateway diagnostic>)`),
	// the diagnostic formatted by the gateway's own advice code.
	// Build a disposable local commit directly on top of the current defaultBranch
	// tip so the default-branch push is a strict fast-forward and can only be
	// rejected by the gateway (never locally as non-fast-forward).
	mustGW(t, "prepare-main-probe", cloneDir, nil, "git", "fetch", "origin", "refs/heads/"+defaultBranch+":refs/remotes/origin/"+defaultBranch)
	mustGit(t, "prepare-main-probe", cloneDir, "checkout", "--detach", "refs/remotes/origin/"+defaultBranch)
	mustGW(t, "prepare-main-probe", cloneDir, nil, "git", "commit", "--allow-empty", "-m", "canary refused main probe "+nonce)
	mainProbeSrc := strings.TrimSpace(mustGit(t, "prepare-main-probe", cloneDir, "rev-parse", "HEAD").out)

	tagName := "canary-refused-" + nonce
	foreignBranch := "agent/other/heartbeat"
	mustRefusal := func(r canaryRefusal, err error) canaryRefusal {
		t.Helper()
		if err != nil {
			t.Fatalf("step refused-push: %v", err)
		}
		return r
	}
	refusedTargets := []struct {
		name     string
		refspec  string
		srcName  string
		destName string
		refusal  canaryRefusal
	}{
		{
			name:     "default-branch",
			refspec:  mainProbeSrc + ":refs/heads/" + defaultBranch,
			srcName:  mainProbeSrc,
			destName: defaultBranch,
			refusal:  mustRefusal(canaryRefusedBranchWrite(repoSlug, defaultBranch)),
		},
		{
			name:     "tag",
			refspec:  pushedOID + ":refs/tags/" + tagName,
			srcName:  pushedOID,
			destName: tagName,
			refusal:  mustRefusal(canaryRefusedPair(githubpolicy.PermContentsWrite, repoSlug+"@tag:"+tagName)),
		},
		{
			name:     "foreign-agent-branch",
			refspec:  pushedOID + ":refs/heads/" + foreignBranch,
			srcName:  pushedOID,
			destName: foreignBranch,
			refusal:  mustRefusal(canaryRefusedBranchWrite(repoSlug, foreignBranch)),
		},
	}
	for _, tc := range refusedTargets {
		res := runGW(t, cloneDir, nil, "git", "push", "origin", tc.refspec)
		combined := res.out + "\n" + res.err
		if res.code == 0 {
			t.Fatalf("step refused-push(%s): push to %s unexpectedly succeeded:\n%s", tc.name, tc.refspec, combined)
		}
		if want := tc.refusal.message(); !matchRemoteRejectedLine(combined, tc.srcName, tc.destName, want) {
			t.Fatalf("step refused-push(%s): missing exact [remote rejected] line %q -> %q (%s):\n%s",
				tc.name, tc.srcName, tc.destName, want, combined)
		}
	}

	// Step 15: Release all grants. The canary rule is standing access, so
	// reads keep working without grants; a repository the rule does not name
	// is refused with the gateway's exact diagnostic.
	mustGW(t, "release-grants", wsDir, nil, "rm", "--all")
	afterReleaseCaps := mustGW(t, "verify-release", wsDir, nil, "caps", "--json")
	var releasedCaps gwclient.CapabilitiesResponse
	if err := json.Unmarshal([]byte(afterReleaseCaps.out), &releasedCaps); err != nil {
		t.Fatalf("step verify-release: decode caps: %v\n%s", err, afterReleaseCaps.out)
	}
	if len(releasedCaps.LiveGrants) != 0 {
		t.Fatalf("step verify-release: expected 0 live grants after rm --all, got %d", len(releasedCaps.LiveGrants))
	}
	standingRead := mustGW(t, "verify-release", cloneDir, nil, "git", "ls-remote", "--heads", "origin", "refs/heads/"+heartbeatBranch)
	if got := strings.Fields(standingRead.out); len(got) != 2 || got[0] != pushedOID {
		t.Fatalf("step verify-release: standing read ls-remote = %q, want %s", standingRead.out, pushedOID)
	}
	unconfigured := canaryUnconfiguredRepo(repoSlug)
	wantReadDenied := mustRefusal(canaryRefusedPair(githubpolicy.PermContentsRead, unconfigured)).message()
	refusedRead := runGW(t, cloneDir, nil, "git", "ls-remote", "https://github.com/"+unconfigured+".git")
	if refusedRead.code == 0 {
		t.Fatalf("step verify-release: git ls-remote of %s succeeded", unconfigured)
	}
	if !containsExactLine(refusedRead.err, wantReadDenied) {
		t.Fatalf("step verify-release: expected exact gateway diagnostic %q\nstdout:\n%s\nstderr:\n%s",
			wantReadDenied, refusedRead.out, refusedRead.err)
	}

	// Step 16: Shut down gateway and assert no secrets leaked into logs.
	proc.stop()
	if logLeaksSecret(proc.logs.String(), gatewaySecrets) {
		t.Fatalf("step log-check: gateway log leaked a secret")
	}
}

// realGitHubStack is an ephemeral gateway against real GitHub with one
// GitHub token, and the environment gw runs in against it.
type realGitHubStack struct {
	wsDir   string
	gwBin   string
	env     []string
	proc    *gatewayProc
	secrets []string
}

// startRealGitHubStack starts a gateway configured against real
// github.com:22 and https://api.github.com with token as its GitHub
// credential, under root.
func startRealGitHubStack(t *testing.T, root string, envCfg realGitHubEnvConfig, token string, extraReadRepos []string, commitName, commitEmail, gatewayBin, gwBin string) *realGitHubStack {
	t.Helper()
	homeDir := filepath.Join(root, "home")
	wsDir := filepath.Join(root, "ws")
	gwStateDir := filepath.Join(root, "gw-state")
	for _, d := range []string{homeDir, wsDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatalf("step setup: mkdir %s: %v", d, err)
		}
	}

	// Start ephemeral gateway configured against real github.com:22 and https://api.github.com.
	pki := newE2EPKI(t, root)
	combinedCA := buildCombinedCABundle(t, root, pki.caPEM)
	f := newLifecycle(t, pki)
	issuer := integrationIssuer(t, pki)

	sshPort := f.sshPort(t)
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
		signingKeyPEM:  envCfg.signingKeyPEM,
		githubToken:    token,
		githubSSHKey:   envCfg.githubSSHKeyPEM,
		commitName:     commitName,
		commitEmail:    commitEmail,
		repoSlug:       envCfg.repoSlug,
		extraReadRepos: extraReadRepos,
		branchPrefix:   expectedCanaryBranchPrefix,
		issuerURL:      issuer,
		clientToken:    enrolled.Token,
		ca:             ca,
	})
	if _, err := config.ParseStrict([]byte(plainYAML)); err != nil {
		t.Fatalf("step setup: ParseStrict gateway config: %v", err)
	}

	ageIdent := agekey.NewX25519(t)
	ageKeyPath := filepath.Join(root, "identity.age")
	cfgPath := filepath.Join(root, "gateway.sops.yaml")
	t.Cleanup(func() {
		_ = wipeAndRemoveFile(ageKeyPath)
		_ = wipeAndRemoveFile(cfgPath)
	})
	enrolled.WritePrivateFile(t, ageKeyPath, []byte(ageIdent.String()+"\n"))
	recipient := ageIdent.Recipient().String()
	enrolled.WritePrivateFile(t, cfgPath, encryptSOPSConfig(t, []byte(plainYAML), []string{recipient}, nil))

	proc := startRealGitHubGateway(t, gatewayBin, f, homeDir, root, combinedCA, cfgPath, []string{recipient}, ageKeyPath)
	gatewaySecrets := envCfg.allSecrets()
	// On failure, show the gateway log (safe by construction) so CI runs
	// are diagnosable, after the same leak check as the final step.
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		proc.stop()
		if logOutput := proc.logs.String(); logLeaksSecret(logOutput, gatewaySecrets) {
			t.Error("gateway log withheld: it contains a secret")
		} else {
			t.Logf("gateway log:\n%s", logOutput)
		}
	})
	f.wait(t)
	waitForSSHListener(t, sshAddr)

	// Gateway has decrypted its config into memory; remove decryption material
	// and encrypted config from disk immediately so failure paths retain nothing.
	if err := wipeAndRemoveFile(ageKeyPath); err != nil {
		t.Fatalf("step setup: remove age identity file: %v", err)
	}
	if err := wipeAndRemoveFile(cfgPath); err != nil {
		t.Fatalf("step setup: remove encrypted config file: %v", err)
	}

	// Every gw gh command below must reach GitHub through the gateway. A stub
	// gh first on PATH makes a fallback to native gh fail loudly, and shows
	// the one hand-off the test expects (`gh api`).
	stubDir := filepath.Join(root, "native-stub")
	writeNativeGHStub(t, stubDir)
	baseEnv := []string{
		"PATH=" + stubDir + string(os.PathListSeparator) + os.Getenv("PATH"),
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
	return &realGitHubStack{wsDir: wsDir, gwBin: gwBin, env: baseEnv, proc: proc, secrets: gatewaySecrets}
}

func (s *realGitHubStack) run(t *testing.T, dir string, extra []string, args ...string) commandResult {
	t.Helper()
	return runCommand(t, dir, append(slices.Clone(s.env), extra...), s.gwBin, args...)
}

// must runs gw and fails the test unless it exits 0 without falling back to
// native gh.
func (s *realGitHubStack) must(t *testing.T, step, dir string, extra []string, args ...string) commandResult {
	t.Helper()
	res := s.run(t, dir, extra, args...)
	if res.code == nativeGHStubExit {
		t.Fatalf("step %s: gw %v ran native gh instead of the gateway\nstderr:\n%s", step, args, res.err)
	}
	if res.code != 0 {
		t.Fatalf("step %s: gw %v failed (exit %d)\nstdout:\n%s\nstderr:\n%s", step, args, res.code, res.out, res.err)
	}
	return res
}

func TestEnsureCanaryIssue(t *testing.T) {
	const (
		token = "ghp_secret_unit_test_token_do_not_echo"
		repo  = "gw-test-user/GW-Canary"
	)
	var (
		mu      sync.Mutex
		issues  = []map[string]any{{"number": 3, "title": canaryIssueTitle, "pull_request": map[string]any{}}, {"number": 2, "title": "other"}}
		created int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token || r.URL.Path != "/repos/"+repo+"/issues" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost {
			var in struct{ Title string }
			_ = json.NewDecoder(r.Body).Decode(&in)
			created++
			issue := map[string]any{"number": 9, "title": in.Title}
			issues = append(issues, issue)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(issue)
			return
		}
		_ = json.NewEncoder(w).Encode(issues)
	}))
	defer srv.Close()

	// A pull request with the title does not count; the issue is created
	// once and found by later runs.
	for range 2 {
		n, err := ensureCanaryIssue(t.Context(), srv.Client(), srv.URL, token, repo)
		if err != nil || n != 9 {
			t.Fatalf("ensureCanaryIssue = %d, %v; want 9", n, err)
		}
	}
	if created != 1 {
		t.Fatalf("created %d canary issues, want 1", created)
	}

	// A closed canary issue is reopened, not recreated: the test lists
	// open issues only.
	var reopened []string
	closedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/"+repo+"/issues":
			_ = json.NewEncoder(w).Encode([]map[string]any{{"number": 5, "title": canaryIssueTitle, "state": "closed"}})
		case r.Method == http.MethodPatch && r.URL.Path == "/repos/"+repo+"/issues/5":
			var in struct{ State string }
			_ = json.NewDecoder(r.Body).Decode(&in)
			reopened = append(reopened, in.State)
			_ = json.NewEncoder(w).Encode(map[string]any{"number": 5, "state": in.State})
		default:
			http.Error(w, "unexpected", http.StatusTeapot)
		}
	}))
	defer closedSrv.Close()
	if n, err := ensureCanaryIssue(t.Context(), closedSrv.Client(), closedSrv.URL, token, repo); err != nil || n != 5 || !slices.Equal(reopened, []string{"open"}) {
		t.Fatalf("ensureCanaryIssue on a closed issue = %d, %v; reopened %v", n, err, reopened)
	}
}

func TestRealGitHubProbeWorkflow(t *testing.T) {
	var wf struct {
		Name string `yaml:"name"`
		On   struct {
			Push struct {
				Branches []string `yaml:"branches"`
			} `yaml:"push"`
		} `yaml:"on"`
		Permissions map[string]string `yaml:"permissions"`
		Jobs        map[string]struct {
			RunsOn         string `yaml:"runs-on"`
			TimeoutMinutes int    `yaml:"timeout-minutes"`
			Steps          []struct {
				Run string `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	dec := yaml.NewDecoder(strings.NewReader(realGitHubProbeWorkflow))
	dec.KnownFields(true)
	if err := dec.Decode(&wf); err != nil {
		t.Fatalf("probe workflow does not parse: %v", err)
	}
	job, ok := wf.Jobs[realGitHubProbeJobName]
	if wf.Name != realGitHubProbeWorkflowName || !slices.Equal(wf.On.Push.Branches, []string{realGitHubProbeBranch}) ||
		wf.Permissions == nil || len(wf.Permissions) != 0 || len(wf.Jobs) != 1 || !ok || job.RunsOn != "ubuntu-latest" || job.TimeoutMinutes <= 0 || len(job.Steps) != 1 {
		t.Fatalf("probe workflow = %+v", wf)
	}
	if !strings.HasPrefix(realGitHubProbeBranch, expectedCanaryBranchPrefix) {
		t.Fatalf("probe branch %q is outside the canary prefix", realGitHubProbeBranch)
	}
	// The job prints the marker; the script itself must not contain it, so
	// only real job output can satisfy the log assertion.
	if strings.Contains(job.Steps[0].Run, realGitHubProbeLogMarker) {
		t.Fatalf("probe step %q contains the log marker literally", job.Steps[0].Run)
	}
	out, err := exec.Command("sh", "-c", job.Steps[0].Run).Output()
	if err != nil || string(out) != realGitHubProbeLogMarker+"\n" {
		t.Fatalf("probe step prints %q (%v), want %q", out, err, realGitHubProbeLogMarker)
	}

	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	if probeNeedsRefresh(now.Add(-probeMaxAge), now) || !probeNeedsRefresh(now.Add(-probeMaxAge-time.Second), now) {
		t.Fatal("probeNeedsRefresh does not refresh exactly past probeMaxAge")
	}
	// GitHub refuses to re-run a workflow run more than 30 days after the
	// initial run; the probe is refreshed with days to spare.
	if rerunWindow := 30 * 24 * time.Hour; probeMaxAge > rerunWindow-3*24*time.Hour || !probeNeedsRefresh(now.Add(-rerunWindow+24*time.Hour), now) {
		t.Fatalf("probeMaxAge %s leaves less than 3 days before GitHub's 30-day re-run limit", probeMaxAge)
	}
}

func TestNativeGHStub(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "stub")
	writeNativeGHStub(t, dir)
	res := runCommand(t, t.TempDir(), []string{"PATH=" + os.Getenv("PATH")}, filepath.Join(dir, "gh"), "api", "repos/o/r", "a b")
	if res.code != nativeGHStubExit || res.out != "" || !containsExactLine(res.err, "native gh stub: api repos/o/r a b") {
		t.Fatalf("stub = %+v", res)
	}
}

func TestGHOutputHelpers(t *testing.T) {
	out := "7\tOPEN\tgw-canary issue view probe\t\t2026-12-11T00:00:00Z\n12\tCLOSED\tother\t\t2026-12-10T00:00:00Z\n"
	if row, ok := tsvRow(out, 0, "12"); !ok || row[1] != "CLOSED" {
		t.Fatalf("tsvRow(12) = %q, %v", row, ok)
	}
	if _, ok := tsvRow(out, 0, "1"); ok {
		t.Fatal("tsvRow matched a prefix of a column")
	}
	if _, ok := tsvRow(out, 9, "x"); ok {
		t.Fatal("tsvRow matched a column past the row")
	}

	for _, tc := range []struct {
		out  string
		want int
	}{
		{"https://github.com/gw-test-user/GW-Canary/pull/5\n", 5},
		{"Creating pull request for agent/canary/probe into main\n\nhttps://github.com/GW-Test-User/gw-canary/pull/17\n", 17},
		{"https://github.com/gw-test-user/GW-Canary/issues/5\n", 0},
		{"https://github.com/gw-test-user/GW-Canary-other/pull/5\n", 0},
		{"https://github.com/gw-test-user/GW-Canary/pull/\n", 0},
		{"https://github.com/gw-test-user/GW-Canary/pull/0\n", 0},
		{"", 0},
	} {
		n, err := parsePRURLNumber(tc.out, defaultRealGitHubRepo)
		if tc.want == 0 && err == nil || tc.want != 0 && (err != nil || n != tc.want) {
			t.Fatalf("parsePRURLNumber(%q) = %d, %v; want %d", tc.out, n, err, tc.want)
		}
	}

	items := []ghListedItem{{Number: 3, Title: "a"}, {Number: 9, Title: "b"}}
	if it, ok := findListedItem(items, 9); !ok || it.Title != "b" {
		t.Fatalf("findListedItem(9) = %+v, %v", it, ok)
	}
	if _, ok := findListedItem(items, 4); ok {
		t.Fatal("findListedItem found a missing number")
	}
}

func TestWaitForProbeRun(t *testing.T) {
	const (
		token  = "ghp_secret_unit_test_token_do_not_echo"
		repo   = "gw-test-user/GW-Canary"
		sha    = "0123456789abcdef0123456789abcdef01234567"
		branch = realGitHubProbeBranch
	)
	var (
		mu    sync.Mutex
		polls int
		// runsAt returns the runs GitHub lists on the given poll.
		runsAt func(poll int) []map[string]any
	)
	run := func(id int, name, status, conclusion string) map[string]any {
		return map[string]any{"id": id, "name": name, "head_branch": branch, "head_sha": sha, "event": "push",
			"status": status, "conclusion": conclusion, "html_url": fmt.Sprintf("https://github.com/%s/actions/runs/%d", repo, id)}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.Header.Get("Authorization") != "Bearer "+token || r.URL.Path != "/repos/"+repo+"/actions/runs" ||
			q.Get("branch") != branch || q.Get("head_sha") != sha || q.Get("event") != "push" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		polls++
		_ = json.NewEncoder(w).Encode(map[string]any{"workflow_runs": runsAt(polls)})
	}))
	defer srv.Close()
	wait := func(maxWait time.Duration) (probeRun, error) {
		mu.Lock()
		polls = 0
		mu.Unlock()
		return waitForProbeRun(t.Context(), srv.Client(), srv.URL, token, repo, branch, sha, maxWait, time.Millisecond)
	}

	// The run appears, runs, and completes; other workflows and older
	// attempts of the probe are ignored.
	runsAt = func(poll int) []map[string]any {
		switch {
		case poll == 1:
			return nil
		case poll < 4:
			return []map[string]any{run(5, "other", "completed", "failure"), run(7, realGitHubProbeWorkflowName, "in_progress", "")}
		default:
			return []map[string]any{run(5, "other", "completed", "failure"), run(6, realGitHubProbeWorkflowName, "completed", "failure"), run(7, realGitHubProbeWorkflowName, "completed", "success")}
		}
	}
	got, err := wait(time.Minute)
	if err != nil || got.ID != 7 || got.Conclusion != "success" || got.HTMLURL != "https://github.com/"+repo+"/actions/runs/7" {
		t.Fatalf("waitForProbeRun = %+v, %v; want completed run 7", got, err)
	}

	runsAt = func(int) []map[string]any { return []map[string]any{run(5, "other", "completed", "success")} }
	if _, err := wait(10 * time.Millisecond); !errors.Is(err, errProbeRunMissing) {
		t.Fatalf("no probe run: err = %v, want errProbeRunMissing", err)
	}
	runsAt = func(int) []map[string]any { return []map[string]any{run(7, realGitHubProbeWorkflowName, "queued", "")} }
	if _, err := wait(10 * time.Millisecond); !errors.Is(err, errProbeRunIncomplete) {
		t.Fatalf("queued probe run: err = %v, want errProbeRunIncomplete", err)
	}
}

func TestTokenReadsChecks(t *testing.T) {
	const (
		token = "ghp_secret_unit_test_token_do_not_echo"
		repo  = "gw-test-user/GW-Canary"
		sha   = "0123456789abcdef0123456789abcdef01234567"
	)
	for _, tc := range []struct {
		status   int
		readable bool
		wantErr  bool
	}{
		{status: http.StatusOK, readable: true},
		{status: http.StatusForbidden, readable: false},
		{status: http.StatusNotFound, wantErr: true},
		{status: http.StatusInternalServerError, wantErr: true},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+token || r.URL.Path != "/repos/"+repo+"/commits/"+sha+"/check-runs" {
				http.Error(w, "unexpected request", http.StatusTeapot)
				return
			}
			w.WriteHeader(tc.status)
			_, _ = io.WriteString(w, `{"total_count":1,"message":"Resource not accessible by personal access token"}`)
		}))
		readable, err := tokenReadsChecks(t.Context(), srv.Client(), srv.URL, token, repo, sha)
		srv.Close()
		if readable != tc.readable || (err != nil) != tc.wantErr {
			t.Errorf("HTTP %d: readable=%v err=%v, want readable=%v error=%v", tc.status, readable, err, tc.readable, tc.wantErr)
		}
		if err != nil && strings.Contains(err.Error(), token) {
			t.Errorf("HTTP %d: error echoes the token", tc.status)
		}
	}
}

func TestLogLeaksSecret(t *testing.T) {
	secrets := []string{"", "ghp_secret_unit_test_token_do_not_echo", "BEGIN PRIVATE KEY"}
	if logLeaksSecret("level=INFO msg=github_tool_call status=200\n", secrets) {
		t.Fatal("clean log reported as leaking (an empty secret must not match)")
	}
	if !logLeaksSecret("token ghp_secret_unit_test_token_do_not_echo\n", secrets) {
		t.Fatal("leaking log not detected")
	}
}

func TestProbeRunNeedsRefresh(t *testing.T) {
	now := time.Now()
	fresh, stale := now.Add(-time.Minute), now.Add(-time.Hour)
	for _, tc := range []struct {
		run       probeRun
		found     bool
		committed time.Time
		want      bool
	}{
		// No run listed: a just-pushed tip may still get one; a tip
		// pushed while Actions was off never will, so it is refreshed.
		{found: false, committed: fresh, want: false},
		{found: false, committed: stale, want: true},
		{found: false, committed: now.Add(-probeRunListGrace), want: false},
		{run: probeRun{Status: "in_progress"}, found: true, committed: stale, want: false},
		{run: probeRun{Status: "completed", Conclusion: "success"}, found: true, committed: stale, want: false},
		{run: probeRun{Status: "completed", Conclusion: "failure"}, found: true, committed: fresh, want: true},
		{run: probeRun{Status: "completed", Conclusion: "cancelled"}, found: true, committed: stale, want: true},
		// GitHub re-runs a run at most 50 times: a passing run is
		// refreshed from probeMaxAttempt attempts on, not re-run up to
		// the limit.
		{run: probeRun{Status: "completed", Conclusion: "success", RunAttempt: 1}, found: true, committed: stale, want: false},
		{run: probeRun{Status: "completed", Conclusion: "success", RunAttempt: probeMaxAttempt - 1}, found: true, committed: stale, want: false},
		{run: probeRun{Status: "completed", Conclusion: "success", RunAttempt: probeMaxAttempt}, found: true, committed: fresh, want: true},
		{run: probeRun{Status: "completed", Conclusion: "success", RunAttempt: 50}, found: true, committed: stale, want: true},
		{run: probeRun{Status: "in_progress", RunAttempt: 50}, found: true, committed: stale, want: true},
	} {
		if got := probeRunNeedsRefresh(tc.run, tc.found, tc.committed, now); got != tc.want {
			t.Errorf("probeRunNeedsRefresh(%+v, %v, %s ago) = %v, want %v", tc.run, tc.found, now.Sub(tc.committed), got, tc.want)
		}
	}
}

// GitHub keeps a run's per-step log files for about an hour after the run
// ends; afterwards the archive has only "<n>_<job>.txt" and
// "<job>/system.txt". The real-GitHub test reads either kind of probe run.
func TestProbeRunLogAges(t *testing.T) {
	const token = "probe-token"
	archive := func(names ...string) []byte {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		for _, name := range names {
			if _, err := zw.Create(name); err != nil {
				t.Fatal(err)
			}
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	fresh := archive("0_probe.txt", "probe/system.txt", "probe/1_Set up job.txt", "probe/2_Run echo.txt")
	aged := archive("0_probe.txt", "probe/system.txt")
	var served []byte
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/o/r/actions/runs/7/logs":
			if r.Header.Get("Authorization") != "Bearer "+token {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			http.Redirect(w, r, srv.URL+"/blob/7.zip", http.StatusFound)
		case "/blob/7.zip":
			if r.Header.Get("Authorization") != "" {
				t.Error("archive download carried Authorization")
			}
			_, _ = w.Write(served)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	client := newGitHubAPIClient()
	client.Transport = srv.Client().Transport
	for _, tc := range []struct {
		archive []byte
		want    bool
	}{{fresh, true}, {aged, false}} {
		served = tc.archive
		got, err := probeRunHasStepLogs(t.Context(), client, srv.URL, token, "o/r", 7)
		if err != nil || got != tc.want {
			t.Fatalf("probeRunHasStepLogs = %v, %v; want %v", got, err, tc.want)
		}
	}

	steps := []string{"Set up job", `Run echo "gw-canary-probe-$((6*7))"`, "Complete job"}
	freshOut := "probe\tSet up job\t\uFEFF2026-12-11T12:00:00.0000000Z Current runner version: '2.330.0'\n" +
		"probe\tRun echo \"gw-canary-probe-$((6*7))\"\t2026-12-11T12:00:02.0000000Z gw-canary-probe-42\n"
	agedOut := "probe\tUNKNOWN STEP\t\uFEFF2026-12-11T12:00:00.0000000Z Current runner version: '2.330.0'\n" +
		"probe\tUNKNOWN STEP\t2026-12-11T12:00:02.0000000Z gw-canary-probe-42\n"
	for _, tc := range []struct {
		name     string
		out      string
		stepLogs bool
		ok       bool
	}{
		{"fresh", freshOut, true, true},
		{"aged", agedOut, false, true},
		{"aged output for a fresh archive", agedOut, true, false},
		{"fresh output for an aged archive", freshOut, false, false},
		{"empty", "", false, false},
		{"no marker", "probe\tUNKNOWN STEP\tsomething else\n", false, false},
		{"unknown step name", "probe\tOther\t2026-12-11T12:00:02.0000000Z gw-canary-probe-42\n", true, false},
	} {
		if err := checkProbeRunLog(tc.out, tc.stepLogs, steps); (err == nil) != tc.ok {
			t.Errorf("%s: checkProbeRunLog = %v, want ok %v", tc.name, err, tc.ok)
		}
	}
}
