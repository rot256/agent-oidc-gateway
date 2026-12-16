//go:build e2e

package e2e_test

// Real-GitHub end-to-end test for an ephemeral Bxtion and the gw CLI.
//
// This test starts an ephemeral Bxtion process configured against real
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
//   - GW_E2E_REAL_GITHUB=1           Explicit opt-in to contact real GitHub.
//   - GW_E2E_GITHUB_SSH_KEY          PEM private key of an SSH authentication
//                                    key registered on gw-test-user so the
//                                    Bxtion can reach both GW-Canary and the
//                                    collaborator repository.
//   - GW_E2E_SIGNING_KEY             PEM private key for commit signing
//                                    (Bxtion signing.key; registered as an
//                                    SSH signing key on gw-test-user).
//   - GW_E2E_GITHUB_TOKEN            Fine-grained GitHub token on gw-test-user
//                                    scoped to GW-Canary (Actions, Contents,
//                                    Issues, Pull requests read/write).
//   - GW_E2E_GITHUB_PAT              Broad classic PAT on gw-test-user (scopes
//                                    repo, workflow, project, read:org).
//   - GW_E2E_GITHUB_PAT_NOPROJECT    Classic PAT on gw-test-user with scopes
//                                    repo, workflow only (no project or org
//                                    scopes, matching production Bxtion tokens).
//   - GW_E2E_GITHUB_COLLAB_REPO      Private repository owned by another
//                                    account where gw-test-user is a push
//                                    collaborator (e.g. canary-owner/GW-Canary-Private).
//                                    Required; no default.
//   - GW_GH_ORACLE                   Absolute path to the pinned native gh
//                                    2.107.0 binary from scripts/oracle-tools.json.
//
// Optional environment variables:
//   - GW_E2E_GITHUB_REPO             Target private canary repo in owner/repo
//                                    form (defaults to gw-test-user/GW-Canary).
//   - GW_E2E_COMMIT_NAME             Commit author/committer name (defaults to
//                                    the repository owner, e.g. gw-test-user).
//   - GW_E2E_COMMIT_EMAIL            Commit author/committer email (defaults to
//                                    GitHub's <owner_id>+<owner>@users.noreply.github.com
//                                    for User-owned repositories, else
//                                    <owner>@users.noreply.github.com).
//
// Running locally (provision pinned gh first; see docs/real-github-testing.md):
//
//	python3 scripts/provision-oracle-tools.py \
//	  --manifest scripts/oracle-tools.json --tool gh --dest "$PWD/.oracle-gh"
//	GW_E2E_REAL_GITHUB=1 \
//	GW_GH_ORACLE="$PWD/.oracle-gh/bin/gh" \
//	GW_E2E_GITHUB_COLLAB_REPO="canary-owner/GW-Canary-Private" \
//	GW_E2E_GITHUB_SSH_KEY="$(cat /path/to/ssh_key)" \
//	GW_E2E_SIGNING_KEY="$(cat /path/to/signing_key)" \
//	GW_E2E_GITHUB_TOKEN="github_pat_..." \
//	GW_E2E_GITHUB_PAT="ghp_..." \
//	GW_E2E_GITHUB_PAT_NOPROJECT="ghp_..." \
//	go test -race -v -count=1 -tags=e2e -run '^TestRealGitHubE2E$' -timeout 20m ./e2e
//
// The test runs sequentially across all three tokens (fine-grained, broad
// classic, and no-project classic). For every bx gh read command (text,
// --json, and TTY where Bxtion-routed), it runs pinned native gh 2.107.0 with
// the exact same token against real GitHub and diffs exit code, stdout, and
// stderr raw byte-for-byte; only forward adjacent relative-time boundary
// transitions on the `run view` trigger header (line index 2) and TTY list
// trailing age column are permitted (see ghResultsMatch in
// real_github_oracle_test.go). JSON, stderr, logs, diffs, views, checks, and
// completed durations are compared strictly raw. A stub gh first on PATH acts
// strictly as a tripwire that fails the test if bx gh ever delegates to native
// gh (rule 97). Write commands run on throwaway branches, PRs, tags, and issues
// tracked in this run's exact cleanup inventory and cleaned up in coordinated
// t.Cleanup and the external manifest script.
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
	"encoding/base64"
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
	"sync/atomic"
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
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

const (
	// The canary repository's name has capitals on purpose: GitHub matches
	// owner and repository names case-insensitively, while Bxtion
	// lowercases grant targets, so every run exercises that path.
	defaultRealGitHubRepo = "gw-test-user/GW-Canary"

	// Literal heartbeat destination. Bxtion chooses the canary agent's
	// name, so the canary config grants the fixed agent/canary/ prefix by a
	// literal rule rather than through {agent}.
	expectedCanaryBranchPrefix    = "agent/canary/"
	expectedCanaryHeartbeatBranch = "agent/canary/heartbeat"
	// canaryRuleAgentName stands in for whatever name Bxtion hands out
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
	repoSlug            string
	repoOwner           string
	collabRepoSlug      string
	collabRepoOwner     string
	githubSSHKeyPEM     string
	signingKeyPEM       string
	githubToken         string
	githubPAT           string
	githubPATNoProject  string
	ghOraclePath        string
	cleanupManifestPath string
	commitName          string
	commitEmail         string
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
	collabRepoSlug := strings.TrimSpace(getenv("GW_E2E_GITHUB_COLLAB_REPO"))
	rawSSHKey := strings.TrimSpace(getenv("GW_E2E_GITHUB_SSH_KEY"))
	rawSignKey := strings.TrimSpace(getenv("GW_E2E_SIGNING_KEY"))
	ghToken := strings.TrimSpace(getenv("GW_E2E_GITHUB_TOKEN"))
	ghPAT := strings.TrimSpace(getenv("GW_E2E_GITHUB_PAT"))
	ghPATNoProject := strings.TrimSpace(getenv("GW_E2E_GITHUB_PAT_NOPROJECT"))
	ghOraclePath := strings.TrimSpace(getenv("GW_GH_ORACLE"))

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
	if ghPAT == "" {
		missing = append(missing, "GW_E2E_GITHUB_PAT")
	}
	if ghPATNoProject == "" {
		missing = append(missing, "GW_E2E_GITHUB_PAT_NOPROJECT")
	}
	if collabRepoSlug == "" {
		missing = append(missing, "GW_E2E_GITHUB_COLLAB_REPO")
	}
	if ghOraclePath == "" {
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
	if strings.EqualFold(repoSlug, collabRepoSlug) {
		return realGitHubEnvConfig{}, true, fmt.Errorf("GW_E2E_GITHUB_COLLAB_REPO %q must differ from GW_E2E_GITHUB_REPO %q", collabRepoSlug, repoSlug)
	}
	collabRepoOwner, _, _ := strings.Cut(collabRepoSlug, "/")

	if ghToken == ghPAT || ghToken == ghPATNoProject || ghPAT == ghPATNoProject {
		return realGitHubEnvConfig{}, true, errors.New("GW_E2E_GITHUB_TOKEN, GW_E2E_GITHUB_PAT, and GW_E2E_GITHUB_PAT_NOPROJECT must be three distinct tokens")
	}

	if !filepath.IsAbs(ghOraclePath) {
		return realGitHubEnvConfig{}, true, fmt.Errorf("GW_GH_ORACLE %q must be an absolute path", ghOraclePath)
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
		repoSlug:            repoSlug,
		repoOwner:           repoOwner,
		collabRepoSlug:      collabRepoSlug,
		collabRepoOwner:     collabRepoOwner,
		githubSSHKeyPEM:     githubSSHKeyPEM,
		signingKeyPEM:       signingKeyPEM,
		githubToken:         ghToken,
		githubPAT:           ghPAT,
		githubPATNoProject:  ghPATNoProject,
		ghOraclePath:        ghOraclePath,
		cleanupManifestPath: strings.TrimSpace(getenv("GW_E2E_CLEANUP_MANIFEST")),
		commitName:          strings.TrimSpace(getenv("GW_E2E_COMMIT_NAME")),
		commitEmail:         strings.TrimSpace(getenv("GW_E2E_COMMIT_EMAIL")),
	}, true, nil
}

type realGitHubGatewayParams struct {
	lifecycle       lifecycle
	sshAddr         string
	sshPort         int
	knownHostsPath  string
	gwHostPrivPEM   string
	gwCAPrivPEM     string
	signingKeyPEM   string
	githubToken     string
	githubSSHKey    string
	apiBaseURL      string
	sshUpstreamAddr string
	commitName      string
	commitEmail     string
	repoSlug        string
	collabRepoSlug  string
	extraRules      []string
	issuerURL       string
	clientToken     string
	ca              *config.AgentIdentityConfig
}

func renderRealGitHubGatewayConfig(p realGitHubGatewayParams) string {
	var hostKeysYAML strings.Builder
	for _, k := range realGitHubHostKeys {
		fmt.Fprintf(&hostKeysYAML, "    - %q\n", k)
	}
	var extraGitHubLines strings.Builder
	if p.apiBaseURL != "" {
		fmt.Fprintf(&extraGitHubLines, "  api-base-url: %q\n", p.apiBaseURL)
	}
	if p.sshUpstreamAddr != "" {
		fmt.Fprintf(&extraGitHubLines, "  ssh-upstream-addr: %q\n", p.sshUpstreamAddr)
	}
	rules := []string{
		fmt.Sprintf("github:contents:read %s", p.repoSlug),
		fmt.Sprintf("github:contents:write %s@%s*", p.repoSlug, expectedCanaryBranchPrefix),
		fmt.Sprintf("github:contents:write %s@%s* delete", p.repoSlug, canaryWriteBranchPrefix),
		fmt.Sprintf("github:contents:write %s@tag:%s* delete", p.repoSlug, canaryTagPrefix),
		fmt.Sprintf("github:pull-requests:write %s", p.repoSlug),
		fmt.Sprintf("github:issues:write %s", p.repoSlug),
		fmt.Sprintf("github:actions:write %s", p.repoSlug),
		"sign:commit",
		"sign:tag",
	}
	if p.collabRepoSlug != "" {
		rules = append(rules,
			fmt.Sprintf("github:contents:read %s", p.collabRepoSlug),
			fmt.Sprintf("github:contents:write %s@%s* delete", p.collabRepoSlug, canaryWriteBranchPrefix),
			fmt.Sprintf("github:pull-requests:read %s", p.collabRepoSlug),
			fmt.Sprintf("github:issues:read %s", p.collabRepoSlug),
			fmt.Sprintf("github:actions:read %s", p.collabRepoSlug),
		)
	}
	rules = append(rules, p.extraRules...)
	var rulesYAML strings.Builder
	for _, r := range rules {
		fmt.Fprintf(&rulesYAML, "    - %q\n", r)
	}
	return fmt.Sprintf(`# bxtion-bootstrap
instance: real-github-e2e
# bxtion-bootstrap
listen: {addr: %q, cert: %q, key: %q}
# bxtion-bootstrap
status-page: {addr: %q, cert: %q, key: %q, base-url: %q}
agent:
  https-origin: %q
  ssh-host: 127.0.0.1
  ssh-port: %d
  known-hosts-path: %q
lifetimes: {idle: 15m}
ssh:
  addr: %q
  host-key: %q
  ca-key: %q
signing:
  key: %q
github:
  token: %q
%s  ssh-key: %q
  host-keys:
%s  identity: {name: %q, email: %q}
# bxtion-bootstrap
idp:
  issuer: %q
  client-id: gateway-enrollment
  groups-claim: groups
  groups-scope: groups
  username-claim: preferred_username
  username-claim-unique: true
credential-groups:
  canary:
%saccess:
  "gateway:sessions": ["idp:ops"]
  "gateway:revoke": ["idp:ops"]
  canary: none
clients:
  canary-agent:
    token-hash: %q
`,
		strings.TrimPrefix(p.lifecycle.agentOrigin, "https://"), p.lifecycle.pki.leafCertFn, p.lifecycle.pki.leafKeyFn,
		strings.TrimPrefix(p.lifecycle.uiOrigin, "https://"), p.lifecycle.pki.leafCertFn, p.lifecycle.pki.leafKeyFn, p.lifecycle.uiOrigin,
		p.lifecycle.agentOrigin, p.sshPort, p.knownHostsPath,
		p.sshAddr, p.gwHostPrivPEM, p.gwCAPrivPEM,
		p.signingKeyPEM,
		p.githubToken, extraGitHubLines.String(), p.githubSSHKey,
		hostKeysYAML.String(), p.commitName, p.commitEmail,
		p.issuerURL,
		rulesYAML.String(),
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
// roots (so Bxtion trusts https://api.github.com) with extraCAPEM (so the
// Bxtion also trusts the local ephemeral OIDC issuer at startup).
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

// startRealGitHubGateway launches Bxtion with a minimal explicit
// environment (never inheriting CI secrets or honoring E2E_LOG_DIR) so
// secret-bearing runs stay isolated and never write Bxtion logs to disk.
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
		t.Fatalf("step setup: start Bxtion: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	stop := sync.OnceFunc(func() {
		_ = cmd.Process.Signal(os.Interrupt)
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Bxtion exited unsuccessfully: %v", err)
			}
		case <-time.After(15 * time.Second):
			_ = cmd.Process.Kill()
			<-done
			t.Error("Bxtion did not shut down after SIGINT")
		}
		if strings.Contains(logs.String(), "WARNING: DATA RACE") {
			t.Error("Bxtion reported a data race")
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
	req.Header.Set("User-Agent", "bxtion-e2e")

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
// for `bx gh issue view`; it is created once and reused by later runs.
const canaryIssueTitle = "gw-canary issue view probe"

// canaryIssueBody is the canary issue's body, as the first run created it.
const canaryIssueBody = "Read by the real-GitHub e2e test through bx gh issue view."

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
		Body        string          `json:"body"`
		State       string          `json:"state"`
		PullRequest json.RawMessage `json:"pull_request"`
		User        struct {
			Login string `json:"login"`
		} `json:"user"`
	}
	for page := 1; ; page++ {
		var issues []issue
		if _, err := githubAPIGetJSON(ctx, client, apiBaseURL, token, fmt.Sprintf("%s?state=all&sort=created&direction=asc&per_page=100&page=%d", base, page), &issues); err != nil {
			return 0, err
		}
		for _, is := range issues {
			if len(is.PullRequest) == 0 && is.Title == canaryIssueTitle && is.Body == canaryIssueBody && strings.EqualFold(is.User.Login, owner) {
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
	realGitHubProbeBranch = expectedCanaryBranchPrefix + "probe"
	realGitHubProbeFile   = "gw-canary-probe.md"
	// The persistent probe branch predates the bx rename. Match its committed bytes.
	realGitHubProbeFileBody     = "gw-canary probe file, read through gw gh pr diff\n"
	realGitHubProbeWorkflowPath = ".github/workflows/gw-canary-probe.yml"
	realGitHubProbeWorkflowName = "gw canary probe"
	realGitHubProbeJobName      = "probe"
	realGitHubProbePRTitle      = "gw-canary pr probe"
	realGitHubProbePRBody       = "Read by the real-GitHub e2e test through bx gh pr list, view, diff and checks. Keep it open."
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

// logLeaksSecret reports whether Bxtion log contains any of secrets.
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
// asking GitHub's REST API directly: 200 yes, non-rate-limit 403 no. Rate-limit
// 403/429 responses are distinguished via githubpolicy.RateLimitWait and
// returned as errors so quota exhaustion is never mistaken for missing access.
func tokenReadsChecks(ctx context.Context, client *http.Client, apiBaseURL, token, repoSlug, sha string) (bool, error) {
	owner, repo, ok := strings.Cut(repoSlug, "/")
	if !ok || owner == "" || repo == "" {
		return false, fmt.Errorf("invalid repo slug %q", repoSlug)
	}
	if strings.TrimSpace(sha) == "" {
		return false, fmt.Errorf("empty commit sha for checks probe")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		strings.TrimRight(apiBaseURL, "/")+"/repos/"+url.PathEscape(owner)+"/"+url.PathEscape(repo)+"/commits/"+url.PathEscape(sha)+"/check-runs", nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	resp, err := client.Do(req)
	if err != nil {
		return false, fmt.Errorf("check runs of %s: network error", sha)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if wait, limited := githubpolicy.RateLimitWait(resp.StatusCode, resp.Header, time.Now()); limited {
		return false, fmt.Errorf("check runs of %s: %w", sha, &githubpolicy.RateLimitError{RetryAfter: wait})
	}
	switch resp.StatusCode {
	case http.StatusOK:
		var out struct {
			TotalCount int `json:"total_count"`
		}
		if err := json.Unmarshal(body, &out); err != nil {
			return false, fmt.Errorf("check runs of %s: decode JSON: %w", sha, err)
		}
		return true, nil
	case http.StatusForbidden:
		return false, nil
	default:
		return false, fmt.Errorf("check runs of %s: GitHub API returned HTTP %d", sha, resp.StatusCode)
	}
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
		req.Header.Set("User-Agent", "bxtion-e2e")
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

// checkProbeRunLog checks `bx gh run view <probe run> --log` output as gh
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

// GitHub can report a default branch name before any commit exists.
// Only initialize an empty, private collaborator fixture. Existing refs
// and files are never replaced, and this permanent seed is not cleaned up.
func ensureCollabBranch(ctx context.Context, client *http.Client, apiURL, token string, pre githubRepoPreflight, canaryOwner string) error {
	if err := validateCollabPreflightRepo(pre, canaryOwner, expectedCanaryBranchPrefix, expectedCanaryHeartbeatBranch); err != nil {
		return err
	}
	owner, repo, _ := strings.Cut(pre.FullName, "/")
	const query = `query($owner:String!, $repo:String!) {
		repository(owner:$owner, name:$repo) { nameWithOwner isPrivate isEmpty defaultBranchRef { name } }
	}`
	var result struct {
		Repository struct {
			NameWithOwner      string
			IsPrivate, IsEmpty bool
			DefaultBranchRef   *struct{ Name string }
		}
	}
	if err := githubGraphQL(ctx, client, apiURL, token, query, map[string]any{"owner": owner, "repo": repo}, &result); err != nil {
		return err
	}
	r := result.Repository
	if !r.IsPrivate || !strings.EqualFold(r.NameWithOwner, pre.FullName) {
		return fmt.Errorf("collaborator repository %s changed during preflight", pre.FullName)
	}
	if r.DefaultBranchRef != nil && r.DefaultBranchRef.Name == pre.DefaultBranch {
		return nil
	}
	if !r.IsEmpty || r.DefaultBranchRef != nil || pre.DefaultBranch != "main" {
		return fmt.Errorf("collaborator repository %s has no matching default branch %q", pre.FullName, pre.DefaultBranch)
	}
	path := "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo) + "/contents/README.md"
	body := map[string]string{
		"message": "Initialize Bxtion collaborator test repository",
		"content": base64.StdEncoding.EncodeToString([]byte("# Bxtion collaborator test repository\n")),
	}
	if _, err := githubAPIJSON(ctx, client, http.MethodPut, apiURL, token, path, body, http.StatusCreated, nil); err != nil {
		return fmt.Errorf("initialize %s on main: %w", pre.FullName, err)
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
// advice the canary Bxtion config gives for it. TestCanaryRefusalAdvice
// checks each advice against the config; Bxtion's own formatter turns
// it into the exact diagnostic line.
type canaryRefusal struct {
	pair   grants.Pair
	advice credservice.PairAdvice
}

// message is Bxtion's diagnostic line for the refusal, as git prints
// it (`Bxtion: access denied: ...`).
func (r canaryRefusal) message() string {
	return credservice.MissingGrantMessage(r.pair, r.advice)
}

// The canary has a literal agent/canary/* rule. Its random enrollment
// name has no matching agent/<name>/* rule to suggest as an alternative.
func canaryRefusedBranchWrite(repoSlug, branch string) (canaryRefusal, error) {
	return canaryRefusedPair(githubpolicy.PermContentsWrite, repoSlug+"@"+branch)
}

// spelledRefusal names the repository as the agent spelled it (target is
// owner/repo, optionally followed by @...), as Bxtion does in its
// diagnostics; parsed pairs are lowercased.
func spelledRefusal(target string, pair grants.Pair, advice credservice.PairAdvice) canaryRefusal {
	slug, _, _ := strings.Cut(target, "@")
	owner, repo, _ := strings.Cut(slug, "/")
	pair, advice = credservice.WithRepoSpelling(pair, advice, owner, repo)
	return canaryRefusal{pair: pair, advice: advice}
}

// canaryRefusedPair is a pair policy refuses with no alternative: a branch
// or tag write, or a read outside the configured repositories.
func canaryRefusedPair(permission, target string) (canaryRefusal, error) {
	pair, err := grants.ParsePair(permission, target, nil)
	if err != nil {
		return canaryRefusal{}, err
	}
	return spelledRefusal(target, pair, credservice.PairAdvice{Refused: true}), nil
}

// canaryUnconfiguredRepo names a repository next to the canary that the
// canary rule does not cover; the test only reads it, and Bxtion
// refuses before contacting GitHub.
func canaryUnconfiguredRepo(repoSlug string) string {
	return repoSlug + "-unconfigured"
}

// matchRemoteRejectedLine reports whether output contains the exact git push
// status line ` ! [remote rejected] <srcName> -> <destName> (<wantMessage>)`
// (allowing only Git's status-column space padding after `[remote rejected]`),
// where wantMessage is Bxtion's whole `Bxtion: ...` diagnostic.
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

// Go includes the subtest name in t.TempDir(), which holds the configured
// known_hosts file. Keep the name within agent.known-hosts-path's alphabet.
func (kind realGitHubTokenKind) subtestName() string {
	return "token-" + string(kind)
}

func TestRealGitHubConfigHelper(t *testing.T) {
	for _, kind := range []realGitHubTokenKind{tokenKindFineGrained, tokenKindClassicBroad, tokenKindClassicNoProject} {
		t.Run(kind.subtestName(), checkRealGitHubConfig)
	}
}

func checkRealGitHubConfig(t *testing.T) {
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
		collabRepoSlug: "canary-owner/GW-Canary-Private",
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
	// New Bxtion-assigned agent names must not change the fixed canary namespaces.
	if !strings.Contains(plainYAML, defaultRealGitHubRepo+"@"+expectedCanaryBranchPrefix+"*") ||
		!strings.Contains(plainYAML, defaultRealGitHubRepo+"@"+canaryWriteBranchPrefix+"* delete") ||
		!strings.Contains(plainYAML, "canary-owner/GW-Canary-Private@"+canaryWriteBranchPrefix+"* delete") {
		t.Fatalf("rendered Bxtion config did not use literal canary branch patterns:\n%s", plainYAML)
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

	// Opted in with missing secrets/vars must return an error naming every missing var (FAIL, not SKIP).
	_, optedIn, err := loadRealGitHubEnv(mapEnv(map[string]string{"GW_E2E_REAL_GITHUB": "1"}))
	if !optedIn || err == nil {
		t.Fatalf("opted-in missing creds = (optedIn=%v, err=%v), want (true, error)", optedIn, err)
	}
	for _, name := range []string{
		"GW_E2E_GITHUB_SSH_KEY",
		"GW_E2E_SIGNING_KEY",
		"GW_E2E_GITHUB_TOKEN",
		"GW_E2E_GITHUB_PAT",
		"GW_E2E_GITHUB_PAT_NOPROJECT",
		"GW_E2E_GITHUB_COLLAB_REPO",
		"GW_GH_ORACLE",
	} {
		if !strings.Contains(err.Error(), name) {
			t.Fatalf("missing-creds error %q did not name %s", err.Error(), name)
		}
	}

	validBase := func() map[string]string {
		return map[string]string{
			"GW_E2E_REAL_GITHUB":          "1",
			"GW_E2E_GITHUB_SSH_KEY":       kp.privPEM,
			"GW_E2E_SIGNING_KEY":          kp.privPEM,
			"GW_E2E_GITHUB_TOKEN":         "github_pat_unit",
			"GW_E2E_GITHUB_PAT":           "ghp_broad_unit",
			"GW_E2E_GITHUB_PAT_NOPROJECT": "ghp_noproject_unit",
			"GW_E2E_GITHUB_COLLAB_REPO":   "canary-owner/GW-Canary-Private",
			"GW_GH_ORACLE":                "/usr/local/bin/gh",
		}
	}

	// Each single missing required secret/var must fail naming it.
	for _, omit := range []string{
		"GW_E2E_GITHUB_TOKEN",
		"GW_E2E_GITHUB_PAT",
		"GW_E2E_GITHUB_PAT_NOPROJECT",
		"GW_E2E_GITHUB_COLLAB_REPO",
		"GW_GH_ORACLE",
	} {
		env := validBase()
		delete(env, omit)
		_, optedIn, err = loadRealGitHubEnv(mapEnv(env))
		if !optedIn || err == nil || !strings.Contains(err.Error(), omit) {
			t.Fatalf("missing %s = (optedIn=%v, err=%v), want error naming %s", omit, optedIn, err, omit)
		}
	}

	// Collaborator repo matching canary repo (case-insensitively) must fail.
	sameRepoEnv := validBase()
	sameRepoEnv["GW_E2E_GITHUB_COLLAB_REPO"] = strings.ToLower(defaultRealGitHubRepo)
	if _, optedIn, err := loadRealGitHubEnv(mapEnv(sameRepoEnv)); !optedIn || err == nil {
		t.Fatalf("collab == canary = (optedIn=%v, err=%v), want error", optedIn, err)
	}

	// Relative GW_GH_ORACLE must fail.
	relOracleEnv := validBase()
	relOracleEnv["GW_GH_ORACLE"] = "bin/gh"
	if _, optedIn, err := loadRealGitHubEnv(mapEnv(relOracleEnv)); !optedIn || err == nil {
		t.Fatalf("relative GW_GH_ORACLE = (optedIn=%v, err=%v), want error", optedIn, err)
	}

	// Invalid key must fail without echoing key contents.
	badKeyEnv := validBase()
	badKeyEnv["GW_E2E_GITHUB_SSH_KEY"] = "not-a-valid-secret-key-sentinel"
	_, optedIn, err = loadRealGitHubEnv(mapEnv(badKeyEnv))
	if !optedIn || err == nil || strings.Contains(err.Error(), "sentinel") {
		t.Fatalf("invalid ssh key = (optedIn=%v, err=%v), want safe error", optedIn, err)
	}

	// Duplicate tokens across any two token slots must fail without echoing token values.
	for _, pair := range [][2]string{
		{"GW_E2E_GITHUB_TOKEN", "GW_E2E_GITHUB_PAT"},
		{"GW_E2E_GITHUB_TOKEN", "GW_E2E_GITHUB_PAT_NOPROJECT"},
		{"GW_E2E_GITHUB_PAT", "GW_E2E_GITHUB_PAT_NOPROJECT"},
	} {
		dupEnv := validBase()
		dupVal := "ghp_duplicate_sentinel_do_not_echo"
		dupEnv[pair[0]] = dupVal
		dupEnv[pair[1]] = dupVal
		_, optedIn, err := loadRealGitHubEnv(mapEnv(dupEnv))
		if !optedIn || err == nil || !strings.Contains(err.Error(), "distinct") || strings.Contains(err.Error(), dupVal) {
			t.Fatalf("duplicate %s/%s = (optedIn=%v, err=%v), want distinct error without secret", pair[0], pair[1], optedIn, err)
		}
	}

	// Valid config uses default repo when GW_E2E_GITHUB_REPO is omitted.
	base := validBase()
	base["GW_E2E_CLEANUP_MANIFEST"] = "/tmp/canary-cleanup.json"
	cfg, optedIn, err := loadRealGitHubEnv(mapEnv(base))
	if !optedIn || err != nil || cfg.repoSlug != defaultRealGitHubRepo || cfg.repoOwner != "gw-test-user" ||
		cfg.collabRepoSlug != "canary-owner/GW-Canary-Private" || cfg.collabRepoOwner != "canary-owner" ||
		cfg.cleanupManifestPath != "/tmp/canary-cleanup.json" {
		t.Fatalf("valid default env = (%+v, %v, %v)", cfg, optedIn, err)
	}
}

func TestEnsureCollabBranch(t *testing.T) {
	const slug = "other/GW-Canary-Private"
	pre := githubRepoPreflight{FullName: slug, Private: true, DefaultBranch: "main"}
	pre.Owner.Login = "other"
	for _, tc := range []struct {
		name                       string
		empty, existing, wantError bool
		wantWrites                 int
	}{
		{"empty", true, false, false, 1},
		{"initialized", false, true, false, 0},
		{"missing default", false, false, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var writes atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodPost && r.URL.Path == "/graphql":
					repo := map[string]any{"nameWithOwner": slug, "isPrivate": true, "isEmpty": tc.empty}
					if tc.existing {
						repo["defaultBranchRef"] = map[string]string{"name": "main"}
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"repository": repo}})
				case r.Method == http.MethodPut && r.URL.Path == "/repos/"+slug+"/contents/README.md":
					writes.Add(1)
					var body map[string]string
					if json.NewDecoder(r.Body).Decode(&body) != nil || body["content"] == "" || body["sha"] != "" || body["branch"] != "" {
						t.Error("expected a create-only README on the default branch")
					}
					w.WriteHeader(http.StatusCreated)
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			err := ensureCollabBranch(t.Context(), srv.Client(), srv.URL, "fixture", pre, "gw-test-user")
			if (err != nil) != tc.wantError || int(writes.Load()) != tc.wantWrites {
				t.Fatalf("writes=%d error=%v", writes.Load(), err)
			}
		})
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

// canaryTestConfig parses the real-GitHub Bxtion config the test renders,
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
		collabRepoSlug: "canary-owner/GW-Canary-Private",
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
// against the canary Bxtion config: the pair is neither standing access,
// approval-free nor approvable, and has no agent-specific alternative.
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
			"Bxtion: access denied: missing github:contents:write gw-test-user/GW-Canary@main; Bxtion policy does not allow it: ask the human"},
		{"foreign_branch", mustRefusal(canaryRefusedBranchWrite(defaultRealGitHubRepo, "agent/other/heartbeat")),
			"Bxtion: access denied: missing github:contents:write gw-test-user/GW-Canary@agent/other/heartbeat; Bxtion policy does not allow it: ask the human"},
		{"tag", mustRefusal(canaryRefusedPair(githubpolicy.PermContentsWrite, defaultRealGitHubRepo+"@tag:canary-refused-abcd")),
			"Bxtion: access denied: missing github:contents:write gw-test-user/GW-Canary@tag:canary-refused-abcd; Bxtion policy does not allow it: ask the human"},
		{"unconfigured_repo_read", mustRefusal(canaryRefusedPair(githubpolicy.PermContentsRead, canaryUnconfiguredRepo(defaultRealGitHubRepo))),
			"Bxtion: access denied: missing github:contents:read gw-test-user/GW-Canary-unconfigured; Bxtion policy does not allow it: ask the human"},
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
				t.Fatal("unexpected alternative for literal canary rules")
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
		"github:contents:write=" + defaultRealGitHubRepo + "@" + canaryWriteBranchPrefix + "* delete",
		"github:contents:write=" + defaultRealGitHubRepo + "@tag:" + canaryTagPrefix + "* delete",
		"github:pull-requests:write=" + defaultRealGitHubRepo,
		"github:issues:write=" + defaultRealGitHubRepo,
		"github:actions:write=" + defaultRealGitHubRepo,
		"github:contents:read=canary-owner/GW-Canary-Private",
		"github:contents:write=canary-owner/GW-Canary-Private@" + canaryWriteBranchPrefix + "* delete",
		"github:pull-requests:read=canary-owner/GW-Canary-Private",
		"github:issues:read=canary-owner/GW-Canary-Private",
		"github:actions:read=canary-owner/GW-Canary-Private",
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
	// long-lived canary branches keep write without delete, and the
	// collaborator repository refuses PR/issue/actions writes and non-write branches.
	for _, s := range []string{
		"github:contents:write=" + defaultRealGitHubRepo + "@" + expectedCanaryHeartbeatBranch + " delete",
		"github:contents:write=" + defaultRealGitHubRepo + "@" + realGitHubProbeBranch + " delete",
		"github:contents:write=" + defaultRealGitHubRepo + "@" + canarySubmoduleBranch + " delete",
		"github:contents:write=" + defaultRealGitHubRepo + "@" + expectedCanaryBranchPrefix + "other delete",
		"github:contents:write=canary-owner/GW-Canary-Private@main",
		"github:pull-requests:write=canary-owner/GW-Canary-Private",
		"github:issues:write=canary-owner/GW-Canary-Private",
		"github:actions:write=canary-owner/GW-Canary-Private",
	} {
		perm, target, _ := strings.Cut(s, "=")
		pair, err := grants.ParsePair(perm, target, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, standing := cfg.StandingAccess(terms(pair)); standing {
			t.Fatalf("%s is unexpectedly standing access in the canary config", s)
		}
	}
}

func TestMatchRemoteRejectedLine(t *testing.T) {
	const mainOID = "0123456789abcdef0123456789abcdef01234567"
	const mainReason = "Bxtion: access denied: missing github:contents:write gw-test-user/GW-Canary@main; Bxtion policy does not allow it: ask the human"
	mainOut := "To ssh://git@bx.invalid/gw-test-user/GW-Canary.git\n" +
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
	if matchRemoteRejectedLine(mainOut, mainOID, "main", "Bxtion: access denied: missing github:contents:write gw-test-user/GW-Canary@main") {
		t.Fatal("matched partial reason instead of exact complete reason")
	}
	if matchRemoteRejectedLine(mainOut+" ! [remote rejected] "+mainOID+" -> main ("+mainReason+") extra\n", mainOID, "main", mainReason+" extra") {
		t.Fatal("matched trailing text outside parentheses")
	}

	const tagReason = "Bxtion: access denied: missing github:contents:write gw-test-user/GW-Canary@tag:canary-refused-abcd; Bxtion policy does not allow it: ask the human"
	tagOut := " ! [remote rejected] " + mainOID + " -> canary-refused-abcd (" + tagReason + ")\n"
	if !matchRemoteRejectedLine(tagOut, mainOID, "canary-refused-abcd", tagReason) {
		t.Fatalf("expected tag refusal line to match:\n%s", tagOut)
	}

	splitLines := " ! [remote rejected] HEAD -> main (non-fast-forward)\nremote: (" + tagReason + ")\n"
	if matchRemoteRejectedLine(splitLines, "HEAD", "main", tagReason) {
		t.Fatal("matched destination ref and Bxtion reason across different lines")
	}

	localReject := " ! [rejected] HEAD -> main (non-fast-forward)\n"
	if matchRemoteRejectedLine(localReject, "HEAD", "main", "non-fast-forward") {
		t.Fatal("matched local non-fast-forward rejection as remote Bxtion refusal")
	}

	const readReason = "Bxtion: access denied: missing github:contents:read gw-test-user/GW-Canary-unconfigured; Bxtion policy does not allow it: ask the human"
	if !containsExactLine("remote: hello\n"+readReason+"\nfatal: Could not read\n", readReason) {
		t.Fatal("containsExactLine failed to match exact diagnostic line")
	}
	if containsExactLine("prefix Bxtion: access denied\n", "Bxtion: access denied") {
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

	// Never export raw Bxtion logs to disk from a secret-bearing test run.
	t.Setenv("E2E_LOG_DIR", "")

	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Fatalf("step setup: git not found in PATH: %v", err)
	}
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Fatalf("step setup: ssh-keygen not found in PATH: %v", err)
	}
	verifyRealGitHubGHOracle(t, envCfg.ghOraclePath)

	// Preflight against GitHub API before starting any Bxtion or making any
	// write: confirm the canary repository is private, has a default branch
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
	var defaultRef struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	owner, repo, _ := strings.Cut(envCfg.repoSlug, "/")
	if _, err := githubAPIGetJSON(t.Context(), ghAPIClient, githubpolicy.DefaultGitHubAPIBaseURL, envCfg.githubToken,
		"/repos/"+url.PathEscape(owner)+"/"+url.PathEscape(repo)+"/git/ref/heads/"+url.PathEscape(preflight.DefaultBranch), &defaultRef); err != nil {
		t.Fatalf("step preflight: inspect default branch ref %s: %v", preflight.DefaultBranch, err)
	}
	if strings.TrimSpace(defaultRef.Object.SHA) == "" {
		t.Fatalf("step preflight: default branch ref %s returned empty SHA", preflight.DefaultBranch)
	}
	if err := verifyRealGitHubTokenProfiles(t.Context(), ghAPIClient, githubpolicy.DefaultGitHubAPIBaseURL,
		envCfg.repoSlug, defaultRef.Object.SHA, envCfg.githubToken, envCfg.githubPAT, envCfg.githubPATNoProject); err != nil {
		t.Fatalf("step preflight: %v", err)
	}
	collabPre, err := fetchGitHubRepoPreflight(t.Context(), ghAPIClient, githubpolicy.DefaultGitHubAPIBaseURL, envCfg.githubPAT, envCfg.collabRepoSlug)
	if err != nil {
		t.Fatalf("step preflight: inspect collaborator repo %s on GitHub: %v", envCfg.collabRepoSlug, err)
	}
	if err := ensureCollabBranch(t.Context(), ghAPIClient, githubpolicy.DefaultGitHubAPIBaseURL, envCfg.githubPAT, collabPre, envCfg.repoOwner); err != nil {
		t.Fatalf("step preflight: %v", err)
	}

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

	// Build ephemeral Bxtion and gw binaries once and reuse them across the
	// sequential token matrix.
	binRoot := t.TempDir()
	gatewayBin := buildGatewayBinary(t)
	gwBin := buildRunGW(t, binRoot)

	runID := newCanaryRunID(t, os.Getenv)
	manifestPath := envCfg.cleanupManifestPath
	if manifestPath == "" {
		manifestPath = filepath.Join(binRoot, "real-github-cleanup-"+runID+".json")
	}
	manifest, err := newCanaryCleanupManifest(manifestPath, runID, githubpolicy.DefaultGitHubAPIBaseURL)
	if err != nil {
		t.Fatalf("step setup: cleanup manifest: %v", err)
	}

	// Run the full read (side-by-side against pinned gh 2.107.0) and write
	// suites sequentially once per token to avoid ref/PR/workflow races and
	// keep API rate usage bounded.
	matrix := []struct {
		kind        realGitHubTokenKind
		token       string
		runCollab   bool
		runShapes   bool
		runRefusals bool
	}{
		{kind: tokenKindFineGrained, token: envCfg.githubToken, runCollab: false, runShapes: true, runRefusals: true},
		{kind: tokenKindClassicBroad, token: envCfg.githubPAT, runCollab: true, runShapes: false, runRefusals: false},
		{kind: tokenKindClassicNoProject, token: envCfg.githubPATNoProject, runCollab: true, runShapes: false, runRefusals: false},
	}
	for _, tc := range matrix {
		t.Run(tc.kind.subtestName(), func(t *testing.T) {
			runRealGitHubTokenPass(t, realGitHubTokenPass{
				kind:          tc.kind,
				token:         tc.token,
				runID:         runID,
				manifest:      manifest,
				runCollab:     tc.runCollab,
				runShapes:     tc.runShapes,
				runRefusals:   tc.runRefusals,
				envCfg:        envCfg,
				defaultBranch: preflight.DefaultBranch,
				commitName:    commitName,
				commitEmail:   commitEmail,
				gitBin:        gitBin,
				gatewayBin:    gatewayBin,
				gwBin:         gwBin,
				ghAPIClient:   ghAPIClient,
			})
		})
	}
}

func TestEnsureCanaryIssue(t *testing.T) {
	const (
		token = "ghp_secret_unit_test_token_do_not_echo"
		repo  = "gw-test-user/GW-Canary"
	)
	var (
		mu     sync.Mutex
		issues = []map[string]any{
			{"number": 3, "title": canaryIssueTitle, "body": canaryIssueBody, "user": map[string]any{"login": "gw-test-user"}, "pull_request": map[string]any{}},
			{"number": 4, "title": canaryIssueTitle, "body": "unrelated body", "user": map[string]any{"login": "gw-test-user"}},
			{"number": 5, "title": canaryIssueTitle, "body": canaryIssueBody, "user": map[string]any{"login": "other-user"}},
			{"number": 2, "title": "other", "body": "other", "user": map[string]any{"login": "gw-test-user"}},
		}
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
			var in struct{ Title, Body string }
			_ = json.NewDecoder(r.Body).Decode(&in)
			created++
			issue := map[string]any{
				"number": 9,
				"title":  in.Title,
				"body":   in.Body,
				"state":  "open",
				"user":   map[string]any{"login": "gw-test-user"},
			}
			issues = append(issues, issue)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(issue)
			return
		}
		_ = json.NewEncoder(w).Encode(issues)
	}))
	defer srv.Close()

	// Pull requests, wrong bodies, and wrong authors with the same title do
	// not match; the canary issue is created once and found by later runs.
	for range 2 {
		n, err := ensureCanaryIssue(t.Context(), srv.Client(), srv.URL, token, repo)
		if err != nil || n != 9 {
			t.Fatalf("ensureCanaryIssue = %d, %v; want 9", n, err)
		}
	}
	if created != 1 {
		t.Fatalf("created %d canary issues, want 1", created)
	}

	// Only a closed issue matching exact title, body, author, and non-PR type
	// is reopened; closed lookalikes with wrong body or author are never
	// reopened.
	var reopened []int
	closedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/"+repo+"/issues":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"number": 4, "title": canaryIssueTitle, "body": "wrong body", "state": "closed", "user": map[string]any{"login": "gw-test-user"}},
				{"number": 6, "title": canaryIssueTitle, "body": canaryIssueBody, "state": "closed", "user": map[string]any{"login": "intruder"}},
				{"number": 5, "title": canaryIssueTitle, "body": canaryIssueBody, "state": "closed", "user": map[string]any{"login": "gw-test-user"}},
			})
		case r.Method == http.MethodPatch && r.URL.Path == "/repos/"+repo+"/issues/5":
			var in struct{ State string }
			_ = json.NewDecoder(r.Body).Decode(&in)
			if in.State != "open" {
				http.Error(w, "unexpected state", http.StatusBadRequest)
				return
			}
			reopened = append(reopened, 5)
			_ = json.NewEncoder(w).Encode(map[string]any{"number": 5, "state": in.State})
		default:
			http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, http.StatusTeapot)
		}
	}))
	defer closedSrv.Close()
	if n, err := ensureCanaryIssue(t.Context(), closedSrv.Client(), closedSrv.URL, token, repo); err != nil || n != 5 || !slices.Equal(reopened, []int{5}) {
		t.Fatalf("ensureCanaryIssue on closed issues = %d, %v; reopened %v", n, err, reopened)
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
		name     string
		status   int
		headers  map[string]string
		readable bool
		wantErr  bool
	}{
		{name: "ok", status: http.StatusOK, readable: true},
		{name: "forbidden-no-access", status: http.StatusForbidden, readable: false},
		{name: "forbidden-primary-ratelimit", status: http.StatusForbidden, headers: map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1900000000"}, wantErr: true},
		{name: "forbidden-secondary-ratelimit", status: http.StatusForbidden, headers: map[string]string{"Retry-After": "60"}, wantErr: true},
		{name: "too-many-requests", status: http.StatusTooManyRequests, headers: map[string]string{"Retry-After": "30"}, wantErr: true},
		{name: "not-found", status: http.StatusNotFound, wantErr: true},
		{name: "server-error", status: http.StatusInternalServerError, wantErr: true},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+token || r.URL.Path != "/repos/"+repo+"/commits/"+sha+"/check-runs" {
				http.Error(w, "unexpected request", http.StatusTeapot)
				return
			}
			for k, v := range tc.headers {
				w.Header().Set(k, v)
			}
			w.WriteHeader(tc.status)
			_, _ = io.WriteString(w, `{"total_count":1,"message":"Resource not accessible by personal access token"}`)
		}))
		readable, err := tokenReadsChecks(t.Context(), srv.Client(), srv.URL, token, repo, sha)
		srv.Close()
		if readable != tc.readable || (err != nil) != tc.wantErr {
			t.Errorf("%s (HTTP %d): readable=%v err=%v, want readable=%v error=%v", tc.name, tc.status, readable, err, tc.readable, tc.wantErr)
		}
		if err != nil && strings.Contains(err.Error(), token) {
			t.Errorf("%s (HTTP %d): error echoes the token", tc.name, tc.status)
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
