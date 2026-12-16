//go:build e2e

package e2e_test

// Real-GitHub end-to-end test for an ephemeral Baxter and the gw CLI.
//
// This test starts an ephemeral Baxter process configured against real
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
//                                    Baxter can reach both GW-Canary and the
//                                    collaborator repository.
//   - GW_E2E_SIGNING_KEY             PEM private key for commit signing
//                                    (Baxter signing.key; registered as an
//                                    SSH signing key on gw-test-user).
//   - GW_E2E_GITHUB_TOKEN            Fine-grained GitHub token on gw-test-user
//                                    scoped to GW-Canary (Actions, Contents,
//                                    Issues, Pull requests read/write).
//   - GW_E2E_GITHUB_PAT              Broad classic PAT on gw-test-user (scopes
//                                    repo, workflow, project, read:org).
//   - GW_E2E_GITHUB_PAT_NOPROJECT    Classic PAT on gw-test-user with scopes
//                                    repo, workflow only (no project or org
//                                    scopes, matching production Baxter tokens).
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
//
// GitHub SSH host keys are pinned from GitHub's published ssh_keys list at
// https://api.github.com/meta (and documented at
// https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints),
// matching internal/gitgw.DefaultGitHubHostKeys.

import (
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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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
	// owner and repository names case-insensitively, while Baxter
	// lowercases grant targets, so every run exercises that path.
	defaultRealGitHubRepo = "gw-test-user/GW-Canary"

	// Literal heartbeat destination. Baxter chooses the canary agent's
	// name, so the canary config grants the fixed agent/canary/ prefix by a
	// literal rule rather than through {agent}.
	expectedCanaryBranchPrefix    = "agent/canary/"
	expectedCanaryHeartbeatBranch = "agent/canary/heartbeat"
	// canaryRuleAgentName stands in for whatever name Baxter hands out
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
	probe           canaryProbe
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
		"sign:commit",
		"sign:tag",
	}
	if p.probe.workflowID > 0 {
		fmt.Fprintf(&extraGitHubLines, `  repos:
    %q:
      allowed-bases: [%q]
      dispatches:
        - workflow-id: %d
          ref: %q
          inputs: {suite: %q}
`, p.repoSlug, p.probe.ref, p.probe.workflowID, p.probe.ref, p.probe.suite)
		for _, perm := range []string{githubpolicy.PermPullRequestsWrite, githubpolicy.PermIssuesWrite, githubpolicy.PermActionsWrite} {
			rules = append(rules, perm+" "+p.repoSlug)
		}
	}
	if p.collabRepoSlug != "" {
		rules = append(rules,
			fmt.Sprintf("github:contents:read %s", p.collabRepoSlug),
			fmt.Sprintf("github:contents:write %s@%s* delete", p.collabRepoSlug, canaryWriteBranchPrefix),
		)
	}
	var rulesYAML strings.Builder
	for _, r := range rules {
		fmt.Fprintf(&rulesYAML, "    - %q\n", r)
	}
	return fmt.Sprintf(`# baxter-bootstrap
instance: real-github-e2e
# baxter-bootstrap
listen: {addr: %q, cert: %q, key: %q}
# baxter-bootstrap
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
# baxter-bootstrap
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
// roots (so Baxter trusts https://api.github.com) with extraCAPEM (so the
// Baxter also trusts the local ephemeral OIDC issuer at startup).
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

// startRealGitHubGateway launches Baxter with a minimal explicit
// environment (never inheriting CI secrets or honoring E2E_LOG_DIR) so
// secret-bearing runs stay isolated and never write Baxter logs to disk.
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
		t.Fatalf("step setup: start Baxter: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	stop := sync.OnceFunc(func() {
		_ = cmd.Process.Signal(os.Interrupt)
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Baxter exited unsuccessfully: %v", err)
			}
		case <-time.After(15 * time.Second):
			_ = cmd.Process.Kill()
			<-done
			t.Error("Baxter did not shut down after SIGINT")
		}
		if strings.Contains(logs.String(), "WARNING: DATA RACE") {
			t.Error("Baxter reported a data race")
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
	req.Header.Set("User-Agent", "baxter-e2e")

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

// logLeaksSecret reports whether Baxter log contains any of secrets.
func logLeaksSecret(log string, secrets []string) bool {
	return slices.ContainsFunc(secrets, func(s string) bool { return s != "" && strings.Contains(log, s) })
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
		"message": "Initialize Baxter collaborator test repository",
		"content": base64.StdEncoding.EncodeToString([]byte("# Baxter collaborator test repository\n")),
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
// advice the canary Baxter config gives for it. TestCanaryRefusalAdvice
// checks each advice against the config; Baxter's own formatter turns
// it into the exact diagnostic line.
type canaryRefusal struct {
	pair   grants.Pair
	advice credservice.PairAdvice
}

// message is Baxter's diagnostic line for the refusal, as git prints
// it (`Baxter: access denied: ...`).
func (r canaryRefusal) message() string {
	return credservice.MissingGrantMessage(r.pair, r.advice)
}

// The canary has a literal agent/canary/* rule. Its random enrollment
// name has no matching agent/<name>/* rule to suggest as an alternative.
func canaryRefusedBranchWrite(repoSlug, branch string) (canaryRefusal, error) {
	return canaryRefusedPair(githubpolicy.PermContentsWrite, repoSlug+"@"+branch)
}

// spelledRefusal names the repository as the agent spelled it (target is
// owner/repo, optionally followed by @...), as Baxter does in its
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
// canary rule does not cover; the test only reads it, and Baxter
// refuses before contacting GitHub.
func canaryUnconfiguredRepo(repoSlug string) string {
	return repoSlug + "-unconfigured"
}

// matchRemoteRejectedLine reports whether output contains the exact git push
// status line ` ! [remote rejected] <srcName> -> <destName> (<wantMessage>)`
// (allowing only Git's status-column space padding after `[remote rejected]`),
// where wantMessage is Baxter's whole `Baxter: ...` diagnostic.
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
		probe:          canaryProbe{workflowID: 45, ref: "main", suite: "probe-a"},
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
	repoPolicy := cfg.GitHub.Repos[strings.ToLower(defaultRealGitHubRepo)]
	if len(repoPolicy.AllowedBases) != 1 || repoPolicy.AllowedBases[0] != "main" || len(repoPolicy.Dispatches) != 1 ||
		repoPolicy.Dispatches[0].WorkflowID != 45 || repoPolicy.Dispatches[0].Ref != "main" || repoPolicy.Dispatches[0].Inputs["suite"] != "probe-a" {
		t.Fatal("canary workflow or pull request base policy differs from the fixture")
	}
	for _, perm := range []string{githubpolicy.PermPullRequestsWrite, githubpolicy.PermIssuesWrite, githubpolicy.PermActionsWrite} {
		for _, slug := range []string{defaultRealGitHubRepo, "canary-owner/GW-Canary-Private"} {
			pair, err := grants.ParsePair(perm, slug, nil)
			if err != nil || cfg.IsAutoApprovedPair(pair) != (slug == defaultRealGitHubRepo) {
				t.Fatalf("unexpected canary rule for %s on %s: %v", perm, slug, err)
			}
		}
	}
	// New Baxter-assigned agent names must not change the fixed canary namespaces.
	if !strings.Contains(plainYAML, defaultRealGitHubRepo+"@"+expectedCanaryBranchPrefix+"*") ||
		!strings.Contains(plainYAML, defaultRealGitHubRepo+"@"+canaryWriteBranchPrefix+"* delete") ||
		!strings.Contains(plainYAML, "canary-owner/GW-Canary-Private@"+canaryWriteBranchPrefix+"* delete") {
		t.Fatalf("rendered Baxter config did not use literal canary branch patterns:\n%s", plainYAML)
	}

	readPair, err := grants.ParsePair("github:contents:read", defaultRealGitHubRepo, nil)
	if err != nil || !cfg.IsAutoApprovedPair(readPair) {
		t.Fatalf("expected github:contents:read to be auto-approved (err=%v)", err)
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

// canaryTestConfig parses the real-GitHub Baxter config the test renders,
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
// against the canary Baxter config: the pair is neither standing access,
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
			"Baxter: access denied: missing github:contents:write gw-test-user/GW-Canary@main; Baxter policy does not allow it: ask the human"},
		{"foreign_branch", mustRefusal(canaryRefusedBranchWrite(defaultRealGitHubRepo, "agent/other/heartbeat")),
			"Baxter: access denied: missing github:contents:write gw-test-user/GW-Canary@agent/other/heartbeat; Baxter policy does not allow it: ask the human"},
		{"tag", mustRefusal(canaryRefusedPair(githubpolicy.PermContentsWrite, defaultRealGitHubRepo+"@tag:canary-refused-abcd")),
			"Baxter: access denied: missing github:contents:write gw-test-user/GW-Canary@tag:canary-refused-abcd; Baxter policy does not allow it: ask the human"},
		{"unconfigured_repo_read", mustRefusal(canaryRefusedPair(githubpolicy.PermContentsRead, canaryUnconfiguredRepo(defaultRealGitHubRepo))),
			"Baxter: access denied: missing github:contents:read gw-test-user/GW-Canary-unconfigured; Baxter policy does not allow it: ask the human"},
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
		"github:contents:write=" + defaultRealGitHubRepo + "@" + "agent/canary/probe",
		"github:contents:write=" + defaultRealGitHubRepo + "@" + canaryWriteBranchPrefix + "* delete",
		"github:contents:write=" + defaultRealGitHubRepo + "@tag:" + canaryTagPrefix + "* delete",
		"github:contents:read=canary-owner/GW-Canary-Private",
		"github:contents:write=canary-owner/GW-Canary-Private@" + canaryWriteBranchPrefix + "* delete",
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
		"github:pull-requests:write=" + defaultRealGitHubRepo,
		"github:issues:write=" + defaultRealGitHubRepo,
		"github:actions:write=" + defaultRealGitHubRepo,
		"github:contents:write=" + defaultRealGitHubRepo + "@" + expectedCanaryHeartbeatBranch + " delete",
		"github:contents:write=" + defaultRealGitHubRepo + "@" + "agent/canary/probe" + " delete",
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
	const mainReason = "Baxter: access denied: missing github:contents:write gw-test-user/GW-Canary@main; Baxter policy does not allow it: ask the human"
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
	if matchRemoteRejectedLine(mainOut, mainOID, "main", "Baxter: access denied: missing github:contents:write gw-test-user/GW-Canary@main") {
		t.Fatal("matched partial reason instead of exact complete reason")
	}
	if matchRemoteRejectedLine(mainOut+" ! [remote rejected] "+mainOID+" -> main ("+mainReason+") extra\n", mainOID, "main", mainReason+" extra") {
		t.Fatal("matched trailing text outside parentheses")
	}

	const tagReason = "Baxter: access denied: missing github:contents:write gw-test-user/GW-Canary@tag:canary-refused-abcd; Baxter policy does not allow it: ask the human"
	tagOut := " ! [remote rejected] " + mainOID + " -> canary-refused-abcd (" + tagReason + ")\n"
	if !matchRemoteRejectedLine(tagOut, mainOID, "canary-refused-abcd", tagReason) {
		t.Fatalf("expected tag refusal line to match:\n%s", tagOut)
	}

	splitLines := " ! [remote rejected] HEAD -> main (non-fast-forward)\nremote: (" + tagReason + ")\n"
	if matchRemoteRejectedLine(splitLines, "HEAD", "main", tagReason) {
		t.Fatal("matched destination ref and Baxter reason across different lines")
	}

	localReject := " ! [rejected] HEAD -> main (non-fast-forward)\n"
	if matchRemoteRejectedLine(localReject, "HEAD", "main", "non-fast-forward") {
		t.Fatal("matched local non-fast-forward rejection as remote Baxter refusal")
	}

	const readReason = "Baxter: access denied: missing github:contents:read gw-test-user/GW-Canary-unconfigured; Baxter policy does not allow it: ask the human"
	if !containsExactLine("remote: hello\n"+readReason+"\nfatal: Could not read\n", readReason) {
		t.Fatal("containsExactLine failed to match exact diagnostic line")
	}
	if containsExactLine("prefix Baxter: access denied\n", "Baxter: access denied") {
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

	// Never export raw Baxter logs to disk from a secret-bearing test run.
	t.Setenv("E2E_LOG_DIR", "")

	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Fatalf("step setup: git not found in PATH: %v", err)
	}
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Fatalf("step setup: ssh-keygen not found in PATH: %v", err)
	}
	verifyRealGitHubGHOracle(t, envCfg.ghOraclePath)

	// Preflight against GitHub API before starting any Baxter or making any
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

	// Build ephemeral Baxter and gw binaries once and reuse them across the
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

	// Run one native proxy and Git smoke test per token.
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

func githubGraphQL(ctx context.Context, client *http.Client, apiBaseURL, token, query string, vars map[string]any, out any) error {
	var env struct {
		Data   json.RawMessage `json:"data"`
		Errors []struct {
			Type string `json:"type"`
		} `json:"errors"`
	}
	if _, err := githubAPIJSON(ctx, client, http.MethodPost, apiBaseURL, token, "/graphql",
		map[string]any{"query": query, "variables": vars}, http.StatusOK, &env); err != nil {
		return err
	}
	if len(env.Errors) > 0 {
		return fmt.Errorf("GitHub GraphQL error types %v", env.Errors)
	}
	return json.Unmarshal(env.Data, out)
}
