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
//                                 scoped to gw-canary (Contents, Pull
//                                 requests, Issues, Actions read/write).
//                                 Required for gateway repository-ID pinning,
//                                 gw gh verification, and GitHub commit
//                                 signature verification.
//
// Optional environment variables:
//   - GW_E2E_GITHUB_REPO          Target private repo in owner/repo form
//                                 (defaults to gw-test-user/gw-canary).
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
//	go test -race -v -count=1 -tags=e2e -run '^TestRealGitHubE2E$' -timeout 5m ./e2e
//
// To target a different owner/repo locally, also set GW_E2E_GITHUB_REPO="owner/repo".
//
// GitHub SSH host keys are pinned from GitHub's published ssh_keys list at
// https://api.github.com/meta (and documented at
// https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints),
// matching internal/gitgw.DefaultGitHubHostKeys.

import (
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
	"slices"
	"strconv"
	"strings"
	"sync"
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
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

const (
	defaultRealGitHubRepo = "gw-test-user/gw-canary"
	realGitHubCanarySlug  = "canary"

	// Literal expected first-enrollment identity and heartbeat destination.
	expectedCanaryAgentName       = "canary"
	expectedCanaryBranchPrefix    = "agent/canary/"
	expectedCanaryHeartbeatBranch = "agent/canary/heartbeat"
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
	githubSSHKeyPEM string
	signingKeyPEM   string
	githubToken     string
	commitName      string
	commitEmail     string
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
		return realGitHubEnvConfig{}, true, fmt.Errorf("GW_E2E_REAL_GITHUB=1 is set but required env var(s) are missing: %s", strings.Join(missing, ", "))
	}

	parsedRepo, err := githubpolicy.ParseRepoTarget(repoSlug)
	if err != nil || parsedRepo.Kind != grantval.TargetRepo {
		return realGitHubEnvConfig{}, true, fmt.Errorf("invalid GW_E2E_GITHUB_REPO %q: must be owner/repo", repoSlug)
	}
	repoOwner, _, _ := strings.Cut(repoSlug, "/")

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
		githubSSHKeyPEM: githubSSHKeyPEM,
		signingKeyPEM:   signingKeyPEM,
		githubToken:     ghToken,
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
	branchPrefix   string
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
    - "github:contents:read %s"
    - "github:contents:write %s@%s*"
    - "github:pull-requests:write %s"
    - "github:issues:read %s"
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
		p.repoSlug, p.repoSlug, p.branchPrefix, p.repoSlug, p.repoSlug,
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

// startRealGitHubGateway launches the gateway without raw log-file export on
// failure (never honoring E2E_LOG_DIR) so secret-bearing runs never write
// gateway logs to disk.
func startRealGitHubGateway(t *testing.T, binPath string, f lifecycle, combinedCAFile, cfgPath string, allowedRecips []string, ageKeyFile string) *gatewayProc {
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
	cmd.Env = append(os.Environ(),
		"SSL_CERT_FILE="+combinedCAFile,
		"GORACE=halt_on_error=1 exitcode=66",
		"SOPS_AGE_KEY=",
		"SOPS_AGE_KEY_FILE=",
		"E2E_LOG_DIR=",
	)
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

// ensureCanaryIssue returns the number of the canary issue, creating it on
// the first run.
func ensureCanaryIssue(ctx context.Context, client *http.Client, apiBaseURL, token, repoSlug string) (int, error) {
	owner, repo, ok := strings.Cut(repoSlug, "/")
	if !ok || owner == "" || repo == "" {
		return 0, fmt.Errorf("invalid repo slug %q", repoSlug)
	}
	base := "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo) + "/issues"
	type issue struct {
		Number      int             `json:"number"`
		Title       string          `json:"title"`
		PullRequest json.RawMessage `json:"pull_request"`
	}
	for page := 1; page <= 10; page++ {
		var issues []issue
		if _, err := githubAPIGetJSON(ctx, client, apiBaseURL, token, fmt.Sprintf("%s?state=all&per_page=100&page=%d", base, page), &issues); err != nil {
			return 0, err
		}
		for _, is := range issues {
			if is.PullRequest == nil && is.Title == canaryIssueTitle {
				return is.Number, nil
			}
		}
		if len(issues) < 100 {
			break
		}
	}
	var created issue
	if _, err := githubAPIJSON(ctx, client, http.MethodPost, apiBaseURL, token, base,
		map[string]string{"title": canaryIssueTitle, "body": "Read by the real-GitHub e2e test through gw gh issue view."},
		http.StatusCreated, &created); err != nil {
		return 0, err
	}
	if created.Number <= 0 || created.Title != canaryIssueTitle {
		return 0, fmt.Errorf("GitHub created issue %+v, want %q", created, canaryIssueTitle)
	}
	return created.Number, nil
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
	return canaryRefusal{pair: pair, advice: credservice.PairAdvice{Refused: true, Alternative: alt, AlternativeStanding: true}}, nil
}

// canaryRefusedPair is a pair policy refuses with no alternative: a tag
// write, or a read of a repository the canary rule does not name.
func canaryRefusedPair(permission, target string) (canaryRefusal, error) {
	pair, err := grants.ParsePair(permission, target, nil)
	if err != nil {
		return canaryRefusal{}, err
	}
	return canaryRefusal{pair: pair, advice: credservice.PairAdvice{Refused: true}}, nil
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
	if expectedCanaryBranchPrefix != "agent/"+expectedCanaryAgentName+"/" ||
		expectedCanaryHeartbeatBranch != expectedCanaryBranchPrefix+"heartbeat" {
		t.Fatalf("inconsistent literal canary constants: name=%q prefix=%q heartbeat=%q",
			expectedCanaryAgentName, expectedCanaryBranchPrefix, expectedCanaryHeartbeatBranch)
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
	issuePair, err := grants.ParsePair("github:issues:read", defaultRealGitHubRepo, nil)
	if err != nil || !cfg.IsAutoApprovedPair(issuePair) {
		t.Fatalf("expected github:issues:read to be auto-approved (err=%v)", err)
	}
	signPair, err := grants.ParsePair("sign:commit", "", nil)
	if err != nil || !cfg.IsAutoApprovedPair(signPair) {
		t.Fatalf("expected sign:commit to be auto-approved (err=%v)", err)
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
	for _, name := range []string{"GW_E2E_GITHUB_SSH_KEY", "GW_E2E_SIGNING_KEY", "GW_E2E_GITHUB_TOKEN"} {
		if !strings.Contains(err.Error(), name) {
			t.Fatalf("missing-creds error %q did not name %s", err.Error(), name)
		}
	}

	// Partial credentials must fail naming only the missing var.
	_, optedIn, err = loadRealGitHubEnv(mapEnv(map[string]string{
		"GW_E2E_REAL_GITHUB":    "1",
		"GW_E2E_GITHUB_SSH_KEY": kp.privPEM,
		"GW_E2E_SIGNING_KEY":    kp.privPEM,
	}))
	if !optedIn || err == nil || !strings.Contains(err.Error(), "GW_E2E_GITHUB_TOKEN") {
		t.Fatalf("missing token = (optedIn=%v, err=%v), want error naming GW_E2E_GITHUB_TOKEN", optedIn, err)
	}

	// Invalid key must fail without echoing key contents.
	_, optedIn, err = loadRealGitHubEnv(mapEnv(map[string]string{
		"GW_E2E_REAL_GITHUB":    "1",
		"GW_E2E_GITHUB_SSH_KEY": "not-a-valid-secret-key-sentinel",
		"GW_E2E_SIGNING_KEY":    kp.privPEM,
		"GW_E2E_GITHUB_TOKEN":   "tok",
	}))
	if !optedIn || err == nil || strings.Contains(err.Error(), "sentinel") {
		t.Fatalf("invalid ssh key = (optedIn=%v, err=%v), want safe error", optedIn, err)
	}

	// Valid config uses default repo when GW_E2E_GITHUB_REPO is omitted.
	cfg, optedIn, err := loadRealGitHubEnv(mapEnv(map[string]string{
		"GW_E2E_REAL_GITHUB":    "1",
		"GW_E2E_GITHUB_SSH_KEY": kp.privPEM,
		"GW_E2E_SIGNING_KEY":    kp.privPEM,
		"GW_E2E_GITHUB_TOKEN":   "tok",
	}))
	if !optedIn || err != nil || cfg.repoSlug != defaultRealGitHubRepo || cfg.repoOwner != "gw-test-user" {
		t.Fatalf("valid default env = (%+v, %v, %v)", cfg, optedIn, err)
	}
}

func TestRealGitHubAPIVerifiers(t *testing.T) {
	const (
		token = "ghp_secret_unit_test_token_do_not_echo"
		repo  = "gw-test-user/gw-canary"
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
		return config.ApprovalPair{Pair: p, AgentName: expectedCanaryAgentName}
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
			"gateway: access denied: missing github:contents:write gw-test-user/gw-canary@main; gateway policy does not allow it: ask the human, or use github:contents:write gw-test-user/gw-canary@agent/canary/* instead (standing access: no gw add needed)"},
		{"foreign_branch", mustRefusal(canaryRefusedBranchWrite(defaultRealGitHubRepo, "agent/other/heartbeat")),
			"gateway: access denied: missing github:contents:write gw-test-user/gw-canary@agent/other/heartbeat; gateway policy does not allow it: ask the human, or use github:contents:write gw-test-user/gw-canary@agent/canary/* instead (standing access: no gw add needed)"},
		{"tag", mustRefusal(canaryRefusedPair(githubpolicy.PermContentsWrite, defaultRealGitHubRepo+"@tag:canary-refused-abcd")),
			"gateway: access denied: missing github:contents:write gw-test-user/gw-canary@tag:canary-refused-abcd; gateway policy does not allow it: ask the human"},
		{"unconfigured_repo_read", mustRefusal(canaryRefusedPair(githubpolicy.PermContentsRead, canaryUnconfiguredRepo(defaultRealGitHubRepo))),
			"gateway: access denied: missing github:contents:read gw-test-user/gw-canary-unconfigured; gateway policy does not allow it: ask the human"},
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
		"github:contents:write=" + defaultRealGitHubRepo + "@" + expectedCanaryHeartbeatBranch,
		"github:pull-requests:write=" + defaultRealGitHubRepo,
		"github:issues:read=" + defaultRealGitHubRepo,
		"sign:commit",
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
}

func TestMatchRemoteRejectedLine(t *testing.T) {
	const mainOID = "0123456789abcdef0123456789abcdef01234567"
	const mainReason = "gateway: access denied: missing github:contents:write gw-test-user/gw-canary@main; gateway policy does not allow it: ask the human, or use github:contents:write gw-test-user/gw-canary@agent/canary/* instead (standing access: no gw add needed)"
	mainOut := "To ssh://git@gw.invalid/gw-test-user/gw-canary.git\n" +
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
	if matchRemoteRejectedLine(mainOut, mainOID, "main", "gateway: access denied: missing github:contents:write gw-test-user/gw-canary@main") {
		t.Fatal("matched partial reason instead of exact complete reason")
	}
	if matchRemoteRejectedLine(mainOut+" ! [remote rejected] "+mainOID+" -> main ("+mainReason+") extra\n", mainOID, "main", mainReason+" extra") {
		t.Fatal("matched trailing text outside parentheses")
	}

	const tagReason = "gateway: access denied: missing github:contents:write gw-test-user/gw-canary@tag:canary-refused-abcd; gateway policy does not allow it: ask the human"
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

	const readReason = "gateway: access denied: missing github:contents:read gw-test-user/gw-canary-unconfigured; gateway policy does not allow it: ask the human"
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
		githubToken:    envCfg.githubToken,
		githubSSHKey:   envCfg.githubSSHKeyPEM,
		commitName:     commitName,
		commitEmail:    commitEmail,
		repoSlug:       envCfg.repoSlug,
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

	proc := startRealGitHubGateway(t, gatewayBin, f, combinedCA, cfgPath, []string{recipient}, ageKeyPath)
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

	// Step 1: Enroll agent named "canary" and assert exact literal expected name,
	// prefix, and heartbeat destination before any write.
	mustGW("enroll", wsDir, []string{"GW_CLIENT_TOKEN=" + enrolled.Token}, "init", "--name", realGitHubCanarySlug)
	capsRes := mustGW("capabilities", wsDir, nil, "caps", "--json")
	var caps gwclient.CapabilitiesResponse
	if err := json.Unmarshal([]byte(capsRes.out), &caps); err != nil {
		t.Fatalf("step capabilities: decode gw caps --json: %v\n%s", err, capsRes.out)
	}
	if caps.Name != expectedCanaryAgentName {
		t.Fatalf("step capabilities: enrolled name = %q, want %q", caps.Name, expectedCanaryAgentName)
	}
	if caps.BranchPrefix != expectedCanaryBranchPrefix {
		t.Fatalf("step capabilities: branch_prefix = %q, want %q", caps.BranchPrefix, expectedCanaryBranchPrefix)
	}
	if caps.SigningPublicKey == "" || caps.CommitIdentity == nil {
		t.Fatalf("step capabilities: gateway did not advertise signing key and commit identity")
	}
	heartbeatBranch := caps.BranchPrefix + "heartbeat"
	if heartbeatBranch != expectedCanaryHeartbeatBranch {
		t.Fatalf("step capabilities: heartbeat branch = %q, want %q", heartbeatBranch, expectedCanaryHeartbeatBranch)
	}
	t.Logf("enrolled agent=%s branch=%s", caps.Name, heartbeatBranch)

	// Step 2: Add auto-approved grants for read, heartbeat branch write, PR,
	// issue read, and commit signing.
	mustGW("add-grants", wsDir, nil, "add",
		"github:contents:read="+envCfg.repoSlug,
		"github:contents:write="+envCfg.repoSlug+"@"+heartbeatBranch,
		"github:pull-requests:write="+envCfg.repoSlug,
		"github:issues:read="+envCfg.repoSlug,
		"sign:commit",
	)

	// Step 3: Confirm via gw gh (through the gateway) that the target repo is
	// private BEFORE making any write.
	repoJSON := mustGW("verify-gh-repo-private", wsDir, nil, "gh", "repo", "view", envCfg.repoSlug, "--json", "nameWithOwner,isPrivate")
	var repoMeta struct {
		NameWithOwner string `json:"nameWithOwner"`
		IsPrivate     bool   `json:"isPrivate"`
	}
	if err := json.Unmarshal([]byte(repoJSON.out), &repoMeta); err != nil {
		t.Fatalf("step verify-gh-repo-private: decode JSON: %v\n%s", err, repoJSON.out)
	}
	if !strings.EqualFold(repoMeta.NameWithOwner, envCfg.repoSlug) || !repoMeta.IsPrivate {
		t.Fatalf("step verify-gh-repo-private: unexpected repo metadata %+v (want private %q)", repoMeta, envCfg.repoSlug)
	}

	// Step 3b: View the canary issue through the gateway, which sends
	// GitHub the gateway's issue view query (relations included) for real.
	issueNumber, err := ensureCanaryIssue(t.Context(), ghAPIClient, githubpolicy.DefaultGitHubAPIBaseURL, envCfg.githubToken, envCfg.repoSlug)
	if err != nil {
		t.Fatalf("step issue-view: find or create the canary issue: %v", err)
	}
	issueView := mustGW("issue-view", wsDir, nil, "gh", "issue", "view", strconv.Itoa(issueNumber), "-R", envCfg.repoSlug)
	for _, want := range []string{"title:\t" + canaryIssueTitle + "\n", "number:\t" + strconv.Itoa(issueNumber) + "\n", "parent:\t", "sub-issues:\t", "blocked-by:\t", "blocking:\t"} {
		if !strings.Contains(issueView.out, want) {
			t.Fatalf("step issue-view: gw gh issue view %d lacks %q:\n%s", issueNumber, want, issueView.out)
		}
	}
	issueJSON := mustGW("issue-view", wsDir, nil, "gh", "issue", "view", strconv.Itoa(issueNumber), "-R", envCfg.repoSlug, "--json", "number,title")
	var issueMeta struct {
		Number int    `json:"number"`
		Title  string `json:"title"`
	}
	if err := json.Unmarshal([]byte(issueJSON.out), &issueMeta); err != nil || issueMeta.Number != issueNumber || issueMeta.Title != canaryIssueTitle {
		t.Fatalf("step issue-view: --json number,title = %q (err %v), want #%d %q", issueJSON.out, err, issueNumber, canaryIssueTitle)
	}

	// Step 4: Clone the canary repository through the gateway.
	cloneDir := filepath.Join(wsDir, "canary-repo")
	cloneURL := "https://github.com/" + envCfg.repoSlug + ".git"
	mustGW("clone", wsDir, nil, "git", "clone", cloneURL, cloneDir)

	// Step 5: Verify the remote default branch exists before any write (an empty
	// repository must fail here rather than creating an orphan branch), then
	// fetch heartbeatBranch if present so every run is a fast-forward or create
	// it from the fetched default branch tip.
	lsDefault := mustGW("verify-default-branch", cloneDir, nil, "git", "ls-remote", "--heads", "origin", "refs/heads/"+defaultBranch)
	if strings.TrimSpace(lsDefault.out) == "" {
		t.Fatalf("step verify-default-branch: remote default branch refs/heads/%s does not exist (refusing to write to an empty repository)", defaultBranch)
	}
	mustGW("verify-default-branch", cloneDir, nil, "git", "fetch", "origin", "refs/heads/"+defaultBranch+":refs/remotes/origin/"+defaultBranch)

	lsBefore := mustGW("fetch-heartbeat", cloneDir, nil, "git", "ls-remote", "--heads", "origin", "refs/heads/"+heartbeatBranch)
	if strings.TrimSpace(lsBefore.out) != "" {
		mustGW("fetch-heartbeat", cloneDir, nil, "git", "fetch", "origin", "refs/heads/"+heartbeatBranch+":refs/remotes/origin/"+heartbeatBranch)
		mustGit("checkout-heartbeat", cloneDir, "checkout", "-B", heartbeatBranch, "refs/remotes/origin/"+heartbeatBranch)
	} else {
		mustGit("checkout-heartbeat", cloneDir, "checkout", "-B", heartbeatBranch, "refs/remotes/origin/"+defaultBranch)
	}

	// Step 6: Opt the cloned repo into gateway commit signing, create a
	// gateway-signed heartbeat commit, and verify its SSH signature locally.
	// Writing README.md also lets step 8 verify the pushed branch content via `gw gh repo view --branch`.
	mustGit("configure-signing", cloneDir, "config", "gpg.format", "ssh")
	mustGit("configure-signing", cloneDir, "config", "user.signingKey", gwclient.GitSigningKeySentinel)
	mustGit("configure-signing", cloneDir, "config", "commit.gpgSign", "true")
	mustGit("configure-signing", cloneDir, "config", "user.name", commitName)
	mustGit("configure-signing", cloneDir, "config", "user.email", commitEmail)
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
	mustGit("verify-signature-local", cloneDir, "-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "verify-commit", "HEAD")
	mustGW("verify-signature-local", cloneDir, nil, "git", "-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "verify-commit", "HEAD")

	// Step 7: Push fast-forward to heartbeatBranch through the gateway.
	mustGW("push", cloneDir, nil, "git", "push", "origin", "HEAD:refs/heads/"+heartbeatBranch)

	// Step 8: Verify remote ref, branch content via gw gh, and GitHub's own
	// commit signature verification (commit.verification.verified == true).
	lsAfter := mustGW("verify-remote-ref", cloneDir, nil, "git", "ls-remote", "--heads", "origin", "refs/heads/"+heartbeatBranch)
	fields := strings.Fields(lsAfter.out)
	if len(fields) < 2 || fields[0] != pushedOID || fields[1] != "refs/heads/"+heartbeatBranch {
		t.Fatalf("step verify-remote-ref: ls-remote = %q, want %s refs/heads/%s", strings.TrimSpace(lsAfter.out), pushedOID, heartbeatBranch)
	}

	var lastBranchView commandResult
	verifiedBranchContent := false
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(1 * time.Second) {
		lastBranchView = runGW(wsDir, nil, "gh", "repo", "view", envCfg.repoSlug, "--branch", heartbeatBranch)
		if lastBranchView.code == 0 && strings.Contains(lastBranchView.out, marker) {
			verifiedBranchContent = true
			break
		}
	}
	if !verifiedBranchContent {
		t.Fatalf("step verify-gh-branch: gw gh repo view %s --branch %s did not return pushed heartbeat marker %q (last exit %d)\nstdout:\n%s\nstderr:\n%s",
			envCfg.repoSlug, heartbeatBranch, marker, lastBranchView.code, lastBranchView.out, lastBranchView.err)
	}

	if err := verifyGitHubCommitSignature(t.Context(), ghAPIClient, githubpolicy.DefaultGitHubAPIBaseURL, envCfg.githubToken, envCfg.repoSlug, pushedOID, 15*time.Second, 1*time.Second); err != nil {
		t.Fatalf("step verify-signature-github: %v", err)
	}

	// Step 9: Attempt refused pushes and assert exact complete `[remote rejected]`
	// status lines (` ! [remote rejected] <src> -> <dst> (<gateway diagnostic>)`),
	// the diagnostic formatted by the gateway's own advice code.
	// Build a disposable local commit directly on top of the current defaultBranch
	// tip so the default-branch push is a strict fast-forward and can only be
	// rejected by the gateway (never locally as non-fast-forward).
	mustGW("prepare-main-probe", cloneDir, nil, "git", "fetch", "origin", "refs/heads/"+defaultBranch+":refs/remotes/origin/"+defaultBranch)
	mustGit("prepare-main-probe", cloneDir, "checkout", "--detach", "refs/remotes/origin/"+defaultBranch)
	mustGW("prepare-main-probe", cloneDir, nil, "git", "commit", "--allow-empty", "-m", "canary refused main probe "+nonce)
	mainProbeSrc := strings.TrimSpace(mustGit("prepare-main-probe", cloneDir, "rev-parse", "HEAD").out)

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
			refusal:  mustRefusal(canaryRefusedBranchWrite(envCfg.repoSlug, defaultBranch)),
		},
		{
			name:     "tag",
			refspec:  pushedOID + ":refs/tags/" + tagName,
			srcName:  pushedOID,
			destName: tagName,
			refusal:  mustRefusal(canaryRefusedPair(githubpolicy.PermContentsWrite, envCfg.repoSlug+"@tag:"+tagName)),
		},
		{
			name:     "foreign-agent-branch",
			refspec:  pushedOID + ":refs/heads/" + foreignBranch,
			srcName:  pushedOID,
			destName: foreignBranch,
			refusal:  mustRefusal(canaryRefusedBranchWrite(envCfg.repoSlug, foreignBranch)),
		},
	}
	for _, tc := range refusedTargets {
		res := runGW(cloneDir, nil, "git", "push", "origin", tc.refspec)
		combined := res.out + "\n" + res.err
		if res.code == 0 {
			t.Fatalf("step refused-push(%s): push to %s unexpectedly succeeded:\n%s", tc.name, tc.refspec, combined)
		}
		if want := tc.refusal.message(); !matchRemoteRejectedLine(combined, tc.srcName, tc.destName, want) {
			t.Fatalf("step refused-push(%s): missing exact [remote rejected] line %q -> %q (%s):\n%s",
				tc.name, tc.srcName, tc.destName, want, combined)
		}
	}

	// Step 10: Release all grants. The canary rule is standing access, so
	// reads keep working without grants; a repository the rule does not name
	// is refused with the gateway's exact diagnostic.
	mustGW("release-grants", wsDir, nil, "rm", "--all")
	afterReleaseCaps := mustGW("verify-release", wsDir, nil, "caps", "--json")
	var releasedCaps gwclient.CapabilitiesResponse
	if err := json.Unmarshal([]byte(afterReleaseCaps.out), &releasedCaps); err != nil {
		t.Fatalf("step verify-release: decode caps: %v\n%s", err, afterReleaseCaps.out)
	}
	if len(releasedCaps.LiveGrants) != 0 {
		t.Fatalf("step verify-release: expected 0 live grants after rm --all, got %d", len(releasedCaps.LiveGrants))
	}
	standingRead := mustGW("verify-release", cloneDir, nil, "git", "ls-remote", "--heads", "origin", "refs/heads/"+heartbeatBranch)
	if got := strings.Fields(standingRead.out); len(got) != 2 || got[0] != pushedOID {
		t.Fatalf("step verify-release: standing read ls-remote = %q, want %s", standingRead.out, pushedOID)
	}
	unconfigured := canaryUnconfiguredRepo(envCfg.repoSlug)
	wantReadDenied := mustRefusal(canaryRefusedPair(githubpolicy.PermContentsRead, unconfigured)).message()
	refusedRead := runGW(cloneDir, nil, "git", "ls-remote", "https://github.com/"+unconfigured+".git")
	if refusedRead.code == 0 {
		t.Fatalf("step verify-release: git ls-remote of %s succeeded", unconfigured)
	}
	if !containsExactLine(refusedRead.err, wantReadDenied) {
		t.Fatalf("step verify-release: expected exact gateway diagnostic %q\nstdout:\n%s\nstderr:\n%s",
			wantReadDenied, refusedRead.out, refusedRead.err)
	}

	// Step 11: Shut down gateway and assert no secrets leaked into logs.
	proc.stop()
	logOutput := proc.logs.String()
	for _, secretVal := range []string{
		envCfg.githubToken,
		envCfg.githubSSHKeyPEM,
		envCfg.signingKeyPEM,
		enrolled.Token,
		"BEGIN OPENSSH PRIVATE KEY",
		"BEGIN PRIVATE KEY",
	} {
		if strings.Contains(logOutput, secretVal) {
			t.Fatalf("step log-check: gateway log leaked a secret")
		}
	}
}

func TestEnsureCanaryIssue(t *testing.T) {
	const (
		token = "ghp_secret_unit_test_token_do_not_echo"
		repo  = "gw-test-user/gw-canary"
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
}
