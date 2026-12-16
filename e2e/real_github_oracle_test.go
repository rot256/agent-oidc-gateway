//go:build e2e

package e2e_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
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
	"unicode"

	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/oracletools"
)

const (
	// canaryCleanupTimeout bounds every t.Cleanup REST/CLI recovery pass so a
	// failing cleanup can never hang the job.
	canaryCleanupTimeout = 90 * time.Second
	// canaryCleanupMaxPages bounds paginated REST listing during recovery.
	canaryCleanupMaxPages = 20
	// defaultRealGitHubGitBaseURL is the Git HTTPS base URL for live lease-checked
	// ref deletion during recovery.
	defaultRealGitHubGitBaseURL = "https://github.com"

	// maxSafeDiffLineBytes and maxSafeDiffTotalBytes cap diagnostic output so
	// large private CI logs or binary lines are never dumped verbatim.
	maxSafeDiffLineBytes  = 240
	maxSafeDiffTotalBytes = 8192

	// cleanupManifestSchemaVersion pins the JSON schema shared between
	// TestRealGitHubE2E and scripts/cleanup-real-github-e2e.py.
	cleanupManifestSchemaVersion = 2
)

// realGitHubGatewayEnv constructs a minimal explicit environment for a
// real-GitHub Bxtion subprocess so it never inherits CI tokens, keys, or
// ambient overrides from the parent test process.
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

// filteredParentEnv returns a copy of parentEnv with all real-GitHub secrets,
// ambient GitHub tokens, and test-harness overrides removed.
func filteredParentEnv(parentEnv []string) []string {
	out := make([]string, 0, len(parentEnv))
	for _, kv := range parentEnv {
		key, _, _ := strings.Cut(kv, "=")
		switch {
		case strings.HasPrefix(key, "GW_E2E_GITHUB_"),
			key == "GW_E2E_SIGNING_KEY",
			key == "GW_E2E_CLEANUP_MANIFEST",
			key == "GH_TOKEN",
			key == "GITHUB_TOKEN",
			key == "SOPS_AGE_KEY",
			key == "SOPS_AGE_KEY_FILE",
			key == "E2E_LOG_DIR":
			continue
		default:
			out = append(out, kv)
		}
	}
	return out
}

// allCanarySecretMarkers returns every secret value and private-key marker that
// must never appear in Bxtion logs or failure diagnostics.
func allCanarySecretMarkers(envCfg realGitHubEnvConfig, extra ...string) []string {
	out := []string{
		envCfg.githubToken,
		envCfg.githubPAT,
		envCfg.githubPATNoProject,
		envCfg.githubSSHKeyPEM,
		envCfg.signingKeyPEM,
		"BEGIN OPENSSH PRIVATE KEY",
		"BEGIN PRIVATE KEY",
		"BEGIN RSA PRIVATE KEY",
		"BEGIN EC PRIVATE KEY",
		"AGE-SECRET-KEY-",
	}
	for _, s := range extra {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

// runCommandWithContext executes name with an explicit ctx (never t.Context())
// so t.Cleanup callbacks still run cleanly after test failure or cancellation.
func runCommandWithContext(ctx context.Context, dir string, env []string, name string, args ...string) (commandResult, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
			err = nil
		}
	}
	return commandResult{code: code, out: stdout.String(), err: stderr.String()}, err
}

var reURLWithQuery = regexp.MustCompile(`https?://[^\s"'<>?#]+\?[^\s"'<>]+`)

// redactURLQueries strips query strings from URLs so signed download links in
// diagnostics are never written to CI logs.
func redactURLQueries(s string) string {
	return reURLWithQuery.ReplaceAllStringFunc(s, func(raw string) string {
		base, _, _ := strings.Cut(raw, "?")
		return base + "?<redacted-query>"
	})
}

func truncateForDiff(s string) string {
	if len(s) <= maxSafeDiffLineBytes {
		return s
	}
	return s[:maxSafeDiffLineBytes] + fmt.Sprintf("... (%d bytes truncated)", len(s)-maxSafeDiffLineBytes)
}

// formatSafeStreamDiff renders a bounded, secret-guarded line-by-line diff
// between want (native gh) and got (bx gh). If either stream contains any
// secret in secrets, raw text is withheld completely.
func formatSafeStreamDiff(label, want, got string, secrets []string) string {
	if logLeaksSecret(want, secrets) || logLeaksSecret(got, secrets) {
		firstLine := firstDifferingLine(want, got)
		return fmt.Sprintf("--- native gh (%s, %d bytes) [withheld: contains secret material]\n+++ bx gh     (%s, %d bytes) [withheld: contains secret material]\nfirst differing line: L%d\n",
			label, len(want), label, len(got), firstLine)
	}
	rawWantLines := strings.Split(want, "\n")
	rawGotLines := strings.Split(got, "\n")
	maxLines := max(len(rawWantLines), len(rawGotLines))
	var b strings.Builder
	fmt.Fprintf(&b, "--- native gh (%s, %d bytes)\n+++ bx gh     (%s, %d bytes)\n", label, len(want), label, len(got))
	hasEscape := func(s string) bool {
		return strings.ContainsAny(s, "\x1b\r\t")
	}
	shown := 0
	const maxDiffLines = 40
	for i := 0; i < maxLines; i++ {
		var wRaw, gRaw string
		wOK := i < len(rawWantLines)
		gOK := i < len(rawGotLines)
		if wOK {
			wRaw = rawWantLines[i]
		}
		if gOK {
			gRaw = rawGotLines[i]
		}
		if wOK && gOK && wRaw == gRaw {
			continue
		}
		if shown >= maxDiffLines || b.Len() >= maxSafeDiffTotalBytes {
			fmt.Fprintf(&b, "... (%d more line(s) omitted)\n", maxLines-i)
			break
		}
		shown++
		wLine := redactURLQueries(wRaw)
		gLine := redactURLQueries(gRaw)
		quote := hasEscape(wLine) || hasEscape(gLine)
		wDisp := truncateForDiff(wLine)
		gDisp := truncateForDiff(gLine)
		if wOK {
			if quote {
				fmt.Fprintf(&b, "-L%d: %q\n", i+1, wDisp)
			} else {
				fmt.Fprintf(&b, "-L%d: %s\n", i+1, wDisp)
			}
		}
		if gOK {
			if quote {
				fmt.Fprintf(&b, "+L%d: %q\n", i+1, gDisp)
			} else {
				fmt.Fprintf(&b, "+L%d: %s\n", i+1, gDisp)
			}
		}
	}
	return b.String()
}

func firstDifferingLine(want, got string) int {
	wl := strings.Split(want, "\n")
	gl := strings.Split(got, "\n")
	n := max(len(wl), len(gl))
	for i := 0; i < n; i++ {
		if i >= len(wl) || i >= len(gl) || wl[i] != gl[i] {
			return i + 1
		}
	}
	return 1
}

func formatSafeCommandDiff(want, got commandResult, secrets []string) string {
	var b strings.Builder
	if want.code != got.code {
		fmt.Fprintf(&b, "exit code: native gh=%d, bx gh=%d\n", want.code, got.code)
	}
	if want.out != got.out {
		b.WriteString(formatSafeStreamDiff("stdout", want.out, got.out, secrets))
	}
	if want.err != got.err {
		b.WriteString(formatSafeStreamDiff("stderr", want.err, got.err, secrets))
	}
	return b.String()
}

// formatSafeOutput returns a bounded, secret-guarded representation of raw
// output for failure diagnostics.
func formatSafeOutput(raw string, secrets []string) string {
	if logLeaksSecret(raw, secrets) {
		return fmt.Sprintf("<withheld: contains secret material; %d bytes>", len(raw))
	}
	redacted := redactURLQueries(raw)
	lines := strings.Split(redacted, "\n")
	var b strings.Builder
	for i, line := range lines {
		if i > 0 {
			b.WriteByte('\n')
		}
		seg := truncateForDiff(line)
		if b.Len()+len(seg) > maxSafeDiffTotalBytes {
			rem := maxSafeDiffTotalBytes - b.Len()
			if rem > 0 {
				b.WriteString(seg[:rem])
			}
			fmt.Fprintf(&b, "\n... (%d bytes truncated)", len(redacted)-b.Len())
			break
		}
		b.WriteString(seg)
	}
	return b.String()
}

// verifyRealGitHubGHOracle checks that oraclePath is an absolute path to the
// pinned gh version declared in scripts/oracle-tools.json using an isolated
// environment with no tokens and telemetry disabled.
func verifyRealGitHubGHOracle(t *testing.T, oraclePath string) {
	t.Helper()
	if oraclePath == "" || !filepath.IsAbs(oraclePath) {
		t.Fatalf("step setup: GW_GH_ORACLE must be an absolute path (got %q)", oraclePath)
	}
	tool, versionRe := oracletools.MustTool(t, "gh")
	home := t.TempDir()
	res := runCommand(t, home, []string{
		"PATH=" + filepath.Dir(oraclePath) + string(os.PathListSeparator) + "/usr/bin:/bin",
		"HOME=" + home,
		"TMPDIR=" + home,
		"XDG_CONFIG_HOME=" + filepath.Join(home, "config"),
		"XDG_STATE_HOME=" + filepath.Join(home, "state"),
		"XDG_DATA_HOME=" + filepath.Join(home, "data"),
		"GH_CONFIG_DIR=" + filepath.Join(home, "gh-config"),
		"GH_PROMPT_DISABLED=1",
		"GH_TELEMETRY=disabled",
		"GH_NO_UPDATE_NOTIFIER=1",
		"LC_ALL=C",
		"TZ=UTC",
	}, oraclePath, "--version")
	firstLine, _, _ := strings.Cut(res.out, "\n")
	if res.code != 0 {
		t.Fatalf("step setup: GW_GH_ORACLE (%s) --version exited %d: %s", oraclePath, res.code, strings.TrimSpace(res.err))
	}
	if !versionRe.MatchString(firstLine) {
		t.Fatalf("step setup: GW_GH_ORACLE (%s) version %q does not match pinned %s %s (%q)",
			oraclePath, strings.TrimSpace(firstLine), tool.Name, tool.Version, tool.VersionRegex)
	}
}

func inspectTokenOAuthScopes(ctx context.Context, client *http.Client, apiBaseURL, token, repoSlug string) (scopes []string, hasHeader bool, err error) {
	owner, repo, ok := strings.Cut(repoSlug, "/")
	if !ok {
		return nil, false, fmt.Errorf("invalid repo slug %q", repoSlug)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		strings.TrimRight(apiBaseURL, "/")+"/repos/"+url.PathEscape(owner)+"/"+url.PathEscape(repo), nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	resp, err := client.Do(req)
	if err != nil {
		return nil, false, fmt.Errorf("inspect token scopes on %s: network error", repoSlug)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if wait, limited := githubpolicy.RateLimitWait(resp.StatusCode, resp.Header, time.Now()); limited {
		return nil, false, fmt.Errorf("inspect token scopes on %s: %w", repoSlug, &githubpolicy.RateLimitError{RetryAfter: wait})
	}
	if resp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("inspect token scopes on %s: HTTP %d", repoSlug, resp.StatusCode)
	}
	vals, present := resp.Header[http.CanonicalHeaderKey("X-OAuth-Scopes")]
	if !present {
		return nil, false, nil
	}
	var out []string
	for _, raw := range vals {
		for _, part := range strings.Split(raw, ",") {
			if s := strings.TrimSpace(part); s != "" {
				out = append(out, s)
			}
		}
	}
	slices.Sort(out)
	out = slices.Compact(out)
	return out, true, nil
}

func scopesHaveOrg(scopes []string) bool {
	return slices.Contains(scopes, "read:org") || slices.Contains(scopes, "write:org") || slices.Contains(scopes, "admin:org")
}

// verifyRealGitHubTokenProfiles validates all three token slots BEFORE any
// writes occur so swapped, duplicated, or mis-scoped tokens fail immediately
// without mutating the canary repository. Rate-limit 403s are treated as
// errors via githubpolicy.RateLimitWait, never as missing checks access.
func verifyRealGitHubTokenProfiles(ctx context.Context, client *http.Client, apiBaseURL, repoSlug, headSHA, fineGrained, classicBroad, classicNoProject string) error {
	if strings.TrimSpace(headSHA) == "" {
		return fmt.Errorf("default branch head SHA is empty; cannot verify token checks capability")
	}
	if fineGrained == classicBroad || fineGrained == classicNoProject || classicBroad == classicNoProject {
		return fmt.Errorf("GW_E2E_GITHUB_TOKEN, GW_E2E_GITHUB_PAT, and GW_E2E_GITHUB_PAT_NOPROJECT must be three distinct tokens")
	}

	// 1. Fine-grained token: no X-OAuth-Scopes header and cannot read checks.
	fgScopes, fgHasHeader, err := inspectTokenOAuthScopes(ctx, client, apiBaseURL, fineGrained, repoSlug)
	if err != nil {
		return fmt.Errorf("GW_E2E_GITHUB_TOKEN preflight: %w", err)
	}
	if fgHasHeader {
		return fmt.Errorf("GW_E2E_GITHUB_TOKEN sent X-OAuth-Scopes=%q; want a fine-grained PAT (not a classic PAT)", strings.Join(fgScopes, ", "))
	}
	fgChecks, err := tokenReadsChecks(ctx, client, apiBaseURL, fineGrained, repoSlug, headSHA)
	if err != nil {
		return fmt.Errorf("GW_E2E_GITHUB_TOKEN checks probe: %w", err)
	}
	if fgChecks {
		return fmt.Errorf("GW_E2E_GITHUB_TOKEN unexpectedly read check runs; want a fine-grained PAT without checks:read")
	}

	// 2. Broad classic PAT: repo + workflow + project (write) + org scope, and reads checks.
	broadScopes, broadHasHeader, err := inspectTokenOAuthScopes(ctx, client, apiBaseURL, classicBroad, repoSlug)
	if err != nil {
		return fmt.Errorf("GW_E2E_GITHUB_PAT preflight: %w", err)
	}
	if !broadHasHeader {
		return fmt.Errorf("GW_E2E_GITHUB_PAT did not send X-OAuth-Scopes; want a classic PAT")
	}
	if !slices.Contains(broadScopes, "repo") || !slices.Contains(broadScopes, "workflow") || !slices.Contains(broadScopes, "project") || !scopesHaveOrg(broadScopes) {
		return fmt.Errorf("GW_E2E_GITHUB_PAT scopes %q must include repo, workflow, project, and read:org (or write:org/admin:org)", broadScopes)
	}
	broadChecks, err := tokenReadsChecks(ctx, client, apiBaseURL, classicBroad, repoSlug, headSHA)
	if err != nil {
		return fmt.Errorf("GW_E2E_GITHUB_PAT checks probe: %w", err)
	}
	if !broadChecks {
		return fmt.Errorf("GW_E2E_GITHUB_PAT cannot read check runs; want a classic PAT with repo scope")
	}

	// 3. Limited classic PAT (no project, no read:org): exact normalized scopes ["repo", "workflow"] only, and reads checks.
	npScopes, npHasHeader, err := inspectTokenOAuthScopes(ctx, client, apiBaseURL, classicNoProject, repoSlug)
	if err != nil {
		return fmt.Errorf("GW_E2E_GITHUB_PAT_NOPROJECT preflight: %w", err)
	}
	if !npHasHeader {
		return fmt.Errorf("GW_E2E_GITHUB_PAT_NOPROJECT did not send X-OAuth-Scopes; want a classic PAT")
	}
	wantNPScopes := []string{"repo", "workflow"}
	if !slices.Equal(npScopes, wantNPScopes) {
		return fmt.Errorf("GW_E2E_GITHUB_PAT_NOPROJECT scopes %q must equal %q (repo and workflow only)", npScopes, wantNPScopes)
	}
	npChecks, err := tokenReadsChecks(ctx, client, apiBaseURL, classicNoProject, repoSlug, headSHA)
	if err != nil {
		return fmt.Errorf("GW_E2E_GITHUB_PAT_NOPROJECT checks probe: %w", err)
	}
	if !npChecks {
		return fmt.Errorf("GW_E2E_GITHUB_PAT_NOPROJECT cannot read check runs; want a classic PAT with repo scope")
	}
	return nil
}

type canaryRunNamespace struct {
	runID     string
	tokenKind realGitHubTokenKind
	nonce     string
}

var reRunIDSanitize = regexp.MustCompile(`[^a-z0-9-]+`)

func newCanaryRunID(t *testing.T, getenv func(string) string) string {
	t.Helper()
	if id := strings.TrimSpace(getenv("GITHUB_RUN_ID")); id != "" {
		attempt := strings.TrimSpace(getenv("GITHUB_RUN_ATTEMPT"))
		if attempt == "" {
			attempt = "1"
		}
		raw := strings.ToLower(id + "a" + attempt)
		cleaned := strings.Trim(reRunIDSanitize.ReplaceAllString(raw, "-"), "-")
		if cleaned != "" {
			return cleaned
		}
	}
	return "local" + randomHexToken(t, 6)
}

func (ns canaryRunNamespace) branch(role string) string {
	return fmt.Sprintf("%srun-%s-%s-%s-%s", canaryWriteBranchPrefix, ns.runID, ns.tokenKind, ns.nonce, role)
}

func (ns canaryRunNamespace) tag() string {
	return fmt.Sprintf("%srun-%s-%s-%s", canaryTagPrefix, ns.runID, ns.tokenKind, ns.nonce)
}

// canaryCleanupManifest records every run-owned remote fixture to a per-run
// JSON file BEFORE mutation and retires completed entries after deletion so
// both in-process t.Cleanup and the external `if: always()` script act ONLY on
// this run's exact inventory. Tokens are never stored in the manifest.
type canaryCleanupManifest struct {
	mu         sync.Mutex
	path       string
	apiBaseURL string
	data       canaryCleanupManifestData
}

type canaryCleanupManifestData struct {
	SchemaVersion int                         `json:"schema_version"`
	RunID         string                      `json:"run_id"`
	APIBaseURL    string                      `json:"api_base_url,omitempty"`
	GitBaseURL    string                      `json:"git_base_url,omitempty"`
	PRs           []manifestPREntry           `json:"prs,omitempty"`
	Refs          []manifestRefEntry          `json:"refs,omitempty"`
	Issues        []manifestIssueEntry        `json:"issues,omitempty"`
	ProjectDrafts []manifestProjectDraftEntry `json:"project_drafts,omitempty"`
}

type manifestPREntry struct {
	ID          string              `json:"id"`
	Repo        string              `json:"repo"`
	TokenKind   realGitHubTokenKind `json:"token_kind"`
	HeadBranch  string              `json:"head_branch"`
	BaseBranch  string              `json:"base_branch,omitempty"`
	HeadRef     string              `json:"head_ref,omitempty"`
	BaseRef     string              `json:"base_ref,omitempty"`
	TitlePrefix string              `json:"title_prefix"`
	Author      string              `json:"author"`
	Number      int                 `json:"number,omitempty"`
	Retired     bool                `json:"retired,omitempty"`
}

type manifestRefEntry struct {
	Repo               string              `json:"repo"`
	TokenKind          realGitHubTokenKind `json:"token_kind"`
	Ref                string              `json:"ref"`
	PRID               string              `json:"pr_id,omitempty"`
	AbsentBeforeCreate bool                `json:"absent_before_create"`
	ExpectedSHAs       []string            `json:"expected_shas,omitempty"`
	AllowPRMergeTip    bool                `json:"allow_pr_merge_tip,omitempty"`
	Retired            bool                `json:"retired,omitempty"`
}

type manifestIssueEntry struct {
	Repo       string              `json:"repo"`
	TokenKind  realGitHubTokenKind `json:"token_kind"`
	Number     int                 `json:"number,omitempty"`
	Title      string              `json:"title"`
	BodyMarker string              `json:"body_marker"`
	Author     string              `json:"author"`
	Retired    bool                `json:"retired,omitempty"`
}

type manifestProjectDraftEntry struct {
	Owner         string              `json:"owner"`
	ProjectNumber int                 `json:"project_number"`
	TokenKind     realGitHubTokenKind `json:"token_kind"`
	DraftTitle    string              `json:"draft_title"`
	ItemID        string              `json:"item_id,omitempty"`
	Retired       bool                `json:"retired,omitempty"`
}

// newCanaryCleanupManifest exclusively reserves a brand-new per-run manifest
// file at path via O_CREATE|O_EXCL and writes its initial header immediately
// so reopening an existing manifest path (even with the same run_id or before
// the first fixture registration) fails instead of discarding recovery entries.
func newCanaryCleanupManifest(path, runID, apiBaseURL string) (*canaryCleanupManifest, error) {
	gitBaseURL := ""
	if strings.TrimRight(strings.TrimSpace(apiBaseURL), "/") == githubpolicy.DefaultGitHubAPIBaseURL {
		gitBaseURL = defaultRealGitHubGitBaseURL
	}
	return newCanaryCleanupManifestWithGit(path, runID, apiBaseURL, gitBaseURL)
}

func newCanaryCleanupManifestWithGit(path, runID, apiBaseURL, gitBaseURL string) (*canaryCleanupManifest, error) {
	cleanPath := strings.TrimSpace(path)
	m := &canaryCleanupManifest{
		path:       cleanPath,
		apiBaseURL: apiBaseURL,
		data: canaryCleanupManifestData{
			SchemaVersion: cleanupManifestSchemaVersion,
			RunID:         runID,
			APIBaseURL:    apiBaseURL,
			GitBaseURL:    strings.TrimSpace(gitBaseURL),
		},
	}
	if cleanPath != "" {
		raw, err := json.MarshalIndent(m.data, "", "  ")
		if err != nil {
			return nil, err
		}
		raw = append(raw, '\n')
		f, err := os.OpenFile(cleanPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				return nil, fmt.Errorf("cleanup manifest %s already exists (current run %q); use a distinct path per run and attempt", cleanPath, runID)
			}
			return nil, fmt.Errorf("create cleanup manifest %s: %w", cleanPath, err)
		}
		_, writeErr := f.Write(raw)
		closeErr := f.Close()
		if writeErr != nil {
			_ = os.Remove(cleanPath)
			return nil, fmt.Errorf("initialize cleanup manifest %s: %w", cleanPath, writeErr)
		}
		if closeErr != nil {
			_ = os.Remove(cleanPath)
			return nil, fmt.Errorf("close cleanup manifest %s: %w", cleanPath, closeErr)
		}
	}
	return m, nil
}

func (m *canaryCleanupManifest) flushLocked() error {
	if m == nil || m.path == "" {
		return nil
	}
	raw, err := json.MarshalIndent(m.data, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp := fmt.Sprintf("%s.tmp.%d", m.path, os.Getpid())
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.path)
}

func (m *canaryCleanupManifest) recordPR(t *testing.T, e manifestPREntry) {
	t.Helper()
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.data.PRs = append(m.data.PRs, e)
	if err := m.flushLocked(); err != nil {
		t.Fatalf("write cleanup manifest (PR): %v", err)
	}
}

func (m *canaryCleanupManifest) retirePR(id string) error {
	if m == nil || id == "" {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.data.PRs {
		if m.data.PRs[i].ID == id {
			m.data.PRs[i].Retired = true
			break
		}
	}
	return m.flushLocked()
}

func (m *canaryCleanupManifest) recordRef(t *testing.T, e manifestRefEntry) {
	t.Helper()
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.data.Refs = append(m.data.Refs, e)
	if err := m.flushLocked(); err != nil {
		t.Fatalf("write cleanup manifest (ref): %v", err)
	}
}

// persistMergeTipForPR records verified merged PR tip SHA(s) on any linked
// base ref (allow_pr_merge_tip=true) and flushes the manifest BEFORE retiring
// the PR so a subsequent retry never loses the only known merge tip.
func (m *canaryCleanupManifest) persistMergeTipForPR(repo, prID string, mergeSHAs []string) error {
	if m == nil || prID == "" || len(mergeSHAs) == 0 {
		return nil
	}
	for _, sha := range mergeSHAs {
		if !isValidGitSHA(sha) {
			return fmt.Errorf("refusing to persist invalid merge SHA %q for PR %s", sha, prID)
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	changed := false
	for i := range m.data.Refs {
		r := &m.data.Refs[i]
		if r.Repo == repo && r.PRID == prID && r.AllowPRMergeTip {
			for _, sha := range mergeSHAs {
				if !slices.Contains(r.ExpectedSHAs, sha) {
					r.ExpectedSHAs = append(r.ExpectedSHAs, sha)
					changed = true
				}
			}
		}
	}
	if !changed {
		return nil
	}
	return m.flushLocked()
}

func (m *canaryCleanupManifest) retireRef(repo, ref string) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.data.Refs {
		if m.data.Refs[i].Repo == repo && m.data.Refs[i].Ref == ref {
			m.data.Refs[i].Retired = true
			break
		}
	}
	return m.flushLocked()
}

func (m *canaryCleanupManifest) recordIssue(t *testing.T, e manifestIssueEntry) {
	t.Helper()
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.data.Issues = append(m.data.Issues, e)
	if err := m.flushLocked(); err != nil {
		t.Fatalf("write cleanup manifest (issue): %v", err)
	}
}

func (m *canaryCleanupManifest) retireIssue(repo, bodyMarker string) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.data.Issues {
		if m.data.Issues[i].Repo == repo && m.data.Issues[i].BodyMarker == bodyMarker {
			m.data.Issues[i].Retired = true
			break
		}
	}
	return m.flushLocked()
}

func (m *canaryCleanupManifest) recordProjectDraft(t *testing.T, e manifestProjectDraftEntry) {
	t.Helper()
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.data.ProjectDrafts = append(m.data.ProjectDrafts, e)
	if err := m.flushLocked(); err != nil {
		t.Fatalf("write cleanup manifest (project draft): %v", err)
	}
}

// canaryCleaner manages exact-inventory cleanup for a single repository and
// token pass. Every object is registered in the run's inventory BEFORE creation
// (with an absent-before-create check and expected tip SHAs for refs), retired
// once deleted, and cleaned in strict dependency order (PRs -> Refs -> Issues).
type canaryCleaner struct {
	api        *http.Client
	apiBaseURL string
	gitBaseURL string
	gitBin     string
	token      string
	tokenKind  realGitHubTokenKind
	repoSlug   string
	author     string
	manifest   *canaryCleanupManifest
	timeout    time.Duration
}

// effectiveGitBaseURL returns the explicitly configured Git remote base URL
// (from the cleaner or the manifest). It never infers a default remote when
// git_base_url is missing or blank so recovery entries stay pending instead of
// targeting an unrecorded remote.
func (c canaryCleaner) effectiveGitBaseURL() string {
	if s := strings.TrimSpace(c.gitBaseURL); s != "" {
		return s
	}
	if c.manifest != nil {
		c.manifest.mu.Lock()
		s := strings.TrimSpace(c.manifest.data.GitBaseURL)
		c.manifest.mu.Unlock()
		if s != "" {
			return s
		}
	}
	return ""
}

// deleteRefWithLease deletes refs/<ref> ONLY via `git push --force-with-lease`
// pinned to expectedSHA so the remote checks the tip SHA atomically at the
// moment of mutation. Never falls back to unconditional REST DELETE, and never
// includes untrusted subprocess stdout/stderr in returned errors so neither raw
// nor base64-encoded authorization material can ever leak into logs.
func (c canaryCleaner) deleteRefWithLease(ctx context.Context, ref, expectedSHA string) error {
	gitBase := c.effectiveGitBaseURL()
	if gitBase == "" {
		return fmt.Errorf("cannot perform lease-checked delete for %s refs/%s: no git remote base URL configured; keeping entry pending for manual action", c.repoSlug, ref)
	}
	owner, repo, ok := strings.Cut(c.repoSlug, "/")
	if !ok || owner == "" || repo == "" {
		return fmt.Errorf("cannot perform lease-checked delete for invalid repo %q", c.repoSlug)
	}
	gitBin := strings.TrimSpace(c.gitBin)
	if gitBin == "" {
		var err error
		gitBin, err = exec.LookPath("git")
		if err != nil {
			return fmt.Errorf("cannot perform lease-checked delete for %s refs/%s: git binary unavailable (%w); keeping entry pending for manual action", c.repoSlug, ref, err)
		}
	}

	var remoteURL string
	if strings.HasPrefix(gitBase, "http://") || strings.HasPrefix(gitBase, "https://") {
		remoteURL = strings.TrimRight(gitBase, "/") + "/" + url.PathEscape(owner) + "/" + url.PathEscape(repo) + ".git"
	} else {
		remoteURL = strings.TrimRight(gitBase, "/") + "/" + owner + "/" + repo + ".git"
	}

	tmpDir, err := os.MkdirTemp("", "gw-lease-del-*")
	if err != nil {
		return fmt.Errorf("create scratch git dir for %s refs/%s: %w", c.repoSlug, ref, err)
	}
	defer os.RemoveAll(tmpDir)

	baseEnv := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + tmpDir,
		"TMPDIR=" + tmpDir,
		"LC_ALL=C",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
	}
	for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy"} {
		if v := os.Getenv(key); v != "" {
			baseEnv = append(baseEnv, key+"="+v)
		}
	}

	if res, runErr := runCommandWithContext(ctx, tmpDir, baseEnv, gitBin, "init", "--bare", "-q"); runErr != nil || res.code != 0 {
		return fmt.Errorf("lease-checked delete %s refs/%s@%s failed at stage git-init (exit=%d err=%v)", c.repoSlug, ref, expectedSHA, res.code, runErr)
	}
	if res, runErr := runCommandWithContext(ctx, tmpDir, baseEnv, gitBin, "remote", "add", "origin", remoteURL); runErr != nil || res.code != 0 {
		return fmt.Errorf("lease-checked delete %s refs/%s@%s failed at stage git-remote-add (exit=%d err=%v)", c.repoSlug, ref, expectedSHA, res.code, runErr)
	}

	pushEnv := slices.Clone(baseEnv)
	if strings.HasPrefix(remoteURL, "http://") || strings.HasPrefix(remoteURL, "https://") {
		basic := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + c.token))
		pushEnv = append(pushEnv,
			"GIT_CONFIG_COUNT=1",
			"GIT_CONFIG_KEY_0=http.extraHeader",
			"GIT_CONFIG_VALUE_0=Authorization: Basic "+basic,
		)
	}

	fullRef := "refs/" + ref
	res, runErr := runCommandWithContext(ctx, tmpDir, pushEnv, gitBin,
		"push", "--force-with-lease="+fullRef+":"+expectedSHA, "origin", ":"+fullRef)
	if runErr != nil || res.code != 0 {
		return fmt.Errorf("lease-checked delete %s %s@%s failed at stage git-push (exit=%d err=%v)", c.repoSlug, fullRef, expectedSHA, res.code, runErr)
	}
	return nil
}

func (c canaryCleaner) effectiveTimeout() time.Duration {
	if c.timeout > 0 {
		return c.timeout
	}
	return canaryCleanupTimeout
}

func (c canaryCleaner) repoPath() string {
	owner, repo, _ := strings.Cut(c.repoSlug, "/")
	return "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo)
}

func (c canaryCleaner) repoOwner() string {
	owner, _, _ := strings.Cut(c.repoSlug, "/")
	return owner
}

// Unified strict validators for cleanup API responses (identical rules in
// Go here and Python in scripts/cleanup-real-github-e2e.py). Every API object
// read to make a cleanup decision MUST pass its object validator before any
// field is used (PATCH calls check the HTTP status code, and the independent
// post-PATCH numbered GET readback confirms identity and closure). Any
// validation failure is treated as ambiguous, keeping the object and any
// linked refs pending.

func isValidGitSHA(s string) bool {
	if len(s) != 40 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// isValidBranchName enforces the same branch-name rules as
// `git check-ref-format --branch` plus no leading or trailing whitespace.
func isValidBranchName(s string) bool {
	if s == "" || strings.TrimSpace(s) != s || s == "@" || s == "HEAD" {
		return false
	}
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "-") || strings.HasPrefix(s, ".") ||
		strings.HasSuffix(s, "/") || strings.HasSuffix(s, ".") || strings.HasSuffix(s, ".lock") {
		return false
	}
	if strings.Contains(s, "//") || strings.Contains(s, "..") || strings.Contains(s, "@{") ||
		strings.Contains(s, "/.") || strings.Contains(s, ".lock/") {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || unicode.IsSpace(r) {
			return false
		}
		switch r {
		case '~', '^', ':', '?', '*', '[', '\\':
			return false
		}
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == "" || strings.HasPrefix(seg, ".") || strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, ".lock") {
			return false
		}
	}
	return true
}

func isValidGitHubState(s string) bool {
	return s == "open" || s == "closed"
}

func isValidGitHubLogin(s string) bool {
	return s != "" && strings.TrimSpace(s) == s
}

func decodeStrictJSONObject(raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return errors.New("expected JSON object")
	}
	return json.Unmarshal(trimmed, dst)
}

func decodeStrictJSONSlice(raw json.RawMessage) ([]json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, errors.New("expected JSON array")
	}
	var out []json.RawMessage
	if err := json.Unmarshal(trimmed, &out); err != nil {
		return nil, err
	}
	if out == nil {
		return nil, errors.New("expected non-null JSON array")
	}
	return out, nil
}

func validateRefResponse(raw json.RawMessage, expectedRef string) (string, error) {
	var doc struct {
		Ref    json.RawMessage `json:"ref"`
		Object json.RawMessage `json:"object"`
	}
	if err := decodeStrictJSONObject(raw, &doc); err != nil {
		return "", fmt.Errorf("malformed ref payload: %w", err)
	}
	if rTrim := bytes.TrimSpace(doc.Ref); len(rTrim) > 0 && string(rTrim) != "null" {
		var refStr string
		if err := json.Unmarshal(rTrim, &refStr); err != nil {
			return "", fmt.Errorf("malformed ref.ref field: %w", err)
		}
		if expectedRef != "" && refStr != "refs/"+expectedRef {
			return "", fmt.Errorf("ref payload mismatch: got %q, want %q", refStr, "refs/"+expectedRef)
		}
	}
	var obj struct {
		SHA *string `json:"sha"`
	}
	if err := decodeStrictJSONObject(doc.Object, &obj); err != nil {
		return "", fmt.Errorf("malformed ref.object: %w", err)
	}
	if obj.SHA == nil || !isValidGitSHA(*obj.SHA) {
		return "", fmt.Errorf("malformed ref object.sha")
	}
	return *obj.SHA, nil
}

// getRefSHA inspects refs/<ref> via GET /git/ref/<ref>, returning (false, "", nil)
// on 404, (true, sha, nil) on 200 with a valid 40-char lowercase hex SHA, and
// an error on any ambiguous status or malformed payload.
func (c canaryCleaner) getRefSHA(ctx context.Context, ref string) (exists bool, sha string, err error) {
	var raw json.RawMessage
	status, err := githubAPIJSON(ctx, c.api, http.MethodGet, c.apiBaseURL, c.token, c.repoPath()+"/git/ref/"+ref, nil, http.StatusOK, &raw)
	if status == http.StatusNotFound {
		return false, "", nil
	}
	if err != nil {
		return false, "", fmt.Errorf("inspect ref %s refs/%s: %w", c.repoSlug, ref, err)
	}
	validatedSHA, err := validateRefResponse(raw, ref)
	if err != nil {
		return false, "", fmt.Errorf("inspect ref %s refs/%s: %w", c.repoSlug, ref, err)
	}
	return true, validatedSHA, nil
}

func (c canaryCleaner) refExists(ctx context.Context, ref string) (bool, error) {
	exists, _, err := c.getRefSHA(ctx, ref)
	return exists, err
}

// prepareRef verifies ref is absent BEFORE creating it and records it in the
// run inventory with its planned expected commit SHA(s).
func (c canaryCleaner) prepareRef(t *testing.T, ref, prID string, allowPRMergeTip bool, expectedSHAs ...string) {
	t.Helper()
	exists, sha, err := c.getRefSHA(t.Context(), ref)
	if err != nil {
		t.Fatalf("step prepare-ref (%s): %v", ref, err)
	}
	if exists {
		t.Fatalf("step prepare-ref (%s): ref refs/%s already exists on %s at %s; refusing to clobber", ref, ref, c.repoSlug, sha)
	}
	c.manifest.recordRef(t, manifestRefEntry{
		Repo:               c.repoSlug,
		TokenKind:          c.tokenKind,
		Ref:                ref,
		PRID:               prID,
		AbsentBeforeCreate: true,
		ExpectedSHAs:       slices.Clone(expectedSHAs),
		AllowPRMergeTip:    allowPRMergeTip,
	})
}

func (c canaryCleaner) retireRef(t *testing.T, ref string) {
	t.Helper()
	if err := c.manifest.retireRef(c.repoSlug, ref); err != nil {
		t.Fatalf("retire ref %s in manifest: %v", ref, err)
	}
}

// cleanupRefEntry deletes a single inventory ref ONLY when absent_before_create
// was confirmed, its current tip SHA matches expectedSHAs (plus verified merged
// PR merge_commit_sha when allow_pr_merge_tip is set), AND a lease-checked
// `git push --force-with-lease=refs/<ref>:<sha> origin :refs/<ref>` succeeds at
// the moment of mutation. Never falls back to unconditional REST DELETE; if the
// tip changed or lease-checked deletion is unavailable, the entry stays pending.
func (c canaryCleaner) cleanupRefEntry(ctx context.Context, e manifestRefEntry, extraMergeSHAs []string) (deleted bool, err error) {
	if !e.AbsentBeforeCreate {
		return false, fmt.Errorf("refusing to delete %s refs/%s: absent_before_create not confirmed", c.repoSlug, e.Ref)
	}
	exists, currentSHA, err := c.getRefSHA(ctx, e.Ref)
	if err != nil {
		return false, err
	}
	if !exists {
		if err := c.manifest.retireRef(c.repoSlug, e.Ref); err != nil {
			return false, fmt.Errorf("retire absent ref %s refs/%s: %w", c.repoSlug, e.Ref, err)
		}
		return false, nil
	}
	allowed := slices.Clone(e.ExpectedSHAs)
	if e.AllowPRMergeTip {
		allowed = append(allowed, extraMergeSHAs...)
	}
	if len(allowed) == 0 || !slices.Contains(allowed, currentSHA) {
		return false, fmt.Errorf("refusing to delete %s refs/%s: current tip %s does not match expected SHAs %v", c.repoSlug, e.Ref, currentSHA, allowed)
	}
	if c.effectiveGitBaseURL() == "" {
		return false, fmt.Errorf("cannot perform lease-checked delete for %s refs/%s: no git remote base URL configured; keeping entry pending for manual action", c.repoSlug, e.Ref)
	}
	if pushErr := c.deleteRefWithLease(ctx, e.Ref, currentSHA); pushErr != nil {
		stillExists, nowSHA, checkErr := c.getRefSHA(ctx, e.Ref)
		if checkErr == nil && !stillExists {
			if err := c.manifest.retireRef(c.repoSlug, e.Ref); err != nil {
				return false, fmt.Errorf("retire absent ref %s refs/%s: %w", c.repoSlug, e.Ref, err)
			}
			return false, nil
		}
		if checkErr == nil {
			return false, fmt.Errorf("%w (ref still exists at %s; keeping pending)", pushErr, nowSHA)
		}
		return false, pushErr
	}
	if err := c.manifest.retireRef(c.repoSlug, e.Ref); err != nil {
		return true, fmt.Errorf("retire deleted ref %s refs/%s: %w", c.repoSlug, e.Ref, err)
	}
	return true, nil
}

type restPRIdentity struct {
	Number         int
	State          string
	Title          string
	Merged         bool
	MergeCommitSHA string
	HeadRef        string
	BaseRef        string
	UserLogin      string
}

func validatePRResponse(raw json.RawMessage, expectedNum int, requireMerged bool) (restPRIdentity, error) {
	var doc struct {
		Number         *int            `json:"number"`
		State          *string         `json:"state"`
		Title          *string         `json:"title"`
		Merged         json.RawMessage `json:"merged"`
		MergeCommitSHA json.RawMessage `json:"merge_commit_sha"`
		Head           json.RawMessage `json:"head"`
		Base           json.RawMessage `json:"base"`
		User           json.RawMessage `json:"user"`
	}
	if err := decodeStrictJSONObject(raw, &doc); err != nil {
		return restPRIdentity{}, fmt.Errorf("malformed PR payload: %w", err)
	}
	if doc.Number == nil || *doc.Number <= 0 {
		return restPRIdentity{}, errors.New("malformed PR: missing or nonpositive number")
	}
	if expectedNum > 0 && *doc.Number != expectedNum {
		return restPRIdentity{}, fmt.Errorf("PR number mismatch: got %d, want %d", *doc.Number, expectedNum)
	}
	if doc.State == nil || !isValidGitHubState(*doc.State) {
		return restPRIdentity{}, errors.New("malformed PR: state must be open or closed")
	}
	if doc.Title == nil {
		return restPRIdentity{}, errors.New("malformed PR: missing title")
	}
	var head struct {
		Ref *string `json:"ref"`
	}
	if err := decodeStrictJSONObject(doc.Head, &head); err != nil || head.Ref == nil || !isValidBranchName(*head.Ref) {
		return restPRIdentity{}, errors.New("malformed PR: invalid head.ref")
	}
	var base struct {
		Ref *string `json:"ref"`
	}
	if err := decodeStrictJSONObject(doc.Base, &base); err != nil || base.Ref == nil || !isValidBranchName(*base.Ref) {
		return restPRIdentity{}, errors.New("malformed PR: invalid base.ref")
	}
	var user struct {
		Login *string `json:"login"`
	}
	if err := decodeStrictJSONObject(doc.User, &user); err != nil || user.Login == nil || !isValidGitHubLogin(*user.Login) {
		return restPRIdentity{}, errors.New("malformed PR: invalid user.login")
	}
	var merged bool
	mTrim := bytes.TrimSpace(doc.Merged)
	if requireMerged {
		if len(mTrim) == 0 || string(mTrim) == "null" {
			return restPRIdentity{}, errors.New("malformed PR: missing boolean merged")
		}
		if err := json.Unmarshal(mTrim, &merged); err != nil {
			return restPRIdentity{}, fmt.Errorf("malformed PR: merged must be boolean: %w", err)
		}
	} else if len(mTrim) > 0 && string(mTrim) != "null" {
		if err := json.Unmarshal(mTrim, &merged); err != nil {
			return restPRIdentity{}, fmt.Errorf("malformed PR: merged must be boolean: %w", err)
		}
	}
	var mergeSHA string
	sTrim := bytes.TrimSpace(doc.MergeCommitSHA)
	if len(sTrim) > 0 && string(sTrim) != "null" {
		if err := json.Unmarshal(sTrim, &mergeSHA); err != nil {
			return restPRIdentity{}, fmt.Errorf("malformed PR: merge_commit_sha must be string or null: %w", err)
		}
		if mergeSHA != "" && !isValidGitSHA(mergeSHA) {
			return restPRIdentity{}, fmt.Errorf("malformed PR: invalid merge_commit_sha %q", mergeSHA)
		}
	}
	if merged && !isValidGitSHA(mergeSHA) {
		return restPRIdentity{}, errors.New("malformed PR: merged=true requires valid 40-char lowercase hex merge_commit_sha")
	}
	return restPRIdentity{
		Number:         *doc.Number,
		State:          *doc.State,
		Title:          *doc.Title,
		Merged:         merged,
		MergeCommitSHA: mergeSHA,
		HeadRef:        *head.Ref,
		BaseRef:        *base.Ref,
		UserLogin:      *user.Login,
	}, nil
}

func (pr restPRIdentity) matches(headBranch, baseBranch, titlePrefix, author string) bool {
	if pr.HeadRef != headBranch || baseBranch == "" || pr.BaseRef != baseBranch {
		return false
	}
	if !strings.EqualFold(pr.UserLogin, author) {
		return false
	}
	return titlePrefix != "" && strings.HasPrefix(pr.Title, titlePrefix)
}

func (pr restPRIdentity) matchesNumbered(wantNum int, headBranch, baseBranch, titlePrefix, author string) bool {
	return wantNum > 0 && pr.Number == wantNum && pr.matches(headBranch, baseBranch, titlePrefix, author)
}

// cleanupPREntry closes and verifies owned open pull requests matching e (head,
// recorded base, author, and title prefix) before any associated branches may
// be deleted. Every PR object read to make a cleanup decision passes
// validatePRResponse before any field is used (PATCH checks status 200 and
// the independent post-PATCH numbered GET confirms closure). Rechecks full PR
// identity (including exact positive PR number) immediately before closing and
// again when confirming closure. A 404 on a recorded PR, a negative recorded PR
// number, any malformed or ambiguous PR payload, or a failed verification fails
// loudly and keeps both linked refs pending. Only a matching PR confirmed with
// merged=true contributes a validated merge_commit_sha, which is persisted
// BEFORE retiring the PR.
func (c canaryCleaner) cleanupPREntry(ctx context.Context, e manifestPREntry) (closed []int, mergeSHAs []string, err error) {
	if !isValidBranchName(e.HeadBranch) {
		return nil, nil, fmt.Errorf("PR %s %q has invalid recorded head_branch; keeping linked refs pending", c.repoSlug, e.HeadBranch)
	}
	if !isValidBranchName(e.BaseBranch) {
		return nil, nil, fmt.Errorf("PR %s %s has invalid or empty recorded base_branch %q; keeping linked refs pending", c.repoSlug, e.HeadBranch, e.BaseBranch)
	}
	if e.Number < 0 {
		return nil, nil, fmt.Errorf("PR %s %s has invalid negative recorded number %d; keeping linked refs pending", c.repoSlug, e.HeadBranch, e.Number)
	}

	closeAndVerify := func(num int) (didClose bool, mergeSHA string, err error) {
		if num <= 0 {
			return false, "", fmt.Errorf("refusing to close PR %s#%d: nonpositive PR number", c.repoSlug, num)
		}
		// Recheck full identity (including exact positive number) immediately before mutating.
		var rawCurrent json.RawMessage
		status, getErr := githubAPIJSON(ctx, c.api, http.MethodGet, c.apiBaseURL, c.token,
			fmt.Sprintf("%s/pulls/%d", c.repoPath(), num), nil, http.StatusOK, &rawCurrent)
		if status == http.StatusNotFound {
			return false, "", fmt.Errorf("recheck PR %s#%d before close returned HTTP 404; keeping linked refs pending", c.repoSlug, num)
		}
		if getErr != nil {
			return false, "", fmt.Errorf("recheck PR %s#%d before close: %w", c.repoSlug, num, getErr)
		}
		current, valErr := validatePRResponse(rawCurrent, num, true)
		if valErr != nil {
			return false, "", fmt.Errorf("recheck PR %s#%d before close: %w; keeping linked refs pending", c.repoSlug, num, valErr)
		}
		if !current.matchesNumbered(num, e.HeadBranch, e.BaseBranch, e.TitlePrefix, e.Author) {
			return false, "", fmt.Errorf("refusing to close PR %s#%d: identity mismatch before PATCH (number=%d head=%q base=%q title=%q author=%q)",
				c.repoSlug, num, current.Number, current.HeadRef, current.BaseRef, current.Title, current.UserLogin)
		}
		if current.State == "closed" {
			if current.Merged {
				return false, current.MergeCommitSHA, nil
			}
			return false, "", nil
		}

		if _, err := githubAPIJSON(ctx, c.api, http.MethodPatch, c.apiBaseURL, c.token,
			fmt.Sprintf("%s/pulls/%d", c.repoPath(), num),
			map[string]string{"state": "closed"}, http.StatusOK, nil); err != nil {
			return false, "", fmt.Errorf("close PR %s#%d: %w", c.repoSlug, num, err)
		}
		var rawVerified json.RawMessage
		if _, err := githubAPIGetJSON(ctx, c.api, c.apiBaseURL, c.token,
			fmt.Sprintf("%s/pulls/%d", c.repoPath(), num), &rawVerified); err != nil {
			return false, "", fmt.Errorf("verify PR %s#%d closed: %w", c.repoSlug, num, err)
		}
		verified, valErr := validatePRResponse(rawVerified, num, true)
		if valErr != nil {
			return false, "", fmt.Errorf("verify PR %s#%d closed: %w; keeping linked refs pending", c.repoSlug, num, valErr)
		}
		if verified.State != "closed" {
			return false, "", fmt.Errorf("PR %s#%d still state=%q after PATCH closed", c.repoSlug, num, verified.State)
		}
		if !verified.matchesNumbered(num, e.HeadBranch, e.BaseBranch, e.TitlePrefix, e.Author) {
			return false, "", fmt.Errorf("PR %s#%d identity mismatch when verifying closure (number=%d head=%q base=%q title=%q author=%q)",
				c.repoSlug, num, verified.Number, verified.HeadRef, verified.BaseRef, verified.Title, verified.UserLogin)
		}
		if verified.Merged {
			return true, verified.MergeCommitSHA, nil
		}
		return true, "", nil
	}

	if e.Number > 0 {
		var rawPR json.RawMessage
		status, getErr := githubAPIJSON(ctx, c.api, http.MethodGet, c.apiBaseURL, c.token,
			fmt.Sprintf("%s/pulls/%d", c.repoPath(), e.Number), nil, http.StatusOK, &rawPR)
		if status == http.StatusNotFound {
			return nil, nil, fmt.Errorf("recorded PR %s#%d returned HTTP 404; keeping linked refs pending", c.repoSlug, e.Number)
		}
		if getErr != nil {
			return nil, nil, fmt.Errorf("inspect PR %s#%d: %w", c.repoSlug, e.Number, getErr)
		}
		pr, valErr := validatePRResponse(rawPR, e.Number, true)
		if valErr != nil {
			return nil, nil, fmt.Errorf("inspect PR %s#%d: %w; keeping linked refs pending", c.repoSlug, e.Number, valErr)
		}
		if !pr.matchesNumbered(e.Number, e.HeadBranch, e.BaseBranch, e.TitlePrefix, e.Author) {
			return nil, nil, fmt.Errorf("refusing to close PR %s#%d: identity mismatch (number=%d head=%q base=%q title=%q author=%q)",
				c.repoSlug, e.Number, pr.Number, pr.HeadRef, pr.BaseRef, pr.Title, pr.UserLogin)
		}
		if pr.Merged {
			mergeSHAs = append(mergeSHAs, pr.MergeCommitSHA)
		}
		if pr.State == "open" {
			didClose, msha, err := closeAndVerify(e.Number)
			if err != nil {
				return closed, mergeSHAs, err
			}
			if didClose {
				closed = append(closed, e.Number)
			}
			if msha != "" && !slices.Contains(mergeSHAs, msha) {
				mergeSHAs = append(mergeSHAs, msha)
			}
		}
		if err := c.manifest.persistMergeTipForPR(c.repoSlug, e.ID, mergeSHAs); err != nil {
			return closed, mergeSHAs, fmt.Errorf("persist merge tip for PR %s#%d: %w", c.repoSlug, e.Number, err)
		}
		if err := c.manifest.retirePR(e.ID); err != nil {
			return closed, mergeSHAs, fmt.Errorf("retire PR %s#%d: %w", c.repoSlug, e.Number, err)
		}
		return closed, mergeSHAs, nil
	}

	// Collect ALL open PRs on exact headBranch from a stable listing before
	// closing any. Every list page must be a non-null JSON array and every
	// item must pass validatePRResponse before any field is inspected; any
	// malformed or ambiguous item keeps both linked refs pending.
	headQuery := url.QueryEscape(c.repoOwner() + ":" + e.HeadBranch)
	var candidates []int
	seen := make(map[int]bool)
	complete := false
	for page := 1; page <= canaryCleanupMaxPages; page++ {
		var rawPage json.RawMessage
		if _, err := githubAPIGetJSON(ctx, c.api, c.apiBaseURL, c.token,
			fmt.Sprintf("%s/pulls?state=open&head=%s&per_page=100&page=%d", c.repoPath(), headQuery, page), &rawPage); err != nil {
			return nil, nil, fmt.Errorf("list open PRs for %s %s: %w", c.repoSlug, e.HeadBranch, err)
		}
		rawItems, err := decodeStrictJSONSlice(rawPage)
		if err != nil {
			return nil, nil, fmt.Errorf("list open PRs for %s %s: %w; keeping linked refs pending", c.repoSlug, e.HeadBranch, err)
		}
		for _, rawItem := range rawItems {
			pr, valErr := validatePRResponse(rawItem, 0, false)
			if valErr != nil {
				return nil, nil, fmt.Errorf("ambiguous open PR in head=%q search on %s: %w; keeping linked refs pending",
					e.HeadBranch, c.repoSlug, valErr)
			}
			if pr.HeadRef != e.HeadBranch {
				continue
			}
			if !pr.matches(e.HeadBranch, e.BaseBranch, e.TitlePrefix, e.Author) {
				return nil, nil, fmt.Errorf("ambiguous open PR %s#%d on exact head %q (base=%q want=%q title=%q author=%q); keeping linked refs pending",
					c.repoSlug, pr.Number, e.HeadBranch, pr.BaseRef, e.BaseBranch, pr.Title, pr.UserLogin)
			}
			if !seen[pr.Number] {
				seen[pr.Number] = true
				candidates = append(candidates, pr.Number)
			}
		}
		if len(rawItems) < 100 {
			complete = true
			break
		}
	}
	if !complete {
		return nil, nil, fmt.Errorf("incomplete PR pagination for %s %s: reached %d full pages", c.repoSlug, e.HeadBranch, canaryCleanupMaxPages)
	}
	for _, num := range candidates {
		didClose, msha, err := closeAndVerify(num)
		if err != nil {
			return closed, mergeSHAs, err
		}
		if didClose {
			closed = append(closed, num)
		}
		if msha != "" && !slices.Contains(mergeSHAs, msha) {
			mergeSHAs = append(mergeSHAs, msha)
		}
	}
	if err := c.manifest.persistMergeTipForPR(c.repoSlug, e.ID, mergeSHAs); err != nil {
		return closed, mergeSHAs, fmt.Errorf("persist merge tip for PR %s %s: %w", c.repoSlug, e.HeadBranch, err)
	}
	if err := c.manifest.retirePR(e.ID); err != nil {
		return closed, mergeSHAs, fmt.Errorf("retire PR %s %s: %w", c.repoSlug, e.HeadBranch, err)
	}
	return closed, mergeSHAs, nil
}

type restIssueIdentity struct {
	Number        int
	State         string
	Title         string
	Body          string
	IsPullRequest bool
	UserLogin     string
}

func validateIssueResponse(raw json.RawMessage, expectedNum int) (restIssueIdentity, error) {
	var doc struct {
		Number      *int            `json:"number"`
		State       *string         `json:"state"`
		Title       *string         `json:"title"`
		Body        json.RawMessage `json:"body"`
		PullRequest json.RawMessage `json:"pull_request"`
		User        json.RawMessage `json:"user"`
	}
	if err := decodeStrictJSONObject(raw, &doc); err != nil {
		return restIssueIdentity{}, fmt.Errorf("malformed issue payload: %w", err)
	}
	if doc.Number == nil || *doc.Number <= 0 {
		return restIssueIdentity{}, errors.New("malformed issue: missing or nonpositive number")
	}
	if expectedNum > 0 && *doc.Number != expectedNum {
		return restIssueIdentity{}, fmt.Errorf("issue number mismatch: got %d, want %d", *doc.Number, expectedNum)
	}
	if doc.State == nil || !isValidGitHubState(*doc.State) {
		return restIssueIdentity{}, errors.New("malformed issue: state must be open or closed")
	}
	if doc.Title == nil {
		return restIssueIdentity{}, errors.New("malformed issue: missing title")
	}
	var body string
	if bTrim := bytes.TrimSpace(doc.Body); len(bTrim) > 0 && string(bTrim) != "null" {
		if err := json.Unmarshal(bTrim, &body); err != nil {
			return restIssueIdentity{}, fmt.Errorf("malformed issue: body must be string or null: %w", err)
		}
	}
	var user struct {
		Login *string `json:"login"`
	}
	if err := decodeStrictJSONObject(doc.User, &user); err != nil || user.Login == nil || !isValidGitHubLogin(*user.Login) {
		return restIssueIdentity{}, errors.New("malformed issue: invalid user.login")
	}
	isPR := false
	if prTrim := bytes.TrimSpace(doc.PullRequest); len(prTrim) > 0 && string(prTrim) != "null" {
		var prObj map[string]json.RawMessage
		if err := decodeStrictJSONObject(prTrim, &prObj); err != nil {
			return restIssueIdentity{}, fmt.Errorf("malformed issue: pull_request must be object or null: %w", err)
		}
		isPR = true
	}
	return restIssueIdentity{
		Number:        *doc.Number,
		State:         *doc.State,
		Title:         *doc.Title,
		Body:          body,
		IsPullRequest: isPR,
		UserLogin:     *user.Login,
	}, nil
}

func (is restIssueIdentity) matches(title, bodyMarker, author string) bool {
	if is.IsPullRequest {
		return false
	}
	if title == "" || bodyMarker == "" || is.Title != title || !strings.Contains(is.Body, bodyMarker) {
		return false
	}
	return strings.EqualFold(is.UserLogin, author)
}

// cleanupIssueEntry verifies exact non-PR identity (title, unique bodyMarker,
// author, exact positive number, and valid open/closed state) before and after
// closing an owned issue. Every issue object read to make a cleanup decision
// passes validateIssueResponse before any field is read (PATCH checks status
// 200 and the independent post-PATCH numbered GET confirms closure). When
// number == 0, it collects all matching candidates from a stable paginated
// listing before closing any and returns an error if pagination is incomplete
// or any item/page is malformed.
func (c canaryCleaner) cleanupIssueEntry(ctx context.Context, e manifestIssueEntry) ([]int, error) {
	if e.Number < 0 {
		return nil, fmt.Errorf("issue %s %q has invalid negative recorded number %d; keeping pending", c.repoSlug, e.Title, e.Number)
	}
	if e.Title == "" || e.BodyMarker == "" || !isValidGitHubLogin(e.Author) {
		return nil, fmt.Errorf("issue %s %q has incomplete recorded identity; keeping pending", c.repoSlug, e.Title)
	}

	patchAndVerifyIssue := func(num int) error {
		if _, err := githubAPIJSON(ctx, c.api, http.MethodPatch, c.apiBaseURL, c.token,
			fmt.Sprintf("%s/issues/%d", c.repoPath(), num),
			map[string]string{"state": "closed"}, http.StatusOK, nil); err != nil {
			return fmt.Errorf("close issue %s#%d: %w", c.repoSlug, num, err)
		}
		var rawVerified json.RawMessage
		if _, err := githubAPIGetJSON(ctx, c.api, c.apiBaseURL, c.token,
			fmt.Sprintf("%s/issues/%d", c.repoPath(), num), &rawVerified); err != nil {
			return fmt.Errorf("verify issue %s#%d closed: %w", c.repoSlug, num, err)
		}
		verified, valErr := validateIssueResponse(rawVerified, num)
		if valErr != nil {
			return fmt.Errorf("verify issue %s#%d closed: %w", c.repoSlug, num, valErr)
		}
		if verified.State != "closed" {
			return fmt.Errorf("issue %s#%d still state=%q after PATCH closed", c.repoSlug, num, verified.State)
		}
		if !verified.matches(e.Title, e.BodyMarker, e.Author) {
			return fmt.Errorf("issue %s#%d identity mismatch when verifying closure (non-PR=%v title=%q author=%q)",
				c.repoSlug, num, !verified.IsPullRequest, verified.Title, verified.UserLogin)
		}
		return nil
	}

	if e.Number > 0 {
		var rawIssue json.RawMessage
		status, err := githubAPIJSON(ctx, c.api, http.MethodGet, c.apiBaseURL, c.token,
			fmt.Sprintf("%s/issues/%d", c.repoPath(), e.Number), nil, http.StatusOK, &rawIssue)
		if status == http.StatusNotFound {
			if err := c.manifest.retireIssue(c.repoSlug, e.BodyMarker); err != nil {
				return nil, fmt.Errorf("retire absent issue %s#%d: %w", c.repoSlug, e.Number, err)
			}
			return nil, nil
		}
		if err != nil {
			return nil, fmt.Errorf("inspect issue %s#%d: %w", c.repoSlug, e.Number, err)
		}
		is, valErr := validateIssueResponse(rawIssue, e.Number)
		if valErr != nil {
			return nil, fmt.Errorf("inspect issue %s#%d: %w", c.repoSlug, e.Number, valErr)
		}
		if !is.matches(e.Title, e.BodyMarker, e.Author) {
			return nil, fmt.Errorf("refusing to close %s#%d: identity mismatch (non-PR=%v title=%q author=%q)",
				c.repoSlug, e.Number, !is.IsPullRequest, is.Title, is.UserLogin)
		}
		var closed []int
		if is.State == "open" {
			if err := patchAndVerifyIssue(e.Number); err != nil {
				return nil, err
			}
			closed = append(closed, e.Number)
		}
		if err := c.manifest.retireIssue(c.repoSlug, e.BodyMarker); err != nil {
			return closed, fmt.Errorf("retire issue %s#%d: %w", c.repoSlug, e.Number, err)
		}
		return closed, nil
	}

	// Collect all matching open issues from a stable listing before mutating.
	var candidates []int
	seen := make(map[int]bool)
	complete := false
	for page := 1; page <= canaryCleanupMaxPages; page++ {
		var rawPage json.RawMessage
		if _, err := githubAPIGetJSON(ctx, c.api, c.apiBaseURL, c.token,
			fmt.Sprintf("%s/issues?state=open&per_page=100&page=%d", c.repoPath(), page), &rawPage); err != nil {
			return nil, fmt.Errorf("list open issues on %s (page %d): %w", c.repoSlug, page, err)
		}
		rawItems, err := decodeStrictJSONSlice(rawPage)
		if err != nil {
			return nil, fmt.Errorf("list open issues on %s (page %d): %w", c.repoSlug, page, err)
		}
		for _, rawItem := range rawItems {
			is, valErr := validateIssueResponse(rawItem, 0)
			if valErr != nil {
				return nil, fmt.Errorf("list open issues on %s (page %d): %w", c.repoSlug, page, valErr)
			}
			if !seen[is.Number] && is.matches(e.Title, e.BodyMarker, e.Author) {
				seen[is.Number] = true
				candidates = append(candidates, is.Number)
			}
		}
		if len(rawItems) < 100 {
			complete = true
			break
		}
	}
	if !complete {
		return nil, fmt.Errorf("incomplete issue pagination on %s: reached %d full pages without exhausting open issues", c.repoSlug, canaryCleanupMaxPages)
	}

	var closed []int
	for _, num := range candidates {
		// Recheck exact identity (including positive number and state) at mutation time.
		var rawIssue json.RawMessage
		status, err := githubAPIJSON(ctx, c.api, http.MethodGet, c.apiBaseURL, c.token,
			fmt.Sprintf("%s/issues/%d", c.repoPath(), num), nil, http.StatusOK, &rawIssue)
		if status == http.StatusNotFound {
			continue
		}
		if err != nil {
			return closed, fmt.Errorf("recheck issue %s#%d: %w", c.repoSlug, num, err)
		}
		is, valErr := validateIssueResponse(rawIssue, num)
		if valErr != nil {
			return closed, fmt.Errorf("recheck issue %s#%d: %w", c.repoSlug, num, valErr)
		}
		if !is.matches(e.Title, e.BodyMarker, e.Author) {
			return closed, fmt.Errorf("refusing to close %s#%d: identity changed before PATCH", c.repoSlug, num)
		}
		if is.State != "open" {
			continue
		}
		if err := patchAndVerifyIssue(num); err != nil {
			return closed, err
		}
		closed = append(closed, num)
	}
	if err := c.manifest.retireIssue(c.repoSlug, e.BodyMarker); err != nil {
		return closed, fmt.Errorf("retire issue %s (%s): %w", c.repoSlug, e.Title, err)
	}
	return closed, nil
}

// cleanupInventory cleans ONLY the unretired entries in c.manifest belonging to
// (c.repoSlug, c.tokenKind) in strict dependency order:
//  1. Close and verify owned PRs first; if a PR lookup or close fails, block
//     its linked refs and continue cleaning unrelated fixtures.
//  2. Delete unblocked owned refs after verifying tip SHA matches expectedSHAs.
//  3. Close owned issues after verifying identity (collecting before closing).
func (c canaryCleaner) cleanupInventory(ctx context.Context) (removed []string, errs []error) {
	if c.manifest == nil {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, c.effectiveTimeout())
	defer cancel()

	// Snapshot this cleaner's entries under lock.
	c.manifest.mu.Lock()
	var prs []manifestPREntry
	for _, e := range c.manifest.data.PRs {
		if !e.Retired && e.Repo == c.repoSlug && e.TokenKind == c.tokenKind {
			prs = append(prs, e)
		}
	}
	var refs []manifestRefEntry
	for _, e := range c.manifest.data.Refs {
		if !e.Retired && e.Repo == c.repoSlug && e.TokenKind == c.tokenKind {
			refs = append(refs, e)
		}
	}
	var issues []manifestIssueEntry
	for _, e := range c.manifest.data.Issues {
		if !e.Retired && e.Repo == c.repoSlug && e.TokenKind == c.tokenKind {
			issues = append(issues, e)
		}
	}
	c.manifest.mu.Unlock()

	blockedPRs := make(map[string]bool)
	blockedRefs := make(map[string]bool)
	mergeSHAsByPR := make(map[string][]string)

	for _, pr := range prs {
		closed, mshas, err := c.cleanupPREntry(ctx, pr)
		if len(mshas) > 0 && pr.ID != "" {
			mergeSHAsByPR[pr.ID] = mshas
		}
		for _, num := range closed {
			removed = append(removed, fmt.Sprintf("PR %s#%d (%s)", c.repoSlug, num, pr.HeadBranch))
		}
		if err != nil {
			errs = append(errs, err)
			if pr.ID != "" {
				blockedPRs[pr.ID] = true
			}
			if pr.HeadRef != "" {
				blockedRefs[pr.HeadRef] = true
			}
			if pr.BaseRef != "" {
				blockedRefs[pr.BaseRef] = true
			}
		}
	}

	for _, ref := range refs {
		if (ref.PRID != "" && blockedPRs[ref.PRID]) || blockedRefs[ref.Ref] {
			errs = append(errs, fmt.Errorf("skipped ref %s refs/%s: linked PR cleanup failed", c.repoSlug, ref.Ref))
			continue
		}
		deleted, err := c.cleanupRefEntry(ctx, ref, mergeSHAsByPR[ref.PRID])
		if deleted {
			removed = append(removed, fmt.Sprintf("ref %s refs/%s", c.repoSlug, ref.Ref))
		}
		if err != nil {
			errs = append(errs, err)
		}
	}

	for _, is := range issues {
		closed, err := c.cleanupIssueEntry(ctx, is)
		for _, num := range closed {
			removed = append(removed, fmt.Sprintf("issue %s#%d (%s)", c.repoSlug, num, is.Title))
		}
		if err != nil {
			errs = append(errs, err)
		}
	}

	return removed, errs
}

// registerInventoryCleanup registers a single coordinated, bounded t.Cleanup
// callback using context.Background() (never t.Context()) for this cleaner.
func (c canaryCleaner) registerInventoryCleanup(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		removed, errs := c.cleanupInventory(context.Background())
		for _, item := range removed {
			t.Logf("cleanup: removed leftover %s", item)
		}
		for _, err := range errs {
			t.Errorf("cleanup: %v", err)
		}
	})
}

// validateCollabPreflightRepo validates the collaborator repository: private,
// valid default branch outside agent/, and owned by a different account than
// the canary repository.
func validateCollabPreflightRepo(pre githubRepoPreflight, canaryOwner, expectedPrefix, expectedHeartbeat string) error {
	if err := validatePreflightRepo(pre, expectedPrefix, expectedHeartbeat); err != nil {
		return err
	}
	if pre.Owner.Login == "" || strings.EqualFold(pre.Owner.Login, canaryOwner) {
		return fmt.Errorf("collaborator repository %s is owned by %q, want a different account than canary owner %q", pre.FullName, pre.Owner.Login, canaryOwner)
	}
	return nil
}

type realGitHubTokenKind string

const (
	tokenKindFineGrained      realGitHubTokenKind = "fine-grained"
	tokenKindClassicBroad     realGitHubTokenKind = "classic-broad"
	tokenKindClassicNoProject realGitHubTokenKind = "classic-noproject"
)

type validatedProjectItem struct {
	ID    string
	Title string
}

type validatedProjectItemList struct {
	Items      []validatedProjectItem
	TotalCount int
}

func validateProjectDraftEntry(owner string, projectNumber int, draftTitle, itemID string) error {
	if !isValidGitHubLogin(owner) {
		return fmt.Errorf("malformed project draft: invalid owner %q", owner)
	}
	if projectNumber <= 0 {
		return fmt.Errorf("malformed project draft: nonpositive project_number %d", projectNumber)
	}
	if draftTitle == "" || strings.TrimSpace(draftTitle) != draftTitle {
		return fmt.Errorf("malformed project draft: invalid draft_title %q", draftTitle)
	}
	if itemID != "" && strings.TrimSpace(itemID) != itemID {
		return fmt.Errorf("malformed project draft: invalid item_id %q", itemID)
	}
	return nil
}

func validateProjectItemListResponse(raw json.RawMessage) (validatedProjectItemList, error) {
	var doc struct {
		Items      json.RawMessage `json:"items"`
		TotalCount *int            `json:"totalCount"`
	}
	if err := decodeStrictJSONObject(raw, &doc); err != nil {
		return validatedProjectItemList{}, fmt.Errorf("malformed project item-list payload: %w", err)
	}
	if doc.TotalCount == nil || *doc.TotalCount < 0 {
		return validatedProjectItemList{}, errors.New("malformed project item-list: missing or negative totalCount")
	}
	rawItems, err := decodeStrictJSONSlice(doc.Items)
	if err != nil {
		return validatedProjectItemList{}, fmt.Errorf("malformed project item-list.items: %w", err)
	}
	out := validatedProjectItemList{
		Items:      make([]validatedProjectItem, 0, len(rawItems)),
		TotalCount: *doc.TotalCount,
	}
	for _, rawItem := range rawItems {
		var it struct {
			ID    *string `json:"id"`
			Title *string `json:"title"`
		}
		if err := decodeStrictJSONObject(rawItem, &it); err != nil {
			return validatedProjectItemList{}, fmt.Errorf("malformed project item: %w", err)
		}
		if it.ID == nil || *it.ID == "" || strings.TrimSpace(*it.ID) != *it.ID {
			return validatedProjectItemList{}, errors.New("malformed project item: missing or invalid id")
		}
		if it.Title == nil {
			return validatedProjectItemList{}, errors.New("malformed project item: missing title")
		}
		out.Items = append(out.Items, validatedProjectItem{ID: *it.ID, Title: *it.Title})
	}
	return out, nil
}

// cleanupProjectDraftByTitle locates and deletes an unretired disposable draft
// item using cleanupCmd with an explicit context. Validates both the draft
// identity and the item-list JSON response strictly, failing loudly on
// malformed data, listing/parse errors, or truncated pagination.
func cleanupProjectDraftByTitle(
	ctx context.Context,
	cleanupCmd func(ctx context.Context, args ...string) (commandResult, error),
	owner string,
	projectNumber int,
	draftTitle, knownID string,
) (deletedID string, err error) {
	if err := validateProjectDraftEntry(owner, projectNumber, draftTitle, knownID); err != nil {
		return "", err
	}
	num := strconv.Itoa(projectNumber)
	id := knownID
	if id == "" {
		const itemLimit = 100
		res, err := cleanupCmd(ctx, "gh", "project", "item-list", num, "--owner", owner, "--limit", strconv.Itoa(itemLimit), "--format", "json")
		if err != nil {
			return "", fmt.Errorf("list project items for %s/%d: %w", owner, projectNumber, err)
		}
		if res.code != 0 {
			return "", fmt.Errorf("list project items for %s/%d: exit %d", owner, projectNumber, res.code)
		}
		listed, err := validateProjectItemListResponse(json.RawMessage(res.out))
		if err != nil {
			return "", fmt.Errorf("decode project item-list for %s/%d: %w", owner, projectNumber, err)
		}
		for _, it := range listed.Items {
			if it.Title == draftTitle {
				id = it.ID
				break
			}
		}
		if id == "" {
			if listed.TotalCount > len(listed.Items) || len(listed.Items) >= itemLimit {
				return "", fmt.Errorf("incomplete project item listing for %s/%d (%d/%d items); could not verify absence of %q",
					owner, projectNumber, len(listed.Items), listed.TotalCount, draftTitle)
			}
			return "", nil
		}
	}
	res, err := cleanupCmd(ctx, "gh", "project", "item-delete", num, "--owner", owner, "--id", id)
	if err != nil || res.code != 0 {
		return "", fmt.Errorf("delete draft item %s (%s) from %s/%d: err=%v code=%d", id, draftTitle, owner, projectNumber, err, res.code)
	}
	return id, nil
}
