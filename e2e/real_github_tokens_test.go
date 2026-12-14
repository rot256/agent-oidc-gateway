//go:build e2e

package e2e_test

import (
	"context"
	"encoding/json"
	"fmt"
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
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

// GitHub answers the same query differently for each kind of token the
// gateway can hold. A fine-grained token cannot read checks or (as the
// canary's is set up) projects, and gets FORBIDDEN errors under those
// fields with partial data. A classic token without the project scopes gets
// every query that selects project items refused whole, with
// INSUFFICIENT_SCOPES; without read:org (or discussion alternatives) GitHub
// also refuses the team reviewers of review requests whole.
//
// Each token slot is validated strictly before running reads so a misplaced
// secret fails loudly instead of giving false coverage, and every read
// command is diffed side-by-side against pinned native gh 2.107.0 invoked
// directly by absolute path with the same token in an isolated process.

// prViewDefaultJSONFields are the fields gh 2.107.0's pr view reads for its
// text output (defaultFields in pkg/cmd/pr/view/view.go) that gw gh
// serves; gw gh hands commitsCount and projectCards to native gh.
var prViewDefaultJSONFields = []string{
	"url", "number", "title", "state", "body", "author", "autoMergeRequest",
	"isDraft", "maintainerCanModify", "mergeable", "additions", "deletions",
	"baseRefName", "headRefName", "headRepositoryOwner", "headRepository", "isCrossRepository",
	"reviewRequests", "reviews", "assignees", "labels", "projectItems", "milestone",
	"comments", "reactionGroups", "createdAt", "statusCheckRollup",
}

const (
	// pinnedGHOracleVersionPrefix is the exact version line prefix expected
	// from GW_GH_ORACLE --version (matching scripts/oracle-tools.json).
	pinnedGHOracleVersionPrefix = "gh version 2.107.0 ("

	// Exact stderr lines gw prints for the two restricted-token refusals.
	ghOrgRefusal    = "gw gh: gateway error (403 upstream_forbidden): GitHub refused the query: the gateway's GitHub token lacks the read:org scope that this read needs. Retrying will not help.\n"
	ghChecksRefusal = "gw gh: gateway error (502 checks_forbidden): GitHub does not let the gateway's credential read checks\n"

	// Substrings native gh 2.107.0 prints for those same GitHub refusals.
	nativeGHOrgRefusalHint    = "Your token has not been granted the required scopes to execute this query."
	nativeGHChecksRefusalHint = "Resource not accessible by personal access token"
)

// verifyPinnedGHOracle confirms that bin is an executable pinned gh 2.107.0
// binary (matching scripts/oracle-tools.json).
func verifyPinnedGHOracle(bin string) error {
	if !filepath.IsAbs(bin) {
		return fmt.Errorf("GW_GH_ORACLE %q must be an absolute path", bin)
	}
	out, err := exec.Command(bin, "--version").CombinedOutput()
	if err != nil {
		return fmt.Errorf("run GW_GH_ORACLE %q --version: %v (%s)", bin, err, strings.TrimSpace(string(out)))
	}
	firstLine, _, _ := strings.Cut(string(out), "\n")
	if !strings.HasPrefix(firstLine, pinnedGHOracleVersionPrefix) {
		return fmt.Errorf("GW_GH_ORACLE %q reported %q, want prefix %q", bin, firstLine, pinnedGHOracleVersionPrefix)
	}
	return nil
}

// expectGHSuccess fails t unless res exited 0 with empty stderr and did not
// invoke the native gh stub.
func expectGHSuccess(t *testing.T, step, tokenName string, args []string, res commandResult) {
	t.Helper()
	if err := checkGHSuccess(res); err != nil {
		t.Fatalf("step %s (%s): gw %v: %v\nstdout:\n%s\nstderr:\n%s", step, tokenName, args, err, res.out, res.err)
	}
}

func checkGHSuccess(res commandResult) error {
	if res.code == nativeGHStubExit {
		return fmt.Errorf("ran native gh stub instead of the gateway")
	}
	if res.code != 0 || res.err != "" {
		return fmt.Errorf("exit %d with stderr %q, want exit 0 with empty stderr", res.code, res.err)
	}
	return nil
}

// expectGHRefusal fails t unless res exited 1 with empty stdout and exact
// stderr wantErr, without invoking the native gh stub.
func expectGHRefusal(t *testing.T, step, tokenName string, args []string, res commandResult, wantErr string) {
	t.Helper()
	if err := checkGHRefusal(res, wantErr); err != nil {
		t.Fatalf("step %s (%s): gw %v: %v\nstdout:\n%s\nstderr:\n%s", step, tokenName, args, err, res.out, res.err)
	}
}

func checkGHRefusal(res commandResult, wantErr string) error {
	if res.code == nativeGHStubExit {
		return fmt.Errorf("ran native gh stub instead of the gateway")
	}
	if res.code != 1 || res.out != "" || res.err != wantErr {
		return fmt.Errorf("got exit %d stdout=%q stderr=%q, want exit 1 empty stdout and exact stderr %q", res.code, res.out, res.err, wantErr)
	}
	return nil
}

// tokenOAuthScopes queries GET /repos/<owner>/<repo> with token and returns
// the normalized X-OAuth-Scopes slice and whether GitHub sent the header at
// all (classic tokens get X-OAuth-Scopes; fine-grained and App tokens do not).
func tokenOAuthScopes(ctx context.Context, client *http.Client, apiBaseURL, token, repoSlug string) (scopes []string, classic bool, err error) {
	owner, repo, ok := strings.Cut(repoSlug, "/")
	if !ok {
		return nil, false, fmt.Errorf("invalid repo slug %q", repoSlug)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(apiBaseURL, "/")+"/repos/"+url.PathEscape(owner)+"/"+url.PathEscape(repo), nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "agent-oidc-gateway-e2e")
	resp, err := client.Do(req)
	if err != nil {
		return nil, false, fmt.Errorf("GitHub API transport error")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("GET /repos/%s: HTTP %d", repoSlug, resp.StatusCode)
	}
	header, classic := resp.Header[http.CanonicalHeaderKey("X-OAuth-Scopes")]
	if !classic {
		return nil, false, nil
	}
	return githubpolicy.ParseClassicScopesHeader(header), true, nil
}

// validateFineGrainedTokenSlot confirms that token is a fine-grained token
// (GitHub sends no X-OAuth-Scopes header) and that GitHub refuses it Checks
// read access so the fine-grained refusal paths are genuinely exercised.
func validateFineGrainedTokenSlot(ctx context.Context, client *http.Client, apiBaseURL, token, repoSlug, sha string) error {
	scopes, classic, err := tokenOAuthScopes(ctx, client, apiBaseURL, token, repoSlug)
	if err != nil {
		return fmt.Errorf("inspect fine-grained token slot: %w", err)
	}
	if classic {
		return fmt.Errorf("GW_E2E_GITHUB_TOKEN reported X-OAuth-Scopes %q (classic token placed in fine-grained slot)", scopes)
	}
	readable, err := tokenReadsChecks(ctx, client, apiBaseURL, token, repoSlug, sha)
	if err != nil {
		return fmt.Errorf("check Checks read on fine-grained token slot: %w", err)
	}
	if readable {
		return fmt.Errorf("GW_E2E_GITHUB_TOKEN can read checks; fine-grained slot must exercise checks_forbidden")
	}
	return nil
}

// validateClassicTokenSlot confirms that token is a classic token whose
// normalized scopes match either exactScopes (when non-empty) or the
// requested repo/project/org capabilities, and that it can read checks.
func validateClassicTokenSlot(ctx context.Context, client *http.Client, apiBaseURL, token, repoSlug, sha string, exactScopes []string, wantProject, wantOrg bool) error {
	scopes, classic, err := tokenOAuthScopes(ctx, client, apiBaseURL, token, repoSlug)
	if err != nil {
		return fmt.Errorf("inspect classic token slot: %w", err)
	}
	if !classic {
		return fmt.Errorf("GitHub reported no X-OAuth-Scopes header: expected a classic token")
	}
	if len(exactScopes) > 0 {
		want := slices.Clone(exactScopes)
		slices.Sort(want)
		if !slices.Equal(scopes, want) {
			return fmt.Errorf("token scopes %q, want exact normalized scope set %q", scopes, want)
		}
	} else {
		hasRepo := githubpolicy.ClassicTokenCoversRepo(scopes)
		hasProject := githubpolicy.ClassicTokenCoversProject(scopes)
		hasOrg := githubpolicy.ClassicTokenCoversTeamReviewers(scopes)
		if !hasRepo || hasProject != wantProject || hasOrg != wantOrg {
			return fmt.Errorf("token scopes %q, want repo=true, project=%v, org=%v", scopes, wantProject, wantOrg)
		}
	}
	readable, err := tokenReadsChecks(ctx, client, apiBaseURL, token, repoSlug, sha)
	if err != nil {
		return fmt.Errorf("check Checks read on classic token slot: %w", err)
	}
	if !readable {
		return fmt.Errorf("classic token cannot read checks")
	}
	return nil
}

// Volatile text/TSV patterns normalized when comparing non-JSON stdout between
// gw gh and native gh 2.107.0 (JSON outputs are compared raw byte-for-byte).
var (
	reGHRelativeTime       = regexp.MustCompile(`less than a minute ago|about \d+ (?:minute|hour|day|month|year)s? ago`)
	reGHRunViewJobDuration = regexp.MustCompile(` in (?:(?:\d+h)?(?:\d+m)?\d+s) \(ID (\d+)\)`)
	reGHRunListTSVDuration = regexp.MustCompile(`\t(?:(?:\d+h)?(?:\d+m)?\d+s)\t(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)`)
	reGHPRChecksDuration   = regexp.MustCompile(`\t(pass|fail|pending|skipping)\t(?:0|(?:(?:\d+h)?(?:\d+m)?\d+s))\t(https://)`)
)

// normalizeGHReadOutput replaces only volatile durations and relative ages in
// non-JSON CLI output so gw gh and native gh 2.107.0 can be diffed reliably.
func normalizeGHReadOutput(out string, isJSON bool) string {
	if isJSON {
		return out
	}
	s := reGHRelativeTime.ReplaceAllString(out, "<RELATIVE_TIME>")
	s = reGHRunViewJobDuration.ReplaceAllString(s, " in <DURATION> (ID $1)")
	s = reGHRunListTSVDuration.ReplaceAllString(s, "\t<DURATION>\t$1")
	s = reGHPRChecksDuration.ReplaceAllString(s, "\t$1\t<DURATION>\t$2")
	return s
}

// runNativeGHOracle runs the pinned gh 2.107.0 binary by absolute path in a
// clean, isolated environment carrying only the selected token (no other CI
// secrets, no ambient gh config, no native stub on PATH).
func runNativeGHOracle(t *testing.T, ghBin, token string, ghArgs ...string) commandResult {
	t.Helper()
	dir := t.TempDir()
	cfgDir := filepath.Join(dir, "gh-config")
	if err := os.Mkdir(cfgDir, 0o700); err != nil {
		t.Fatalf("mkdir gh oracle config: %v", err)
	}
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + dir,
		"TMPDIR=" + dir,
		"GH_CONFIG_DIR=" + cfgDir,
		"GH_TOKEN=" + token,
		"GH_PROMPT_DISABLED=1",
		"NO_COLOR=1",
		"LC_ALL=C",
		"TZ=UTC",
		"TERM=dumb",
	}
	for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy"} {
		if v := os.Getenv(key); v != "" {
			env = append(env, key+"="+v)
		}
	}
	return runCommand(t, dir, env, ghBin, ghArgs...)
}

// realGitHubTokenParity diffs every read command of gw gh against pinned
// native gh 2.107.0 run with the same token.
type realGitHubTokenParity struct {
	tokenName      string
	token          string
	ghOracleBin    string
	repoSlug       string
	collabRepoSlug string
	issueNumber    int
	pr             ghListedItem
	probeBranch    string
	probeRunID     int64
	checksReadable bool
	orgReadable    bool
	runGW          func(t *testing.T, args ...string) commandResult
	// runOracle, when non-nil, overrides runNativeGHOracle for local unit tests.
	runOracle func(t *testing.T, ghArgs ...string) commandResult
}

func (p realGitHubTokenParity) oracle(t *testing.T, ghArgs ...string) commandResult {
	t.Helper()
	if p.runOracle != nil {
		return p.runOracle(t, ghArgs...)
	}
	return runNativeGHOracle(t, p.ghOracleBin, p.token, ghArgs...)
}

// diffSuccess runs the same read through gw gh and native gh 2.107.0 and
// requires both to exit 0 with empty stderr and identical (normalized for
// non-JSON, raw byte-for-byte for JSON) stdout.
func (p realGitHubTokenParity) diffSuccess(t *testing.T, step string, isJSON bool, ghArgs ...string) commandResult {
	t.Helper()
	gwArgs := append([]string{"gh"}, ghArgs...)
	gwRes := p.runGW(t, gwArgs...)
	expectGHSuccess(t, step, p.tokenName, gwArgs, gwRes)
	nativeRes := p.oracle(t, ghArgs...)
	if nativeRes.code != 0 || nativeRes.err != "" {
		t.Fatalf("step %s (%s): native gh %v exited %d (stderr=%q), want exit 0 with empty stderr\nstdout:\n%s",
			step, p.tokenName, ghArgs, nativeRes.code, nativeRes.err, nativeRes.out)
	}
	gotGW := normalizeGHReadOutput(gwRes.out, isJSON)
	gotNative := normalizeGHReadOutput(nativeRes.out, isJSON)
	if gotGW != gotNative {
		t.Fatalf("step %s (%s): stdout mismatch for gh %v\n--- gw (%dB) ---\n%s\n--- native gh 2.107.0 (%dB) ---\n%s",
			step, p.tokenName, ghArgs, len(gotGW), gotGW, len(gotNative), gotNative)
	}
	return gwRes
}

// diffRefusal runs the same read through gw gh and native gh 2.107.0 and
// requires both to exit 1, gw with exact stderr wantGWErr and empty stdout,
// and native gh with empty stdout and stderr containing wantNativeHint.
func (p realGitHubTokenParity) diffRefusal(t *testing.T, step, wantGWErr, wantNativeHint string, ghArgs ...string) {
	t.Helper()
	gwArgs := append([]string{"gh"}, ghArgs...)
	gwRes := p.runGW(t, gwArgs...)
	expectGHRefusal(t, step, p.tokenName, gwArgs, gwRes, wantGWErr)
	nativeRes := p.oracle(t, ghArgs...)
	if nativeRes.code != 1 || nativeRes.out != "" || !strings.Contains(nativeRes.err, wantNativeHint) {
		t.Fatalf("step %s (%s): native gh %v ended exit %d stdout=%q stderr=%q, want exit 1 empty stdout and stderr containing %q",
			step, p.tokenName, ghArgs, nativeRes.code, nativeRes.out, nativeRes.err, wantNativeHint)
	}
}

// diffPrimaryReads diffs every read command on GW_E2E_GITHUB_REPO against
// native gh 2.107.0 for the token's capability class.
func (p realGitHubTokenParity) diffPrimaryReads(t *testing.T) {
	issueNum := strconv.Itoa(p.issueNumber)
	prNum := strconv.Itoa(p.pr.Number)

	p.diffSuccess(t, "repo-view", false, "repo", "view", p.repoSlug)
	p.diffSuccess(t, "repo-view-json", true, "repo", "view", p.repoSlug, "--json", "nameWithOwner,isPrivate,defaultBranchRef")

	p.diffSuccess(t, "issue-list", false, "issue", "list", "-R", p.repoSlug, "--state", "open", "--limit", "50")
	p.diffSuccess(t, "issue-list-json", true, "issue", "list", "-R", p.repoSlug, "--state", "open", "--limit", "50", "--json", "number,title,state,url")
	p.diffSuccess(t, "issue-view", false, "issue", "view", issueNum, "-R", p.repoSlug)
	p.diffSuccess(t, "issue-view-comments", false, "issue", "view", issueNum, "-R", p.repoSlug, "-c")
	p.diffSuccess(t, "issue-view-json", true, "issue", "view", issueNum, "-R", p.repoSlug, "--json", "number,title,state,url,body,projectItems")

	p.diffSuccess(t, "pr-list", false, "pr", "list", "-R", p.repoSlug, "--head", p.probeBranch)
	p.diffSuccess(t, "pr-list-json", true, "pr", "list", "-R", p.repoSlug, "--head", p.probeBranch, "--json", "number,title,state,url,headRefName,baseRefName")
	p.diffSuccess(t, "pr-diff", false, "pr", "diff", prNum, "-R", p.repoSlug)
	p.diffSuccess(t, "pr-diff-names", false, "pr", "diff", prNum, "-R", p.repoSlug, "--name-only")

	p.diffPRViewAndChecks(t, "primary", p.repoSlug, prNum)

	p.diffSuccess(t, "run-list", false, "run", "list", "-R", p.repoSlug, "--branch", p.probeBranch, "--limit", "5")
	p.diffSuccess(t, "run-list-json", true, "run", "list", "-R", p.repoSlug, "--branch", p.probeBranch, "--limit", "5", "--json", "databaseId,workflowName,status,conclusion,headSha")
	if p.probeRunID > 0 {
		runID := strconv.FormatInt(p.probeRunID, 10)
		p.diffSuccess(t, "run-view", false, "run", "view", runID, "-R", p.repoSlug)
		p.diffSuccess(t, "run-view-json", true, "run", "view", runID, "-R", p.repoSlug, "--json", "databaseId,headSha,workflowName,conclusion,jobs")
	}
}

// diffPRViewAndChecks diffs pr view (text, -c, --json) and pr checks for one
// pull request against native gh 2.107.0 according to the token's capabilities.
func (p realGitHubTokenParity) diffPRViewAndChecks(t *testing.T, label, repoSlug, prNum string) {
	t.Helper()
	switch {
	case !p.orgReadable:
		p.diffRefusal(t, label+"-pr-view-no-org", ghOrgRefusal, nativeGHOrgRefusalHint, "pr", "view", prNum, "-R", repoSlug)
		p.diffRefusal(t, label+"-pr-view-comments-no-org", ghOrgRefusal, nativeGHOrgRefusalHint, "pr", "view", prNum, "-R", repoSlug, "-c")
		p.diffRefusal(t, label+"-pr-view-json-no-org", ghOrgRefusal, nativeGHOrgRefusalHint, "pr", "view", prNum, "-R", repoSlug, "--json", strings.Join(prViewDefaultJSONFields, ","))
	case !p.checksReadable:
		p.diffRefusal(t, label+"-pr-view-no-checks", ghChecksRefusal, nativeGHChecksRefusalHint, "pr", "view", prNum, "-R", repoSlug)
		p.diffRefusal(t, label+"-pr-view-comments-no-checks", ghChecksRefusal, nativeGHChecksRefusalHint, "pr", "view", prNum, "-R", repoSlug, "-c")
		p.diffRefusal(t, label+"-pr-view-json-no-checks", ghChecksRefusal, nativeGHChecksRefusalHint, "pr", "view", prNum, "-R", repoSlug, "--json", "number,statusCheckRollup")
	default:
		p.diffSuccess(t, label+"-pr-view", false, "pr", "view", prNum, "-R", repoSlug)
		p.diffSuccess(t, label+"-pr-view-comments", false, "pr", "view", prNum, "-R", repoSlug, "-c")
	}

	fields := slices.Clone(prViewDefaultJSONFields)
	if !p.orgReadable {
		fields = slices.DeleteFunc(fields, func(f string) bool { return f == "reviewRequests" })
	}
	if !p.checksReadable {
		fields = slices.DeleteFunc(fields, func(f string) bool { return f == "statusCheckRollup" })
	}
	p.diffSuccess(t, label+"-pr-view-json", true, "pr", "view", prNum, "-R", repoSlug, "--json", strings.Join(fields, ","))

	if !p.checksReadable {
		p.diffRefusal(t, label+"-pr-checks-no-checks", ghChecksRefusal, nativeGHChecksRefusalHint, "pr", "checks", prNum, "-R", repoSlug)
		return
	}
	p.diffSuccess(t, label+"-pr-checks", false, "pr", "checks", prNum, "-R", repoSlug)
}

// diffCollabReads diffs read commands against the collaborator repository
// owned by another account (GW_E2E_GITHUB_COLLAB_REPO), without performing any
// writes there.
func (p realGitHubTokenParity) diffCollabReads(t *testing.T) {
	if p.collabRepoSlug == "" {
		return
	}
	collab := p.collabRepoSlug
	p.diffSuccess(t, "collab-repo-view", false, "repo", "view", collab)
	p.diffSuccess(t, "collab-repo-view-json", true, "repo", "view", collab, "--json", "nameWithOwner,isPrivate,defaultBranchRef")

	p.diffSuccess(t, "collab-issue-list", false, "issue", "list", "-R", collab, "--state", "all", "--limit", "10")
	issRes := p.diffSuccess(t, "collab-issue-list-json", true, "issue", "list", "-R", collab, "--state", "all", "--limit", "10", "--json", "number,title,state")
	var issues []ghListedItem
	if err := json.Unmarshal([]byte(issRes.out), &issues); err != nil {
		t.Fatalf("step collab-issue-list-json (%s): decode: %v\n%s", p.tokenName, err, issRes.out)
	}
	if len(issues) > 0 {
		n := strconv.Itoa(issues[0].Number)
		p.diffSuccess(t, "collab-issue-view", false, "issue", "view", n, "-R", collab)
		p.diffSuccess(t, "collab-issue-view-json", true, "issue", "view", n, "-R", collab, "--json", "number,title,state,projectItems")
	}

	p.diffSuccess(t, "collab-pr-list", false, "pr", "list", "-R", collab, "--state", "all", "--limit", "10")
	prRes := p.diffSuccess(t, "collab-pr-list-json", true, "pr", "list", "-R", collab, "--state", "all", "--limit", "10", "--json", "number,title,state")
	var prs []ghListedItem
	if err := json.Unmarshal([]byte(prRes.out), &prs); err != nil {
		t.Fatalf("step collab-pr-list-json (%s): decode: %v\n%s", p.tokenName, err, prRes.out)
	}
	if len(prs) > 0 {
		n := strconv.Itoa(prs[0].Number)
		p.diffSuccess(t, "collab-pr-diff-names", false, "pr", "diff", n, "-R", collab, "--name-only")
		p.diffPRViewAndChecks(t, "collab", collab, n)
	}

	p.diffSuccess(t, "collab-run-list", false, "run", "list", "-R", collab, "--limit", "5")
	p.diffSuccess(t, "collab-run-list-json", true, "run", "list", "-R", collab, "--limit", "5", "--json", "databaseId,workflowName,status,conclusion")
}

// classicTokenStack starts a second gateway holding a classic token, enrolls
// an agent with it and adds the pairs the reads (on primary and collaborator
// repos) and the merge need (the canary rule makes them standing access). It
// validates the token slot strictly first so a misconfigured secret fails
// here rather than giving false coverage.
func classicTokenStack(t *testing.T, envCfg realGitHubEnvConfig, name, token, probeTip string, exactScopes []string, wantProject, wantOrg bool, commitName, commitEmail, gatewayBin, gwBin string) *realGitHubStack {
	t.Helper()
	if err := validateClassicTokenSlot(t.Context(), newGitHubAPIClient(), githubpolicy.DefaultGitHubAPIBaseURL, token, envCfg.repoSlug, probeTip, exactScopes, wantProject, wantOrg); err != nil {
		t.Fatalf("step %s: %v", name, err)
	}
	root := t.TempDir()
	stack := startRealGitHubStack(t, root, envCfg, token, []string{envCfg.collabRepoSlug}, commitName, commitEmail, gatewayBin, gwBin)
	stack.must(t, name+"-enroll", stack.wsDir, []string{"GW_CLIENT_TOKEN=" + enrolled.Token}, "init", "--name", realGitHubCanarySlug)
	stack.must(t, name+"-add-grants", stack.wsDir, nil, "add",
		"github:contents:read="+envCfg.repoSlug,
		"github:contents:write="+envCfg.repoSlug+"@"+canaryWriteBranchPrefix+"* delete",
		"github:pull-requests:write="+envCfg.repoSlug,
		"github:issues:write="+envCfg.repoSlug,
		"github:actions:write="+envCfg.repoSlug,
		"github:contents:read="+envCfg.collabRepoSlug,
		"github:pull-requests:read="+envCfg.collabRepoSlug,
		"github:issues:read="+envCfg.collabRepoSlug,
		"github:actions:read="+envCfg.collabRepoSlug,
	)
	return stack
}

// mergeWithoutHeadSHA opens a pull request from a throwaway head branch into
// a throwaway base branch (both under canaryWriteBranchPrefix, which the
// canary rule lets the agent create and delete) and merges it with
// gw gh pr merge --squash and no --match-head-commit, so gw reads the pull
// request first, through merge. Both branches are deleted afterwards; a
// failed run leaves them to cleanLeftovers.
func (w realGitHubWrites) mergeWithoutHeadSHA(t *testing.T, label string, merge func(t *testing.T, args ...string) commandResult) {
	step := "pr-merge-" + label
	cd := w.cloneDir
	w.gw(t, step, cd, "git", "fetch", "origin", "refs/heads/"+w.defaultBranch+":refs/remotes/origin/"+w.defaultBranch)
	defaultTip := w.plain(t, step, cd, "rev-parse", "refs/remotes/origin/"+w.defaultBranch)
	base := canaryWriteBranchPrefix + w.nonce + "-" + label + "-base"
	head := canaryWriteBranchPrefix + w.nonce + "-" + label + "-head"
	w.gw(t, step, cd, "git", "push", "origin", defaultTip+":refs/heads/"+base)
	w.git(t, step, cd, "checkout", "--detach", defaultTip)
	body := "gw-canary merge probe " + w.nonce + " " + label + "\n"
	if err := os.WriteFile(filepath.Join(cd, canaryWriteFile), []byte(body), 0o600); err != nil {
		t.Fatalf("step %s: %v", step, err)
	}
	w.git(t, step, cd, "add", canaryWriteFile)
	w.gw(t, step, cd, "git", "commit", "-m", "gw-canary merge probe "+w.nonce+" "+label)
	tip := w.plain(t, step, cd, "rev-parse", "HEAD")
	w.gw(t, step, cd, "git", "push", "origin", "HEAD:refs/heads/"+head)
	eventually(t, step, "head and base branches were not created", func() bool {
		return w.refSHA(t, step, "heads/"+head) == tip && w.refSHA(t, step, "heads/"+base) == defaultTip
	})

	created := w.gw(t, step, w.wsDir, "gh", "pr", "create", "-R", w.repoSlug, "--head", head, "--base", base,
		"--title", "gw-canary merge probe "+w.nonce+" "+label, "--body", "Opened, merged and deleted by the real-GitHub e2e test.")
	number, err := parsePRURLNumber(created.out, w.repoSlug)
	if err != nil {
		t.Fatalf("step %s: %v\n%s", step, err, created.out)
	}
	n := strconv.Itoa(number)
	pull := func() restPull {
		var p restPull
		w.mustREST(t, step, http.MethodGet, "/pulls/"+n, nil, http.StatusOK, &p)
		return p
	}
	eventually(t, step, "GitHub did not compute mergeability", func() bool {
		p := pull()
		return p.Mergeable != nil && *p.Mergeable && p.Head.SHA == tip
	})
	mergeArgs := []string{"gh", "pr", "merge", n, "-R", w.repoSlug, "--squash"}
	res := merge(t, mergeArgs...)
	if err := checkGHSuccess(res); err != nil || res.out != "" {
		t.Fatalf("step %s: gw %v: %v stdout=%q stderr=%q, want exit 0 with empty stdout and stderr", step, mergeArgs, err, res.out, res.err)
	}
	merged := pull()
	if !merged.Merged || merged.MergeCommitSHA == nil {
		t.Fatalf("step %s: after pr merge %+v", step, merged)
	}
	eventually(t, step, "base does not point at the squash merge", func() bool {
		return w.refSHA(t, step, "heads/"+base) == *merged.MergeCommitSHA
	})

	w.gw(t, step, cd, "git", "push", "origin", "--delete", head, base)
	eventually(t, step, "head and base branches still exist after push --delete", func() bool {
		return w.refSHA(t, step, "heads/"+head) == "" && w.refSHA(t, step, "heads/"+base) == ""
	})
}

func TestValidateRealGitHubTokenSlots(t *testing.T) {
	const (
		token = "ghp_slot_unit_test_token"
		repo  = "gw-test-user/GW-Canary"
		sha   = "0123456789abcdef0123456789abcdef01234567"
	)
	newServer := func(scopes *string, checksStatus int) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+token {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if scopes != nil {
				w.Header().Set("X-OAuth-Scopes", *scopes)
			}
			switch r.URL.Path {
			case "/repos/" + repo:
				_, _ = w.Write([]byte(`{"id":1,"full_name":"gw-test-user/GW-Canary"}`))
			case "/repos/" + repo + "/commits/" + sha + "/check-runs":
				w.WriteHeader(checksStatus)
				_, _ = w.Write([]byte(`{"total_count":1}`))
			default:
				http.NotFound(w, r)
			}
		}))
	}

	// Fine-grained slot: must lack X-OAuth-Scopes and must get 403 on check-runs.
	for _, tc := range []struct {
		name         string
		scopes       *string
		checksStatus int
		wantOK       bool
	}{
		{"valid fine-grained", nil, http.StatusForbidden, true},
		{"classic token in fine-grained slot rejected", new("repo, read:org, project"), http.StatusForbidden, false},
		{"fine-grained token that can read checks rejected", nil, http.StatusOK, false},
	} {
		t.Run("fg/"+tc.name, func(t *testing.T) {
			srv := newServer(tc.scopes, tc.checksStatus)
			defer srv.Close()
			err := validateFineGrainedTokenSlot(t.Context(), srv.Client(), srv.URL, token, repo, sha)
			if (err == nil) != tc.wantOK {
				t.Fatalf("validateFineGrainedTokenSlot err = %v, wantOK = %v", err, tc.wantOK)
			}
		})
	}

	// Classic slots: broad (repo+org+project) and restricted exact (repo+workflow).
	for _, tc := range []struct {
		name         string
		scopes       *string
		checksStatus int
		exact        []string
		wantProject  bool
		wantOrg      bool
		wantOK       bool
	}{
		{"broad classic with read:org", new("repo, read:org, read:project, workflow"), http.StatusOK, nil, true, true, true},
		{"broad classic with read:discussion", new("repo, read:discussion, project"), http.StatusOK, nil, true, true, true},
		{"fine-grained in classic slot rejected", nil, http.StatusOK, nil, true, true, false},
		{"broad classic missing project rejected", new("repo, read:org"), http.StatusOK, nil, true, true, false},
		{"broad classic missing org rejected", new("repo, project"), http.StatusOK, nil, true, true, false},
		{"broad classic without checks rejected", new("repo, read:org, project"), http.StatusForbidden, nil, true, true, false},
		{"restricted exact repo,workflow accepted", new("workflow, repo"), http.StatusOK, []string{"repo", "workflow"}, false, false, true},
		{"restricted repo-only rejected", new("repo"), http.StatusOK, []string{"repo", "workflow"}, false, false, false},
		{"restricted with extra gist scope rejected", new("repo, workflow, gist"), http.StatusOK, []string{"repo", "workflow"}, false, false, false},
		{"restricted with read:project rejected", new("repo, workflow, read:project"), http.StatusOK, []string{"repo", "workflow"}, false, false, false},
	} {
		t.Run("classic/"+tc.name, func(t *testing.T) {
			srv := newServer(tc.scopes, tc.checksStatus)
			defer srv.Close()
			err := validateClassicTokenSlot(t.Context(), srv.Client(), srv.URL, token, repo, sha, tc.exact, tc.wantProject, tc.wantOrg)
			if (err == nil) != tc.wantOK {
				t.Fatalf("validateClassicTokenSlot err = %v, wantOK = %v", err, tc.wantOK)
			}
		})
	}
}

func TestRealGitHubGatewayEnvExcludesSecrets(t *testing.T) {
	secretVars := map[string]string{
		"GW_E2E_GITHUB_TOKEN":         "github_pat_sentinel_fg",
		"GW_E2E_GITHUB_PAT":           "ghp_sentinel_broad",
		"GW_E2E_GITHUB_PAT_NOPROJECT": "ghp_sentinel_noproject",
		"GW_E2E_GITHUB_SSH_KEY":       "ssh_key_sentinel",
		"GW_E2E_SIGNING_KEY":          "signing_key_sentinel",
		"GH_TOKEN":                    "gh_token_sentinel",
		"GITHUB_TOKEN":                "github_token_sentinel",
	}
	for k, v := range secretVars {
		t.Setenv(k, v)
	}
	env := realGitHubGatewayEnv("/tmp/home", "/tmp/work", "/tmp/ca.pem")
	joined := strings.Join(env, "\n")
	for k, v := range secretVars {
		if strings.Contains(joined, k+"=") || strings.Contains(joined, v) {
			t.Errorf("realGitHubGatewayEnv inherited secret env %s", k)
		}
	}
	cfg := realGitHubEnvConfig{
		githubToken:     "github_pat_sentinel_fg",
		broadPAT:        "ghp_sentinel_broad",
		noProjectPAT:    "ghp_sentinel_noproject",
		githubSSHKeyPEM: "ssh_key_sentinel",
		signingKeyPEM:   "signing_key_sentinel",
	}
	all := cfg.allSecrets()
	for _, want := range []string{"github_pat_sentinel_fg", "ghp_sentinel_broad", "ghp_sentinel_noproject", "ssh_key_sentinel", "signing_key_sentinel"} {
		if !slices.Contains(all, want) {
			t.Errorf("allSecrets missing %q", want)
		}
	}
}

func TestStrictGHStreamAssertions(t *testing.T) {
	if err := checkGHSuccess(commandResult{code: 0, out: "ok\n"}); err != nil {
		t.Fatalf("valid success rejected: %v", err)
	}
	if err := checkGHSuccess(commandResult{code: 0, out: "ok\n", err: "warning\n"}); err == nil {
		t.Fatal("success with unexpected stderr was accepted")
	}
	if err := checkGHSuccess(commandResult{code: nativeGHStubExit}); err == nil {
		t.Fatal("native gh stub exit was accepted")
	}
	if err := checkGHRefusal(commandResult{code: 1, err: ghOrgRefusal}, ghOrgRefusal); err != nil {
		t.Fatalf("exact org refusal rejected: %v", err)
	}
	if err := checkGHRefusal(commandResult{code: 1, err: ghChecksRefusal}, ghChecksRefusal); err != nil {
		t.Fatalf("exact checks refusal rejected: %v", err)
	}
	// A warning line before the gateway error must fail the exact stream check.
	if err := checkGHRefusal(commandResult{code: 1, err: "warning\n" + ghOrgRefusal}, ghOrgRefusal); err == nil {
		t.Fatal("prefixed stderr warning was accepted")
	}
	if err := checkGHRefusal(commandResult{code: 1, out: "partial\n", err: ghOrgRefusal}, ghOrgRefusal); err == nil {
		t.Fatal("non-empty stdout on refusal was accepted")
	}
}

func TestNormalizeGHReadOutput(t *testing.T) {
	rawText := "Triggered via push about 5 minutes ago\n✓ probe in 12s (ID 99)\nprobe\tpass\t4s\thttps://github.com/o/r\n123\t15s\t2026-12-14T10:00:00Z\n"
	wantText := "Triggered via push <RELATIVE_TIME>\n✓ probe in <DURATION> (ID 99)\nprobe\tpass\t<DURATION>\thttps://github.com/o/r\n123\t<DURATION>\t2026-12-14T10:00:00Z\n"
	if got := normalizeGHReadOutput(rawText, false); got != wantText {
		t.Fatalf("normalizeGHReadOutput(text) =\n%s\nwant:\n%s", got, wantText)
	}
	// JSON outputs are never rewritten.
	rawJSON := `{"body":"about 5 minutes ago in 12s (ID 99)"}`
	if got := normalizeGHReadOutput(rawJSON, true); got != rawJSON {
		t.Fatalf("normalizeGHReadOutput(json) modified JSON: %q", got)
	}
}

func TestRealGitHubWorkflowWiring(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", ".github", "workflows", "real-github.yml"))
	if err != nil {
		t.Fatal(err)
	}
	content := string(raw)
	for _, want := range []string{
		"scripts/provision-oracle-tools.py",
		"--tool gh",
		"GW_GH_ORACLE",
		"GW_E2E_GITHUB_COLLAB_REPO",
		"rot256/GW-Canary-Private",
		"GW_E2E_GITHUB_TOKEN",
		"GW_E2E_GITHUB_PAT",
		"GW_E2E_GITHUB_PAT_NOPROJECT",
	} {
		if !strings.Contains(content, want) {
			t.Errorf(".github/workflows/real-github.yml missing %q", want)
		}
	}
}

func TestRealGitHubParityComparator(t *testing.T) {
	// Exercise diffPrimaryReads and diffCollabReads across all three token
	// capability classes using deterministic command stubs to confirm that
	// every read and refusal path runs and diffs both primary and collab repos.
	for _, tc := range []struct {
		name           string
		checksReadable bool
		orgReadable    bool
		collab         string
	}{
		{"fine-grained", false, true, ""},
		{"classic-broad", true, true, "rot256/GW-Canary-Private"},
		{"classic-no-project", true, false, "rot256/GW-Canary-Private"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gwCalls, oracleCalls int
			answer := func(isGW bool, args []string) commandResult {
				cmd := strings.Join(args, " ")
				isPRView := strings.HasPrefix(cmd, "pr view ")
				isPRChecks := strings.HasPrefix(cmd, "pr checks ")
				hasJSON := strings.Contains(cmd, "--json")
				hasReviewReqs := strings.Contains(cmd, "reviewRequests")
				hasRollup := strings.Contains(cmd, "statusCheckRollup")

				if isPRView && !tc.orgReadable && (!hasJSON || hasReviewReqs) {
					if isGW {
						return commandResult{code: 1, err: ghOrgRefusal}
					}
					return commandResult{code: 1, err: "GraphQL: " + nativeGHOrgRefusalHint + "\n"}
				}
				if (isPRChecks || (isPRView && (!hasJSON || hasRollup))) && !tc.checksReadable {
					if isGW {
						return commandResult{code: 1, err: ghChecksRefusal}
					}
					return commandResult{code: 1, err: "GraphQL: " + nativeGHChecksRefusalHint + "\n"}
				}
				if strings.HasPrefix(cmd, "issue list ") && hasJSON {
					return commandResult{code: 0, out: `[{"number":5,"title":"t","state":"OPEN"}]` + "\n"}
				}
				if strings.HasPrefix(cmd, "pr list ") && hasJSON {
					return commandResult{code: 0, out: `[{"number":9,"title":"p","state":"OPEN"}]` + "\n"}
				}
				if hasJSON {
					return commandResult{code: 0, out: `{"ok":true}` + "\n"}
				}
				if isGW {
					return commandResult{code: 0, out: "Triggered via push about 2 minutes ago\nprobe\tpass\t3s\thttps://github.com/o/r\n"}
				}
				return commandResult{code: 0, out: "Triggered via push about 3 minutes ago\nprobe\tpass\t4s\thttps://github.com/o/r\n"}
			}
			p := realGitHubTokenParity{
				tokenName:      tc.name,
				repoSlug:       "gw-test-user/GW-Canary",
				collabRepoSlug: tc.collab,
				issueNumber:    1,
				pr:             ghListedItem{Number: 2, Title: "probe"},
				probeBranch:    realGitHubProbeBranch,
				probeRunID:     100,
				checksReadable: tc.checksReadable,
				orgReadable:    tc.orgReadable,
				runGW: func(t *testing.T, args ...string) commandResult {
					gwCalls++
					return answer(true, args[1:])
				},
				runOracle: func(t *testing.T, ghArgs ...string) commandResult {
					oracleCalls++
					return answer(false, ghArgs)
				},
			}
			p.diffPrimaryReads(t)
			p.diffCollabReads(t)
			if gwCalls == 0 || gwCalls != oracleCalls {
				t.Fatalf("calls mismatch: gw=%d oracle=%d", gwCalls, oracleCalls)
			}
		})
	}
}
