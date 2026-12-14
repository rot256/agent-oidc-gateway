//go:build e2e

package e2e_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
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
// fields with the rest of the data. A classic token without the project
// scopes gets every query that selects project items refused whole, with
// INSUFFICIENT_SCOPES, which made every pull request view, pr checks and
// pr merge fail with 502 upstream_unavailable on v0.3.1 while the
// fine-grained canary passed. The pull request reads therefore run with
// each token: the fine-grained GW_E2E_GITHUB_TOKEN, the broad classic
// GW_E2E_GITHUB_PAT and the classic GW_E2E_GITHUB_PAT_NOPROJECT (scopes
// repo and workflow). Without read:org GitHub also refuses the team
// reviewers of review requests whole, so with that token pr view and
// --json reviewRequests fail, as in gh, with the typed refusal naming
// read:org, and the reads that leave review requests out work.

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

// ghOutcome is how a gw gh command ended: its exit status and, when gw
// reports a gateway error, the error's HTTP status and code.
type ghOutcome struct {
	Exit   int
	Status int
	Code   string
}

var (
	ghSucceeded     = ghOutcome{}
	ghOrgRefused    = ghOutcome{Exit: 1, Status: http.StatusForbidden, Code: "upstream_forbidden"}
	ghChecksRefused = ghOutcome{Exit: 1, Status: http.StatusBadGateway, Code: "checks_forbidden"}
	// ghOrgRefusal is what gw prints when GitHub refuses a read for the
	// read:org scope.
	ghOrgRefusal     = "gw gh: gateway error (403 upstream_forbidden): GitHub refused the query: the gateway's GitHub token lacks the read:org scope that this read needs. Retrying will not help.\n"
	reGWGatewayError = regexp.MustCompile(`(?m)^gw gh: gateway error \((\d{3}) ([a-z0-9_]+)\)`)
)

// ghOutcomeOf reads the outcome from a gw gh result: the gateway error line
// gw prints is "gw gh: gateway error (<status> <code>)...".
func ghOutcomeOf(res commandResult) ghOutcome {
	out := ghOutcome{Exit: res.code}
	if m := reGWGatewayError.FindStringSubmatch(res.err); m != nil {
		out.Status, _ = strconv.Atoi(m[1])
		out.Code = m[2]
	}
	return out
}

// classicTokenScopes returns the OAuth scopes GitHub reports for a classic
// token (X-OAuth-Scopes), read with a request for the repository.
func classicTokenScopes(ctx context.Context, client *http.Client, apiBaseURL, token, repoSlug string) ([]string, error) {
	owner, repo, ok := strings.Cut(repoSlug, "/")
	if !ok {
		return nil, fmt.Errorf("invalid repo slug %q", repoSlug)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(apiBaseURL, "/")+"/repos/"+url.PathEscape(owner)+"/"+url.PathEscape(repo), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "agent-oidc-gateway-e2e")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GitHub API transport error")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET /repos/%s: HTTP %d", repoSlug, resp.StatusCode)
	}
	header, ok := resp.Header["X-Oauth-Scopes"]
	if !ok {
		return nil, fmt.Errorf("GitHub reports no OAuth scopes: not a classic token")
	}
	var scopes []string
	for _, s := range strings.Split(strings.Join(header, ","), ",") {
		if s = strings.TrimSpace(s); s != "" {
			scopes = append(scopes, s)
		}
	}
	return scopes, nil
}

// realGitHubTokenReads runs the pull request reads through a gateway holding
// one token.
type realGitHubTokenReads struct {
	token    string // which token, for messages
	repoSlug string
	pr       ghListedItem
	// checksReadable says whether GitHub lets the token read checks; the
	// reads that need them are refused with checks_forbidden otherwise.
	checksReadable bool
	// orgReadable says whether GitHub serves the token a team's fields: a
	// classic token needs read:org.
	orgReadable bool
	run         func(t *testing.T, args ...string) commandResult
}

// expect runs gw and fails the test unless it ends as want. Any other 502
// from the gateway fails the test as such.
func (r realGitHubTokenReads) expect(t *testing.T, step string, want ghOutcome, args ...string) commandResult {
	t.Helper()
	res := r.run(t, args...)
	if res.code == nativeGHStubExit {
		t.Fatalf("step %s (%s): gw %v ran native gh instead of the gateway\nstderr:\n%s", step, r.token, args, res.err)
	}
	got := ghOutcomeOf(res)
	if got.Status == http.StatusBadGateway && got != want {
		t.Fatalf("step %s (%s): gw %v got a 502 from the gateway (%s)\nstdout:\n%s\nstderr:\n%s", step, r.token, args, got.Code, res.out, res.err)
	}
	if got != want {
		t.Fatalf("step %s (%s): gw %v ended %+v, want %+v\nstdout:\n%s\nstderr:\n%s", step, r.token, args, got, want, res.out, res.err)
	}
	return res
}

// prReads reads the probe pull request with gw gh pr view (text and --json
// with gh's default view fields) and gw gh pr checks.
func (r realGitHubTokenReads) prReads(t *testing.T) {
	n := strconv.Itoa(r.pr.Number)
	if !r.orgReadable {
		r.orgRefusedReads(t)
		return
	}
	text := r.expect(t, "pr-view", ghSucceeded, "gh", "pr", "view", n, "-R", r.repoSlug)
	for _, want := range []string{"title:\t" + r.pr.Title + "\n", "state:\tOPEN\n", "number:\t" + n + "\n", "url:\t" + r.pr.URL + "\n"} {
		if !strings.Contains(text.out, want) {
			t.Fatalf("step pr-view (%s): gw gh pr view %s lacks %q:\n%s", r.token, n, want, text.out)
		}
	}
	fields := prViewDefaultJSONFields
	if !r.checksReadable {
		fields = slices.DeleteFunc(slices.Clone(fields), func(f string) bool { return f == "statusCheckRollup" })
		r.expect(t, "pr-view-json", ghChecksRefused, "gh", "pr", "view", n, "-R", r.repoSlug, "--json", "number,statusCheckRollup")
	}
	res := r.expect(t, "pr-view-json", ghSucceeded, "gh", "pr", "view", n, "-R", r.repoSlug, "--json", strings.Join(fields, ","))
	var view struct {
		Number       int               `json:"number"`
		Title        string            `json:"title"`
		URL          string            `json:"url"`
		ProjectItems []json.RawMessage `json:"projectItems"`
		Checks       []json.RawMessage `json:"statusCheckRollup"`
	}
	if err := json.Unmarshal([]byte(res.out), &view); err != nil || view.Number != r.pr.Number || view.Title != r.pr.Title || view.URL != r.pr.URL || view.ProjectItems == nil {
		t.Fatalf("step pr-view-json (%s): --json %s = %+v (%v), want #%d %q with a projectItems list:\n%s", r.token, strings.Join(fields, ","), view, err, r.pr.Number, r.pr.Title, res.out)
	}
	if r.checksReadable && len(view.Checks) == 0 {
		t.Fatalf("step pr-view-json (%s): statusCheckRollup is empty, want the probe run's check:\n%s", r.token, res.out)
	}
	if !r.checksReadable {
		r.expect(t, "pr-checks", ghChecksRefused, "gh", "pr", "checks", n, "-R", r.repoSlug)
		return
	}
	checks := r.expect(t, "pr-checks", ghSucceeded, "gh", "pr", "checks", n, "-R", r.repoSlug)
	if row, ok := tsvRow(checks.out, 0, realGitHubProbeJobName); !ok || len(row) < 2 || row[1] != "pass" {
		t.Fatalf("step pr-checks (%s): gw gh pr checks %s lacks a passing %q check:\n%s", r.token, n, realGitHubProbeJobName, checks.out)
	}
}

// orgRefusedReads reads the probe pull request with a token GitHub refuses
// a team's fields: pr view and --json with gh's default view fields (which
// name reviewRequests) fail with the refusal naming read:org, as gh fails;
// --json without reviewRequests and pr checks work.
func (r realGitHubTokenReads) orgRefusedReads(t *testing.T) {
	n := strconv.Itoa(r.pr.Number)
	for _, args := range [][]string{
		{"gh", "pr", "view", n, "-R", r.repoSlug},
		{"gh", "pr", "view", n, "-R", r.repoSlug, "--json", strings.Join(prViewDefaultJSONFields, ",")},
	} {
		if res := r.expect(t, "pr-view-no-org", ghOrgRefused, args...); res.out != "" || res.err != ghOrgRefusal {
			t.Fatalf("step pr-view-no-org (%s): gw %v printed\nstdout:\n%s\nstderr:\n%s\nwant only %q", r.token, args, res.out, res.err, ghOrgRefusal)
		}
	}
	fields := slices.DeleteFunc(slices.Clone(prViewDefaultJSONFields), func(f string) bool { return f == "reviewRequests" })
	if !r.checksReadable {
		fields = slices.DeleteFunc(fields, func(f string) bool { return f == "statusCheckRollup" })
	}
	res := r.expect(t, "pr-view-json", ghSucceeded, "gh", "pr", "view", n, "-R", r.repoSlug, "--json", strings.Join(fields, ","))
	var view struct {
		Number       int               `json:"number"`
		Title        string            `json:"title"`
		ProjectItems []json.RawMessage `json:"projectItems"`
	}
	if err := json.Unmarshal([]byte(res.out), &view); err != nil || view.Number != r.pr.Number || view.Title != r.pr.Title || view.ProjectItems == nil {
		t.Fatalf("step pr-view-json (%s): --json %s = %+v (%v):\n%s", r.token, strings.Join(fields, ","), view, err, res.out)
	}
	if !r.checksReadable {
		r.expect(t, "pr-checks", ghChecksRefused, "gh", "pr", "checks", n, "-R", r.repoSlug)
		return
	}
	checks := r.expect(t, "pr-checks", ghSucceeded, "gh", "pr", "checks", n, "-R", r.repoSlug)
	if row, ok := tsvRow(checks.out, 0, realGitHubProbeJobName); !ok || len(row) < 2 || row[1] != "pass" {
		t.Fatalf("step pr-checks (%s): gw gh pr checks %s lacks a passing %q check:\n%s", r.token, n, realGitHubProbeJobName, checks.out)
	}
}

// classicTokenStack starts a second gateway holding a classic token, enrolls
// an agent with it and adds the pairs the reads and the merge need (the
// canary rule makes them standing access). It checks first that GitHub
// reports the scopes the token is meant to have, so a misconfigured secret
// fails here rather than as a missing regression.
func classicTokenStack(t *testing.T, envCfg realGitHubEnvConfig, name, token string, wantProject, wantOrg bool, commitName, commitEmail, gatewayBin, gwBin string) *realGitHubStack {
	t.Helper()
	scopes, err := classicTokenScopes(t.Context(), newGitHubAPIClient(), githubpolicy.DefaultGitHubAPIBaseURL, token, envCfg.repoSlug)
	if err != nil {
		t.Fatalf("step %s: scopes: %v", name, err)
	}
	hasProject := slices.Contains(scopes, "project") || slices.Contains(scopes, "read:project")
	hasOrg := slices.ContainsFunc(scopes, func(s string) bool {
		return s == "read:org" || s == "write:org" || s == "admin:org" || s == "read:discussion" || s == "write:discussion"
	})
	if !slices.Contains(scopes, "repo") || hasProject != wantProject || hasOrg != wantOrg {
		t.Fatalf("step %s: token scopes %q, want repo, project access %v and organization access %v", name, scopes, wantProject, wantOrg)
	}
	root := t.TempDir()
	stack := startRealGitHubStack(t, root, envCfg, token, commitName, commitEmail, gatewayBin, gwBin)
	stack.must(t, name+"-enroll", stack.wsDir, []string{"GW_CLIENT_TOKEN=" + enrolled.Token}, "init", "--name", realGitHubCanarySlug)
	stack.must(t, name+"-add-grants", stack.wsDir, nil, "add",
		"github:contents:read="+envCfg.repoSlug,
		"github:contents:write="+envCfg.repoSlug+"@"+canaryWriteBranchPrefix+"* delete",
		"github:pull-requests:write="+envCfg.repoSlug,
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
	res := merge(t, "gh", "pr", "merge", n, "-R", w.repoSlug, "--squash")
	if got := ghOutcomeOf(res); res.code == nativeGHStubExit || got != ghSucceeded || res.out != "" {
		t.Fatalf("step %s: gw gh pr merge %s --squash ended %+v, want success\nstdout:\n%s\nstderr:\n%s", step, n, got, res.out, res.err)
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

func TestGHOutcomeOf(t *testing.T) {
	for _, tc := range []struct {
		res  commandResult
		want ghOutcome
	}{
		{commandResult{code: 0}, ghSucceeded},
		{commandResult{code: 1, err: "gw gh: gateway error (502 checks_forbidden): GitHub does not let the gateway's credential read checks\n"}, ghChecksRefused},
		{commandResult{code: 1, err: "warning\ngw gh: gateway error (502 upstream_unavailable): GitHub could not complete the request.\n"},
			ghOutcome{Exit: 1, Status: http.StatusBadGateway, Code: "upstream_unavailable"}},
		{commandResult{code: 1, err: "gw gh pr merge: could not determine pull request head commit SHA\n"}, ghOutcome{Exit: 1}},
		{commandResult{code: 1, err: ghOrgRefusal}, ghOrgRefused},
	} {
		if got := ghOutcomeOf(tc.res); got != tc.want {
			t.Errorf("ghOutcomeOf(%+v) = %+v, want %+v", tc.res, got, tc.want)
		}
	}
}
