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
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
)

// Write probe objects. Each run creates uniquely named, run-scoped throwaway
// branches, tags, pull requests, and issues (matching agent/canary/write-*
// and tag:canary-probe/*), records each object in this run's exact cleanup
// inventory BEFORE creating it, retires entries once deleted, and cleans only
// this run's own inventory in coordinated t.Cleanup and the external manifest
// script. Only the submodule probe branch is reused across runs.
const (
	// canaryWriteBranchPrefix starts each run's throwaway branches (PR head,
	// PR base, merge-no-sha branches, collaborator branch); all match
	// agent/canary/write-* delete.
	canaryWriteBranchPrefix = expectedCanaryBranchPrefix + "write-"
	// canarySubmoduleBranch holds a commit adding the canary repository as
	// its own submodule (path canarySubmodulePath).
	canarySubmoduleBranch = expectedCanaryBranchPrefix + "submodule-probe"
	canarySubmodulePath   = "self"
	// canaryTagPrefix is the tag namespace the canary rule allows (with
	// delete).
	canaryTagPrefix = "canary-probe/"
	// canaryWriteIssuePrefix starts the title of each run's throwaway issue.
	canaryWriteIssuePrefix = "gw-canary write probe"
	canaryWriteFile        = "gw-canary-write.md"
)

// realGitHubWrites is what the write steps of TestRealGitHubE2E use.
type realGitHubWrites struct {
	repoSlug        string
	author          string
	defaultBranch   string
	heartbeatBranch string
	pushedOID       string
	readmeBody      string
	ns              canaryRunNamespace
	root            string
	wsDir           string
	cloneDir        string
	allowedSigners  string
	probeTip        string
	api             *http.Client
	token           string
	cleaner         canaryCleaner
	secrets         []string
	// gw runs the gw binary and fails the test unless it exits 0 (and
	// never falls back to native gh).
	gw func(t *testing.T, step, dir string, args ...string) commandResult
	// gwRun runs the gw binary and returns whatever happened.
	gwRun func(t *testing.T, dir string, args ...string) commandResult
	// git runs plain git and fails the test unless it exits 0.
	git func(t *testing.T, step, dir string, args ...string) commandResult
}

func (w realGitHubWrites) repoPath() string {
	owner, repo, _ := strings.Cut(w.repoSlug, "/")
	return "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo)
}

// rest calls GitHub's REST API directly with the test token.
func (w realGitHubWrites) rest(ctx context.Context, method, path string, in any, wantStatus int, out any) (int, error) {
	return githubAPIJSON(ctx, w.api, method, githubpolicy.DefaultGitHubAPIBaseURL, w.token, w.repoPath()+path, in, wantStatus, out)
}

func (w realGitHubWrites) mustREST(t *testing.T, step, method, path string, in any, wantStatus int, out any) {
	t.Helper()
	if _, err := w.rest(t.Context(), method, path, in, wantStatus, out); err != nil {
		t.Fatalf("step %s: GitHub API %s %s: %v", step, method, path, err)
	}
}

// refSHA returns the commit a ref points to on GitHub, or "" when GitHub
// has no such ref.
func (w realGitHubWrites) refSHA(t *testing.T, step, ref string) string {
	t.Helper()
	var out struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	status, err := w.rest(t.Context(), http.MethodGet, "/git/ref/"+ref, nil, http.StatusOK, &out)
	if status == http.StatusNotFound {
		return ""
	}
	if err != nil {
		t.Fatalf("step %s: GitHub ref %s: %v", step, ref, err)
	}
	return out.Object.SHA
}

// eventually polls cond for up to 60 seconds: GitHub applies some writes
// (refs, pull request heads, mergeability) a moment after it answers.
func eventually(t *testing.T, step, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(60 * time.Second); !cond(); time.Sleep(2 * time.Second) {
		if time.Now().After(deadline) {
			t.Fatalf("step %s: %s", step, what)
		}
	}
}

func (w realGitHubWrites) out(t *testing.T, step, dir string, args ...string) string {
	t.Helper()
	return strings.TrimSpace(w.gw(t, step, dir, args...).out)
}

func (w realGitHubWrites) plain(t *testing.T, step, dir string, args ...string) string {
	t.Helper()
	return strings.TrimSpace(w.git(t, step, dir, args...).out)
}

type restPull struct {
	Number         int     `json:"number"`
	State          string  `json:"state"`
	Title          string  `json:"title"`
	Body           string  `json:"body"`
	Draft          bool    `json:"draft"`
	Merged         bool    `json:"merged"`
	Mergeable      *bool   `json:"mergeable"`
	MergeCommitSHA *string `json:"merge_commit_sha"`
	Head           struct {
		Ref string `json:"ref"`
		SHA string `json:"sha"`
	} `json:"head"`
	Base struct {
		Ref string `json:"ref"`
	} `json:"base"`
}

type restComment struct {
	Body  string `json:"body"`
	State string `json:"state"`
}

// checkBlankReviewRefusal asserts that gw gh pr review --comment -b "  "
// returned 422 upstream_rejected without issuing any extra live diagnostic
// write (rule 67). On mismatch it records only safe metadata and read-only
// review state counts.
func checkBlankReviewRefusal(res commandResult, readReviews func() ([]restComment, error)) error {
	got := ghOutcomeOf(res)
	if got == (ghOutcome{Exit: 1, Status: http.StatusUnprocessableEntity, Code: "upstream_rejected"}) && res.out == "" {
		return nil
	}
	listed, listErr := readReviews()
	states := make([]string, 0, len(listed))
	for _, r := range listed {
		states = append(states, r.State)
	}
	return fmt.Errorf("gw gh pr review --comment -b '  ' ended %+v (stdout=%dB), want 422 upstream_rejected; read-only reviews=%v (err=%v)",
		got, len(res.out), states, listErr)
}

// pullRequestWrites runs a pull request through gw gh from creation to
// merge on a run-owned throwaway head branch into a throwaway base branch,
// plus a second lightweight merge without --match-head-commit (preserving the
// pr-view-ci head-lookup regression), with explicit PR closure and branch
// deletion in both the happy path and bounded t.Cleanup / manifest recovery.
func (w realGitHubWrites) pullRequestWrites(t *testing.T) {
	const step = "pr-writes"
	cd := w.cloneDir
	w.gw(t, step, cd, "git", "fetch", "origin", "refs/heads/"+w.defaultBranch+":refs/remotes/origin/"+w.defaultBranch)
	defaultTip := w.plain(t, step, cd, "rev-parse", "refs/remotes/origin/"+w.defaultBranch)

	base := w.ns.branch("base")
	head := w.ns.branch("head")
	titlePrefix := w.ns.prTitlePrefix()
	prID := "pr-" + w.ns.nonce

	// Register the PR and throwaway base ref BEFORE pushing; confirm absence
	// and record expected commit SHAs so cleanup only deletes owned tips.
	w.cleaner.preparePR(t, prID, head, base, titlePrefix)
	w.cleaner.prepareRef(t, "heads/"+base, prID, true, defaultTip)

	// Push throwaway base branch at the default branch tip.
	w.gw(t, step, cd, "git", "push", "origin", defaultTip+":refs/heads/"+base)
	eventually(t, step, "throwaway base branch was not created", func() bool {
		return w.refSHA(t, step, "heads/"+base) == defaultTip
	})

	// Head branch: push a commit, amend it, verify non-FF fails, then force-push with lease.
	w.git(t, step, cd, "checkout", "--detach", defaultTip)
	write := func(body string) {
		if err := os.WriteFile(filepath.Join(cd, canaryWriteFile), []byte(body), 0o600); err != nil {
			t.Fatalf("step %s: %v", step, err)
		}
		w.git(t, step, cd, "add", canaryWriteFile)
	}
	write("gw-canary write probe " + w.ns.nonce + "\n")
	w.gw(t, step, cd, "git", "commit", "-m", "gw-canary write probe "+w.ns.nonce)
	first := w.plain(t, step, cd, "rev-parse", "HEAD")
	w.cleaner.prepareRef(t, "heads/"+head, prID, false, first)
	w.gw(t, step, cd, "git", "push", "origin", "HEAD:refs/heads/"+head)
	write("gw-canary write probe " + w.ns.nonce + " amended\n")
	w.gw(t, step, cd, "git", "commit", "--amend", "-m", "gw-canary write probe "+w.ns.nonce+" amended")
	amended := w.plain(t, step, cd, "rev-parse", "HEAD")
	if res := w.gwRun(t, cd, "git", "push", "origin", "HEAD:refs/heads/"+head); res.code == 0 {
		t.Fatalf("step %s: non-fast-forward push without --force succeeded", step)
	}
	w.cleaner.addExpectedRefSHA(t, "heads/"+head, amended)
	w.gw(t, step, cd, "git", "push", "--force-with-lease=refs/heads/"+head+":"+first, "origin", "HEAD:refs/heads/"+head)
	eventually(t, step, "head branch was not force-updated", func() bool {
		return w.refSHA(t, step, "heads/"+head) == amended
	})

	// Create as a draft into the throwaway base branch.
	title, body := titlePrefix, "Opened by the real-GitHub e2e test; merged and deleted by the same run."
	created := w.gw(t, step, w.wsDir, "gh", "pr", "create", "-R", w.repoSlug, "--head", head, "--base", base, "--title", title, "--body", body, "--draft")
	number, err := parsePRURLNumber(created.out, w.repoSlug)
	if err != nil {
		t.Fatalf("step %s: %v\n%s", step, err, formatSafeOutput(created.out, w.secrets))
	}
	n := strconv.Itoa(number)
	pull := func() restPull {
		var p restPull
		w.mustREST(t, step, http.MethodGet, "/pulls/"+n, nil, http.StatusOK, &p)
		return p
	}
	if p := pull(); !p.Draft || p.State != "open" || p.Title != title || p.Body != body || p.Head.Ref != head || p.Base.Ref != base {
		t.Fatalf("step %s: created pull request %+v", step, p)
	}
	w.cleaner.recordPRNumber(t, prID, number)

	// Edit title and body (keeping titlePrefix so ownership checks stay valid).
	title, body = titlePrefix+" (edited)", "Edited through gw gh pr edit."
	w.gw(t, step, w.wsDir, "gh", "pr", "edit", n, "-R", w.repoSlug, "--title", title, "--body", body)
	if p := pull(); p.Title != title || p.Body != body {
		t.Fatalf("step %s: after pr edit %+v, want %q / %q", step, p, title, body)
	}

	// Comment.
	comment := "gw-canary pr comment " + w.ns.nonce
	if out := w.out(t, step, w.wsDir, "gh", "pr", "comment", n, "-R", w.repoSlug, "--body", comment); !strings.Contains(out, "/pull/"+n+"#issuecomment-") {
		t.Fatalf("step %s: pr comment printed %q", step, out)
	}
	var comments []restComment
	w.mustREST(t, step, http.MethodGet, "/issues/"+n+"/comments", nil, http.StatusOK, &comments)
	if len(comments) != 1 || comments[0].Body != comment {
		t.Fatalf("step %s: pull request comments %+v, want %q", step, comments, comment)
	}

	// Reviews: a comment review is accepted; GitHub forbids the token's
	// account approving or requesting changes on its own pull request, and
	// gw gh reports that as a typed 422 upstream_rejected refusal.
	review := "gw-canary pr review " + w.ns.nonce
	w.gw(t, step, w.wsDir, "gh", "pr", "review", n, "-R", w.repoSlug, "--comment", "-b", review)
	for _, args := range [][]string{{"--approve"}, {"--request-changes", "-b", "needs work"}} {
		res := w.gwRun(t, w.wsDir, append([]string{"gh", "pr", "review", n, "-R", w.repoSlug}, args...)...)
		if got := ghOutcomeOf(res); got != (ghOutcome{Exit: 1, Status: http.StatusUnprocessableEntity, Code: "upstream_rejected"}) || res.out != "" {
			t.Fatalf("step %s: gw gh pr review %v on own pull request: ended %+v, want 422 upstream_rejected\nstderr:\n%s",
				step, args, got, formatSafeOutput(res.err, w.secrets))
		}
	}
	blankRes := w.gwRun(t, w.wsDir, "gh", "pr", "review", n, "-R", w.repoSlug, "--comment", "-b", "  ")
	if err := checkBlankReviewRefusal(blankRes, func() ([]restComment, error) {
		var listed []restComment
		_, err := w.rest(t.Context(), http.MethodGet, "/pulls/"+n+"/reviews", nil, http.StatusOK, &listed)
		return listed, err
	}); err != nil {
		t.Fatalf("step %s: %v", step, err)
	}
	var reviews []restComment
	w.mustREST(t, step, http.MethodGet, "/pulls/"+n+"/reviews", nil, http.StatusOK, &reviews)
	if len(reviews) != 1 || reviews[0].State != "COMMENTED" || reviews[0].Body != review {
		t.Fatalf("step %s: reviews %+v, want one COMMENTED %q", step, reviews, review)
	}

	// Draft to ready, close, reopen.
	w.gw(t, step, w.wsDir, "gh", "pr", "ready", n, "-R", w.repoSlug)
	if p := pull(); p.Draft {
		t.Fatalf("step %s: still a draft after pr ready", step)
	}
	w.gw(t, step, w.wsDir, "gh", "pr", "close", n, "-R", w.repoSlug)
	if p := pull(); p.State != "closed" || p.Merged {
		t.Fatalf("step %s: after pr close %+v", step, p)
	}
	w.gw(t, step, w.wsDir, "gh", "pr", "reopen", n, "-R", w.repoSlug)
	if p := pull(); p.State != "open" {
		t.Fatalf("step %s: after pr reopen %+v", step, p)
	}

	// Merge: a stale head SHA is refused, the current one merges into the throwaway base.
	eventually(t, step, "GitHub did not compute mergeability", func() bool {
		p := pull()
		return p.Mergeable != nil && *p.Mergeable && p.Head.SHA == amended
	})
	if res := w.gwRun(t, w.wsDir, "gh", "pr", "merge", n, "-R", w.repoSlug, "--squash", "--match-head-commit", first); res.code != 1 || res.out != "" || res.err != staleHeadMergeErr {
		t.Fatalf("step %s: merge with the stale head %s: exit %d, want 1 and %q\nstderr:\n%s",
			step, first, res.code, staleHeadMergeErr, formatSafeOutput(res.err, w.secrets))
	}
	if p := pull(); p.Merged {
		t.Fatalf("step %s: stale-head merge merged the pull request", step)
	}
	w.gw(t, step, w.wsDir, "gh", "pr", "merge", n, "-R", w.repoSlug, "--squash", "--match-head-commit", amended)
	merged := pull()
	if !merged.Merged || merged.MergeCommitSHA == nil {
		t.Fatalf("step %s: after pr merge %+v", step, merged)
	}
	w.cleaner.addExpectedRefSHA(t, "heads/"+base, *merged.MergeCommitSHA)
	w.cleaner.retirePR(t, prID)
	eventually(t, step, "throwaway base does not point at the squash merge", func() bool {
		return w.refSHA(t, step, "heads/"+base) == *merged.MergeCommitSHA
	})

	// Conditionally delete both throwaway branches (head and base) through gw git
	// pinned to their expected tips so a replacement tip can never be removed.
	w.gw(t, step, cd, "git", "push",
		"--force-with-lease=refs/heads/"+head+":"+amended,
		"--force-with-lease=refs/heads/"+base+":"+*merged.MergeCommitSHA,
		"origin", ":refs/heads/"+head, ":refs/heads/"+base)
	eventually(t, step, "throwaway branches still exist after conditional delete", func() bool {
		return w.refSHA(t, step, "heads/"+head) == "" && w.refSHA(t, step, "heads/"+base) == ""
	})
	w.cleaner.retireRef(t, "heads/"+head)
	w.cleaner.retireRef(t, "heads/"+base)

	// Second lightweight merge WITHOUT --match-head-commit so gw reads the PR
	// head SHA through the gateway (pr-view-ci regression across all tokens).
	w.mergeWithoutHeadSHA(t, defaultTip)
}

// mergeWithoutHeadSHA opens a throwaway PR and merges it with
// `gw gh pr merge --squash` and NO `--match-head-commit`, exercising the
// gateway's internal PR head-SHA lookup across all token profiles.
func (w realGitHubWrites) mergeWithoutHeadSHA(t *testing.T, defaultTip string) {
	t.Helper()
	const step = "pr-merge-no-head-sha"
	cd := w.cloneDir
	base := w.ns.branch("mergebase")
	head := w.ns.branch("mergehead")
	titlePrefix := w.ns.prTitlePrefix() + " merge-no-sha"
	prID := "pr-nosha-" + w.ns.nonce
	w.cleaner.preparePR(t, prID, head, base, titlePrefix)
	w.cleaner.prepareRef(t, "heads/"+base, prID, true, defaultTip)

	w.gw(t, step, cd, "git", "push", "origin", defaultTip+":refs/heads/"+base)
	w.git(t, step, cd, "checkout", "--detach", defaultTip)
	if err := os.WriteFile(filepath.Join(cd, canaryWriteFile), []byte("gw-canary merge-no-sha "+w.ns.nonce+"\n"), 0o600); err != nil {
		t.Fatalf("step %s: %v", step, err)
	}
	w.git(t, step, cd, "add", canaryWriteFile)
	w.gw(t, step, cd, "git", "commit", "-m", "gw-canary merge-no-sha "+w.ns.nonce)
	tip := w.plain(t, step, cd, "rev-parse", "HEAD")
	w.cleaner.prepareRef(t, "heads/"+head, prID, false, tip)
	w.gw(t, step, cd, "git", "push", "origin", "HEAD:refs/heads/"+head)
	eventually(t, step, "merge-no-sha branches were not created", func() bool {
		return w.refSHA(t, step, "heads/"+head) == tip && w.refSHA(t, step, "heads/"+base) == defaultTip
	})

	created := w.gw(t, step, w.wsDir, "gh", "pr", "create", "-R", w.repoSlug, "--head", head, "--base", base,
		"--title", titlePrefix, "--body", "Opened, merged without --match-head-commit, and deleted by the real-GitHub e2e test.")
	number, err := parsePRURLNumber(created.out, w.repoSlug)
	if err != nil {
		t.Fatalf("step %s: %v\n%s", step, err, formatSafeOutput(created.out, w.secrets))
	}
	n := strconv.Itoa(number)
	pull := func() restPull {
		var p restPull
		w.mustREST(t, step, http.MethodGet, "/pulls/"+n, nil, http.StatusOK, &p)
		return p
	}
	if p := pull(); p.Head.Ref != head || p.Base.Ref != base || p.Title != titlePrefix {
		t.Fatalf("step %s: created pull request %+v", step, p)
	}
	w.cleaner.recordPRNumber(t, prID, number)
	eventually(t, step, "GitHub did not compute mergeability", func() bool {
		p := pull()
		return p.Mergeable != nil && *p.Mergeable && p.Head.SHA == tip
	})
	res := w.gwRun(t, w.wsDir, "gh", "pr", "merge", n, "-R", w.repoSlug, "--squash")
	if res.code == nativeGHStubExit || res.code != 0 || res.out != "" || res.err != "" {
		t.Fatalf("step %s: gw gh pr merge %s --squash ended code=%d, want exit 0 empty output\nstdout:\n%s\nstderr:\n%s",
			step, n, res.code, formatSafeOutput(res.out, w.secrets), formatSafeOutput(res.err, w.secrets))
	}
	merged := pull()
	if !merged.Merged || merged.MergeCommitSHA == nil {
		t.Fatalf("step %s: after pr merge %+v", step, merged)
	}
	w.cleaner.addExpectedRefSHA(t, "heads/"+base, *merged.MergeCommitSHA)
	w.cleaner.retirePR(t, prID)
	eventually(t, step, "merge-no-sha base does not point at the squash merge", func() bool {
		return w.refSHA(t, step, "heads/"+base) == *merged.MergeCommitSHA
	})
	w.gw(t, step, cd, "git", "push",
		"--force-with-lease=refs/heads/"+head+":"+tip,
		"--force-with-lease=refs/heads/"+base+":"+*merged.MergeCommitSHA,
		"origin", ":refs/heads/"+head, ":refs/heads/"+base)
	eventually(t, step, "merge-no-sha branches still exist after conditional delete", func() bool {
		return w.refSHA(t, step, "heads/"+head) == "" && w.refSHA(t, step, "heads/"+base) == ""
	})
	w.cleaner.retireRef(t, "heads/"+head)
	w.cleaner.retireRef(t, "heads/"+base)
}

// issueWrites registers marker-based recovery BEFORE creating a run-owned
// throwaway issue, verifies its exact identity (non-PR, title, body marker,
// author) before mutating or storing its number, then comments, closes as not
// planned, reopens, closes as completed, and retires the inventory entry.
func (w realGitHubWrites) issueWrites(t *testing.T) {
	const step = "issue-writes"
	title := w.ns.issueTitle()
	marker := w.ns.issueBodyMarker()
	body := "Opened and closed by the real-GitHub e2e test.\n\n" + marker

	// Register recovery by unique marker BEFORE creating the issue so even a
	// failed or malformed CLI response recovers and closes the exact created issue.
	w.cleaner.prepareIssue(t, title, marker)

	created := strings.Split(w.out(t, step, w.wsDir, "gh", "issue", "create", "-R", w.repoSlug, "--title", title, "--body", body), "\n")
	out := created[len(created)-1]
	prefix := "https://github.com/" + w.repoSlug + "/issues/"
	if !strings.HasPrefix(strings.ToLower(out), strings.ToLower(prefix)) {
		t.Fatalf("step %s: issue create printed %q", step, out)
	}
	n := out[len(prefix):]
	num, err := strconv.Atoi(n)
	if err != nil || num <= 0 {
		t.Fatalf("step %s: issue create printed %q", step, out)
	}

	type restIssue struct {
		restIssueIdentity
		StateReason string
	}
	issue := func() restIssue {
		var raw json.RawMessage
		w.mustREST(t, step, http.MethodGet, "/issues/"+n, nil, http.StatusOK, &raw)
		id, err := validateIssueResponse(raw, num)
		if err != nil {
			t.Fatalf("step %s: validate issue #%d: %v", step, num, err)
		}
		var extra struct {
			StateReason *string `json:"state_reason"`
		}
		if err := decodeStrictJSONObject(raw, &extra); err != nil {
			t.Fatalf("step %s: decode issue #%d state_reason: %v", step, num, err)
		}
		sr := ""
		if extra.StateReason != nil {
			sr = *extra.StateReason
		}
		return restIssue{restIssueIdentity: id, StateReason: sr}
	}
	reason := func(is restIssue) string {
		return is.StateReason
	}
	// Verify exact identity (non-PR, title, body marker, author) BEFORE
	// recording the issue number or mutating it.
	is := issue()
	if !is.matches(title, marker, w.author) || is.Body != body || is.State != "open" {
		t.Fatalf("step %s: created issue #%d failed identity check (isPR=%v, state=%q, author=%q, title=%q)",
			step, num, is.IsPullRequest, is.State, is.UserLogin, is.Title)
	}
	w.cleaner.recordIssueNumber(t, marker, num)

	comment := "gw-canary issue comment " + w.ns.nonce
	if out := w.out(t, step, w.wsDir, "gh", "issue", "comment", n, "-R", w.repoSlug, "--body", comment); !strings.Contains(out, "/issues/"+n+"#issuecomment-") {
		t.Fatalf("step %s: issue comment printed %q", step, out)
	}
	var comments []restComment
	w.mustREST(t, step, http.MethodGet, "/issues/"+n+"/comments", nil, http.StatusOK, &comments)
	if len(comments) != 1 || comments[0].Body != comment {
		t.Fatalf("step %s: issue comments %+v, want %q", step, comments, comment)
	}
	w.gw(t, step, w.wsDir, "gh", "issue", "close", n, "-R", w.repoSlug, "--reason", "not planned")
	if is := issue(); is.State != "closed" || reason(is) != "not_planned" {
		t.Fatalf("step %s: after close --reason 'not planned': %s %s", step, is.State, reason(is))
	}
	w.gw(t, step, w.wsDir, "gh", "issue", "reopen", n, "-R", w.repoSlug)
	if is := issue(); is.State != "open" || reason(is) != "reopened" {
		t.Fatalf("step %s: after reopen: %s %s", step, is.State, reason(is))
	}
	w.gw(t, step, w.wsDir, "gh", "issue", "close", n, "-R", w.repoSlug)
	if is := issue(); is.State != "closed" || reason(is) != "completed" {
		t.Fatalf("step %s: after close: %s %s", step, is.State, reason(is))
	}
	w.cleaner.retireIssue(t, marker)
}

// rerunAndWatch reruns the probe workflow run through gw gh and watches the
// new attempt to completion.
func (w realGitHubWrites) rerunAndWatch(t *testing.T) {
	const step = "run-rerun"
	run, err := waitForProbeRun(t.Context(), w.api, githubpolicy.DefaultGitHubAPIBaseURL, w.token, w.repoSlug, realGitHubProbeBranch, w.probeTip, 4*time.Minute, 5*time.Second)
	if err != nil {
		t.Fatalf("step %s: %v", step, err)
	}
	id := strconv.FormatInt(run.ID, 10)
	type restRun struct {
		RunAttempt int    `json:"run_attempt"`
		Status     string `json:"status"`
		Conclusion string `json:"conclusion"`
		CreatedAt  string `json:"created_at"`
	}
	get := func() restRun {
		var r restRun
		w.mustREST(t, step, http.MethodGet, "/actions/runs/"+id, nil, http.StatusOK, &r)
		return r
	}
	before := get()
	if res := w.gwRun(t, w.wsDir, "gh", "run", "rerun", id, "-R", w.repoSlug); res.code != 0 {
		t.Fatalf("step %s: gw gh run rerun %s: exit %d; GitHub lists attempt %d %s/%s created %s\nstdout:\n%s\nstderr:\n%s",
			step, id, res.code, before.RunAttempt, before.Status, before.Conclusion, before.CreatedAt,
			formatSafeOutput(res.out, w.secrets), formatSafeOutput(res.err, w.secrets))
	}
	eventually(t, step, "rerun did not start a new attempt", func() bool { return get().RunAttempt > before.RunAttempt })
	watched := w.gw(t, step, w.wsDir, "gh", "run", "watch", id, "-R", w.repoSlug, "--exit-status", "-i", "5")
	after := get()
	if after.RunAttempt != before.RunAttempt+1 || after.Status != "completed" || after.Conclusion != "success" {
		t.Fatalf("step %s: after rerun and watch, run %s is attempt %d %s/%s, want attempt %d completed/success\n%s",
			step, id, after.RunAttempt, after.Status, after.Conclusion, before.RunAttempt+1, formatSafeOutput(watched.out, w.secrets))
	}
}

// gitShapes pulls, clones shallow and partial, pushes and deletes a run-owned
// tag, and clones a submodule, all through gw git and the gateway's relay.
func (w realGitHubWrites) gitShapes(t *testing.T) {
	const step = "git-shapes"
	cloneURL := "https://github.com/" + w.repoSlug + ".git"
	dir := func(name string) string { return filepath.Join(w.root, "shapes-"+name) }

	// Pull: a clone one commit behind fast-forwards.
	pullDir := dir("pull")
	w.gw(t, step, w.wsDir, "git", "clone", "--branch", w.heartbeatBranch, cloneURL, pullDir)
	w.git(t, step, pullDir, "reset", "--hard", "HEAD~1")
	w.gw(t, step, pullDir, "git", "pull", "--ff-only", "origin", w.heartbeatBranch)
	if got := w.plain(t, step, pullDir, "rev-parse", "HEAD"); got != w.pushedOID {
		t.Fatalf("step %s: after pull HEAD = %s, want %s", step, got, w.pushedOID)
	}

	// Shallow clone, deepen, unshallow.
	full := w.plain(t, step, w.cloneDir, "rev-list", "--count", w.pushedOID)
	shallow := dir("shallow")
	w.gw(t, step, w.wsDir, "git", "clone", "--depth", "1", "--branch", w.heartbeatBranch, cloneURL, shallow)
	if s, head, count := w.plain(t, step, shallow, "rev-parse", "--is-shallow-repository"), w.plain(t, step, shallow, "rev-parse", "HEAD"), w.plain(t, step, shallow, "rev-list", "--count", "HEAD"); s != "true" || head != w.pushedOID || count != "1" {
		t.Fatalf("step %s: --depth 1 clone shallow=%s HEAD=%s count=%s", step, s, head, count)
	}
	w.gw(t, step, shallow, "git", "fetch", "--deepen", "1", "origin", w.heartbeatBranch)
	if count := w.plain(t, step, shallow, "rev-list", "--count", "HEAD"); count != "2" {
		t.Fatalf("step %s: after --deepen 1 count = %s, want 2", step, count)
	}
	w.gw(t, step, shallow, "git", "fetch", "--unshallow", "origin")
	if s, count := w.plain(t, step, shallow, "rev-parse", "--is-shallow-repository"), w.plain(t, step, shallow, "rev-list", "--count", "HEAD"); s != "false" || count != full {
		t.Fatalf("step %s: after --unshallow shallow=%s count=%s, want false and %s", step, s, count, full)
	}

	// Partial clone: README.md is missing until read through gw git.
	partial := dir("partial")
	w.gw(t, step, w.wsDir, "git", "clone", "--filter=blob:none", "--no-checkout", "--branch", w.heartbeatBranch, cloneURL, partial)
	blob := w.plain(t, step, w.cloneDir, "rev-parse", w.pushedOID+":README.md")
	if missing := w.plain(t, step, partial, "rev-list", "--objects", "--missing=print", "HEAD"); !strings.Contains(missing, "?"+blob) {
		t.Fatalf("step %s: partial clone already has README.md blob %s:\n%s", step, blob, missing)
	}
	if got := w.gw(t, step, partial, "git", "show", "HEAD:README.md").out; got != w.readmeBody {
		t.Fatalf("step %s: lazy-fetched README.md = %q, want %q", step, got, w.readmeBody)
	}
	w.gw(t, step, partial, "git", "reset", "--hard", "HEAD")
	if b, err := os.ReadFile(filepath.Join(partial, "README.md")); err != nil || string(b) != w.readmeBody {
		t.Fatalf("step %s: partial checkout README.md = (%q, %v)", step, b, err)
	}

	// Record the actual signed tag object before pushing the new ref.
	tag := w.ns.tag()
	w.gw(t, step, w.cloneDir, "git", "tag", "-s", tag, "-m", "gw-canary signed tag "+w.ns.nonce, w.pushedOID)
	tagOID := strings.TrimSpace(w.plain(t, step, w.cloneDir, "rev-parse", "refs/tags/"+tag))
	if len(tagOID) != 40 || tagOID == w.pushedOID {
		t.Fatalf("step %s: unexpected signed tag object SHA %q (commit %s)", step, tagOID, w.pushedOID)
	}
	w.git(t, step, w.cloneDir, "-c", "gpg.ssh.allowedSignersFile="+w.allowedSigners, "verify-tag", tag)
	w.gw(t, step, w.cloneDir, "git", "-c", "gpg.ssh.allowedSignersFile="+w.allowedSigners, "verify-tag", tag)
	w.cleaner.prepareRef(t, "tags/"+tag, "", false, tagOID)
	w.gw(t, step, w.cloneDir, "git", "push", "origin", "refs/tags/"+tag)
	eventually(t, step, "pushed signed tag is not on GitHub", func() bool { return w.refSHA(t, step, "tags/"+tag) == tagOID })
	if err := verifyGitHubTagSignature(t.Context(), w.api, githubpolicy.DefaultGitHubAPIBaseURL, w.token, w.repoSlug, tagOID, w.pushedOID, 15*time.Second, 1*time.Second); err != nil {
		t.Fatalf("step %s: verify signed tag on GitHub: %v", step, err)
	}
	w.gw(t, step, w.cloneDir, "git", "push", "--force-with-lease=refs/tags/"+tag+":"+tagOID, "origin", ":refs/tags/"+tag)
	eventually(t, step, "deleted tag is still on GitHub", func() bool { return w.refSHA(t, step, "tags/"+tag) == "" })
	w.cleaner.retireRef(t, "tags/"+tag)

	// Submodule: a long-lived branch adds the canary as its own submodule.
	if w.refSHA(t, step, "heads/"+canarySubmoduleBranch) == "" {
		work := dir("submodule-add")
		w.gw(t, step, w.wsDir, "git", "clone", "--branch", w.defaultBranch, cloneURL, work)
		w.git(t, step, work, "checkout", "-b", canarySubmoduleBranch)
		for _, key := range []string{"user.name", "user.email", "gpg.format", "user.signingKey", "commit.gpgSign"} {
			w.git(t, step, work, "config", key, w.plain(t, step, w.cloneDir, "config", "--get", key))
		}
		w.gw(t, step, work, "git", "submodule", "add", cloneURL, canarySubmodulePath)
		w.gw(t, step, work, "git", "commit", "-m", "gw-canary submodule probe")
		w.gw(t, step, work, "git", "push", "origin", "HEAD:refs/heads/"+canarySubmoduleBranch)
	}
	recursed := dir("submodule")
	w.gw(t, step, w.wsDir, "git", "clone", "--recurse-submodules", "--branch", canarySubmoduleBranch, cloneURL, recursed)
	gitlink := strings.Fields(w.plain(t, step, recursed, "ls-tree", "HEAD", canarySubmodulePath))
	if len(gitlink) != 4 || gitlink[1] != "commit" {
		t.Fatalf("step %s: %s is not a submodule: %q", step, canarySubmodulePath, gitlink)
	}
	if got := w.plain(t, step, filepath.Join(recursed, canarySubmodulePath), "rev-parse", "HEAD"); got != gitlink[2] {
		t.Fatalf("step %s: submodule HEAD = %s, want %s", step, got, gitlink[2])
	}
	shallowSub := dir("submodule-shallow")
	w.gw(t, step, w.wsDir, "git", "clone", "--branch", canarySubmoduleBranch, cloneURL, shallowSub)
	w.gw(t, step, shallowSub, "git", "submodule", "update", "--init", "--depth", "1")
	subDir := filepath.Join(shallowSub, canarySubmodulePath)
	if got, count := w.plain(t, step, subDir, "rev-parse", "HEAD"), w.plain(t, step, subDir, "rev-list", "--count", "HEAD"); got != gitlink[2] || count != "1" {
		t.Fatalf("step %s: shallow submodule HEAD=%s count=%s, want %s and 1", step, got, count, gitlink[2])
	}
}
