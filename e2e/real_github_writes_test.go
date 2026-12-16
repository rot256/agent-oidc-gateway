//go:build e2e

package e2e_test

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
)

const (
	canaryWriteBranchPrefix = expectedCanaryBranchPrefix + "write-"
	// canarySubmoduleBranch holds a commit adding the canary repository as
	// its own submodule (path canarySubmodulePath).
	canarySubmoduleBranch = expectedCanaryBranchPrefix + "submodule-probe"
	canarySubmodulePath   = "self"
	// canaryTagPrefix is the tag namespace the canary rule allows (with
	// delete).
	canaryTagPrefix = "canary-probe/"
)

// realGitHubWrites is what the write steps of TestRealGitHubE2E use.
type realGitHubWrites struct {
	repoSlug        string
	defaultBranch   string
	heartbeatBranch string
	pushedOID       string
	readmeBody      string
	ns              canaryRunNamespace
	root            string
	wsDir           string
	cloneDir        string
	allowedSigners  string
	api             *http.Client
	token           string
	cleaner         canaryCleaner
	gw              func(t *testing.T, step, dir string, args ...string) commandResult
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

func (w realGitHubWrites) plain(t *testing.T, step, dir string, args ...string) string {
	t.Helper()
	return strings.TrimSpace(w.git(t, step, dir, args...).out)
}

// gitShapes pulls, clones shallow and partial, pushes and deletes a run-owned
// tag, and clones a submodule, all through bx git and Baxter's relay.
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

	// Partial clone: README.md is missing until read through bx git.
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
