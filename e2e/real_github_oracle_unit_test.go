//go:build e2e

package e2e_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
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
)

// TestSafeReportingAndFilteredParentEnv verifies minimal Baxter environment
// isolation, complete secret markers, secret withholding, URL query redaction,
// and line/total bounds in failure diagnostics.
func TestSafeReportingAndFilteredParentEnv(t *testing.T) {
	t.Setenv("GW_E2E_GITHUB_TOKEN", "secret_ambient_fg")
	t.Setenv("GW_E2E_GITHUB_PAT", "secret_ambient_broad")
	t.Setenv("GH_TOKEN", "secret_ambient_gh")
	gwEnv := realGitHubGatewayEnv("/tmp/home", "/tmp/tmp", "/tmp/ca.pem")
	for _, kv := range gwEnv {
		for _, forbidden := range []string{"secret_ambient", "GW_E2E_GITHUB_", "GH_TOKEN="} {
			if strings.Contains(kv, forbidden) {
				t.Fatalf("realGitHubGatewayEnv inherited forbidden entry %q", kv)
			}
		}
	}

	parent := []string{
		"PATH=/usr/bin",
		"HOME=/tmp/home",
		"GW_E2E_GITHUB_TOKEN=secret_fg",
		"GW_E2E_GITHUB_PAT=secret_broad",
		"GW_E2E_GITHUB_PAT_NOPROJECT=secret_noproj",
		"GW_E2E_GITHUB_SSH_KEY=secret_ssh",
		"GW_E2E_SIGNING_KEY=secret_sign",
		"GW_E2E_CLEANUP_MANIFEST=/tmp/manifest.json",
		"GH_TOKEN=secret_gh",
		"GITHUB_TOKEN=secret_github",
		"SOPS_AGE_KEY=secret_age",
		"SOPS_AGE_KEY_FILE=/tmp/age",
		"E2E_LOG_DIR=/tmp/logs",
		"LC_ALL=C",
	}
	gotEnv := filteredParentEnv(parent)
	wantEnv := []string{"PATH=/usr/bin", "HOME=/tmp/home", "LC_ALL=C"}
	if !slices.Equal(gotEnv, wantEnv) {
		t.Fatalf("filteredParentEnv = %v, want %v", gotEnv, wantEnv)
	}

	markers := allCanarySecretMarkers(realGitHubEnvConfig{
		githubToken:        "tok_fg",
		githubPAT:          "tok_broad",
		githubPATNoProject: "tok_np",
		githubSSHKeyPEM:    "ssh_pem",
		signingKeyPEM:      "sign_pem",
	}, "enrolled_tok")
	for _, want := range []string{"tok_fg", "tok_broad", "tok_np", "ssh_pem", "sign_pem", "enrolled_tok", "BEGIN OPENSSH PRIVATE KEY", "AGE-SECRET-KEY-"} {
		if !slices.Contains(markers, want) {
			t.Errorf("allCanarySecretMarkers missing %q", want)
		}
	}

	const sentinel = "ghp_SyntheticFailureSentinel987654321"
	secrets := []string{sentinel}
	wantRes := commandResult{
		code: 1,
		out:  "clean line\nhttps://pipelines.actions.githubusercontent.com/dl/log.zip?sv=2025&sig=SuperSignedSig123\n",
		err:  "fatal: bearer " + sentinel + " failed\n",
	}
	gotRes := commandResult{
		code: 1,
		out:  "clean line\nhttps://pipelines.actions.githubusercontent.com/dl/log.zip?sv=2025&sig=OtherSignedSig456\n",
		err:  "different error\n",
	}
	diff := formatSafeCommandDiff(wantRes, gotRes, secrets)
	if strings.Contains(diff, sentinel) {
		t.Fatalf("formatSafeCommandDiff leaked secret sentinel:\n%s", diff)
	}
	if strings.Contains(diff, "SuperSignedSig123") || strings.Contains(diff, "OtherSignedSig456") {
		t.Fatalf("formatSafeCommandDiff leaked URL query string:\n%s", diff)
	}
	if !strings.Contains(diff, "?<redacted-query>") || !strings.Contains(diff, "withheld") {
		t.Fatalf("formatSafeCommandDiff did not redact URL query and withhold secret:\n%s", diff)
	}

	huge := strings.Repeat("x", 2000) + "\n"
	safeHuge := formatSafeOutput(huge, secrets)
	if len(safeHuge) > 400 || !strings.Contains(safeHuge, "truncated") {
		t.Fatalf("formatSafeOutput did not bound huge line: len=%d %q", len(safeHuge), safeHuge)
	}
	if safeSec := formatSafeOutput("oops "+sentinel, secrets); strings.Contains(safeSec, sentinel) || !strings.Contains(safeSec, "withheld") {
		t.Fatalf("formatSafeOutput did not withhold secret: %q", safeSec)
	}
}

func TestVerifyRealGitHubTokenProfiles(t *testing.T) {
	const (
		repo = "gw-test-user/GW-Canary"
		sha  = "0123456789abcdef0123456789abcdef01234567"
	)
	type tokenSpec struct {
		hasHeader   bool
		oauthScopes string
		checksCode  int
		rateLimited bool
	}
	var (
		mu    sync.Mutex
		specs map[string]tokenSpec
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		mu.Lock()
		sp, ok := specs[tok]
		mu.Unlock()
		if !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if sp.hasHeader {
			w.Header().Set("X-OAuth-Scopes", sp.oauthScopes)
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/repos/" + repo:
			_, _ = w.Write([]byte(`{"full_name":"gw-test-user/GW-Canary"}`))
		case "/repos/" + repo + "/commits/" + sha + "/check-runs":
			if sp.rateLimited {
				w.Header().Set("X-RateLimit-Remaining", "0")
				w.Header().Set("X-RateLimit-Reset", "1900000000")
			}
			w.WriteHeader(sp.checksCode)
			_, _ = w.Write([]byte(`{"total_count":1}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	run := func(s map[string]tokenSpec, headSHA, fg, broad, noproj string) error {
		mu.Lock()
		specs = s
		mu.Unlock()
		return verifyRealGitHubTokenProfiles(t.Context(), srv.Client(), srv.URL, repo, headSHA, fg, broad, noproj)
	}

	valid := func() map[string]tokenSpec {
		return map[string]tokenSpec{
			"fg_tok":     {hasHeader: false, checksCode: http.StatusForbidden},
			"broad_tok":  {hasHeader: true, oauthScopes: "repo, workflow, project, read:org", checksCode: http.StatusOK},
			"noproj_tok": {hasHeader: true, oauthScopes: "repo, workflow", checksCode: http.StatusOK},
		}
	}

	if err := run(valid(), sha, "fg_tok", "broad_tok", "noproj_tok"); err != nil {
		t.Fatalf("valid profiles rejected: %v", err)
	}

	// Empty default branch SHA must fail immediately (never silently skipping checks probes).
	if err := run(valid(), "", "fg_tok", "broad_tok", "noproj_tok"); err == nil || !strings.Contains(err.Error(), "head SHA is empty") {
		t.Fatalf("empty headSHA err = %v, want empty SHA error", err)
	}

	for _, tc := range []struct {
		name              string
		mutate            func(map[string]tokenSpec)
		fg, broad, noproj string
		wantSubstr        string
	}{
		{
			name: "duplicate-tokens", fg: "broad_tok", broad: "broad_tok", noproj: "noproj_tok",
			wantSubstr: "distinct",
		},
		{
			name: "classic-in-fine-grained-slot", fg: "fg_tok", broad: "broad_tok", noproj: "noproj_tok",
			mutate: func(m map[string]tokenSpec) {
				m["fg_tok"] = tokenSpec{hasHeader: true, oauthScopes: "repo", checksCode: http.StatusForbidden}
			},
			wantSubstr: "X-OAuth-Scopes",
		},
		{
			name: "fine-grained-reads-checks", fg: "fg_tok", broad: "broad_tok", noproj: "noproj_tok",
			mutate:     func(m map[string]tokenSpec) { m["fg_tok"] = tokenSpec{hasHeader: false, checksCode: http.StatusOK} },
			wantSubstr: "unexpectedly read check runs",
		},
		{
			name: "fine-grained-403-rate-limit-not-missing-checks", fg: "fg_tok", broad: "broad_tok", noproj: "noproj_tok",
			mutate: func(m map[string]tokenSpec) {
				m["fg_tok"] = tokenSpec{hasHeader: false, checksCode: http.StatusForbidden, rateLimited: true}
			},
			wantSubstr: "rate limit",
		},
		{
			name: "broad-read-project-only-rejected", fg: "fg_tok", broad: "broad_tok", noproj: "noproj_tok",
			mutate: func(m map[string]tokenSpec) {
				m["broad_tok"] = tokenSpec{hasHeader: true, oauthScopes: "repo, workflow, read:project, read:org", checksCode: http.StatusOK}
			},
			wantSubstr: "project",
		},
		{
			name: "broad-discussion-instead-of-org-rejected", fg: "fg_tok", broad: "broad_tok", noproj: "noproj_tok",
			mutate: func(m map[string]tokenSpec) {
				m["broad_tok"] = tokenSpec{hasHeader: true, oauthScopes: "repo, workflow, project, read:discussion", checksCode: http.StatusOK}
			},
			wantSubstr: "read:org",
		},
		{
			name: "noproject-has-project", fg: "fg_tok", broad: "broad_tok", noproj: "noproj_tok",
			mutate: func(m map[string]tokenSpec) {
				m["noproj_tok"] = tokenSpec{hasHeader: true, oauthScopes: "repo, workflow, project", checksCode: http.StatusOK}
			},
			wantSubstr: "must equal",
		},
		{
			name: "noproject-has-extra-unrelated-scope", fg: "fg_tok", broad: "broad_tok", noproj: "noproj_tok",
			mutate: func(m map[string]tokenSpec) {
				m["noproj_tok"] = tokenSpec{hasHeader: true, oauthScopes: "repo, workflow, gist", checksCode: http.StatusOK}
			},
			wantSubstr: "must equal",
		},
		{
			name: "swapped-broad-and-noproject", fg: "fg_tok", broad: "noproj_tok", noproj: "broad_tok",
			wantSubstr: "GW_E2E_GITHUB_PAT",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := valid()
			if tc.mutate != nil {
				tc.mutate(m)
			}
			err := run(m, sha, tc.fg, tc.broad, tc.noproj)
			if err == nil || !strings.Contains(err.Error(), tc.wantSubstr) {
				t.Fatalf("err = %v, want substring %q", err, tc.wantSubstr)
			}
			for _, tok := range []string{tc.fg, tc.broad, tc.noproj} {
				if strings.Contains(err.Error(), tok) {
					t.Fatalf("error echoed secret token %q: %v", tok, err)
				}
			}
		})
	}
}

// TestCompareRunLogStable verifies mid-pair archive transition retry and
// secret-safe failure on stable differing log lines.

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func mustLookPathGit(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("git")
	if err != nil {
		t.Fatalf("git not found on PATH: %v", err)
	}
	return p
}

// testBareGitRemote creates a real local bare Git repository under a temporary
// directory (accessible via file://<root>/<owner>/<repo>.git) seeded with three
// distinct commits so both Go and Python cleanup helpers execute real
// `git push --force-with-lease` ref deletions in unit tests.
type testBareGitRemote struct {
	gitBaseURL string
	bareDir    string
	sha1       string
	sha2       string
	shaBad     string
}

func newTestBareGitRemote(t *testing.T, repoSlug string) *testBareGitRemote {
	t.Helper()
	root := t.TempDir()
	owner, repo, ok := strings.Cut(repoSlug, "/")
	if !ok {
		t.Fatalf("invalid repoSlug %q", repoSlug)
	}
	bareDir := filepath.Join(root, owner, repo+".git")
	if err := os.MkdirAll(filepath.Dir(bareDir), 0o700); err != nil {
		t.Fatal(err)
	}
	runGit := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			"HOME=" + root,
			"LC_ALL=C",
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_AUTHOR_NAME=test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	runGit(root, "init", "--bare", "-q", bareDir)
	seedDir := filepath.Join(root, "seed")
	if err := os.Mkdir(seedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	runGit(seedDir, "init", "-q")
	commit := func(name, content string) string {
		if err := os.WriteFile(filepath.Join(seedDir, "f"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit(seedDir, "add", "f")
		runGit(seedDir, "commit", "-q", "-m", name)
		return runGit(seedDir, "rev-parse", "HEAD")
	}
	sha1 := commit("c1", "one\n")
	sha2 := commit("c2", "two\n")
	shaBad := commit("c3", "three\n")
	runGit(seedDir, "push", "-q", bareDir, sha1+":refs/heads/seed1", sha2+":refs/heads/seed2", shaBad+":refs/heads/seed3")
	for _, r := range []string{"refs/heads/seed1", "refs/heads/seed2", "refs/heads/seed3"} {
		runGit(bareDir, "update-ref", "-d", r)
	}
	return &testBareGitRemote{
		gitBaseURL: "file://" + root,
		bareDir:    bareDir,
		sha1:       sha1,
		sha2:       sha2,
		shaBad:     shaBad,
	}
}

func (b *testBareGitRemote) setRef(t *testing.T, ref, sha string) {
	t.Helper()
	cmd := exec.Command("git", "--git-dir", b.bareDir, "update-ref", "refs/"+ref, sha)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("update-ref refs/%s -> %s: %v\n%s", ref, sha, err, out)
	}
}

func (b *testBareGitRemote) refSHA(ref string) (string, bool) {
	cmd := exec.Command("git", "--git-dir", b.bareDir, "rev-parse", "--verify", "--quiet", "refs/"+ref)
	out, err := cmd.Output()
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(out)), true
}

func (b *testBareGitRemote) setPreReceiveRejectOnce(t *testing.T, markerPath string) {
	t.Helper()
	hookPath := filepath.Join(b.bareDir, "hooks", "pre-receive")
	script := fmt.Sprintf("#!/bin/sh\nif [ ! -f %q ]; then\n  touch %q\n  echo 'simulated transient push failure' >&2\n  exit 1\nfi\nexit 0\n", markerPath, markerPath)
	if err := os.WriteFile(hookPath, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
}

// TestExactInventoryCleanupGoAndPython exercises exact-inventory cleanup across
// BOTH Go cleanupInventory and Python scripts/cleanup-real-github-e2e.py:
//   - exclusive manifest reservation (O_CREATE|O_EXCL refuses same/different run reopens);
//   - lease-checked `git push --force-with-lease` ref deletion against a real bare Git
//     remote (forbidding unconditional REST DELETE, preserving TOCTOU replacement tips,
//     keeping refs pending when git_base_url is missing on both default and loopback APIs,
//     and discarding untrusted git output so raw/base64/non-UTF-8 bytes never decode or leak);
//   - PR identity checks requiring recorded base, head, author, title prefix, and exact
//     positive PR number on every numbered GET (before and after PATCH), rejecting
//     negative recorded numbers, unreadable heads, and missing/invalid search numbers;
//   - verified merged=true merge_commit_sha persistence across retries and rejection
//     of unmerged PR SHAs;
//   - stable paginated issue collection (101 issues -> closes #1 and #101) and
//     incomplete pagination failure on 20 full pages;
//   - per-stage Python subprocess & HTTP deadline enforcement and pending Projects draft retention.
func TestExactInventoryCleanupGoAndPython(t *testing.T) {
	const (
		token  = "ghp_exact_inventory_token"
		repo   = "gw-test-user/GW-Canary"
		author = "gw-test-user"
	)

	// Subtest 1 (r3 #9): Manifest reserves a new path exclusively via O_CREATE|O_EXCL.
	// Reopening the same path — even for the same run_id or before any fixture
	// registration — MUST fail without discarding existing entries.
	mPath := filepath.Join(t.TempDir(), "cleanup.json")
	m1, err := newCanaryCleanupManifest(mPath, "run-100a1", "https://api.github.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newCanaryCleanupManifest(mPath, "run-200a1", "https://api.github.com"); err == nil {
		t.Fatal("newCanaryCleanupManifest allowed reopening path before first registration with different run_id")
	}
	if _, err := newCanaryCleanupManifest(mPath, "run-100a1", "https://api.github.com"); err == nil {
		t.Fatal("newCanaryCleanupManifest allowed reopening path before first registration with same run_id")
	}
	m1.recordRef(t, manifestRefEntry{Repo: repo, TokenKind: tokenKindFineGrained, Ref: "heads/x", AbsentBeforeCreate: true, ExpectedSHAs: []string{"1111111111111111111111111111111111111111"}})
	if _, err := newCanaryCleanupManifest(mPath, "run-100a1", "https://api.github.com"); err == nil {
		t.Fatal("newCanaryCleanupManifest allowed reopening existing manifest with same run_id")
	}
	if _, err := newCanaryCleanupManifest(mPath, "run-200a1", "https://api.github.com"); err == nil {
		t.Fatal("newCanaryCleanupManifest allowed reopening existing manifest with different run_id")
	}
	rawM1, err := os.ReadFile(mPath)
	if err != nil || !strings.Contains(string(rawM1), `"heads/x"`) {
		t.Fatalf("existing manifest entry was lost after rejected reopens: err=%v raw=%s", err, rawM1)
	}

	// Subtest 2: Coordinated Go & Python test backed by a real bare Git remote
	// for PR-503 holding linked refs, changed tip SHA skipped, lease-checked
	// delete of unrelatedRef, and 101-issue stable pagination!
	runCoordinatedCase := func(t *testing.T, usePython bool) {
		t.Helper()
		const (
			blockedHead  = "agent/canary/write-run-700a1-fine-grained-0123456789abcdef-head"
			blockedBase  = "agent/canary/write-run-700a1-fine-grained-0123456789abcdef-base"
			changedRef   = "agent/canary/write-run-700a1-fine-grained-0123456789abcdef-collab"
			unrelatedRef = "tags/canary-probe/run-700a1-fine-grained-0123456789abcdef"
			retiredRef   = "heads/agent/canary/write-run-700a1-fine-grained-0123456789abcdef-retired"
			issueTitle   = "gw-canary write probe [run:700a1 token:fine-grained id:0123456789abcdef]"
			issueMarker  = "gw-canary-owner: run=700a1 token=fine-grained id=0123456789abcdef"
		)
		bare := newTestBareGitRemote(t, repo)
		bare.setRef(t, "heads/"+blockedHead, bare.sha1)
		bare.setRef(t, "heads/"+blockedBase, bare.sha1)
		bare.setRef(t, "heads/"+changedRef, bare.shaBad) // unexpected tip!
		bare.setRef(t, unrelatedRef, bare.sha2)
		bare.setRef(t, retiredRef, bare.sha1)

		var (
			mu           sync.Mutex
			closedIssues []int
			restDeletes  int
			openIssues   = make([]map[string]any, 0, 101)
		)
		// 101 open issues: #1 and #101 match (reproduces Astra finding E's shifting-page bug!).
		openIssues = append(openIssues, map[string]any{"number": 1, "state": "open", "title": issueTitle, "body": issueMarker, "user": map[string]any{"login": author}})
		for i := 2; i <= 100; i++ {
			openIssues = append(openIssues, map[string]any{"number": i, "state": "open", "title": "noise", "body": "noise", "user": map[string]any{"login": author}})
		}
		openIssues = append(openIssues, map[string]any{"number": 101, "state": "open", "title": issueTitle, "body": issueMarker, "user": map[string]any{"login": author}})

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+token {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			p := r.URL.Path
			switch {
			case r.Method == http.MethodGet && p == "/repos/"+repo+"/pulls":
				// Simulate transient 503 on PR lookup!
				http.Error(w, "service unavailable", http.StatusServiceUnavailable)
			case r.Method == http.MethodGet && strings.HasPrefix(p, "/repos/"+repo+"/git/ref/"):
				ref := strings.TrimPrefix(p, "/repos/"+repo+"/git/ref/")
				sha, ok := bare.refSHA(ref)
				if !ok {
					http.NotFound(w, r)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"ref": "refs/" + ref, "object": map[string]any{"sha": sha}})
			case r.Method == http.MethodDelete && strings.HasPrefix(p, "/repos/"+repo+"/git/refs/"):
				// Must NEVER issue unconditional REST DELETE!
				restDeletes++
				http.Error(w, "unconditional REST DELETE forbidden", http.StatusTeapot)
			case r.Method == http.MethodGet && p == "/repos/"+repo+"/issues":
				page, _ := strconv.Atoi(r.URL.Query().Get("page"))
				if page <= 0 {
					page = 1
				}
				var live []map[string]any
				for _, is := range openIssues {
					if is["state"] == "open" {
						live = append(live, is)
					}
				}
				start := (page - 1) * 100
				if start >= len(live) {
					_ = json.NewEncoder(w).Encode([]map[string]any{})
					return
				}
				end := min(start+100, len(live))
				_ = json.NewEncoder(w).Encode(live[start:end])
			case r.Method == http.MethodGet && strings.HasPrefix(p, "/repos/"+repo+"/issues/"):
				num, _ := strconv.Atoi(strings.TrimPrefix(p, "/repos/"+repo+"/issues/"))
				for _, is := range openIssues {
					if is["number"].(int) == num {
						_ = json.NewEncoder(w).Encode(is)
						return
					}
				}
				http.NotFound(w, r)
			case r.Method == http.MethodPatch && strings.HasPrefix(p, "/repos/"+repo+"/issues/"):
				num, _ := strconv.Atoi(strings.TrimPrefix(p, "/repos/"+repo+"/issues/"))
				for _, is := range openIssues {
					if is["number"].(int) == num {
						is["state"] = "closed"
						closedIssues = append(closedIssues, num)
						_ = json.NewEncoder(w).Encode(is)
						return
					}
				}
				http.NotFound(w, r)
			default:
				http.Error(w, "unexpected "+r.Method+" "+p, http.StatusTeapot)
			}
		}))
		defer srv.Close()

		mp := filepath.Join(t.TempDir(), "cleanup-coord.json")
		m, err := newCanaryCleanupManifestWithGit(mp, "700a1", srv.URL, bare.gitBaseURL)
		if err != nil {
			t.Fatal(err)
		}
		m.recordPR(t, manifestPREntry{
			ID: "pr-1", Repo: repo, TokenKind: tokenKindFineGrained,
			HeadBranch: blockedHead, BaseBranch: blockedBase,
			HeadRef: "heads/" + blockedHead, BaseRef: "heads/" + blockedBase,
			TitlePrefix: issueTitle, Author: author,
		})
		m.recordRef(t, manifestRefEntry{Repo: repo, TokenKind: tokenKindFineGrained, Ref: "heads/" + blockedHead, PRID: "pr-1", AbsentBeforeCreate: true, ExpectedSHAs: []string{bare.sha1}})
		m.recordRef(t, manifestRefEntry{Repo: repo, TokenKind: tokenKindFineGrained, Ref: "heads/" + blockedBase, PRID: "pr-1", AbsentBeforeCreate: true, ExpectedSHAs: []string{bare.sha1}})
		m.recordRef(t, manifestRefEntry{Repo: repo, TokenKind: tokenKindFineGrained, Ref: "heads/" + changedRef, AbsentBeforeCreate: true, ExpectedSHAs: []string{bare.sha1}})
		m.recordRef(t, manifestRefEntry{Repo: repo, TokenKind: tokenKindFineGrained, Ref: unrelatedRef, AbsentBeforeCreate: true, ExpectedSHAs: []string{bare.sha2}})
		m.recordRef(t, manifestRefEntry{Repo: repo, TokenKind: tokenKindFineGrained, Ref: retiredRef, AbsentBeforeCreate: true, ExpectedSHAs: []string{bare.sha1}, Retired: true})
		m.recordIssue(t, manifestIssueEntry{Repo: repo, TokenKind: tokenKindFineGrained, Title: issueTitle, BodyMarker: issueMarker, Author: author})

		rawManifest, err := os.ReadFile(mp)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(rawManifest), token) {
			t.Fatal("cleanup manifest stored raw token")
		}

		if usePython {
			scriptPath := filepath.Join("..", "scripts", "cleanup-real-github-e2e.py")
			cmd := exec.Command("python3", scriptPath, "--manifest", mp)
			cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GW_E2E_GITHUB_TOKEN=" + token}
			out, runErr := cmd.CombinedOutput()
			if runErr == nil {
				t.Fatalf("python cleanup unexpectedly exited 0 despite PR 503 and changed tip:\n%s", out)
			}
		} else {
			cleaner := canaryCleaner{
				api: srv.Client(), apiBaseURL: srv.URL, gitBaseURL: bare.gitBaseURL, token: token,
				tokenKind: tokenKindFineGrained, repoSlug: repo, author: author, manifest: m,
			}
			_, errs := cleaner.cleanupInventory(t.Context())
			if len(errs) < 3 {
				t.Fatalf("Go cleanupInventory errs = %v, want PR 503 + skipped refs + changed tip errors", errs)
			}
		}

		if restDeletes != 0 {
			t.Fatalf("unexpected unconditional REST DELETE calls: %d", restDeletes)
		}
		if _, ok := bare.refSHA(unrelatedRef); ok {
			t.Fatalf("unrelatedRef %s was not deleted via lease-checked push", unrelatedRef)
		}
		for _, kept := range []string{"heads/" + blockedHead, "heads/" + blockedBase, "heads/" + changedRef, retiredRef} {
			if _, ok := bare.refSHA(kept); !ok {
				t.Fatalf("ref %s was wrongly deleted", kept)
			}
		}
		if !slices.Equal(closedIssues, []int{1, 101}) {
			t.Fatalf("closedIssues = %v, want [1 101]", closedIssues)
		}
		var persisted canaryCleanupManifestData
		rawAfter, err := os.ReadFile(mp)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(rawAfter, &persisted); err != nil {
			t.Fatal(err)
		}
		for _, r := range persisted.Refs {
			if r.Ref == unrelatedRef && !r.Retired {
				t.Error("unrelatedRef was not retired after deletion")
			}
			if r.Ref == "heads/"+blockedHead && r.Retired {
				t.Error("blockedHead was wrongly retired")
			}
			if r.Ref == "heads/"+changedRef && r.Retired {
				t.Error("changedRef was wrongly retired")
			}
		}
	}

	t.Run("go-inventory-cleanup", func(t *testing.T) { runCoordinatedCase(t, false) })
	t.Run("python-inventory-cleanup", func(t *testing.T) { runCoordinatedCase(t, true) })

	// Subtest 3 (r4 #1): TOCTOU replacement race between GET /git/ref and
	// mutation MUST preserve the replacement tip in BOTH Go and Python, and
	// missing git_base_url (lease delete impossible) MUST keep the ref pending.
	runTOCTOUCase := func(t *testing.T, usePython bool) {
		t.Helper()
		const ref = "heads/agent/canary/write-run-705a1-fine-grained-0123456789abcdef-base"
		bare := newTestBareGitRemote(t, repo)
		bare.setRef(t, ref, bare.sha1)

		var (
			mu       sync.Mutex
			advanced bool
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			if r.Method == http.MethodGet && r.URL.Path == "/repos/"+repo+"/git/ref/"+ref {
				sha, ok := bare.refSHA(ref)
				if !ok {
					http.NotFound(w, r)
					return
				}
				// On first GET, report sha1 and IMMEDIATELY replace remote tip with shaBad!
				if !advanced {
					advanced = true
					bare.setRef(t, ref, bare.shaBad)
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"ref": "refs/" + ref, "object": map[string]any{"sha": sha}})
				return
			}
			http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, http.StatusTeapot)
		}))
		defer srv.Close()

		mp := filepath.Join(t.TempDir(), "toctou.json")
		m, err := newCanaryCleanupManifestWithGit(mp, "705a1", srv.URL, bare.gitBaseURL)
		if err != nil {
			t.Fatal(err)
		}
		m.recordRef(t, manifestRefEntry{Repo: repo, TokenKind: tokenKindFineGrained, Ref: ref, AbsentBeforeCreate: true, ExpectedSHAs: []string{bare.sha1}})

		if usePython {
			cmd := exec.Command("python3", filepath.Join("..", "scripts", "cleanup-real-github-e2e.py"), "--manifest", mp)
			cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GW_E2E_GITHUB_TOKEN=" + token}
			if out, err := cmd.CombinedOutput(); err == nil {
				t.Fatalf("python TOCTOU unexpectedly exited 0:\n%s", out)
			}
		} else {
			c := canaryCleaner{api: srv.Client(), apiBaseURL: srv.URL, gitBaseURL: bare.gitBaseURL, token: token, tokenKind: tokenKindFineGrained, repoSlug: repo, author: author, manifest: m}
			if _, errs := c.cleanupInventory(t.Context()); len(errs) == 0 {
				t.Fatal("Go TOCTOU unexpectedly succeeded")
			}
		}

		// Replacement ref MUST still exist at shaBad and manifest entry MUST stay unretired!
		if gotSHA, ok := bare.refSHA(ref); !ok || gotSHA != bare.shaBad {
			t.Fatalf("TOCTOU (python=%v): replacement ref = (%q, %v), want (%s, true)", usePython, gotSHA, ok, bare.shaBad)
		}
		raw, err := os.ReadFile(mp)
		if err != nil {
			t.Fatal(err)
		}
		var persisted canaryCleanupManifestData
		if err := json.Unmarshal(raw, &persisted); err != nil {
			t.Fatal(err)
		}
		if len(persisted.Refs) != 1 || persisted.Refs[0].Retired {
			t.Fatalf("TOCTOU (python=%v): ref should stay unretired: %+v", usePython, persisted.Refs)
		}

		// Unavailable lease-checked delete (missing/blank git_base_url) MUST keep ref
		// pending on BOTH loopback API and default https://api.github.com without
		// starting any git process (r5 #2).
		gitInvoked := filepath.Join(t.TempDir(), "git-invoked")
		fakeGitDir := t.TempDir()
		fakeGit := filepath.Join(fakeGitDir, "git")
		if err := os.WriteFile(fakeGit, []byte(fmt.Sprintf("#!/bin/sh\ntouch %q\nexit 0\n", gitInvoked)), 0o700); err != nil {
			t.Fatal(err)
		}
		for _, apiCase := range []struct {
			name   string
			apiURL string
			client *http.Client
		}{
			{"loopback-api", srv.URL, srv.Client()},
			{"default-github-api", "https://api.github.com", &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				req := r.Clone(r.Context())
				u, _ := url.Parse(srv.URL + r.URL.RequestURI())
				req.URL = u
				req.Host = u.Host
				return srv.Client().Transport.RoundTrip(req)
			})}},
		} {
			mpNoGit := filepath.Join(t.TempDir(), "nogit-"+apiCase.name+".json")
			mNoGit, err := newCanaryCleanupManifestWithGit(mpNoGit, "705a2", apiCase.apiURL, "")
			if err != nil {
				t.Fatal(err)
			}
			mNoGit.recordRef(t, manifestRefEntry{Repo: repo, TokenKind: tokenKindFineGrained, Ref: ref, AbsentBeforeCreate: true, ExpectedSHAs: []string{bare.shaBad}})
			if usePython {
				// For default-github-api in Python, inject an in-memory opener via python3 -c
				// so no live network call is ever attempted while exercising main()'s real loader.
				if apiCase.name == "default-github-api" {
					scriptPath := filepath.Join("..", "scripts", "cleanup-real-github-e2e.py")
					pyCode := `
import importlib.util, sys
script_path, manifest_path, loopback_url = sys.argv[1], sys.argv[2], sys.argv[3]
spec = importlib.util.spec_from_file_location("cleanup", script_path)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
orig_api = mod.api_request
def fake_api(api_base, token, method, path, payload=None, deadline=None):
    assert api_base == "https://api.github.com", api_base
    return orig_api(loopback_url, token, method, path, payload, deadline=deadline)
mod.api_request = fake_api
sys.argv = ["cleanup", "--manifest", manifest_path]
raise SystemExit(mod.main())
`
					cmd := exec.Command("python3", "-B", "-c", pyCode, scriptPath, mpNoGit, srv.URL)
					cmd.Env = []string{"PATH=" + fakeGitDir + string(os.PathListSeparator) + os.Getenv("PATH"), "GW_E2E_GITHUB_TOKEN=" + token}
					if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "keeping entry pending") {
						t.Fatalf("python no-git (%s) = (err=%v, out=%s), want pending failure", apiCase.name, err, out)
					}
				} else {
					cmd := exec.Command("python3", filepath.Join("..", "scripts", "cleanup-real-github-e2e.py"), "--manifest", mpNoGit)
					cmd.Env = []string{"PATH=" + fakeGitDir + string(os.PathListSeparator) + os.Getenv("PATH"), "GW_E2E_GITHUB_TOKEN=" + token}
					if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "keeping entry pending") {
						t.Fatalf("python no-git (%s) = (err=%v, out=%s), want pending failure", apiCase.name, err, out)
					}
				}
			} else {
				cNoGit := canaryCleaner{api: apiCase.client, apiBaseURL: apiCase.apiURL, gitBin: fakeGit, token: token, tokenKind: tokenKindFineGrained, repoSlug: repo, author: author, manifest: mNoGit}
				if _, errs := cNoGit.cleanupInventory(t.Context()); len(errs) == 0 || !strings.Contains(errs[0].Error(), "keeping entry pending") {
					t.Fatalf("Go no-git (%s) errs = %v, want pending failure", apiCase.name, errs)
				}
			}
			if _, statErr := os.Stat(gitInvoked); statErr == nil {
				t.Fatalf("no-git (%s, python=%v): git process was started despite missing git_base_url", apiCase.name, usePython)
			}
		}

		// r5 #1: Authenticated git push failure MUST NOT leak either the raw token
		// or the base64("x-access-token:" + token) Basic marker when the subprocess
		// writes both to stderr; it must still report stage, ref, exit status, and
		// follow-up ref state.
		const dummyToken = "ghp_DummyLeakSentinelR5_1234567890"
		dummyBasic := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + dummyToken))
		leakyGitDir := t.TempDir()
		leakyGit := filepath.Join(leakyGitDir, "git")
		leakyScript := fmt.Sprintf("#!/bin/sh\nif [ \"$1\" = \"push\" ]; then\n  printf 'fatal: auth leaked raw=%%s basic=%%s\\n' %q %q >&2\n  exit 42\nfi\nexec %q \"$@\"\n",
			dummyToken, dummyBasic, mustLookPathGit(t))
		if err := os.WriteFile(leakyGit, []byte(leakyScript), 0o700); err != nil {
			t.Fatal(err)
		}
		mpLeak := filepath.Join(t.TempDir(), "leak.json")
		mLeak, err := newCanaryCleanupManifestWithGit(mpLeak, "705a3", srv.URL, "https://github.com")
		if err != nil {
			t.Fatal(err)
		}
		mLeak.recordRef(t, manifestRefEntry{Repo: repo, TokenKind: tokenKindFineGrained, Ref: ref, AbsentBeforeCreate: true, ExpectedSHAs: []string{bare.shaBad}})
		var diag string
		if usePython {
			cmd := exec.Command("python3", filepath.Join("..", "scripts", "cleanup-real-github-e2e.py"), "--manifest", mpLeak)
			cmd.Env = []string{"PATH=" + leakyGitDir + string(os.PathListSeparator) + os.Getenv("PATH"), "GW_E2E_GITHUB_TOKEN=" + dummyToken}
			out, runErr := cmd.CombinedOutput()
			if runErr == nil {
				t.Fatalf("python leaky-git unexpectedly exited 0:\n%s", out)
			}
			diag = string(out)
		} else {
			cLeak := canaryCleaner{api: srv.Client(), apiBaseURL: srv.URL, gitBaseURL: "https://github.com", gitBin: leakyGit, token: dummyToken, tokenKind: tokenKindFineGrained, repoSlug: repo, author: author, manifest: mLeak}
			_, errs := cLeak.cleanupInventory(t.Context())
			if len(errs) == 0 {
				t.Fatal("Go leaky-git unexpectedly succeeded")
			}
			diag = errs[0].Error()
		}
		if strings.Contains(diag, dummyToken) || strings.Contains(diag, dummyBasic) {
			t.Fatalf("leaky-git (python=%v) leaked raw or base64 token into diagnostic: %q", usePython, diag)
		}
		for _, wantPart := range []string{"git-push", "refs/" + ref, "exit=42", bare.shaBad} {
			if !strings.Contains(diag, wantPart) {
				t.Fatalf("leaky-git (python=%v) diagnostic %q missing %q", usePython, diag, wantPart)
			}
		}
	}
	t.Run("go-toctou-preserves-replacement-ref", func(t *testing.T) { runTOCTOUCase(t, false) })
	t.Run("python-toctou-preserves-replacement-ref", func(t *testing.T) { runTOCTOUCase(t, true) })

	// Subtest 3b (r5 #6): Python git_delete_ref_with_lease must recompute remaining
	// deadline before each git subprocess and leave the ref pending when expired.
	t.Run("python-per-stage-git-deadline", func(t *testing.T) {
		scriptPath := filepath.Join("..", "scripts", "cleanup-real-github-e2e.py")
		stageLog := filepath.Join(t.TempDir(), "stages.log")
		fakeGitDir := t.TempDir()
		fakeGit := filepath.Join(fakeGitDir, "git")
		if err := os.WriteFile(fakeGit, []byte(fmt.Sprintf("#!/bin/sh\necho \"$1\" >> %q\nexit 0\n", stageLog)), 0o700); err != nil {
			t.Fatal(err)
		}
		pyCode := `
import importlib.util, sys
spec = importlib.util.spec_from_file_location("cleanup", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
now = [100.0]
def fake_monotonic():
    return now[0]
orig_run = mod.subprocess.run
def fake_run(cmd, **kwargs):
    now[0] += 4.0
    return orig_run(cmd, **kwargs)
mod.time.monotonic = fake_monotonic
mod.subprocess.run = fake_run
try:
    mod.git_delete_ref_with_lease("file:///tmp", "tok", "o/r", "heads/b", "1"*40, 105.0)
except RuntimeError as exc:
    print(exc)
    raise SystemExit(0)
raise SystemExit("expected timeout error")
`
		cmd := exec.Command("python3", "-B", "-c", pyCode, scriptPath)
		cmd.Env = []string{"PATH=" + fakeGitDir + string(os.PathListSeparator) + os.Getenv("PATH")}
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "timed out before stage git-push") {
			t.Fatalf("python per-stage deadline = (err=%v, out=%s), want timeout before git-push", err, out)
		}
		rawStages, err := os.ReadFile(stageLog)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(rawStages), "push") {
			t.Fatalf("git push ran after deadline expired; stages=%q", string(rawStages))
		}
	})

	// Subtest 3c (r6 #1): Python git_delete_ref_with_lease must discard git stdout
	// and stderr via DEVNULL (no UTF-8 decoding), so invalid UTF-8 bytes combined
	// with raw and base64 auth markers raise RuntimeError (never UnicodeDecodeError)
	// and leak neither marker into str(exc), repr(exc), or tracebacks.
	t.Run("python-binary-git-output-no-decode-or-leak", func(t *testing.T) {
		const dummyToken = "ghp_BinaryLeakSentinelR6_9876543210"
		dummyBasic := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + dummyToken))
		scriptPath := filepath.Join("..", "scripts", "cleanup-real-github-e2e.py")
		fakeGitDir := t.TempDir()
		fakeGit := filepath.Join(fakeGitDir, "git")
		fakeScript := fmt.Sprintf(`#!/usr/bin/env python3
import sys
if len(sys.argv) > 1 and sys.argv[1] == "push":
    blob = b"\xff\xfeauth raw=%s basic=%s\x80\xff\n"
    sys.stdout.buffer.write(blob)
    sys.stdout.buffer.flush()
    sys.stderr.buffer.write(blob)
    sys.stderr.buffer.flush()
    raise SystemExit(42)
raise SystemExit(0)
`, dummyToken, dummyBasic)
		if err := os.WriteFile(fakeGit, []byte(fakeScript), 0o700); err != nil {
			t.Fatal(err)
		}
		pyCode := `
import importlib.util, sys, time, traceback
spec = importlib.util.spec_from_file_location("cleanup", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
raw_tok, basic_tok = sys.argv[2], sys.argv[3]
try:
    mod.git_delete_ref_with_lease("https://github.com", raw_tok, "o/r", "heads/b", "1"*40, time.monotonic() + 30.0)
except RuntimeError as exc:
    tb = traceback.format_exc()
    for text in (str(exc), repr(exc), tb):
        assert raw_tok not in text, f"raw token leaked: {text!r}"
        assert basic_tok not in text, f"base64 token leaked: {text!r}"
    assert "git-push" in str(exc) and "exit=42" in str(exc) and "refs/heads/b" in str(exc), str(exc)
    print(exc)
    raise SystemExit(0)
except Exception as exc:
    raise SystemExit(f"wrong exception type {type(exc).__name__}: {exc!r}")
raise SystemExit("expected RuntimeError")
`
		cmd := exec.Command("python3", "-B", "-c", pyCode, scriptPath, dummyToken, dummyBasic)
		cmd.Env = []string{"PATH=" + fakeGitDir + string(os.PathListSeparator) + os.Getenv("PATH")}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("python binary-git-output check failed: %v\n%s", err, out)
		}
		if strings.Contains(string(out), dummyToken) || strings.Contains(string(out), dummyBasic) {
			t.Fatalf("python binary-git-output leaked token into output: %q", string(out))
		}
	})

	// Subtest 3d (r6 #6): Python HTTP calls must pass remaining budget as urlopen
	// timeout and MUST NOT start any follow-up GET once the total budget expires.
	t.Run("python-http-budget-no-post-deadline-get", func(t *testing.T) {
		scriptPath := filepath.Join("..", "scripts", "cleanup-real-github-e2e.py")
		pyCode := `
import importlib.util, io, json, sys
spec = importlib.util.spec_from_file_location("cleanup", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

now = [100.0]
deadline = 104.0
http_calls = []

class FakeResp:
    def __init__(self, status, payload):
        self.status = status
        self._raw = json.dumps(payload).encode("utf-8")
    def read(self, n=-1):
        return self._raw
    def __enter__(self):
        return self
    def __exit__(self, *a):
        return False

def fake_monotonic():
    return now[0]

def fake_urlopen(req, timeout=None):
    http_calls.append((req.full_url, timeout, now[0]))
    return FakeResp(200, {"ref": "refs/heads/b", "object": {"sha": "1"*40}})

def fake_git_delete(git_base, token, repo_slug, ref, expected_sha, dl):
    # Consume the entire 4-second budget during git-init/push and fail.
    now[0] = 104.0
    raise RuntimeError("lease-checked delete timed out at stage git-init")

mod.time.monotonic = fake_monotonic
mod.urllib.request.urlopen = fake_urlopen
mod.git_delete_ref_with_lease = fake_git_delete

entry = {
    "repo": "o/r",
    "ref": "heads/b",
    "absent_before_create": True,
    "expected_shas": ["1"*40],
    "retired": False,
}
try:
    mod.cleanup_ref_entry("https://api.example", "https://git.example", "tok", entry, set(), deadline)
except RuntimeError as exc:
    assert "git-init" in str(exc), str(exc)
else:
    raise SystemExit("expected RuntimeError from cleanup_ref_entry")

assert not entry["retired"], "ref entry should stay pending"
assert len(http_calls) == 1, f"expected exactly 1 HTTP GET (zero post-deadline recheck), got {http_calls!r}"
assert http_calls[0][1] == 4.0, f"expected initial GET timeout=4.0, got {http_calls[0]!r}"

# Direct api_request at/past deadline must fail without invoking urlopen.
try:
    mod.api_request("https://api.example", "tok", "GET", "/repos/o/r/git/ref/heads/b", deadline=deadline)
except RuntimeError as exc:
    assert "cleanup timeout" in str(exc), str(exc)
else:
    raise SystemExit("expected api_request timeout at expired deadline")
assert len(http_calls) == 1, f"expired api_request still invoked urlopen: {http_calls!r}"
print("ok")
`
		cmd := exec.Command("python3", "-B", "-c", pyCode, scriptPath)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
		out, err := cmd.CombinedOutput()
		if err != nil || strings.TrimSpace(string(out)) != "ok" {
			t.Fatalf("python HTTP deadline check failed: err=%v out=%s", err, out)
		}
	})

	// Subtest 4: Incomplete pagination (20 full pages of 100 open issues) MUST fail loudly in BOTH Go and Python!
	pagSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && r.URL.Path == "/repos/"+repo+"/issues" {
			page, _ := strconv.Atoi(r.URL.Query().Get("page"))
			out := make([]map[string]any, 100)
			for i := range out {
				out[i] = map[string]any{"number": page*1000 + i, "state": "open", "title": "other", "body": "other", "user": map[string]any{"login": author}}
			}
			_ = json.NewEncoder(w).Encode(out)
			return
		}
		http.Error(w, "unexpected", http.StatusTeapot)
	}))
	defer pagSrv.Close()

	pagMP := filepath.Join(t.TempDir(), "pag.json")
	pagM, err := newCanaryCleanupManifest(pagMP, "701a1", pagSrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	pagM.recordIssue(t, manifestIssueEntry{Repo: repo, TokenKind: tokenKindFineGrained, Title: "t", BodyMarker: "m", Author: author})
	pagCleaner := canaryCleaner{api: pagSrv.Client(), apiBaseURL: pagSrv.URL, token: token, tokenKind: tokenKindFineGrained, repoSlug: repo, author: author, manifest: pagM}
	if _, errs := pagCleaner.cleanupInventory(t.Context()); len(errs) == 0 || !strings.Contains(errs[0].Error(), "incomplete issue pagination") {
		t.Fatalf("Go incomplete pagination errs = %v, want incomplete issue pagination error", errs)
	}
	pyPagCmd := exec.Command("python3", filepath.Join("..", "scripts", "cleanup-real-github-e2e.py"), "--manifest", pagMP)
	pyPagCmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GW_E2E_GITHUB_TOKEN=" + token}
	if out, err := pyPagCmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "incomplete issue pagination") {
		t.Fatalf("Python incomplete pagination = (err=%v, out=%s), want incomplete issue pagination failure", err, out)
	}

	// Subtest 5 (r3 #2, r4 #2, r4 #5): Recorded PR 404, wrong base (numbered &
	// unnumbered), changed title, missing/malformed PR number, pre-PATCH
	// identity change, and post-PATCH identity mismatch MUST keep BOTH linked
	// head and base refs pending in BOTH Go and Python!
	runPRBlockCase := func(t *testing.T, usePython bool, mode string) {
		t.Helper()
		const (
			headBr = "agent/canary/write-run-702a1-fine-grained-0123456789abcdef-head"
			baseBr = "agent/canary/write-run-702a1-fine-grained-0123456789abcdef-base"
			prefix = "gw-canary write probe [run:702a1 token:fine-grained id:0123456789abcdef]"
		)
		bare := newTestBareGitRemote(t, repo)
		bare.setRef(t, "heads/"+headBr, bare.sha1)
		bare.setRef(t, "heads/"+baseBr, bare.sha1)

		var (
			mu         sync.Mutex
			patchedPRs int
			prGetCount int
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			switch {
			case mode == "recorded-404" && r.Method == http.MethodGet && r.URL.Path == "/repos/"+repo+"/pulls/71":
				http.NotFound(w, r)
			case mode == "recorded-wrong-base" && r.Method == http.MethodGet && r.URL.Path == "/repos/"+repo+"/pulls/71":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"number": 71, "state": "open", "merged": false, "title": prefix,
					"head": map[string]any{"ref": headBr},
					"base": map[string]any{"ref": "main"},
					"user": map[string]any{"login": author},
				})
			case mode == "recorded-wrong-number" && r.Method == http.MethodGet && r.URL.Path == "/repos/"+repo+"/pulls/71":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"number": 99, "state": "open", "merged": false, "title": prefix,
					"head": map[string]any{"ref": headBr},
					"base": map[string]any{"ref": baseBr},
					"user": map[string]any{"login": author},
				})
			case mode == "post-patch-wrong-number" && r.Method == http.MethodGet && r.URL.Path == "/repos/"+repo+"/pulls/71":
				prGetCount++
				if prGetCount <= 2 {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"number": 71, "state": "open", "merged": false, "title": prefix,
						"head": map[string]any{"ref": headBr},
						"base": map[string]any{"ref": baseBr},
						"user": map[string]any{"login": author},
					})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"number": 99, "state": "closed", "merged": false, "title": prefix,
					"head": map[string]any{"ref": headBr},
					"base": map[string]any{"ref": baseBr},
					"user": map[string]any{"login": author},
				})
			case mode == "unreadable-head" && r.Method == http.MethodGet && r.URL.Path == "/repos/"+repo+"/pulls":
				_ = json.NewEncoder(w).Encode([]map[string]any{{
					"number": 88, "state": "open", "title": prefix,
					"base": map[string]any{"ref": baseBr},
					"user": map[string]any{"login": author},
				}})
			case mode == "ambiguous-title" && r.Method == http.MethodGet && r.URL.Path == "/repos/"+repo+"/pulls":
				_ = json.NewEncoder(w).Encode([]map[string]any{{
					"number": 88, "state": "open", "title": "renamed title that no longer matches prefix",
					"head": map[string]any{"ref": headBr},
					"base": map[string]any{"ref": baseBr},
					"user": map[string]any{"login": author},
				}})
			case mode == "ambiguous-wrong-base" && r.Method == http.MethodGet && r.URL.Path == "/repos/"+repo+"/pulls":
				_ = json.NewEncoder(w).Encode([]map[string]any{{
					"number": 88, "state": "open", "title": prefix,
					"head": map[string]any{"ref": headBr},
					"base": map[string]any{"ref": "main"},
					"user": map[string]any{"login": author},
				}})
			case mode == "missing-pr-number" && r.Method == http.MethodGet && r.URL.Path == "/repos/"+repo+"/pulls":
				_ = json.NewEncoder(w).Encode([]map[string]any{{
					"state": "open", "title": prefix,
					"head": map[string]any{"ref": headBr},
					"base": map[string]any{"ref": baseBr},
					"user": map[string]any{"login": author},
				}})
			case mode == "pre-patch-recheck-mismatch" && r.Method == http.MethodGet && r.URL.Path == "/repos/"+repo+"/pulls":
				_ = json.NewEncoder(w).Encode([]map[string]any{{
					"number": 88, "state": "open", "title": prefix,
					"head": map[string]any{"ref": headBr},
					"base": map[string]any{"ref": baseBr},
					"user": map[string]any{"login": author},
				}})
			case mode == "pre-patch-recheck-mismatch" && r.Method == http.MethodGet && r.URL.Path == "/repos/"+repo+"/pulls/88":
				// Base retargeted to main between list and pre-PATCH recheck!
				_ = json.NewEncoder(w).Encode(map[string]any{
					"number": 88, "state": "open", "merged": false, "title": prefix,
					"head": map[string]any{"ref": headBr},
					"base": map[string]any{"ref": "main"},
					"user": map[string]any{"login": author},
				})
			case mode == "post-patch-verify-mismatch" && r.Method == http.MethodGet && r.URL.Path == "/repos/"+repo+"/pulls":
				_ = json.NewEncoder(w).Encode([]map[string]any{{
					"number": 88, "state": "open", "title": prefix,
					"head": map[string]any{"ref": headBr},
					"base": map[string]any{"ref": baseBr},
					"user": map[string]any{"login": author},
				}})
			case mode == "post-patch-verify-mismatch" && r.Method == http.MethodGet && r.URL.Path == "/repos/"+repo+"/pulls/88":
				prGetCount++
				if prGetCount == 1 {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"number": 88, "state": "open", "merged": false, "title": prefix,
						"head": map[string]any{"ref": headBr},
						"base": map[string]any{"ref": baseBr},
						"user": map[string]any{"login": author},
					})
					return
				}
				// Post-PATCH verification sees wrong base!
				_ = json.NewEncoder(w).Encode(map[string]any{
					"number": 88, "state": "closed", "merged": false, "title": prefix,
					"head": map[string]any{"ref": headBr},
					"base": map[string]any{"ref": "main"},
					"user": map[string]any{"login": author},
				})
			case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/repos/"+repo+"/pulls/"):
				patchedPRs++
				_ = json.NewEncoder(w).Encode(map[string]any{"number": 88, "state": "closed"})
			case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/repos/"+repo+"/git/ref/"):
				ref := strings.TrimPrefix(r.URL.Path, "/repos/"+repo+"/git/ref/")
				sha, ok := bare.refSHA(ref)
				if !ok {
					http.NotFound(w, r)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"ref": "refs/" + ref, "object": map[string]any{"sha": sha}})
			default:
				http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, http.StatusTeapot)
			}
		}))
		defer srv.Close()

		mp := filepath.Join(t.TempDir(), "pr-block.json")
		m, err := newCanaryCleanupManifestWithGit(mp, "702a1", srv.URL, bare.gitBaseURL)
		if err != nil {
			t.Fatal(err)
		}
		prEntry := manifestPREntry{
			ID: "pr-blk", Repo: repo, TokenKind: tokenKindFineGrained,
			HeadBranch: headBr, BaseBranch: baseBr,
			HeadRef: "heads/" + headBr, BaseRef: "heads/" + baseBr,
			TitlePrefix: prefix, Author: author,
		}
		switch mode {
		case "recorded-404", "recorded-wrong-base", "recorded-wrong-number", "post-patch-wrong-number":
			prEntry.Number = 71
		case "negative-recorded-number":
			prEntry.Number = -1
		}
		m.recordPR(t, prEntry)
		m.recordRef(t, manifestRefEntry{Repo: repo, TokenKind: tokenKindFineGrained, Ref: "heads/" + headBr, PRID: "pr-blk", AbsentBeforeCreate: true, ExpectedSHAs: []string{bare.sha1}})
		m.recordRef(t, manifestRefEntry{Repo: repo, TokenKind: tokenKindFineGrained, Ref: "heads/" + baseBr, PRID: "pr-blk", AbsentBeforeCreate: true, ExpectedSHAs: []string{bare.sha1}})

		if usePython {
			cmd := exec.Command("python3", filepath.Join("..", "scripts", "cleanup-real-github-e2e.py"), "--manifest", mp)
			cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GW_E2E_GITHUB_TOKEN=" + token}
			if out, runErr := cmd.CombinedOutput(); runErr == nil {
				t.Fatalf("python (%s) unexpectedly exited 0:\n%s", mode, out)
			}
		} else {
			c := canaryCleaner{api: srv.Client(), apiBaseURL: srv.URL, gitBaseURL: bare.gitBaseURL, token: token, tokenKind: tokenKindFineGrained, repoSlug: repo, author: author, manifest: m}
			if _, errs := c.cleanupInventory(t.Context()); len(errs) == 0 {
				t.Fatalf("Go (%s) unexpectedly succeeded with 0 errors", mode)
			}
		}
		mu.Lock()
		gotPatch := patchedPRs
		mu.Unlock()
		if mode != "post-patch-verify-mismatch" && mode != "post-patch-wrong-number" && gotPatch != 0 {
			t.Fatalf("%s (python=%v): patched PR %d times, want 0", mode, usePython, gotPatch)
		}
		for _, kept := range []string{"heads/" + headBr, "heads/" + baseBr} {
			if _, ok := bare.refSHA(kept); !ok {
				t.Fatalf("%s (python=%v): linked ref %s was wrongly deleted", mode, usePython, kept)
			}
		}
		var persisted canaryCleanupManifestData
		raw, err := os.ReadFile(mp)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &persisted); err != nil {
			t.Fatal(err)
		}
		if len(persisted.PRs) != 1 || persisted.PRs[0].Retired {
			t.Fatalf("%s (python=%v): PR should stay unretired: %+v", mode, usePython, persisted.PRs)
		}
		for _, r := range persisted.Refs {
			if r.Retired {
				t.Fatalf("%s (python=%v): linked ref %s should stay unretired", mode, usePython, r.Ref)
			}
		}
	}
	for _, mode := range []string{
		"recorded-404",
		"recorded-wrong-base",
		"recorded-wrong-number",
		"post-patch-wrong-number",
		"negative-recorded-number",
		"ambiguous-title",
		"ambiguous-wrong-base",
		"unreadable-head",
		"missing-pr-number",
		"pre-patch-recheck-mismatch",
		"post-patch-verify-mismatch",
	} {
		t.Run("go-"+mode, func(t *testing.T) { runPRBlockCase(t, false, mode) })
		t.Run("python-"+mode, func(t *testing.T) { runPRBlockCase(t, true, mode) })
	}

	// Subtest 6 (r3 #3, r4 #3): Retry preserves verified merge_commit_sha
	// persisted onto the linked base ref BEFORE retiring a merged=true PR,
	// whereas a closed merged=false PR with a non-empty merge_commit_sha MUST
	// NOT expand expected_shas or delete the base ref (Go AND Python).
	runMergeTipCase := func(t *testing.T, usePython bool, merged bool) {
		t.Helper()
		const (
			headBr = "agent/canary/write-run-703a1-fine-grained-0123456789abcdef-head"
			baseBr = "agent/canary/write-run-703a1-fine-grained-0123456789abcdef-base"
		)
		bare := newTestBareGitRemote(t, repo)
		bare.setRef(t, "heads/"+baseBr, bare.sha2)
		if merged {
			// Simulate transient push failure on pass 1 so pass 2 retries from persisted manifest.
			bare.setPreReceiveRejectOnce(t, filepath.Join(t.TempDir(), "rejected-once"))
		}

		var (
			mu     sync.Mutex
			prGets int
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/repos/"+repo+"/pulls/71":
				prGets++
				_ = json.NewEncoder(w).Encode(map[string]any{
					"number":           71,
					"state":            "closed",
					"merged":           merged,
					"title":            "gw-canary write probe [run:703a1]",
					"merge_commit_sha": bare.sha2,
					"head":             map[string]any{"ref": headBr},
					"base":             map[string]any{"ref": baseBr},
					"user":             map[string]any{"login": author},
				})
			case r.Method == http.MethodGet && r.URL.Path == "/repos/"+repo+"/git/ref/heads/"+baseBr:
				sha, ok := bare.refSHA("heads/" + baseBr)
				if !ok {
					http.NotFound(w, r)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"ref": "refs/heads/" + baseBr, "object": map[string]any{"sha": sha}})
			default:
				http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, http.StatusTeapot)
			}
		}))
		defer srv.Close()

		mp := filepath.Join(t.TempDir(), "merge-tip.json")
		m, err := newCanaryCleanupManifestWithGit(mp, "703a1", srv.URL, bare.gitBaseURL)
		if err != nil {
			t.Fatal(err)
		}
		m.recordPR(t, manifestPREntry{
			ID: "pr-m", Repo: repo, TokenKind: tokenKindFineGrained, Number: 71,
			HeadBranch: headBr, BaseBranch: baseBr, HeadRef: "heads/" + headBr, BaseRef: "heads/" + baseBr,
			TitlePrefix: "gw-canary write probe [run:703a1]", Author: author,
		})
		m.recordRef(t, manifestRefEntry{
			Repo: repo, TokenKind: tokenKindFineGrained, Ref: "heads/" + baseBr,
			PRID: "pr-m", AbsentBeforeCreate: true, ExpectedSHAs: []string{bare.sha1}, AllowPRMergeTip: true,
		})

		if !merged {
			// Negative r4 #3 case: merged=false MUST NOT expand expected_shas or delete base!
			if usePython {
				cmd := exec.Command("python3", filepath.Join("..", "scripts", "cleanup-real-github-e2e.py"), "--manifest", mp)
				cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GW_E2E_GITHUB_TOKEN=" + token}
				if out, err := cmd.CombinedOutput(); err == nil {
					t.Fatalf("python unmerged PR unexpectedly exited 0:\n%s", out)
				}
			} else {
				c := canaryCleaner{api: srv.Client(), apiBaseURL: srv.URL, gitBaseURL: bare.gitBaseURL, token: token, tokenKind: tokenKindFineGrained, repoSlug: repo, author: author, manifest: m}
				if _, errs := c.cleanupInventory(t.Context()); len(errs) == 0 {
					t.Fatal("Go unmerged PR unexpectedly deleted base ref")
				}
			}
			if gotSHA, ok := bare.refSHA("heads/" + baseBr); !ok || gotSHA != bare.sha2 {
				t.Fatalf("unmerged PR (python=%v): base ref = (%q, %v), want preserved at %s", usePython, gotSHA, ok, bare.sha2)
			}
			raw, err := os.ReadFile(mp)
			if err != nil {
				t.Fatal(err)
			}
			var persisted canaryCleanupManifestData
			if err := json.Unmarshal(raw, &persisted); err != nil {
				t.Fatal(err)
			}
			if slices.Contains(persisted.Refs[0].ExpectedSHAs, bare.sha2) || persisted.Refs[0].Retired {
				t.Fatalf("unmerged PR (python=%v): persisted ref unexpectedly expanded or retired: %+v", usePython, persisted.Refs[0])
			}
			return
		}

		// Positive retry case: pass 1 fails push (hook rejects once), pass 2 succeeds without re-reading retired PR.
		if usePython {
			script := filepath.Join("..", "scripts", "cleanup-real-github-e2e.py")
			cmd1 := exec.Command("python3", script, "--manifest", mp)
			cmd1.Env = []string{"PATH=" + os.Getenv("PATH"), "GW_E2E_GITHUB_TOKEN=" + token}
			if out, err := cmd1.CombinedOutput(); err == nil {
				t.Fatalf("python pass 1 unexpectedly succeeded despite pre-receive reject:\n%s", out)
			}
			cmd2 := exec.Command("python3", script, "--manifest", mp)
			cmd2.Env = []string{"PATH=" + os.Getenv("PATH"), "GW_E2E_GITHUB_TOKEN=" + token}
			if out, err := cmd2.CombinedOutput(); err != nil {
				t.Fatalf("python pass 2 retry failed (lost merge tip?): %v\n%s", err, out)
			}
		} else {
			c1 := canaryCleaner{api: srv.Client(), apiBaseURL: srv.URL, gitBaseURL: bare.gitBaseURL, token: token, tokenKind: tokenKindFineGrained, repoSlug: repo, author: author, manifest: m}
			if _, errs := c1.cleanupInventory(t.Context()); len(errs) == 0 {
				t.Fatal("Go pass 1 unexpectedly succeeded despite pre-receive reject")
			}
			raw, err := os.ReadFile(mp)
			if err != nil {
				t.Fatal(err)
			}
			var reloaded canaryCleanupManifestData
			if err := json.Unmarshal(raw, &reloaded); err != nil {
				t.Fatal(err)
			}
			m2 := &canaryCleanupManifest{path: mp, apiBaseURL: srv.URL, data: reloaded}
			c2 := canaryCleaner{api: srv.Client(), apiBaseURL: srv.URL, gitBaseURL: bare.gitBaseURL, token: token, tokenKind: tokenKindFineGrained, repoSlug: repo, author: author, manifest: m2}
			if _, errs := c2.cleanupInventory(t.Context()); len(errs) != 0 {
				t.Fatalf("Go pass 2 retry failed (lost merge tip?): %v", errs)
			}
		}
		mu.Lock()
		gotPRGets := prGets
		mu.Unlock()
		if gotPRGets != 1 {
			t.Fatalf("merge-tip retry (python=%v): prGets=%d, want 1", usePython, gotPRGets)
		}
		if _, ok := bare.refSHA("heads/" + baseBr); ok {
			t.Fatalf("merge-tip retry (python=%v): base ref still exists after pass 2", usePython)
		}
	}
	t.Run("go-merge-tip-persisted-across-retry", func(t *testing.T) { runMergeTipCase(t, false, true) })
	t.Run("python-merge-tip-persisted-across-retry", func(t *testing.T) { runMergeTipCase(t, true, true) })
	t.Run("go-unmerged-pr-sha-rejected", func(t *testing.T) { runMergeTipCase(t, false, false) })
	t.Run("python-unmerged-pr-sha-rejected", func(t *testing.T) { runMergeTipCase(t, true, false) })

	// Subtest 7 (r3 #4): Python cleanup MUST exit 1 and preserve the manifest
	// when any unretired GitHub Project draft entry remains.
	t.Run("python-pending-project-draft-fails-and-preserves-manifest", func(t *testing.T) {
		mp := filepath.Join(t.TempDir(), "pending-draft.json")
		m, err := newCanaryCleanupManifest(mp, "704a1", "https://api.github.com")
		if err != nil {
			t.Fatal(err)
		}
		m.recordProjectDraft(t, manifestProjectDraftEntry{
			Owner:         author,
			ProjectNumber: 1,
			TokenKind:     tokenKindClassicBroad,
			DraftTitle:    "gw canary draft [run:704a1 token:classic-broad id:0123456789abcdef]",
			ItemID:        "PVTI_pending_1",
		})
		cmd := exec.Command("python3", filepath.Join("..", "scripts", "cleanup-real-github-e2e.py"), "--manifest", mp)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GW_E2E_GITHUB_PAT=" + token}
		out, runErr := cmd.CombinedOutput()
		if runErr == nil {
			t.Fatalf("python cleanup exited 0 with unretired project draft:\n%s", out)
		}
		if strings.Contains(string(out), "no leftover fixtures found") {
			t.Fatalf("python cleanup printed misleading no-leftover message:\n%s", out)
		}
		if !strings.Contains(string(out), "PVTI_pending_1") {
			t.Fatalf("python cleanup error did not name pending draft ID:\n%s", out)
		}
		raw, err := os.ReadFile(mp)
		if err != nil || !strings.Contains(string(raw), "PVTI_pending_1") {
			t.Fatalf("manifest did not preserve pending draft record: err=%v raw=%s", err, raw)
		}
	})
}

// TestMalformedCleanupResponsesGoAndPython is a single table-driven test
// feeding malformed PR, issue, ref, and project-draft variants through BOTH
// the Go and Python cleanup implementations. Every malformed variant MUST be
// rejected as ambiguous, keeping the entry and any linked refs pending.
func TestMalformedCleanupResponsesGoAndPython(t *testing.T) {
	const (
		token       = "ghp_malformed_matrix_token"
		repo        = "gw-test-user/GW-Canary"
		author      = "gw-test-user"
		headBr      = "agent/canary/write-run-710a1-fine-grained-0123456789abcdef-head"
		baseBr      = "agent/canary/write-run-710a1-fine-grained-0123456789abcdef-base"
		prPrefix    = "gw-canary write probe [run:710a1 token:fine-grained id:0123456789abcdef]"
		issueTitle  = "gw-canary issue probe [run:710a1 token:fine-grained id:0123456789abcdef]"
		issueMarker = "gw-canary-owner: run=710a1 token=fine-grained id=0123456789abcdef"
		validSHA    = "0123456789abcdef0123456789abcdef01234567"
	)

	// Part 1: Direct parity check on branch-name and SHA validators in Go vs Python.
	t.Run("primitive-validator-parity", func(t *testing.T) {
		branchCases := []struct {
			val  string
			want bool
		}{
			{"main", true},
			{headBr, true},
			{"", false},
			{"  ", false},
			{" main", false},
			{"main ", false},
			{"-lead", false},
			{".lead", false},
			{"a..b", false},
			{"a//b", false},
			{"a@{b}", false},
			{"@", false},
			{"HEAD", false},
			{"foo.lock", false},
			{"a.lock/b", false},
			{"a/.b", false},
			{"a/b.", false},
			{"bad branch", false},
			{"a~b", false},
			{"a^b", false},
			{"a:b", false},
			{"a?b", false},
			{"a*b", false},
			{"a[b", false},
			{"a\\b", false},
			{"a\nb", false},
		}
		for _, tc := range branchCases {
			if got := isValidBranchName(tc.val); got != tc.want {
				t.Errorf("Go isValidBranchName(%q) = %v, want %v", tc.val, got, tc.want)
			}
		}
		shaCases := []struct {
			val  string
			want bool
		}{
			{validSHA, true},
			{"not-a-sha", false},
			{strings.ToUpper(validSHA), false},
			{validSHA[:39], false},
			{validSHA + "0", false},
			{"", false},
		}
		for _, tc := range shaCases {
			if got := isValidGitSHA(tc.val); got != tc.want {
				t.Errorf("Go isValidGitSHA(%q) = %v, want %v", tc.val, got, tc.want)
			}
		}
		payload, err := json.Marshal(map[string]any{
			"branches": func() [][]any {
				out := make([][]any, 0, len(branchCases))
				for _, tc := range branchCases {
					out = append(out, []any{tc.val, tc.want})
				}
				return out
			}(),
			"shas": func() [][]any {
				out := make([][]any, 0, len(shaCases))
				for _, tc := range shaCases {
					out = append(out, []any{tc.val, tc.want})
				}
				return out
			}(),
		})
		if err != nil {
			t.Fatal(err)
		}
		pyCode := `
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("cleanup", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
cases = json.loads(sys.argv[2])
for val, want in cases["branches"]:
    got = mod.is_valid_branch_name(val)
    assert got == want, f"Python is_valid_branch_name({val!r}) = {got}, want {want}"
for val, want in cases["shas"]:
    got = mod.is_valid_git_sha(val)
    assert got == want, f"Python is_valid_git_sha({val!r}) = {got}, want {want}"
print("ok")
`
		cmd := exec.Command("python3", "-B", "-c", pyCode, filepath.Join("..", "scripts", "cleanup-real-github-e2e.py"), string(payload))
		cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
		if out, err := cmd.CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != "ok" {
			t.Fatalf("Python primitive validator parity failed: err=%v out=%s", err, out)
		}
	})

	// Part 2: Unified table-driven malformed API response matrix through BOTH Go & Python.
	type malformedCase struct {
		name          string
		kind          string // "pr", "issue", "ref", "project_draft"
		recordedNum   int    // for pr/issue: >0 recorded, 0 list-discovered, <0 invalid negative
		expectNoHTTP  bool
		expectNoPatch bool
		draftEntry    manifestProjectDraftEntry
		itemListRaw   string // for Go cleanupProjectDraftByTitle item-list validation (Go-only)
		goOnly        bool
		handler       func(w http.ResponseWriter, r *http.Request, getCount int)
	}

	writeRaw := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}

	cases := []malformedCase{
		// --- Pull Request malformed variants ---
		{
			name:          "pr-list-whitespace-head",
			kind:          "pr",
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`[{"number":88,"state":"open","title":%q,"head":{"ref":"  "},"base":{"ref":%q},"user":{"login":%q}}]`, prPrefix, baseBr, author))
			},
		},
		{
			name:          "pr-list-invalid-head-branch",
			kind:          "pr",
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`[{"number":88,"state":"open","title":%q,"head":{"ref":"bad..branch"},"base":{"ref":%q},"user":{"login":%q}}]`, prPrefix, baseBr, author))
			},
		},
		{
			name:          "pr-list-invalid-base-branch",
			kind:          "pr",
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`[{"number":88,"state":"open","title":%q,"head":{"ref":%q},"base":{"ref":"-leading-dash"},"user":{"login":%q}}]`, prPrefix, headBr, author))
			},
		},
		{
			name:          "pr-list-json-null-page",
			kind:          "pr",
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, `null`)
			},
		},
		{
			name:          "pr-list-zero-number",
			kind:          "pr",
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`[{"number":0,"state":"open","title":%q,"head":{"ref":%q},"base":{"ref":%q},"user":{"login":%q}}]`, prPrefix, headBr, baseBr, author))
			},
		},
		{
			name:          "pr-list-bool-number",
			kind:          "pr",
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`[{"number":true,"state":"open","title":%q,"head":{"ref":%q},"base":{"ref":%q},"user":{"login":%q}}]`, prPrefix, headBr, baseBr, author))
			},
		},
		{
			name:          "pr-single-missing-merged",
			kind:          "pr",
			recordedNum:   71,
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`{"number":71,"state":"closed","title":%q,"head":{"ref":%q},"base":{"ref":%q},"user":{"login":%q}}`, prPrefix, headBr, baseBr, author))
			},
		},
		{
			name:          "pr-single-nonbool-merged",
			kind:          "pr",
			recordedNum:   71,
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`{"number":71,"state":"closed","merged":"yes","title":%q,"head":{"ref":%q},"base":{"ref":%q},"user":{"login":%q}}`, prPrefix, headBr, baseBr, author))
			},
		},
		{
			name:          "pr-single-malformed-merge-sha-when-merged-true",
			kind:          "pr",
			recordedNum:   71,
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`{"number":71,"state":"closed","merged":true,"merge_commit_sha":"not-a-sha","title":%q,"head":{"ref":%q},"base":{"ref":%q},"user":{"login":%q}}`, prPrefix, headBr, baseBr, author))
			},
		},
		{
			name:          "pr-single-malformed-merge-sha-when-merged-false",
			kind:          "pr",
			recordedNum:   71,
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`{"number":71,"state":"closed","merged":false,"merge_commit_sha":"not-a-sha","title":%q,"head":{"ref":%q},"base":{"ref":%q},"user":{"login":%q}}`, prPrefix, headBr, baseBr, author))
			},
		},
		{
			name:          "pr-single-invalid-state",
			kind:          "pr",
			recordedNum:   71,
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`{"number":71,"state":"draft","merged":false,"title":%q,"head":{"ref":%q},"base":{"ref":%q},"user":{"login":%q}}`, prPrefix, headBr, baseBr, author))
			},
		},
		{
			name:          "pr-single-empty-user-login",
			kind:          "pr",
			recordedNum:   71,
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`{"number":71,"state":"closed","merged":false,"title":%q,"head":{"ref":%q},"base":{"ref":%q},"user":{"login":""}}`, prPrefix, headBr, baseBr))
			},
		},
		// --- Issue malformed variants ---
		{
			name:          "issue-recorded-negative-number",
			kind:          "issue",
			recordedNum:   -1,
			expectNoHTTP:  true,
			expectNoPatch: true,
		},
		{
			name:          "issue-recorded-wrong-number",
			kind:          "issue",
			recordedNum:   55,
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`{"number":99,"state":"open","title":%q,"body":%q,"user":{"login":%q}}`, issueTitle, issueMarker, author))
			},
		},
		{
			name:          "issue-recorded-missing-state",
			kind:          "issue",
			recordedNum:   55,
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`{"number":55,"title":%q,"body":%q,"user":{"login":%q}}`, issueTitle, issueMarker, author))
			},
		},
		{
			name:          "issue-recorded-invalid-state",
			kind:          "issue",
			recordedNum:   55,
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`{"number":55,"state":"pending","title":%q,"body":%q,"user":{"login":%q}}`, issueTitle, issueMarker, author))
			},
		},
		{
			name:          "issue-recorded-whitespace-login",
			kind:          "issue",
			recordedNum:   55,
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`{"number":55,"state":"open","title":%q,"body":%q,"user":{"login":"  "}}`, issueTitle, issueMarker))
			},
		},
		{
			name:        "issue-recorded-post-patch-wrong-number",
			kind:        "issue",
			recordedNum: 55,
			handler: func(w http.ResponseWriter, r *http.Request, getCount int) {
				if r.Method == http.MethodPatch {
					writeRaw(w, `{"number":55,"state":"closed"}`)
					return
				}
				if getCount == 1 {
					writeRaw(w, fmt.Sprintf(`{"number":55,"state":"open","title":%q,"body":%q,"user":{"login":%q}}`, issueTitle, issueMarker, author))
					return
				}
				writeRaw(w, fmt.Sprintf(`{"number":99,"state":"closed","title":%q,"body":%q,"user":{"login":%q}}`, issueTitle, issueMarker, author))
			},
		},
		{
			name:        "issue-recorded-post-patch-still-open",
			kind:        "issue",
			recordedNum: 55,
			handler: func(w http.ResponseWriter, r *http.Request, getCount int) {
				if r.Method == http.MethodPatch {
					writeRaw(w, `{"number":55,"state":"closed"}`)
					return
				}
				writeRaw(w, fmt.Sprintf(`{"number":55,"state":"open","title":%q,"body":%q,"user":{"login":%q}}`, issueTitle, issueMarker, author))
			},
		},
		{
			name:          "issue-list-json-null-page",
			kind:          "issue",
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, `null`)
			},
		},
		{
			name:          "issue-list-zero-number",
			kind:          "issue",
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`[{"number":0,"state":"open","title":%q,"body":%q,"user":{"login":%q}}]`, issueTitle, issueMarker, author))
			},
		},
		{
			name:          "issue-list-missing-state",
			kind:          "issue",
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`[{"number":55,"title":%q,"body":%q,"user":{"login":%q}}]`, issueTitle, issueMarker, author))
			},
		},
		{
			name:          "issue-list-nonstring-body",
			kind:          "issue",
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`[{"number":55,"state":"open","title":%q,"body":12345,"user":{"login":%q}}]`, issueTitle, author))
			},
		},
		{
			name: "issue-list-post-patch-wrong-number",
			kind: "issue",
			handler: func(w http.ResponseWriter, r *http.Request, getCount int) {
				if r.Method == http.MethodPatch {
					writeRaw(w, `{"number":55,"state":"closed"}`)
					return
				}
				if r.URL.Path == "/repos/"+repo+"/issues" {
					writeRaw(w, fmt.Sprintf(`[{"number":55,"state":"open","title":%q,"body":%q,"user":{"login":%q}}]`, issueTitle, issueMarker, author))
					return
				}
				if getCount == 2 {
					writeRaw(w, fmt.Sprintf(`{"number":55,"state":"open","title":%q,"body":%q,"user":{"login":%q}}`, issueTitle, issueMarker, author))
					return
				}
				writeRaw(w, fmt.Sprintf(`{"number":99,"state":"closed","title":%q,"body":%q,"user":{"login":%q}}`, issueTitle, issueMarker, author))
			},
		},
		// --- Ref / Commit malformed variants ---
		{
			name:          "ref-malformed-sha",
			kind:          "ref",
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`{"ref":"refs/heads/%s","object":{"sha":"not-a-sha"}}`, headBr))
			},
		},
		{
			name:          "ref-uppercase-sha",
			kind:          "ref",
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`{"ref":"refs/heads/%s","object":{"sha":%q}}`, headBr, strings.ToUpper(validSHA)))
			},
		},
		{
			name:          "ref-json-null-response",
			kind:          "ref",
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, `null`)
			},
		},
		{
			name:          "ref-mismatched-ref-field",
			kind:          "ref",
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`{"ref":"refs/heads/other","object":{"sha":%q}}`, validSHA))
			},
		},
		// --- Project draft malformed variants ---
		{
			name:         "project-draft-invalid-owner",
			kind:         "project_draft",
			expectNoHTTP: true,
			draftEntry:   manifestProjectDraftEntry{Owner: " ", ProjectNumber: 1, TokenKind: tokenKindClassicBroad, DraftTitle: "gw draft"},
		},
		{
			name:         "project-draft-nonpositive-project-number",
			kind:         "project_draft",
			expectNoHTTP: true,
			draftEntry:   manifestProjectDraftEntry{Owner: author, ProjectNumber: 0, TokenKind: tokenKindClassicBroad, DraftTitle: "gw draft"},
		},
		{
			name:         "project-draft-blank-title",
			kind:         "project_draft",
			expectNoHTTP: true,
			draftEntry:   manifestProjectDraftEntry{Owner: author, ProjectNumber: 1, TokenKind: tokenKindClassicBroad, DraftTitle: "  "},
		},
		{
			name:         "project-draft-null-item-list",
			kind:         "project_draft",
			expectNoHTTP: true,
			goOnly:       true,
			draftEntry:   manifestProjectDraftEntry{Owner: author, ProjectNumber: 1, TokenKind: tokenKindClassicBroad, DraftTitle: "gw draft"},
			itemListRaw:  `{"items":null,"totalCount":0}`,
		},
		{
			name:         "project-draft-missing-item-id",
			kind:         "project_draft",
			expectNoHTTP: true,
			goOnly:       true,
			draftEntry:   manifestProjectDraftEntry{Owner: author, ProjectNumber: 1, TokenKind: tokenKindClassicBroad, DraftTitle: "gw draft"},
			itemListRaw:  `{"items":[{"title":"gw draft"}],"totalCount":1}`,
		},
	}

	runCase := func(t *testing.T, tc malformedCase, usePython bool) {
		t.Helper()
		if tc.kind == "project_draft" {
			if usePython {
				mp := filepath.Join(t.TempDir(), "draft.json")
				m, err := newCanaryCleanupManifest(mp, "710a1", "https://api.github.com")
				if err != nil {
					t.Fatal(err)
				}
				m.recordProjectDraft(t, tc.draftEntry)
				cmd := exec.Command("python3", filepath.Join("..", "scripts", "cleanup-real-github-e2e.py"), "--manifest", mp)
				cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GW_E2E_GITHUB_PAT=" + token}
				out, runErr := cmd.CombinedOutput()
				if runErr == nil {
					t.Fatalf("python (%s) unexpectedly exited 0:\n%s", tc.name, out)
				}
				if tc.itemListRaw == "" && !strings.Contains(string(out), "malformed project draft") {
					t.Fatalf("python (%s) did not report malformed project draft:\n%s", tc.name, out)
				}
				return
			}
			// Go: test cleanupProjectDraftByTitle with the draft entry and optional item-list payload.
			fakeCmd := func(_ context.Context, args ...string) (commandResult, error) {
				if tc.itemListRaw != "" {
					return commandResult{code: 0, out: tc.itemListRaw}, nil
				}
				t.Fatalf("Go (%s) unexpectedly invoked cleanupCmd %v on malformed draft entry", tc.name, args)
				return commandResult{}, nil
			}
			if _, err := cleanupProjectDraftByTitle(context.Background(), fakeCmd, tc.draftEntry.Owner, tc.draftEntry.ProjectNumber, tc.draftEntry.DraftTitle, tc.draftEntry.ItemID); err == nil {
				t.Fatalf("Go (%s) unexpectedly accepted malformed project draft", tc.name)
			}
			return
		}

		bare := newTestBareGitRemote(t, repo)
		bare.setRef(t, "heads/"+headBr, bare.sha1)
		bare.setRef(t, "heads/"+baseBr, bare.sha1)

		var (
			mu       sync.Mutex
			httpHits int
			getCount int
			patches  int
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			httpHits++
			if r.Method == http.MethodGet {
				getCount++
			}
			if r.Method == http.MethodPatch {
				patches++
			}
			if tc.handler == nil {
				http.Error(w, "unexpected request", http.StatusTeapot)
				return
			}
			tc.handler(w, r, getCount)
		}))
		defer srv.Close()

		mp := filepath.Join(t.TempDir(), "malformed.json")
		m, err := newCanaryCleanupManifestWithGit(mp, "710a1", srv.URL, bare.gitBaseURL)
		if err != nil {
			t.Fatal(err)
		}
		switch tc.kind {
		case "pr":
			m.recordPR(t, manifestPREntry{
				ID: "pr-m", Repo: repo, TokenKind: tokenKindFineGrained, Number: tc.recordedNum,
				HeadBranch: headBr, BaseBranch: baseBr,
				HeadRef: "heads/" + headBr, BaseRef: "heads/" + baseBr,
				TitlePrefix: prPrefix, Author: author,
			})
			m.recordRef(t, manifestRefEntry{Repo: repo, TokenKind: tokenKindFineGrained, Ref: "heads/" + headBr, PRID: "pr-m", AbsentBeforeCreate: true, ExpectedSHAs: []string{bare.sha1}})
			m.recordRef(t, manifestRefEntry{Repo: repo, TokenKind: tokenKindFineGrained, Ref: "heads/" + baseBr, PRID: "pr-m", AbsentBeforeCreate: true, ExpectedSHAs: []string{bare.sha1}})
		case "issue":
			m.recordIssue(t, manifestIssueEntry{
				Repo: repo, TokenKind: tokenKindFineGrained, Number: tc.recordedNum,
				Title: issueTitle, BodyMarker: issueMarker, Author: author,
			})
		case "ref":
			m.recordRef(t, manifestRefEntry{
				Repo: repo, TokenKind: tokenKindFineGrained, Ref: "heads/" + headBr,
				AbsentBeforeCreate: true, ExpectedSHAs: []string{bare.sha1, validSHA},
			})
		}

		if usePython {
			cmd := exec.Command("python3", filepath.Join("..", "scripts", "cleanup-real-github-e2e.py"), "--manifest", mp)
			cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GW_E2E_GITHUB_TOKEN=" + token}
			if out, runErr := cmd.CombinedOutput(); runErr == nil {
				t.Fatalf("python (%s) unexpectedly exited 0:\n%s", tc.name, out)
			}
		} else {
			c := canaryCleaner{
				api: srv.Client(), apiBaseURL: srv.URL, gitBaseURL: bare.gitBaseURL,
				token: token, tokenKind: tokenKindFineGrained, repoSlug: repo, author: author, manifest: m,
			}
			if _, errs := c.cleanupInventory(t.Context()); len(errs) == 0 {
				t.Fatalf("Go (%s) unexpectedly succeeded with 0 errors", tc.name)
			}
		}

		mu.Lock()
		gotHits, gotPatches := httpHits, patches
		mu.Unlock()
		if tc.expectNoHTTP && gotHits != 0 {
			t.Fatalf("%s (python=%v): made %d HTTP calls, want 0", tc.name, usePython, gotHits)
		}
		if tc.expectNoPatch && gotPatches != 0 {
			t.Fatalf("%s (python=%v): made %d PATCH calls, want 0", tc.name, usePython, gotPatches)
		}

		raw, err := os.ReadFile(mp)
		if err != nil {
			t.Fatal(err)
		}
		var persisted canaryCleanupManifestData
		if err := json.Unmarshal(raw, &persisted); err != nil {
			t.Fatal(err)
		}
		switch tc.kind {
		case "pr":
			if len(persisted.PRs) != 1 || persisted.PRs[0].Retired {
				t.Fatalf("%s (python=%v): PR should stay unretired: %+v", tc.name, usePython, persisted.PRs)
			}
			for _, ref := range []string{"heads/" + headBr, "heads/" + baseBr} {
				if _, ok := bare.refSHA(ref); !ok {
					t.Fatalf("%s (python=%v): linked ref %s was wrongly deleted", tc.name, usePython, ref)
				}
			}
			for _, r := range persisted.Refs {
				if r.Retired {
					t.Fatalf("%s (python=%v): linked ref %s was wrongly retired", tc.name, usePython, r.Ref)
				}
			}
		case "issue":
			if len(persisted.Issues) != 1 || persisted.Issues[0].Retired {
				t.Fatalf("%s (python=%v): issue should stay unretired: %+v", tc.name, usePython, persisted.Issues)
			}
		case "ref":
			if _, ok := bare.refSHA("heads/" + headBr); !ok {
				t.Fatalf("%s (python=%v): ref was wrongly deleted", tc.name, usePython)
			}
			if len(persisted.Refs) != 1 || persisted.Refs[0].Retired {
				t.Fatalf("%s (python=%v): ref should stay unretired: %+v", tc.name, usePython, persisted.Refs)
			}
		}
	}

	for _, tc := range cases {
		t.Run("go/"+tc.name, func(t *testing.T) { runCase(t, tc, false) })
		if !tc.goOnly {
			t.Run("python/"+tc.name, func(t *testing.T) { runCase(t, tc, true) })
		}
	}

	// The Python REST fallback never deletes ProjectV2 draft items; verify
	// separately that a valid unretired draft fails with the pending-draft
	// message and preserves the exact record in the saved manifest.
	t.Run("python/project-draft-valid-kept-pending", func(t *testing.T) {
		mp := filepath.Join(t.TempDir(), "draft-pending.json")
		m, err := newCanaryCleanupManifest(mp, "710a1", "https://api.github.com")
		if err != nil {
			t.Fatal(err)
		}
		wantEntry := manifestProjectDraftEntry{
			Owner:         author,
			ProjectNumber: 1,
			TokenKind:     tokenKindClassicBroad,
			DraftTitle:    "gw draft pending",
		}
		m.recordProjectDraft(t, wantEntry)
		cmd := exec.Command("python3", filepath.Join("..", "scripts", "cleanup-real-github-e2e.py"), "--manifest", mp)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GW_E2E_GITHUB_PAT=" + token}
		out, runErr := cmd.CombinedOutput()
		if runErr == nil {
			t.Fatalf("python valid pending draft unexpectedly exited 0:\n%s", out)
		}
		if !strings.Contains(string(out), "pending unretired project draft") || !strings.Contains(string(out), "not confirmed deleted; preserving manifest") {
			t.Fatalf("python valid pending draft missing expected message:\n%s", out)
		}
		raw, err := os.ReadFile(mp)
		if err != nil {
			t.Fatal(err)
		}
		var persisted canaryCleanupManifestData
		if err := json.Unmarshal(raw, &persisted); err != nil {
			t.Fatal(err)
		}
		if len(persisted.ProjectDrafts) != 1 || persisted.ProjectDrafts[0].Retired {
			t.Fatalf("expected 1 unretired project draft preserved, got %+v", persisted.ProjectDrafts)
		}
		got := persisted.ProjectDrafts[0]
		if got.Owner != wantEntry.Owner || got.ProjectNumber != wantEntry.ProjectNumber || got.DraftTitle != wantEntry.DraftTitle || got.TokenKind != wantEntry.TokenKind {
			t.Fatalf("preserved draft = %+v, want %+v", got, wantEntry)
		}
	})
}

// TestAttemptDisposableRefusedPush verifies expected refusal succeeds without
// cleanup, while unexpected push success triggers lease-checked emergency
// delete of the exact expected OID and preserves any replacement tip.
func TestAttemptDisposableRefusedPush(t *testing.T) {
	const (
		token  = "ghp_disposable_refusal_token"
		repo   = "gw-test-user/GW-Canary"
		branch = "agent/other/refusal-probe-700a1-0123456789abcdef"
		ref    = "heads/" + branch
	)
	bare := newTestBareGitRemote(t, repo)
	bare.setRef(t, ref, bare.sha1)

	refusal, err := canaryRefusedBranchWrite(repo, branch)
	if err != nil {
		t.Fatal(err)
	}
	want := refusal.message()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/repos/"+repo+"/git/ref/"+ref {
			sha, ok := bare.refSHA(ref)
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"ref": "refs/" + ref, "object": map[string]any{"sha": sha}})
			return
		}
		http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, http.StatusTeapot)
	}))
	defer srv.Close()

	cleaner := canaryCleaner{
		api: srv.Client(), apiBaseURL: srv.URL, gitBaseURL: bare.gitBaseURL, token: token,
		tokenKind: tokenKindFineGrained, repoSlug: repo, author: "gw-test-user",
	}

	if err := attemptDisposableRefusedPushErr("foreign", bare.sha1+":refs/"+ref, ref, bare.sha1, branch, refusal, cleaner, func() commandResult {
		return commandResult{code: 1, err: fmt.Sprintf(" ! [remote rejected] %s -> %s (%s)\n", bare.sha1, branch, want)}
	}, nil); err != nil {
		t.Fatalf("expected refusal failed: %v", err)
	}
	if got, ok := bare.refSHA(ref); !ok || got != bare.sha1 {
		t.Fatalf("unexpected cleanup on refused push: (%q, %v)", got, ok)
	}

	err = attemptDisposableRefusedPushErr("foreign", bare.sha1+":refs/"+ref, ref, bare.sha1, branch, refusal, cleaner, func() commandResult {
		return commandResult{code: 0, out: "pushed\n"}
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "unexpectedly succeeded") {
		t.Fatalf("unexpected-success err = %v", err)
	}
	if _, ok := bare.refSHA(ref); ok {
		t.Fatal("emergency lease-checked cleanup did not delete unexpected ref")
	}
}

func TestValidateCollabPreflightRepo(t *testing.T) {
	valid := githubRepoPreflight{
		FullName:      "canary-owner/GW-Canary-Private",
		Private:       true,
		DefaultBranch: "main",
		Owner: struct {
			Login string `json:"login"`
			ID    int64  `json:"id"`
			Type  string `json:"type"`
		}{Login: "canary-owner", ID: 1, Type: "User"},
	}
	if err := validateCollabPreflightRepo(valid, "gw-test-user", expectedCanaryBranchPrefix, expectedCanaryHeartbeatBranch); err != nil {
		t.Fatalf("valid collab repo rejected: %v", err)
	}
	sameOwner := valid
	sameOwner.Owner.Login = "GW-Test-User"
	if err := validateCollabPreflightRepo(sameOwner, "gw-test-user", expectedCanaryBranchPrefix, expectedCanaryHeartbeatBranch); err == nil {
		t.Fatal("collab repo owned by canary account was accepted")
	}
	pub := valid
	pub.Private = false
	if err := validateCollabPreflightRepo(pub, "gw-test-user", expectedCanaryBranchPrefix, expectedCanaryHeartbeatBranch); err == nil {
		t.Fatal("public collab repo was accepted")
	}
}
