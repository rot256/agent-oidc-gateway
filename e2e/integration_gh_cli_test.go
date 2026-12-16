//go:build e2e

package e2e_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

// TestIntegrationGWGHCLI runs the gw binary's gh commands against a Bxtion
// process and the typed fake GitHub: the agent-facing CLI path end to end
// (bx gh -> Bxtion HTTP API -> GitHub REST/GraphQL), reads and writes. A
// stub gh first on PATH makes any fallback to native gh fail the test.
// staleHeadMergeErr is what bx gh pr merge --match-head-commit prints when
// the pull request head is not the given commit.
const staleHeadMergeErr = "bx gh: Bxtion error (409 head_changed): pull request head changed; review the current tip before merging\n"

// ghChecksRefusal is the exact line bx gh prints when GitHub refuses
// check results to Bxtion's credential (such as a fine-grained token).
const ghChecksRefusal = "bx gh: Bxtion error (502 checks_forbidden): GitHub does not let Bxtion's credential read checks; it needs Checks and Commit statuses read access\n"

func TestIntegrationGWGHCLI(t *testing.T) {
	root := t.TempDir()
	work := filepath.Join(root, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	pki := newE2EPKI(t, t.TempDir())
	f := newLifecycle(t, pki)
	issuer := integrationIssuer(t, pki)
	gwBin := buildRunGW(t, root)
	gatewayBin := buildGatewayBinary(t)
	gh, origin := startTypedGitHub(t, pki)
	f.githubOrigin = origin

	plain := f.yaml(issuer, "gateway-enrollment", "groups", "idp:ops", "", enrolled.Namespace(t, time.Now()), enrolled.Token, "")
	plain = strings.Replace(plain, "  token: ghp_enrollment_fixture", fmt.Sprintf("  token: %q", githubToken), 1)
	plain = strings.Replace(plain, "credential-groups:\n", "credential-groups:\n  fixture-github: [\"github:* acme/widgets\", \"github:contents:write acme/widgets@main\"]\n", 1)
	// Standing access: the CLI path, not approvals, is under test here.
	plain = strings.Replace(plain, "access:\n", "access:\n  fixture-github: none\n", 1)
	if _, err := config.ParseStrict([]byte(plain)); err != nil {
		t.Fatal(err)
	}
	identity := agekey.NewX25519(t)
	keyPath := filepath.Join(root, "identity.age")
	enrolled.WritePrivateFile(t, keyPath, []byte(identity.String()+"\n"))
	recipient := identity.Recipient().String()
	cfgPath := filepath.Join(root, "bxtion.yaml")
	enrolled.WritePrivateFile(t, cfgPath, encryptSOPSConfig(t, []byte(plain), []string{recipient}, nil))
	proc := startGatewayProcess(t, gatewayBin, f, cfgPath, []string{recipient}, keyPath)
	f.wait(t)

	// At startup Bxtion reads its GitHub token's scopes and warns
	// about the documented ones it lacks, naming what degrades.
	for deadline := time.Now().Add(10 * time.Second); !strings.Contains(proc.logs.String(), `"msg":"github_token_scopes"`); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("Bxtion logged no token scope check:\n%s", proc.logs.String())
		}
	}
	scopeLog := proc.logs.String()
	if !hasOrgScopeWarning(scopeLog) {
		t.Fatal("live GitHub log check missed the read:org warning")
	}
	for _, want := range []string{
		`"level":"WARN","msg":"github_token_scope_missing","credential":"github_token","config_generation":1,"scope":"read:org","effect":"bx gh pr view and pr view --json reviewRequests fail: GitHub refuses the team reviewers of review requests"`,
		`"msg":"github_token_scope_missing","credential":"github_token","config_generation":1,"scope":"read:project","optional":true`,
		`"msg":"github_token_scopes","credential":"github_token","config_generation":1,"classic":true,"scopes":"repo,workflow"`,
	} {
		if !strings.Contains(scopeLog, want) {
			t.Fatalf("Bxtion log lacks %s:\n%s", want, scopeLog)
		}
	}

	stubDir := filepath.Join(root, "native-stub")
	writeNativeGHStub(t, stubDir)
	env := runTestEnv(root, f)
	for i, kv := range env {
		if strings.HasPrefix(kv, "PATH=") {
			env[i] = "PATH=" + stubDir + string(os.PathListSeparator) + strings.TrimPrefix(kv, "PATH=")
		}
	}
	runGW := func(t *testing.T, extra []string, args ...string) commandResult {
		t.Helper()
		return runCommand(t, work, append(slices.Clone(env), extra...), gwBin, args...)
	}
	mustGH := func(t *testing.T, args ...string) commandResult {
		t.Helper()
		res := runGW(t, nil, append([]string{"gh"}, args...)...)
		if res.code == nativeGHStubExit {
			t.Fatalf("bx gh %v ran native gh instead of Bxtion\nstderr:\n%s", args, res.err)
		}
		if res.code != 0 {
			t.Fatalf("bx gh %v failed (exit %d)\nstdout:\n%s\nstderr:\n%s", args, res.code, res.out, res.err)
		}
		return res
	}
	if got := runGW(t, []string{"BX_CLIENT_TOKEN=" + enrolled.Token}, "init"); got.code != 0 {
		t.Fatalf("bx init: %+v", got)
	}

	t.Run("reads", func(t *testing.T) {
		var pr struct {
			Number      int    `json:"number"`
			Title       string `json:"title"`
			HeadRefName string `json:"headRefName"`
			HeadRefOid  string `json:"headRefOid"`
		}
		res := mustGH(t, "pr", "view", "42", "-R", githubRepo, "--json", "number,title,headRefName,headRefOid")
		if err := json.Unmarshal([]byte(res.out), &pr); err != nil || pr.Number != 42 || pr.HeadRefOid != githubSHA || pr.HeadRefName != githubHead {
			t.Fatalf("pr view --json: %+v (%v)\n%s", pr, err, res.out)
		}
		if res := mustGH(t, "pr", "view", "42", "-R", githubRepo); !strings.Contains(res.out, "number:\t42\n") {
			t.Fatalf("pr view text:\n%s", res.out)
		}
		if res := mustGH(t, "pr", "list", "-R", githubRepo, "--head", githubHead, "--json", "number"); !strings.Contains(res.out, `"number":42`) {
			t.Fatalf("pr list --json:\n%s", res.out)
		}
		if res := mustGH(t, "pr", "diff", "42", "-R", githubRepo); res.out != "diff --git a/main.go b/main.go\n+widget\n" {
			t.Fatalf("pr diff:\n%q", res.out)
		}
		if res := mustGH(t, "issue", "view", "7", "-R", githubRepo); !strings.Contains(res.out, "number:\t7\n") {
			t.Fatalf("issue view:\n%s", res.out)
		}
		if res := mustGH(t, "repo", "view", githubRepo, "--json", "nameWithOwner,isPrivate"); strings.TrimSpace(res.out) != `{"isPrivate":true,"nameWithOwner":"`+githubRepo+`"}` {
			t.Fatalf("repo view --json:\n%s", res.out)
		}
		if res := mustGH(t, "run", "view", "100", "-R", githubRepo, "--json", "databaseId,workflowName"); !strings.Contains(res.out, `"workflowName":"Workflow name"`) {
			t.Fatalf("run view --json:\n%s", res.out)
		}
	})

	// A fine-grained token (the kind the real-GitHub canary uses) cannot
	// read checks: bx gh refuses the reads that need them with
	// checks_forbidden and, like gh, notes refused annotations.
	t.Run("fine-grained token", func(t *testing.T) {
		gh.noChecksRead.Store(true)
		defer gh.noChecksRead.Store(false)
		for _, args := range [][]string{
			{"gh", "pr", "view", "42", "-R", githubRepo},
			{"gh", "pr", "view", "42", "-R", githubRepo, "-c"},
			{"gh", "pr", "checks", "42", "-R", githubRepo},
			{"gh", "pr", "view", "42", "-R", githubRepo, "--json", "statusCheckRollup"},
			{"gh", "pr", "list", "-R", githubRepo, "--head", githubHead, "--json", "number,statusCheckRollup"},
			{"gh", "pr", "list", "-R", githubRepo, "--head", githubHead, "--search", "topic", "--limit", "1", "--json", "number,statusCheckRollup"},
		} {
			if res := runGW(t, nil, args...); res.code != 1 || res.out != "" || res.err != ghChecksRefusal {
				t.Fatalf("gw %v: %+v, want exit 1 and %q", args, res, ghChecksRefusal)
			}
		}
		if res := mustGH(t, "pr", "view", "42", "-R", githubRepo, "--json", "number,title"); !strings.Contains(res.out, `"number":42`) {
			t.Fatalf("pr view --json without checks with a fine-grained token:\n%s", res.out)
		}
		if res := mustGH(t, "pr", "list", "-R", githubRepo, "--head", githubHead, "--json", "number"); !strings.Contains(res.out, `"number":42`) {
			t.Fatalf("pr list --json without checks with a fine-grained token:\n%s", res.out)
		}
		res := mustGH(t, "run", "view", "100", "-R", githubRepo)
		if !strings.Contains(res.out, "\nANNOTATIONS\nrequesting annotations returned 403 Forbidden as the token does not have sufficient permissions.") {
			t.Fatalf("run view with a fine-grained token lacks the annotations note:\n%s", res.out)
		}
	})

	// A classic token without the read:project scope, like the production
	// Bxtion's: GitHub refuses every query selecting project items. bx gh
	// shows views and checks and merges as gh does, without the projects,
	// never as an unavailable upstream.
	t.Run("classic token without read:project", func(t *testing.T) {
		reads := [][]string{
			{"pr", "view", "42", "-R", githubRepo},
			{"pr", "view", "42", "-R", githubRepo, "-c"},
			{"pr", "view", "42", "-R", githubRepo, "--json", "number,title,headRefOid,projectItems"},
			{"pr", "checks", "42", "-R", githubRepo},
			{"issue", "view", "7", "-R", githubRepo},
			{"issue", "view", "7", "-R", githubRepo, "--json", "number,title,projectItems"},
		}
		var want []commandResult
		for _, args := range reads {
			want = append(want, runGW(t, nil, append([]string{"gh"}, args...)...))
		}
		gh.noProjectScope.Store(true)
		defer gh.noProjectScope.Store(false)
		// The answers are those with the scope, without the projects (the
		// gh oracle tests compare them with gh's byte for byte).
		for i, args := range reads {
			got := runGW(t, nil, append([]string{"gh"}, args...)...)
			withoutProjects := regexp.MustCompile(`(?m)^projects:\t.*$`).ReplaceAllString(want[i].out, "projects:\t")
			withoutProjects = regexp.MustCompile(`"projectItems":\[[^\]]*\]`).ReplaceAllString(withoutProjects, `"projectItems":[]`)
			if got.code == nativeGHStubExit || strings.Contains(got.err, "(502 ") || got.code != want[i].code || got.err != want[i].err ||
				got.out != withoutProjects {
				t.Errorf("bx gh %v without read:project: %+v, want what it shows with the scope, without projects:\n%s", args, got, withoutProjects)
			}
		}
		written := gh.writes.Load()
		if res := runGW(t, nil, "gh", "pr", "merge", "42", "-R", githubRepo, "--squash"); res.code != 0 || res.out != "" || gh.writes.Load() != written+1 {
			t.Errorf("pr merge without read:project: %+v, %d writes, want one merge", res, gh.writes.Load()-written)
		}
		// gh selects project items in a list query itself and fails; so
		// does bx gh, with the typed refusal.
		if res := runGW(t, nil, "gh", "pr", "list", "-R", githubRepo, "--json", "number,projectItems"); res.code != 1 || res.out != "" ||
			!strings.Contains(res.err, "(403 upstream_forbidden)") {
			t.Errorf("pr list --json projectItems without read:project: %+v, want the typed refusal", res)
		}
	})

	// A classic token with scopes repo and workflow only, without read:org
	// either: GitHub also refuses the team reviewers of review requests.
	// gh selects them for pr view and fails; bx gh fails with the typed
	// refusal naming read:org. pr checks, pr merge and --json reads without
	// reviewRequests leave them out and work, as in gh.
	t.Run("classic token without read:org", func(t *testing.T) {
		checks := runGW(t, nil, "gh", "pr", "checks", "42", "-R", githubRepo)
		gh.noProjectScope.Store(true)
		gh.noOrgScope.Store(true)
		defer gh.noProjectScope.Store(false)
		defer gh.noOrgScope.Store(false)
		const refused = "bx gh: Bxtion error (403 upstream_forbidden): GitHub refused the query: Bxtion's GitHub token lacks the read:org scope that this read needs. Retrying will not help.\n"
		for _, args := range [][]string{
			{"pr", "view", "42", "-R", githubRepo},
			{"pr", "view", "42", "-R", githubRepo, "--json", "number,reviewRequests"},
		} {
			if res := runGW(t, nil, append([]string{"gh"}, args...)...); res.code != 1 || res.out != "" || res.err != refused {
				t.Errorf("bx gh %v without read:org: %+v, want exit 1 and %q", args, res, refused)
			}
		}
		if res := runGW(t, nil, "gh", "pr", "checks", "42", "-R", githubRepo); res != checks {
			t.Errorf("pr checks without read:org: %+v, want what it shows with the scope: %+v", res, checks)
		}
		if res := mustGH(t, "pr", "view", "42", "-R", githubRepo, "--json", "number,headRefOid"); !strings.Contains(res.out, `"headRefOid":"`+githubSHA+`"`) {
			t.Errorf("pr view --json number,headRefOid without read:org:\n%s", res.out)
		}
		written := gh.writes.Load()
		if res := runGW(t, nil, "gh", "pr", "merge", "42", "-R", githubRepo, "--squash"); res.code != 0 || res.out != "" || gh.writes.Load() != written+1 {
			t.Errorf("pr merge without read:org: %+v, %d writes, want one merge", res, gh.writes.Load()-written)
		}
	})

	// GitHub's answers in situations the default fixture never produces,
	// as GitHub documents them: a rate-limited repository lookup (the first
	// request of every operation), a GraphQL rate limit answered with HTTP
	// 200, a renamed repository and a transferred issue.
	t.Run("GitHub refusals", func(t *testing.T) {
		jsonReply := func(w http.ResponseWriter, status int, body any, header ...string) {
			for i := 0; i < len(header); i += 2 {
				w.Header().Set(header[i], header[i+1])
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(body)
		}
		resetIn := func(d time.Duration) string { return strconv.FormatInt(time.Now().Add(d).Unix(), 10) }
		lookup := func(r *http.Request) bool { return r.Method == http.MethodGet && r.URL.Path == githubRepoPath }
		limit := map[string]any{"message": "API rate limit exceeded for installation ID 1.", "documentation_url": "https://docs.github.com/rest/overview/rate-limits-for-the-rest-api"}
		secondary := map[string]any{"message": "You have exceeded a secondary rate limit. Please wait a few minutes before you try again.", "documentation_url": "https://docs.github.com/rest/overview/rate-limits-for-the-rest-api#about-secondary-rate-limits"}
		retryAfter := regexp.MustCompile(`\(retry after (\d+)s\)`)
		for _, tc := range []struct {
			name             string
			respond          func(http.ResponseWriter, *http.Request) bool
			args             []string
			want             string
			minWait, maxWait int
		}{
			{
				name: "lookup primary limit", args: []string{"repo", "view", githubRepo, "--json", "nameWithOwner"},
				respond: func(w http.ResponseWriter, r *http.Request) bool {
					if !lookup(r) {
						return false
					}
					jsonReply(w, http.StatusForbidden, limit, "X-RateLimit-Remaining", "0", "X-RateLimit-Reset", resetIn(200*time.Second))
					return true
				},
				want: "(429 rate_limited)", minWait: 180, maxWait: 201,
			},
			{
				name: "lookup secondary limit", args: []string{"pr", "view", "42", "-R", githubRepo},
				respond: func(w http.ResponseWriter, r *http.Request) bool {
					if !lookup(r) {
						return false
					}
					jsonReply(w, http.StatusForbidden, secondary, "Retry-After", "60")
					return true
				},
				want: "(429 rate_limited)", minWait: 60, maxWait: 60,
			},
			{
				name: "lookup 429", args: []string{"issue", "view", "7", "-R", githubRepo},
				respond: func(w http.ResponseWriter, r *http.Request) bool {
					if !lookup(r) {
						return false
					}
					jsonReply(w, http.StatusTooManyRequests, secondary, "Retry-After", "30")
					return true
				},
				want: "(429 rate_limited)", minWait: 30, maxWait: 30,
			},
			{
				name: "GraphQL primary limit", args: []string{"pr", "view", "42", "-R", githubRepo},
				respond: func(w http.ResponseWriter, r *http.Request) bool {
					if r.URL.Path != "/graphql" {
						return false
					}
					jsonReply(w, http.StatusOK, map[string]any{"errors": []any{map[string]any{"type": "RATE_LIMITED", "message": "API rate limit already exceeded for installation ID 1."}}},
						"X-RateLimit-Remaining", "0", "X-RateLimit-Reset", resetIn(400*time.Second), "X-RateLimit-Resource", "graphql")
					return true
				},
				want: "(429 rate_limited)", minWait: 380, maxWait: 401,
			},
			{
				name: "renamed repository", args: []string{"repo", "view", githubRepo},
				respond: func(w http.ResponseWriter, r *http.Request) bool {
					if !lookup(r) {
						return false
					}
					jsonReply(w, http.StatusMovedPermanently, map[string]any{"message": "Moved Permanently", "url": "https://api.github.com/repositories/123"}, "Location", "https://api.github.com/repositories/123")
					return true
				},
				want: "(404 repository_moved): GitHub reports that the repository was renamed or transferred; use its current name",
			},
			{
				name: "transferred issue", args: []string{"issue", "comment", "7", "-R", githubRepo, "--body", "hello"},
				respond: func(w http.ResponseWriter, r *http.Request) bool {
					if r.URL.Path != githubIDPath+"/issues/7" {
						return false
					}
					jsonReply(w, http.StatusMovedPermanently, map[string]any{"message": "Moved Permanently", "url": "https://api.github.com/repositories/999/issues/3"}, "Location", "https://api.github.com/repositories/999/issues/3")
					return true
				},
				want: "(404 issue_transferred): GitHub reports that the issue was transferred to another repository",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				gh.setFault(t, tc.respond)
				written := gh.writes.Load()
				res := runGW(t, nil, append([]string{"gh"}, tc.args...)...)
				if res.code != 1 || res.out != "" || !strings.Contains(res.err, tc.want) || gh.writes.Load() != written {
					t.Fatalf("bx gh %v: %+v, want exit 1 with %q and no write", tc.args, res, tc.want)
				}
				if tc.maxWait == 0 {
					return
				}
				m := retryAfter.FindStringSubmatch(res.err)
				if m == nil {
					t.Fatalf("bx gh %v: %q names no retry time", tc.args, res.err)
				}
				if wait, _ := strconv.Atoi(m[1]); wait < tc.minWait || wait > tc.maxWait {
					t.Fatalf("bx gh %v: retry after %ds, want GitHub's %d to %ds", tc.args, wait, tc.minWait, tc.maxWait)
				}
			})
		}
	})

	t.Run("writes", func(t *testing.T) {
		before := gh.writes.Load()
		if res := mustGH(t, "pr", "create", "-R", githubRepo, "--head", githubHead, "--base", "main", "--title", "PR title", "--body", "", "--draft"); !strings.Contains(res.out, "/pull/") {
			t.Fatalf("pr create:\n%s", res.out)
		}
		mustGH(t, "pr", "edit", "42", "-R", githubRepo, "--body", "")
		if res := mustGH(t, "pr", "comment", "42", "-R", githubRepo, "--body", "hello"); !strings.Contains(res.out, "#issuecomment-") {
			t.Fatalf("pr comment:\n%s", res.out)
		}
		mustGH(t, "pr", "review", "42", "-R", githubRepo, "--approve")
		mustGH(t, "pr", "review", "42", "-R", githubRepo, "--request-changes", "-b", "please fix")
		// Pull request 43 is the token account's own: GitHub refuses
		// approving it and requesting changes (a typed refusal) and
		// accepts a comment review.
		for _, args := range [][]string{{"--approve"}, {"--request-changes", "-b", "please fix"}} {
			if res := runGW(t, nil, append([]string{"gh", "pr", "review", "43", "-R", githubRepo}, args...)...); res.code != 1 || !strings.Contains(res.err, "422 upstream_rejected") {
				t.Fatalf("own pull request review %v: %+v", args, res)
			}
		}
		mustGH(t, "pr", "review", "43", "-R", githubRepo, "--comment", "-b", "noted")
		// gh and bx gh send a whitespace review body; GitHub refuses it.
		if res := runGW(t, nil, "gh", "pr", "review", "42", "-R", githubRepo, "--comment", "-b", "  "); res.code != 1 || res.out != "" || !strings.Contains(res.err, "(422 upstream_rejected)") {
			t.Fatalf("whitespace comment review: %+v, want exit 1 and GitHub's 422", res)
		}
		mustGH(t, "pr", "close", "42", "-R", githubRepo)
		mustGH(t, "pr", "reopen", "42", "-R", githubRepo)
		// A stale --match-head-commit is refused by Bxtion's own head
		// check (typed head_changed) before any merge write.
		written := gh.writes.Load()
		if res := runGW(t, nil, "gh", "pr", "merge", "42", "-R", githubRepo, "--squash", "--match-head-commit", strings.Repeat("f", 40)); res.code != 1 || res.out != "" || res.err != staleHeadMergeErr || gh.writes.Load() != written {
			t.Fatalf("merge with a stale head SHA: %+v (%d writes), want exit 1, %q and no write", res, gh.writes.Load()-written, staleHeadMergeErr)
		}
		mustGH(t, "pr", "merge", "42", "-R", githubRepo, "--squash", "--match-head-commit", githubSHA)
		if res := mustGH(t, "issue", "create", "-R", githubRepo, "--title", "Issue title", "--body", "", "--label", "bug", "--label", "DOCS"); !strings.Contains(res.out, "/issues/") {
			t.Fatalf("issue create:\n%s", res.out)
		}
		mustGH(t, "issue", "comment", "7", "-R", githubRepo, "--body", "hello")
		// As gh, bx gh sends an empty or blank comment body to GitHub,
		// which refuses it.
		for _, args := range [][]string{{"issue", "comment", "7", "--body", ""}, {"pr", "comment", "42", "--body", " \n "}} {
			written := gh.writes.Load()
			if res := runGW(t, nil, append(append([]string{"gh"}, args...), "-R", githubRepo)...); res.code != 1 || res.out != "" || !strings.Contains(res.err, "(422 upstream_rejected)") || gh.writes.Load() != written+1 {
				t.Fatalf("blank comment %v: %+v, want exit 1 and GitHub's 422 after one write", args, res)
			}
		}
		mustGH(t, "issue", "close", "7", "-R", githubRepo, "--reason", "not planned")
		mustGH(t, "issue", "reopen", "7", "-R", githubRepo)
		mustGH(t, "run", "rerun", "100", "-R", githubRepo)
		// GitHub refuses re-running a run created more than 30 days ago
		// (403): gw reports the typed refusal, not a retryable error.
		gh.rerunExpired.Store(true)
		refusedFrom := gh.writes.Load()
		if res := runGW(t, nil, "gh", "run", "rerun", "100", "-R", githubRepo); res.code != 1 || res.out != "" ||
			!strings.Contains(res.err, "(403 upstream_forbidden)") || strings.Contains(res.err, "; retry\n") || gh.writes.Load() != refusedFrom {
			t.Fatalf("rerun of an expired run: %+v, want exit 1 and 403 upstream_forbidden without a write", res)
		}
		gh.rerunExpired.Store(false)
		if gh.writes.Load() == before {
			t.Fatal("bx gh writes reached no GitHub mutation")
		}
	})
}
