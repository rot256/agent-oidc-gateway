//go:build e2e

package e2e_test

import (
	"archive/zip"
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubactions"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubscopes"
)

const (
	githubRepo     = "Acme/widgets"
	githubHead     = "agent/workspace/fix"
	githubSHA      = "0123456789012345678901234567890123456789"
	githubToken    = "ghp_typed_github_integration_fixture"
	githubRepoPath = "/repos/" + githubRepo
	githubIDPath   = "/repositories/123"
	githubDate     = "2024-01-01T00:00:00Z"
)

type githubLookupGate struct {
	arrived chan struct{}
	resume  chan struct{}
}

type integrationGitHub struct {
	t                     *testing.T
	calls, writes         atomic.Int32
	failedReruns          atomic.Int32
	runFollowups          atomic.Int32
	gate                  atomic.Pointer[githubLookupGate]
	prClosed, issueClosed atomic.Bool
	prDraft               atomic.Bool
	// noChecksRead models a token without Checks read access, which is
	// every fine-grained personal access token (GitHub offers no such
	// permission for them): GitHub answers check-run reads with 403 and
	// a statusCheckRollup selection with a FORBIDDEN GraphQL error.
	noChecksRead atomic.Bool
	// projects answers the gateway's project queries.
	projects integrationProjects
	// noProjectScope models a classic token without the read:project
	// scope: GitHub refuses every GraphQL query that selects project
	// items, whole (githubscopes.ProjectRefusal).
	noProjectScope atomic.Bool
	// noOrgScope, with noProjectScope, models a classic token with scopes
	// repo and workflow only: team reviewers are refused too.
	noOrgScope atomic.Bool
	// rerunExpired re-runs run 100 more than 30 days after it was
	// created, which GitHub refuses (see githubactions.RerunRefusal).
	rerunExpired atomic.Bool
	// fault, when set, answers the requests it matches as GitHub does in
	// a situation the fixture does not model by default (a rate limit, a
	// renamed repository, a transferred issue).
	fault   atomic.Pointer[func(http.ResponseWriter, *http.Request) bool]
	archive []byte
}

// setFault answers matching requests with respond until the test ends.
func (gh *integrationGitHub) setFault(t *testing.T, respond func(http.ResponseWriter, *http.Request) bool) {
	gh.fault.Store(&respond)
	t.Cleanup(func() { gh.fault.Store(nil) })
}

func startTypedGitHub(t *testing.T, pki *e2ePKI) (*integrationGitHub, string) {
	t.Helper()
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	for _, name := range []string{"1_test.txt", "2_build.txt"} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		log := "##[error] failure in " + name + "\n"
		if name == "2_build.txt" {
			log = strings.Repeat("before failure\n", 2000) + log
		}
		if _, err := io.WriteString(w, log); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	gh := &integrationGitHub{t: t, archive: archive.Bytes()}
	srv := httptest.NewUnstartedServer(gh)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pki.leafCert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return gh, srv.URL
}

func (gh *integrationGitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && r.URL.Path == "/rate_limit" && r.Header.Get("Authorization") == "Bearer "+githubToken {
		// The gateway's token scope check at startup, unlock and reload
		// runs in the background and is not an agent operation's call:
		// report a classic token with scopes repo and workflow, as GitHub
		// sends X-OAuth-Scopes on every response to a classic token.
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-OAuth-Scopes", strings.Join(githubscopes.RepoWorkflow, ", "))
		_, _ = io.WriteString(w, `{"resources":{}}`)
		return
	}
	gh.calls.Add(1)
	if r.URL.Path == "/archive.zip" {
		if r.Header.Get("Authorization") != "" {
			gh.t.Error("log redirect received Authorization")
		}
		_, _ = w.Write(gh.archive)
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+githubToken {
		http.Error(w, "wrong fixture authentication", http.StatusUnauthorized)
		return
	}
	write := func(v any) { w.Header().Set("Content-Type", "application/json"); _ = json.NewEncoder(w).Encode(v) }
	if fault := gh.fault.Load(); fault != nil && (*fault)(w, r) {
		return
	}
	if gh.noChecksRead.Load() && r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/check-runs/") {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"message": "Resource not accessible by personal access token",
			"documentation_url": "https://docs.github.com/rest/checks/runs#list-check-run-annotations", "status": "403"})
		return
	}
	base := map[string]any{"id": 123, "full_name": githubRepo, "default_branch": "main"}
	issue := func() map[string]any {
		state, reason := "open", ""
		if gh.issueClosed.Load() {
			state, reason = "closed", "not_planned"
		}
		return map[string]any{"number": 7, "title": "Issue title", "state": state, "state_reason": reason, "html_url": "https://github.com/" + githubRepo + "/issues/7"}
	}
	pr := func(n int) map[string]any {
		head, headRepo, state := githubHead, base, "open"
		switch n {
		case 43:
			head = githubHead + "-sibling"
		case 44:
			headRepo = map[string]any{"id": 124, "full_name": "fork/widgets"}
		case 45:
			headRepo = map[string]any{"id": 124, "full_name": githubRepo}
		}
		if gh.prClosed.Load() {
			state = "closed"
		}
		return map[string]any{"number": n, "node_id": "PR" + strconv.Itoa(n), "draft": gh.prDraft.Load(), "title": "PR title", "state": state, "html_url": "https://github.com/" + githubRepo + "/pull/" + strconv.Itoa(n),
			"head": map[string]any{"ref": head, "sha": githubSHA, "repo": headRepo},
			"base": map[string]any{"ref": "main", "sha": githubSHA, "repo": base}}
	}
	// GitHub matches owner and repository names case-insensitively and
	// answers with the canonical name; it answers 404 for a repository
	// that does not exist.
	if name, ok := strings.CutPrefix(r.URL.Path, "/repos/"); ok && r.Method == http.MethodGet && !strings.Contains(name[strings.Index(name, "/")+1:], "/") {
		if !strings.EqualFold(name, githubRepo) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"message": "Not Found", "documentation_url": "https://docs.github.com/rest/repos/repos#get-a-repository", "status": "404"})
			return
		}
		write(base)
		return
	}
	switch p := r.Method + " " + r.URL.Path; p {
	case "GET " + githubIDPath:
		write(base)
	case "GET " + githubIDPath + "/issues/7":
		write(issue())
	case "GET " + githubIDPath + "/readme":
		if r.URL.Query().Get("ref") == "missing" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Accept") != "application/vnd.github.raw+json" || r.URL.Query().Get("ref") != "main" {
			gh.t.Errorf("unexpected README request: %s %s", r.Header.Get("Accept"), r.URL)
		}
		_, _ = io.WriteString(w, "# Widgets\n")
	case "GET " + githubIDPath + "/pulls/42", "GET " + githubIDPath + "/pulls/43", "GET " + githubIDPath + "/pulls/44", "GET " + githubIDPath + "/pulls/45":
		if r.Header.Get("Accept") == "application/vnd.github.diff" {
			switch r.URL.Path {
			case githubIDPath + "/pulls/42":
				_, _ = io.WriteString(w, "diff --git a/main.go b/main.go\n+widget\n")
			default:
				gh.t.Errorf("unexpected diff route %s", r.URL.Path)
			}
			return
		}
		if gate := gh.gate.Swap(nil); gate != nil {
			close(gate.arrived)
			<-gate.resume
		}
		n, _ := strconv.Atoi(filepath.Base(r.URL.Path))
		write(pr(n))
	case "GET " + githubIDPath + "/pulls/46":
		http.Error(w, "private upstream error", http.StatusNotFound)
	case "POST " + githubIDPath + "/pulls":
		gh.writes.Add(1)
		var input struct {
			Head, Base string
			Draft      bool
		}
		if err := json.NewDecoder(r.Body).Decode(&input); err != nil || input.Head != githubHead || input.Base != "main" || !input.Draft {
			gh.t.Errorf("PR create fixture input: %+v, %v", input, err)
		}
		out := pr(42)
		out["draft"] = true
		write(out)
	case "PATCH " + githubIDPath + "/pulls/42":
		gh.writes.Add(1)
		var input struct {
			State string
			Body  *string
		}
		if err := json.NewDecoder(r.Body).Decode(&input); err != nil || input.State == "" && (input.Body == nil || *input.Body != "") {
			gh.t.Errorf("PR edit fixture input: %+v, %v", input, err)
		}
		if input.State != "" {
			gh.prClosed.Store(input.State == "closed")
		}
		write(pr(42))
	case "PUT " + githubIDPath + "/pulls/42/merge":
		gh.writes.Add(1)
		var input struct {
			SHA    string
			Method string `json:"merge_method"`
		}
		if err := json.NewDecoder(r.Body).Decode(&input); err != nil || input.SHA != githubSHA || input.Method != "squash" {
			gh.t.Errorf("merge fixture input: %+v, %v", input, err)
		}
		write(map[string]any{"merged": true, "sha": githubSHA})
	case "PATCH " + githubIDPath + "/issues/7":
		gh.writes.Add(1)
		var input struct {
			State  string
			Reason string `json:"state_reason"`
		}
		if err := json.NewDecoder(r.Body).Decode(&input); err != nil || input.State == "closed" && input.Reason != "not_planned" {
			gh.t.Errorf("issue state fixture input: %+v, %v", input, err)
		}
		gh.issueClosed.Store(input.State == "closed")
		write(issue())
	case "POST " + githubIDPath + "/issues/7/comments", "POST " + githubIDPath + "/issues/42/comments":
		gh.writes.Add(1)
		var input struct {
			Body string `json:"body"`
		}
		_ = json.NewDecoder(r.Body).Decode(&input)
		// GitHub validates a comment body's presence, counting whitespace
		// as blank (not yet observed against real GitHub).
		if strings.TrimSpace(input.Body) == "" {
			writeGitHubBlankBody(w, "IssueComment")
			return
		}
		write(map[string]any{"id": 9, "body": "hello", "html_url": "https://github.com/" + githubRepo + "/issues/7#issuecomment-9"})
	case "POST " + githubIDPath + "/pulls/42/reviews", "POST " + githubIDPath + "/pulls/43/reviews":
		gh.writes.Add(1)
		var input struct {
			Event string `json:"event"`
			Body  string `json:"body"`
		}
		_ = json.NewDecoder(r.Body).Decode(&input)
		// GitHub validates the body's presence for a comment or
		// request-changes review, counting whitespace as blank (pinned by
		// the real-GitHub e2e test's pr-writes step).
		if input.Event != api.PRReviewEventApprove && strings.TrimSpace(input.Body) == "" {
			writeGitHubBlankBody(w, "PullRequestReview")
			return
		}
		// Pull request 43 is authored by the token's own account. GitHub
		// refuses approving and requesting changes on one's own pull
		// request (as the real-GitHub e2e test observes) and accepts a
		// comment review.
		if own := strings.HasSuffix(r.URL.Path, "/43/reviews"); own && input.Event != api.PRReviewEventComment {
			msg := "Can not approve your own pull request"
			if input.Event == api.PRReviewEventRequestChanges {
				msg = "Can not request changes on your own pull request"
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(w).Encode(map[string]any{"message": "Unprocessable Entity", "errors": []string{msg}})
			return
		}
		state := "COMMENTED"
		switch input.Event {
		case api.PRReviewEventApprove:
			state = "APPROVED"
		case api.PRReviewEventRequestChanges:
			state = "CHANGES_REQUESTED"
		}
		write(map[string]any{"id": 501, "state": state, "html_url": "https://github.com/" + githubRepo + "/pull/42#pullrequestreview-501"})
	case "GET " + githubIDPath + "/pulls/42/comments":
		write([]map[string]any{{"id": 9, "node_id": "RC9", "pull_request_review_id": 21, "body": "Inline review comment", "path": "main.go", "line": 8, "created_at": githubDate, "updated_at": githubDate, "html_url": "https://github.com/" + githubRepo + "/pull/42#discussion_r9", "user": map[string]any{"id": 88, "login": "reviewer", "node_id": "U88"}}})
	case "POST /graphql":
		write(gh.graphQL(r))
	case "GET " + githubIDPath + "/actions/workflows":
		write(map[string]any{"total_count": 1, "workflows": []map[string]any{{"id": 88, "name": "Workflow name", "state": "active"}}})
	case "GET " + githubIDPath + "/actions/workflows/88/runs":
		q := r.URL.Query()
		if q.Get("actor") != "octocat" || q.Get("branch") != "main" || q.Get("created") != ">=2024-01-01" || q.Get("event") != "pull_request" || q.Get("status") != "failure" || q.Get("head_sha") != githubSHA || q.Get("per_page") != "20" {
			gh.t.Errorf("run filters not forwarded: %v", q)
		}
		write(map[string]any{"total_count": 1, "workflow_runs": []map[string]any{{
			"id": 100, "name": "Run name", "display_title": "Display title", "head_branch": "main", "workflow_id": 88, "run_number": 12,
			"created_at": "2024-01-01T00:00:00Z", "run_started_at": "2024-01-01T00:02:00Z", "updated_at": "2024-01-01T00:03:00Z",
			"event": "pull_request", "status": "completed", "conclusion": "failure", "head_sha": githubSHA,
			"repository": base, "head_repository": base,
		}}})
	case "GET " + githubIDPath + "/actions/workflows/88":
		gh.runFollowups.Add(1)
		write(map[string]any{"id": 88, "name": "Workflow name"})
	case "GET " + githubIDPath + "/actions/runs/100", "GET " + githubIDPath + "/actions/runs/100/attempts/2":
		write(map[string]any{"id": 100, "event": "pull_request", "repository": base, "head_repository": base, "head_branch": githubHead,
			"pull_requests": []any{pr(42)}, "run_attempt": 2, "workflow_id": 88, "run_number": 12,
			"name": "Run name", "display_title": "Display title", "html_url": "https://github.com/" + githubRepo + "/actions/runs/100",
			"status": "completed", "conclusion": "failure", "created_at": githubDate, "updated_at": githubDate, "head_sha": githubSHA})
	case "GET " + githubIDPath + "/actions/runs/103", "GET " + githubIDPath + "/actions/runs/104":
		fork := map[string]any{"id": 124, "full_name": "Fork/widgets"}
		run := map[string]any{"id": 103, "repository": base, "head_repository": fork, "head_branch": githubHead, "event": "pull_request"}
		if strings.HasSuffix(r.URL.Path, "/104") {
			delete(run, "head_repository")
			run["id"] = 104
		}
		write(run)
	case "GET " + githubIDPath + "/actions/runs/105":
		write(map[string]any{"id": 105, "event": "pull_request", "repository": base, "head_repository": base,
			"head_branch": "project/other", "pull_requests": []any{pr(43)}})
	case "GET " + githubIDPath + "/actions/runs/100/artifacts":
		write(map[string]any{"artifacts": []any{map[string]any{"id": 201, "name": "report", "expired": true}}})
	case "GET " + githubIDPath + "/check-runs/10001/annotations":
		write([]any{})
	case "GET " + githubIDPath + "/check-runs/10002/annotations":
		write([]any{map[string]any{"path": "main.go", "start_line": 8, "annotation_level": "failure", "message": "Build failed"}})
	case "GET " + githubIDPath + "/actions/runs/100/attempts/2/jobs":
		gh.runFollowups.Add(1)
		page := r.URL.Query().Get("page")
		job := func(id int, name, conclusion string) map[string]any {
			return map[string]any{"id": id, "run_id": 100, "run_attempt": 2, "name": name, "status": "completed", "conclusion": conclusion,
				"html_url": "https://github.com/" + githubRepo + "/actions/jobs/" + strconv.Itoa(id),
				"steps":    []any{map[string]any{"number": 1, "name": "Run tests", "status": "completed", "conclusion": conclusion}}}
		}
		if page == "1" {
			w.Header().Set("Link", `<https://off-origin.invalid/page/2>; rel="next"`)
			write(map[string]any{"total_count": 2, "jobs": []any{job(10001, "tests", "success")}})
		} else if page == "2" {
			write(map[string]any{"total_count": 3, "jobs": []any{job(10002, "build", "failure")}})
		} else {
			gh.t.Errorf("unexpected jobs page: %q", page)
			http.NotFound(w, r)
		}
	case "POST " + githubIDPath + "/actions/runs/100/rerun", "POST " + githubIDPath + "/actions/runs/100/rerun-failed-jobs":
		// Run 100 as GET /actions/runs/100 reports it.
		created, err := time.Parse(time.RFC3339, githubDate)
		if err != nil {
			gh.t.Errorf("fixture date: %v", err)
		}
		now := created.Add(time.Hour)
		if gh.rerunExpired.Load() {
			now = created.Add(githubactions.RerunWindow + time.Hour)
		}
		if status, body, refused := githubactions.RerunRefusal(githubactions.Run{CreatedAt: created, Attempt: 2, Status: "completed"}, now); refused {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(body)
			return
		}
		gh.writes.Add(1)
		if strings.HasSuffix(r.URL.Path, "/rerun-failed-jobs") {
			gh.failedReruns.Add(1)
		}
		w.WriteHeader(http.StatusCreated)
	case "GET " + githubIDPath + "/actions/runs/100/jobs":
		write(map[string]any{"jobs": []any{
			map[string]any{"id": 101, "run_id": 100, "name": "tests", "conclusion": "success"},
			map[string]any{"id": 102, "run_id": 100, "name": "build", "conclusion": "failure"},
		}})
	case "GET " + githubIDPath + "/actions/jobs/102/logs":
		http.Redirect(w, r, "/archive.zip", http.StatusFound)
	case "GET " + githubIDPath + "/actions/jobs/101/logs":
		_, _ = io.WriteString(w, "--- FAIL: TestWidget\n")
	default:
		gh.t.Errorf("unexpected GitHub call: %s", p)
		http.NotFound(w, r)
	}
}

func (gh *integrationGitHub) graphQL(r *http.Request) map[string]any {
	raw, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewReader(raw))
	if resp, ok := gh.projects.graphQL(raw); ok {
		return resp
	}
	var input struct {
		Query     string
		Variables struct {
			Owner, Repo, Cursor, Search, Head, Ref string
			Number, Limit                          int
			Input                                  struct {
				RepositoryID  string
				PullRequestID string
				Title         string
				Body          *string
				LabelIDs      []string
			}
		}
	}
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		gh.t.Errorf("GitHub GraphQL input: %v", err)
	}
	if gh.noProjectScope.Load() {
		granted := githubscopes.NoProject
		if gh.noOrgScope.Load() {
			granted = githubscopes.RepoWorkflow
		}
		if answer, refused := githubscopes.Refusal(input.Query, granted...); refused {
			return answer
		}
	}
	if strings.Contains(input.Query, "GatewayCreateIssue") {
		gh.writes.Add(1)
		in := input.Variables.Input
		if in.RepositoryID != "REPO123" || in.Title != "Issue title" || in.Body == nil || strings.Join(in.LabelIDs, ",") != "L1,L2" {
			gh.t.Errorf("issue mutation variables: %+v", in)
		}
		return map[string]any{"data": map[string]any{"createIssue": map[string]any{"issue": map[string]any{
			"number": 7, "state": "OPEN", "title": in.Title, "url": "https://github.com/" + githubRepo + "/issues/7",
			"repository": map[string]any{"databaseId": 123}, "labels": map[string]any{"nodes": []any{map[string]any{"id": "L1"}, map[string]any{"id": "L2"}}},
		}}}}
	}
	if strings.Contains(input.Query, "GatewayDraft") {
		if input.Variables.Input.PullRequestID != "PR42" {
			gh.t.Errorf("draft mutation variables: %+v", input.Variables.Input)
		}
		gh.writes.Add(1)
		draft := strings.Contains(input.Query, "convertPullRequestToDraft")
		gh.prDraft.Store(draft)
		pr := map[string]any{"id": "PR42", "number": 42, "title": "PR title", "url": "https://github.com/" + githubRepo + "/pull/42",
			"state": "OPEN", "isDraft": draft, "headRefName": githubHead, "headRefOid": githubSHA, "baseRefName": "main",
			"headRepository": map[string]any{"databaseId": 123}, "baseRepository": map[string]any{"databaseId": 123}}
		return map[string]any{"data": map[string]any{"change": map[string]any{"pullRequest": pr}}}
	}
	if input.Variables.Owner != "Acme" || input.Variables.Repo != "widgets" {
		gh.t.Errorf("view fixture variables: %+v", input.Variables)
	}
	if strings.Contains(input.Query, "GatewayIssueLabels") {
		name, id, next := "bug", "L1", input.Variables.Cursor == ""
		if !next {
			if input.Variables.Cursor != "labels-next" {
				gh.t.Errorf("unexpected label cursor %q", input.Variables.Cursor)
			}
			name, id = "docs", "L2"
		}
		return map[string]any{"data": map[string]any{"repository": map[string]any{
			"databaseId": 123, "id": "REPO123", "nameWithOwner": githubRepo, "viewerPermission": "TRIAGE",
			"labels": map[string]any{"nodes": []any{map[string]any{"name": name, "id": id}},
				"pageInfo": map[string]any{"hasNextPage": next, "endCursor": "labels-next"}},
		}}}
	}
	page := func(total int, cursor string, nodes ...any) map[string]any {
		if nodes == nil {
			nodes = []any{}
		}
		return map[string]any{"nodes": nodes, "totalCount": total, "pageInfo": map[string]any{"hasNextPage": cursor != "", "endCursor": cursor}}
	}
	comment := func(id, body string) any {
		return map[string]any{"id": id, "body": body, "createdAt": githubDate, "url": "https://github.com/" + githubRepo + "/pull/42#issuecomment-1",
			"authorAssociation": "MEMBER", "author": map[string]any{"login": "reviewer"}}
	}
	item := map[string]any{
		"id": "node-id", "number": input.Variables.Number, "title": "Fixture title", "body": "Body", "state": "OPEN", "url": "https://github.com/" + githubRepo,
		"closed": false, "authorAssociation": "OWNER", "createdAt": githubDate, "updatedAt": githubDate,
		"reactionGroups": []any{map[string]any{"content": "THUMBS_UP", "users": map[string]any{"totalCount": 2}}},
		"changedFiles":   3, "isDraft": false, "merged": false, "isCrossRepository": false, "maintainerCanModify": false,
		"baseRefName": "main", "baseRefOid": githubSHA, "headRefName": githubHead, "headRefOid": githubSHA,
		"mergeable": "MERGEABLE", "mergeStateStatus": "CLEAN",
		"checks": map[string]any{"nodes": []any{map[string]any{"commit": map[string]any{"oid": githubSHA,
			"statusCheckRollup": map[string]any{"page": page(1, "", map[string]any{
				"id": "CHECK1", "__typename": "CheckRun", "name": "test", "status": "COMPLETED", "conclusion": "SUCCESS",
				"checkSuite": map[string]any{"workflowRun": map[string]any{"workflow": map[string]any{"name": "tests"}}},
			})},
		}}}},
		"assigneePage": page(2, "", map[string]any{"login": "one", "id": "U1"}, map[string]any{"login": "two", "id": "U2"}),
		"labelPage":    page(1, "", map[string]any{"name": "bug", "color": "ff0000", "id": "L1"}),
		"projectPage": page(2, "",
			map[string]any{"id": "PI1", "project": map[string]any{"id": "P1", "title": "Roadmap", "number": 1, "owner": map[string]any{"__typename": "Organization", "login": "acme"}}, "status": nil},
			// No grant covers acme/2: the gateway leaves it out.
			map[string]any{"id": "PI2", "project": map[string]any{"id": "P2", "title": "Private plans", "number": 2, "owner": map[string]any{"__typename": "Organization", "login": "acme"}}, "status": nil}),
		"milestone": map[string]any{"title": "v1", "number": 5, "dueOn": nil}, "commentPage": page(2, "second", comment("C1", "First")),
		"additions": 31, "deletions": 4, "reviewDecision": "APPROVED",
		"reviewPage":  page(1, "", map[string]any{"id": "R1", "databaseId": "21", "state": "APPROVED", "authorAssociation": "MEMBER", "author": map[string]any{"login": "reviewer"}}),
		"requestPage": page(1, "", map[string]any{"id": "REQ1", "requestedReviewer": map[string]any{"__typename": "User", "login": "requested"}}),
	}
	repo := map[string]any{"databaseId": "123", "nameWithOwner": githubRepo, "hasIssuesEnabled": true}
	if strings.Contains(input.Query, "GatewayRepoView") {
		return map[string]any{"data": map[string]any{"repository": map[string]any{
			"databaseId": 123, "id": "REPO123", "name": "widgets", "nameWithOwner": githubRepo,
			"description": "Tools for widgets", "owner": map[string]any{"login": "Acme", "id": "O1"},
			"url": "https://github.com/" + githubRepo, "sshUrl": "git@github.com:" + githubRepo + ".git",
			"isPrivate": true, "isArchived": false, "isFork": false, "isEmpty": false, "visibility": "PRIVATE",
			"defaultBranchRef": map[string]any{"name": "main"}, "stargazerCount": 1, "forkCount": 0,
		}}}
	}
	if strings.Contains(input.Query, "GatewayList") {
		identity := map[string]any{"databaseId": 123, "nameWithOwner": githubRepo}
		item["repository"], item["scope"] = identity, identity
		if strings.Contains(input.Variables.Search, "is:issue") {
			if input.Variables.Search != `"error" repo:Acme/widgets is:issue is:open label:"bug"` {
				gh.t.Errorf("unexpected issue search: %q", input.Variables.Search)
			}
			item["number"] = 7
			return map[string]any{"data": map[string]any{"repository": repo, "search": page(1, "", item)}}
		}
		item["changedFiles"] = 1
		item["filePage"] = page(1, "", map[string]any{"path": "main.go", "additions": 1})
		item["latestPage"] = item["reviewPage"]
		item["commitPage"] = page(1, "", map[string]any{"commit": map[string]any{
			"oid": githubSHA, "messageHeadline": "Fix issue", "committedDate": githubDate, "authoredDate": githubDate,
			"authors": page(1, "", map[string]any{"name": "Author", "email": "author@example.com"}),
		}})
		if input.Variables.Search == "" && input.Variables.Head != githubHead {
			gh.t.Errorf("unexpected PR list head: %q", input.Variables.Head)
		}
		item["number"] = 42
		if input.Variables.Search != "" {
			if input.Variables.Search != `"topic" repo:Acme/widgets is:pr is:open head:"`+githubHead+`"` ||
				input.Variables.Limit != 1 {
				gh.t.Errorf("unexpected PR search request: %+v, %s", input.Variables, input.Query)
			}
			out := map[string]any{"data": map[string]any{"repository": repo, "search": page(1, "", item)}}
			gh.applyNoChecksRead(out, item, input.Query, "search", "nodes", 0)
			return out
		}

		total, cursor := 2, ""
		if input.Variables.Cursor == "" {
			item["number"] = 44
			item["scope"] = map[string]any{"databaseId": 124, "nameWithOwner": "Fork/widgets"}
			item["isCrossRepository"] = true
			cursor = "same-repo"
		} else if input.Variables.Cursor == "same-repo" {
			total = 3
		} else {
			gh.t.Errorf("unexpected list cursor %q", input.Variables.Cursor)
		}
		repo["list"] = page(total, cursor, item)
		out := map[string]any{"data": map[string]any{"repository": repo}}
		gh.applyNoChecksRead(out, item, input.Query, "repository", "list", "nodes", 0)
		return out
	}
	if strings.Contains(input.Query, "filesPage:") {
		item["changedFiles"] = 1
		item["filesPage"] = page(1, "", map[string]any{"path": "main.go", "additions": 1, "deletions": 0})
	}
	if input.Variables.Cursor != "" {
		if input.Variables.Cursor != "second" {
			gh.t.Error("unexpected comment cursor")
		}
		item = map[string]any{"id": "node-id", "page": page(2, "", comment("C2", "Second"))}
	}
	if strings.Contains(input.Query, "GatewayMergeGuard") {
		repo["defaultBranchRef"] = map[string]any{"name": "main"}
		item = map[string]any{"number": 42, "headRefName": githubHead, "headRefOid": githubSHA, "baseRefName": "main",
			"isMergeQueueEnabled": false, "isInMergeQueue": false, "baseRepository": map[string]any{"databaseId": 123}, "headRepository": map[string]any{"databaseId": 123}}
	}
	item["repository"] = map[string]any{"databaseId": 123, "nameWithOwner": githubRepo}
	repo["item"] = item
	out := map[string]any{"data": map[string]any{"repository": repo}}
	if strings.Contains(input.Query, "GatewayView") {
		gh.applyNoChecksRead(out, item, input.Query, "repository", "item")
	}
	return out
}

func (gh *integrationGitHub) applyNoChecksRead(out, item map[string]any, query string, prefix ...any) {
	if !gh.noChecksRead.Load() {
		return
	}
	var errs []any
	if strings.Contains(query, "projectItems") {
		item["projectPage"] = map[string]any{"totalCount": 1, "nodes": []any{nil}, "pageInfo": map[string]any{"hasNextPage": false, "endCursor": ""}}
		errs = append(errs, map[string]any{
			"type": "FORBIDDEN", "message": "Resource not accessible by personal access token",
			"path": append(slices.Clone(prefix), "projectPage", "nodes", 0),
		})
	}
	if strings.Contains(query, "statusCheckRollup") {
		item["checks"] = map[string]any{"nodes": []any{map[string]any{"commit": map[string]any{
			"oid":               githubSHA,
			"statusCheckRollup": nil,
		}}}}
		errs = append(errs, map[string]any{
			"type": "FORBIDDEN", "message": "Resource not accessible by personal access token",
			"path": append(slices.Clone(prefix), "checks", "nodes", 0, "commit", "statusCheckRollup"),
		})
	}
	if len(errs) > 0 {
		out["errors"] = errs
	}
}

func runIntegrationGitHub(t *testing.T, bin string, pki *e2ePKI, issuer string) {
	t.Helper()
	f := newLifecycle(t, pki)
	gh, origin := startTypedGitHub(t, pki)
	plain := f.yaml(issuer, "gateway-enrollment", "groups", "idp:ops", "unlock: [\"idp:ops\"]\n", enrolled.Namespace(t, time.Now()), enrolled.Token, "")
	plain = strings.Replace(plain, "  token: ghp_enrollment_fixture\n  ssh_key: enrollment-fixture", fmt.Sprintf("  token: %q\n  api_base_url: %q\n  ssh_key: enrollment-fixture", githubToken, origin), 1)
	plain = strings.Replace(plain, "credential_groups:\n", "credential_groups:\n  fixture-github: [\"github:* acme/widgets\", \"github:contents:write acme/widgets@main\", \"github:projects:write acme/1\"]\n", 1)
	// Approved grants, not standing access: the test covers refusals before
	// each grant exists.
	plain = strings.Replace(plain, "access:\n", "access:\n  fixture-github: [\"idp:ops\"]\n", 1)
	if _, err := config.ParseStrict([]byte(plain)); err != nil {
		t.Fatal(err)
	}
	// Verify unknown GitHub permission names fail normal config validation.
	for _, unknownRule := range []string{"github:write acme/widgets", "github:workflows:write acme/widgets"} {
		badYAML := strings.Replace(plain, `fixture-github: ["github:* acme/widgets", "github:contents:write acme/widgets@main", "github:projects:write acme/1"]`,
			fmt.Sprintf(`fixture-github: [%q]`, unknownRule), 1)
		if _, err := config.ParseStrict([]byte(badYAML)); err == nil {
			t.Fatalf("ParseStrict(%q) unexpectedly succeeded, want validation error", unknownRule)
		}
	}
	path := filepath.Join(t.TempDir(), "github.sops.yaml")
	cipher := encryptSOPSConfig(t, []byte(plain), []string{testSymRecipient}, map[string]string{testSymRecipient: lifecyclePassphrase})
	enrolled.WritePrivateFile(t, path, cipher)
	var ui *http.Client
	start := func() *gatewayProc {
		p := startGatewayProcess(t, bin, f, path, []string{testSymRecipient}, "")
		f.wait(t)
		ui = unlockGatewayUI(t, f, lifecyclePassphrase)
		return p
	}
	proc := start()
	bootstrap := f.agent(t, nil)
	f.expect(t, bootstrap, api.Prefix+api.IssueView, enrolled.Token, api.ViewInput{Repo: githubRepo, Number: 7}, http.StatusUnauthorized, nil)
	_, cert := f.enroll(t, bootstrap, enrolled.Token)
	client := f.agent(t, cert)
	call := func(t *testing.T, op string, in any, status int, out any) {
		t.Helper()
		f.expect(t, client, api.Prefix+op, "", in, status, out)
	}
	grant := func(t *testing.T, pairs ...map[string]string) {
		t.Helper()
		var added struct {
			RequestID string `json:"request_id"`
			Status    string `json:"status"`
		}
		f.expect(t, client, "/gw/v1/requests", "", map[string]any{"pairs": pairs}, http.StatusOK, &added)
		if added.Status != "pending" {
			return
		}
		path := "/approve/" + added.RequestID
		form := loadForm(t, ui, f.uiOrigin+path, path+"/continue")
		if body := submitForm(t, ui, f.uiOrigin, form, http.StatusOK); !strings.Contains(body, "Access Approved") {
			t.Fatal("approval page did not confirm approval")
		}
	}
	pair := func(perm, target string) map[string]string {
		return map[string]string{"permission": perm, "target": target}
	}
	body := ""
	prEdit := api.PREditInput{Repo: githubRepo, Number: 42, Body: &body}
	var denial struct {
		Error struct {
			Code, Message string
			Need          []map[string]string
		}
	}
	call(t, api.PREdit, prEdit, http.StatusForbidden, &denial)
	if gh.calls.Load() != 0 || denial.Error.Code != "grant_missing" || len(denial.Error.Need) != 1 ||
		denial.Error.Need[0]["permission"] != "github:pull-requests:write" || denial.Error.Need[0]["target"] != githubRepo {
		t.Fatalf("unexpected no-grant result: %+v, %d upstream calls", denial, gh.calls.Load())
	}

	// Unknown GitHub permission names in agent requests fail with 400 and invalid_pair.
	for _, unknownPerm := range []string{"github:write", "github:pr", "github:workflows:write"} {
		var rej struct {
			Error struct {
				Code  string `json:"code"`
				Pairs []struct {
					Code string `json:"code"`
				} `json:"pairs"`
			} `json:"error"`
		}
		f.expect(t, client, "/gw/v1/requests", "", map[string]any{
			"pairs": []map[string]string{pair(unknownPerm, githubRepo)},
		}, http.StatusBadRequest, &rej)
		if len(rej.Error.Pairs) != 1 || rej.Error.Pairs[0].Code != "invalid_pair" {
			t.Fatalf("unknown permission %q rejection = %+v, want invalid_pair", unknownPerm, rej)
		}
	}

	prWritePair := pair("github:pull-requests:write", githubRepo)
	t.Run("per-category read isolation", func(t *testing.T) {
		list := api.PRListInput{Repo: githubRepo, Head: githubHead, Limit: 1}
		scopeDenial := denial
		scopeDenial.Error.Need = nil
		call(t, api.PRList, list, http.StatusForbidden, &scopeDenial)
		if len(scopeDenial.Error.Need) != 1 || scopeDenial.Error.Need[0]["permission"] != "github:pull-requests:read" ||
			scopeDenial.Error.Need[0]["target"] != githubRepo || gh.calls.Load() != 0 {
			t.Fatalf("unexpected pr-list need: %+v", scopeDenial)
		}
		grant(t, pair("github:pull-requests:read", githubRepo))
		var prs api.PRListResult
		call(t, api.PRList, list, http.StatusOK, &prs)
		if len(prs.PullRequests) != 1 || prs.PullRequests[0].Number != 44 {
			t.Fatalf("pr-list with limit=1: %+v", prs)
		}
		list.Search = "topic"
		list.Fields = []string{"number", "body"}
		call(t, api.PRList, list, http.StatusOK, &prs)
		if len(prs.PullRequests) != 1 || prs.PullRequests[0].Number != 42 || prs.PullRequests[0].Body != "Body" {
			t.Fatalf("pr-list search: %+v", prs)
		}
		before := gh.calls.Load()
		for _, invalid := range []api.PRListInput{
			{Repo: githubRepo, Head: githubHead, Search: "-head:other topic"},
			{Repo: githubRepo, Head: githubHead, Search: "bug OR topic"},
			{Repo: githubRepo, Head: githubHead, Assignee: "@ME"},
			{Repo: githubRepo, Head: githubHead, Search: `reviewed-by:"@ME"`},
		} {
			call(t, api.PRList, invalid, http.StatusBadRequest, nil)
		}
		call(t, api.IssueList, api.IssueListInput{Repo: githubRepo, Milestone: "0"}, http.StatusBadRequest, nil)
		call(t, api.RepoView, api.RepoViewInput{Repo: githubRepo, Branch: "main"}, http.StatusBadRequest, nil)
		// github:pull-requests:read must NOT cover issues, actions, or contents reads.
		call(t, api.IssueList, api.IssueListInput{Repo: githubRepo}, http.StatusForbidden, nil)
		call(t, api.CIRunView, api.CIRunViewInput{Repo: githubRepo, RunID: 100}, http.StatusForbidden, nil)
		call(t, api.RepoView, api.RepoViewInput{Repo: githubRepo}, http.StatusForbidden, nil)
		if gh.calls.Load() != before {
			t.Fatal("pull-requests:read reached other category operations")
		}
	})

	grant(t,
		prWritePair,
		pair("github:contents:read", githubRepo),
		pair("github:contents:write", githubRepo+"@main"),
		pair("github:issues:write", githubRepo),
		pair("github:actions:write", githubRepo),
		pair("github:projects:write", "acme/1"),
	)

	runIntegrationGitHubProjects(t, gh, call)

	t.Run("typed operations", func(t *testing.T) {
		before := gh.calls.Load()
		call(t, api.IssueCreate, map[string]string{"repo": githubRepo, "title": "Missing body"}, http.StatusBadRequest, nil)
		call(t, api.IssueCreate, map[string]any{"repo": githubRepo, "title": "Oversized", "body": strings.Repeat("\x01", api.MaxRequestBytes/6+1)}, http.StatusRequestEntityTooLarge, nil)
		call(t, api.PRMerge, api.PRMergeInput{Repo: githubRepo, Number: 42, Method: "squash"}, http.StatusBadRequest, nil)
		call(t, api.CILog, api.CILogInput{Repo: githubRepo, RunID: 100, JobID: 101}, http.StatusBadRequest, nil)
		if gh.calls.Load() != before {
			t.Fatal("invalid inputs reached upstream")
		}

		var created api.PRMutationResult
		call(t, api.PRCreate, api.PRCreateInput{Repo: githubRepo, Title: "PR title", Body: &body, Head: githubHead, Draft: true}, http.StatusOK, &created)
		if !created.Draft || created.HeadSHA != githubSHA || created.HTMLURL == "" {
			t.Fatalf("unexpected PR result: %+v", created)
		}
		call(t, api.PREdit, prEdit, http.StatusOK, nil)
		call(t, api.PRComment, api.CommentInput{Repo: githubRepo, Number: 42, Body: "hello"}, http.StatusOK, nil)
		var rev api.PRReviewResult
		call(t, api.PRReview, api.PRReviewInput{Repo: githubRepo, Number: 42, Event: api.PRReviewEventApprove}, http.StatusOK, &rev)
		if rev.ID != 501 || rev.State != "APPROVED" {
			t.Fatalf("pr-review approve: %+v", rev)
		}
		call(t, api.PRReview, api.PRReviewInput{Repo: githubRepo, Number: 42, Event: api.PRReviewEventRequestChanges, Body: "please fix"}, http.StatusOK, &rev)
		if rev.State != "CHANGES_REQUESTED" {
			t.Fatalf("pr-review request changes: %+v", rev)
		}
		var rejectErr struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		call(t, api.PRReview, api.PRReviewInput{Repo: githubRepo, Number: 43, Event: api.PRReviewEventApprove}, http.StatusUnprocessableEntity, &rejectErr)
		if rejectErr.Error.Code != "upstream_rejected" {
			t.Fatalf("422 review rejection = %+v, want upstream_rejected", rejectErr)
		}
		state := api.PREditInput{Repo: githubRepo, Number: 42, State: "closed"}
		call(t, api.PREdit, state, http.StatusOK, &created)
		if created.Outcome != api.StateChanged {
			t.Fatalf("changed PR state: %+v", created)
		}
		before = gh.writes.Load()
		call(t, api.PREdit, state, http.StatusOK, &created)
		if created.Outcome != api.StateUnchanged || gh.writes.Load() != before {
			t.Fatalf("unchanged PR state: %+v", created)
		}
		draft := true
		call(t, api.PREdit, api.PREditInput{Repo: githubRepo, Number: 42, Draft: &draft}, http.StatusConflict, nil)
		call(t, api.PREdit, api.PREditInput{Repo: githubRepo, Number: 42, Draft: &draft, Body: &body}, http.StatusBadRequest, nil)
		if gh.writes.Load() != before {
			t.Fatal("invalid draft change wrote upstream")
		}
		state.State = "open"
		call(t, api.PREdit, state, http.StatusOK, nil)
		merge := api.PRMergeInput{Repo: githubRepo, Number: 42, Method: "squash", ExpectedHeadSHA: strings.Repeat("f", 40)}
		before = gh.writes.Load()
		call(t, api.PRMerge, merge, http.StatusConflict, nil)
		if gh.writes.Load() != before {
			t.Fatal("stale caller SHA reached merge mutation")
		}
		merge.ExpectedHeadSHA = githubSHA
		call(t, api.PRMerge, merge, http.StatusOK, nil)

		var viewed api.PRViewResult
		call(t, api.PRView, api.ViewInput{Repo: githubRepo, Number: 42, IncludeComments: true, IncludeChecks: true}, http.StatusOK, &viewed)
		if viewed.Additions != 31 || viewed.Deletions != 4 || len(viewed.Assignees) != 2 || len(viewed.Reviews) != 1 || len(viewed.ReviewRequests) != 1 || len(viewed.ReviewComments) != 1 || viewed.ReviewComments[0].User == nil || viewed.ReviewComments[0].User.ID != 88 || len(viewed.CommentsSlice()) != 2 || viewed.CommentsSlice()[1].ID != "C2" || viewed.Milestone == nil || viewed.Milestone.DueOn != nil {
			t.Fatalf("incomplete PR view: %+v", viewed)
		}
		if len(viewed.StatusCheckRollup) != 1 || viewed.StatusCheckRollup[0].WorkflowName == nil ||
			*viewed.StatusCheckRollup[0].WorkflowName != "tests" || len(viewed.ReactionGroups) != 1 {
			t.Fatalf("PR checks and reactions: %+v, %+v", viewed.StatusCheckRollup, viewed.ReactionGroups)
		}
		var issue api.IssueViewResult
		call(t, api.IssueView, api.ViewInput{Repo: githubRepo, Number: 7}, http.StatusOK, &issue)
		if issue.CommentsCount != 2 || issue.Comments != nil || len(issue.ProjectItems) != 1 || issue.ProjectItems[0].Project.Title != "Roadmap" || len(issue.Assignees) != 2 || len(issue.Labels) != 1 || len(issue.ReactionGroups) != 1 {
			t.Fatalf("incomplete issue view: %+v", issue)
		}
		call(t, api.IssueCreate, api.IssueCreateInput{Repo: githubRepo, Title: "Issue title", Body: &body, Labels: []string{"bug", "DOCS"}}, http.StatusOK, nil)
		call(t, api.IssueComment, api.CommentInput{Repo: githubRepo, Number: 7, Body: "hello"}, http.StatusOK, nil)
		var changed api.IssueMutationResult
		issueState := api.IssueSetStateInput{Repo: githubRepo, Number: 7, State: "closed", StateReason: "not_planned"}
		call(t, api.IssueSetState, issueState, http.StatusOK, &changed)
		if changed.Outcome != api.StateChanged || changed.StateReason != "not_planned" {
			t.Fatalf("issue state: %+v", changed)
		}
		before = gh.writes.Load()
		call(t, api.IssueSetState, issueState, http.StatusOK, &changed)
		if changed.Outcome != api.StateUnchanged || gh.writes.Load() != before {
			t.Fatalf("unchanged issue state: %+v", changed)
		}
		call(t, api.IssueSetState, api.IssueSetStateInput{Repo: githubRepo, Number: 7, State: "open"}, http.StatusOK, nil)

		var runs api.CIRunsResult
		call(t, api.CIRuns, api.CIRunsInput{Repo: githubRepo, Workflow: "Workflow name", Branch: "main", Actor: "octocat", Created: ">=2024-01-01", Event: "pull_request", Status: "failure", Commit: githubSHA}, http.StatusOK, &runs)
		if len(runs.Runs) != 1 || runs.Runs[0].Name != "Run name" || runs.Runs[0].WorkflowName != "Workflow name" || runs.Runs[0].DisplayTitle != "Display title" || runs.Runs[0].StartedAt == nil || *runs.Runs[0].StartedAt == runs.Runs[0].CreatedAt {
			t.Fatalf("workflow run fields: %+v", runs)
		}
		call(t, api.CIRerun, api.CIRerunInput{Repo: githubRepo, RunID: 100}, http.StatusOK, nil)
		var log api.CILogResult
		call(t, api.CILog, api.CILogInput{Repo: githubRepo, RunID: 100}, http.StatusOK, &log)
		if !log.Truncated || !strings.Contains(log.Excerpt, "failure in 2_build.txt") || log.JobName != "build" {
			t.Fatalf("unexpected archive excerpt: truncated=%v names=%q", log.Truncated, log.JobName)
		}
		call(t, api.CILog, api.CILogInput{Repo: githubRepo, JobID: 101}, http.StatusOK, &log)
		if log.Truncated || log.JobID != 101 || log.Excerpt != "--- FAIL: TestWidget\n" {
			t.Fatalf("unexpected job excerpt: %+v", log)
		}
	})

	t.Run("discovery and draft operations", func(t *testing.T) {
		var prs api.PRListResult
		call(t, api.PRList, api.PRListInput{Repo: githubRepo, Head: githubHead, Limit: 2, Fields: []string{"number", "isCrossRepository", "assignees", "statusCheckRollup", "files", "commits", "latestReviews"}}, http.StatusOK, &prs)
		if len(prs.PullRequests) != 2 || !prs.PullRequests[0].IsCrossRepository || len(prs.PullRequests[1].Assignees) != 2 ||
			len(prs.PullRequests[1].StatusCheckRollup) != 1 || len(prs.PullRequests[1].Files) != 1 ||
			len(prs.PullRequests[1].LatestReviews) != 1 || len(prs.PullRequests[1].Commits) != 1 ||
			len(prs.PullRequests[1].Commits[0].Authors) != 1 || prs.PullRequests[1].Commits[0].OID != githubSHA {
			t.Fatalf("repository PR list: %+v", prs)
		}
		var issues api.IssueListResult
		call(t, api.IssueList, api.IssueListInput{Repo: githubRepo, Search: "error", Labels: []string{"bug"},
			Fields: []string{"number", "labels", "milestone", "body"}}, http.StatusOK, &issues)
		if len(issues.Issues) != 1 || issues.Issues[0].Number != 7 || issues.Issues[0].Body != "Body" ||
			len(issues.Issues[0].Labels) != 1 || issues.Issues[0].Milestone == nil {
			t.Fatalf("issue list: %+v", issues)
		}
		var diff api.PRDiffResult
		call(t, api.PRDiff, api.PRDiffInput{Repo: githubRepo, Number: 42}, http.StatusOK, &diff)
		if diff.Diff == nil || *diff.Diff != "diff --git a/main.go b/main.go\n+widget\n" {
			t.Fatalf("unexpected diff: %+v", diff)
		}
		diff = api.PRDiffResult{}
		call(t, api.PRDiff, api.PRDiffInput{Repo: githubRepo, Number: 42, NameOnly: true}, http.StatusOK, &diff)
		if diff.Diff != nil || diff.Files == nil || strings.Join(*diff.Files, ",") != "main.go" {
			t.Fatalf("unexpected diff file list: %+v", diff)
		}
		var run api.CIRunViewResult
		call(t, api.CIRunView, api.CIRunViewInput{Repo: githubRepo, RunID: 100, Attempt: 2}, http.StatusOK, &run)
		if run.Attempt != 2 || run.Run.WorkflowName != "Workflow name" || !strings.HasSuffix(run.Run.HTMLURL, "/attempts/2") ||
			len(run.Jobs) != 2 || run.Jobs[1].ID != 10002 || len(run.Jobs[1].Steps) != 1 ||
			run.Jobs[1].Steps[0].Conclusion == nil || *run.Jobs[1].Steps[0].Conclusion != "failure" {
			t.Fatalf("run with jobs: %+v", run)
		}
		call(t, api.CIRunView, api.CIRunViewInput{Repo: githubRepo, RunID: 100, IncludeDetails: true}, http.StatusOK, &run)
		if run.Details == nil || run.Details.PullRequest != 42 || len(run.Details.Artifacts) != 1 ||
			!run.Details.Artifacts[0].Expired || len(run.Details.Annotations) != 1 || run.Details.Annotations[0].JobID != 10002 {
			t.Fatalf("workflow display data: %+v", run.Details)
		}
		before := gh.runFollowups.Load()
		var metadata api.CIRunViewResult
		call(t, api.CIRunView, api.CIRunViewInput{Repo: githubRepo, RunID: 100, MetadataOnly: true}, http.StatusOK, &metadata)
		if metadata.Jobs != nil || metadata.Details != nil || gh.runFollowups.Load() != before+1 {
			t.Fatalf("metadata-only read fetched jobs: %+v", metadata)
		}
		for _, id := range []int64{103, 104} {
			before = gh.runFollowups.Load()
			call(t, api.CIRunView, api.CIRunViewInput{Repo: githubRepo, RunID: id}, http.StatusForbidden, nil)
			if gh.runFollowups.Load() != before {
				t.Fatalf("inaccessible run %d reached a follow-up endpoint", id)
			}
		}
		var repo api.RepoViewResult
		call(t, api.RepoView, api.RepoViewInput{Repo: githubRepo, IncludeReadme: true, Branch: "main"}, http.StatusOK, &repo)
		if repo.NameWithOwner != githubRepo || !repo.IsPrivate || repo.DefaultBranchRef == nil ||
			repo.DefaultBranchRef.Name != "main" || repo.Readme == nil || *repo.Readme != "# Widgets\n" {
			t.Fatalf("repo metadata: %+v", repo)
		}

		var missingReadme api.RepoViewResult
		call(t, api.RepoView, api.RepoViewInput{Repo: githubRepo, IncludeReadme: true, Branch: "missing"}, http.StatusOK, &missingReadme)
		if missingReadme.Readme != nil || missingReadme.NameWithOwner != githubRepo {
			t.Fatalf("missing README: %+v", missingReadme)
		}

		draft := true
		var edit api.PRMutationResult
		input := api.PREditInput{Repo: githubRepo, Number: 42, Draft: &draft}
		call(t, api.PREdit, input, http.StatusOK, &edit)
		if !edit.Draft || edit.Outcome != api.StateChanged {
			t.Fatalf("converted to draft: %+v", edit)
		}
		before = gh.writes.Load()
		call(t, api.PREdit, input, http.StatusOK, &edit)
		if edit.Outcome != api.StateUnchanged || gh.writes.Load() != before {
			t.Fatalf("repeated draft edit: %+v", edit)
		}
		draft = false
		call(t, api.PREdit, input, http.StatusOK, &edit)
		if edit.Draft || edit.Outcome != api.StateChanged || gh.writes.Load() != before+1 {
			t.Fatalf("marked ready: %+v", edit)
		}
		call(t, api.CIRerun, api.CIRerunInput{Repo: githubRepo, RunID: 100, FailedOnly: true}, http.StatusOK, nil)
		if gh.failedReruns.Load() != 1 {
			t.Fatal("failed-only rerun did not use the failed-jobs endpoint")
		}
	})

	proc.stop()
	client.CloseIdleConnections()
	proc = start()
	defer proc.stop()
	before := gh.calls.Load()
	call(t, api.PREdit, prEdit, http.StatusForbidden, nil)
	if gh.calls.Load() != before {
		t.Fatal("restart restored grants or fetched without a live candidate")
	}
	grant(t, prWritePair)
	call(t, api.PREdit, prEdit, http.StatusOK, nil)
	// Write implies read: pull-requests:write covers pr-view, but not issue-view.
	call(t, api.PRView, api.ViewInput{Repo: githubRepo, Number: 42}, http.StatusOK, nil)
	call(t, api.IssueView, api.ViewInput{Repo: githubRepo, Number: 7}, http.StatusForbidden, nil)
	before = gh.writes.Load()
	gate := &githubLookupGate{arrived: make(chan struct{}), resume: make(chan struct{})}
	gh.gate.Store(gate)
	type completed struct {
		response *http.Response
		err      error
	}
	done := make(chan completed, 1)
	go func() {
		resp, _, err := f.post(t, client, api.Prefix+api.PREdit, "", prEdit)
		done <- completed{resp, err}
	}()
	select {
	case <-gate.arrived:
	case result := <-done:
		close(gate.resume)
		t.Fatalf("PR lookup did not start: %+v", result)
	case <-time.After(5 * time.Second):
		close(gate.resume)
		t.Fatal("PR lookup timed out")
	}
	func() {
		defer close(gate.resume)
		f.expect(t, client, "/gw/v1/release", "", map[string]any{"pairs": []map[string]string{prWritePair}}, http.StatusOK, nil)
	}()
	result := <-done
	if result.err != nil || result.response.StatusCode != http.StatusForbidden || gh.writes.Load() != before {
		t.Fatalf("withdrawn grant let PR mutation proceed: %+v", result)
	}
}

// writeGitHubBlankBody answers a write whose required body is blank as
// GitHub's REST API is assumed to: 422 Validation Failed naming the body.
func writeGitHubBlankBody(w http.ResponseWriter, resource string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnprocessableEntity)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"message": "Validation Failed",
		"errors":  []any{map[string]any{"resource": resource, "code": "missing_field", "field": "body"}},
	})
}
