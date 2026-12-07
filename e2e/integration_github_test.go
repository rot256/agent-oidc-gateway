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
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

const (
	githubRepo     = "Acme/widgets"
	githubHead     = "agent/workspace-00000000/fix"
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
	gate                  atomic.Pointer[githubLookupGate]
	prClosed, issueClosed atomic.Bool
	archive               []byte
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
		return map[string]any{"number": n, "title": "PR title", "state": state, "html_url": "https://github.com/" + githubRepo + "/pull/" + strconv.Itoa(n),
			"head": map[string]any{"ref": head, "sha": githubSHA, "repo": headRepo},
			"base": map[string]any{"ref": "main", "sha": githubSHA, "repo": base}}
	}
	switch p := r.Method + " " + r.URL.Path; p {
	case "GET " + githubRepoPath, "GET " + githubIDPath:
		write(base)
	case "GET " + githubRepoPath + "/issues/7":
		write(issue())
	case "GET " + githubIDPath + "/pulls/42", "GET " + githubRepoPath + "/pulls/42", "GET " + githubRepoPath + "/pulls/43", "GET " + githubRepoPath + "/pulls/44", "GET " + githubRepoPath + "/pulls/45":
		if gate := gh.gate.Swap(nil); gate != nil {
			close(gate.arrived)
			<-gate.resume
		}
		n, _ := strconv.Atoi(filepath.Base(r.URL.Path))
		write(pr(n))
	case "GET " + githubRepoPath + "/pulls/46":
		http.Error(w, "private upstream error", http.StatusNotFound)
	case "POST " + githubRepoPath + "/pulls":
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
	case "PATCH " + githubRepoPath + "/pulls/42":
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
	case "PUT " + githubRepoPath + "/pulls/42/merge":
		gh.writes.Add(1)
		var input struct {
			SHA    string
			Method string `json:"merge_method"`
		}
		if err := json.NewDecoder(r.Body).Decode(&input); err != nil || input.SHA != githubSHA || input.Method != "squash" {
			gh.t.Errorf("merge fixture input: %+v, %v", input, err)
		}
		write(map[string]any{"merged": true, "sha": githubSHA})
	case "PATCH " + githubRepoPath + "/issues/7":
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
	case "POST " + githubRepoPath + "/issues/7/comments", "POST " + githubRepoPath + "/issues/42/comments":
		gh.writes.Add(1)
		write(map[string]any{"id": 9, "body": "hello", "html_url": "https://github.com/" + githubRepo + "/issues/7#issuecomment-9"})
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
	case "GET " + githubIDPath + "/actions/runs/100":
		write(map[string]any{"id": 100, "event": "pull_request", "repository": base, "head_repository": base, "head_branch": githubHead,
			"pull_requests": []any{pr(42)}})
	case "POST " + githubIDPath + "/actions/runs/100/rerun":
		gh.writes.Add(1)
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
	var input struct {
		Query     string
		Variables struct {
			Owner, Repo, Cursor string
			Number              int
			Input               struct {
				RepositoryID string
				Title        string
				Body         *string
				LabelIDs     []string
			}
		}
	}
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		gh.t.Errorf("GitHub GraphQL input: %v", err)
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
		"projectPage":  page(1, "", map[string]any{"id": "PI1", "project": map[string]any{"id": "P1", "title": "Roadmap"}, "status": nil}),
		"milestone":    map[string]any{"title": "v1", "number": 5, "dueOn": nil}, "commentPage": page(2, "second", comment("C1", "First")),
		"additions": 31, "deletions": 4, "reviewDecision": "APPROVED",
		"reviewPage":  page(1, "", map[string]any{"id": "R1", "databaseId": "21", "state": "APPROVED", "authorAssociation": "MEMBER", "author": map[string]any{"login": "reviewer"}}),
		"requestPage": page(1, "", map[string]any{"id": "REQ1", "requestedReviewer": map[string]any{"__typename": "User", "login": "requested"}}),
	}
	if input.Variables.Cursor != "" {
		if input.Variables.Cursor != "second" {
			gh.t.Error("unexpected comment cursor")
		}
		item = map[string]any{"id": "node-id", "page": page(2, "", comment("C2", "Second"))}
	}
	if strings.Contains(input.Query, "GatewayMergeGuard") {
		item = map[string]any{"number": 42, "headRefName": githubHead, "headRefOid": githubSHA, "baseRefName": "main",
			"isMergeQueueEnabled": false, "isInMergeQueue": false, "baseRepository": map[string]any{"databaseId": 123}, "headRepository": map[string]any{"databaseId": 123}}
	}
	return map[string]any{"data": map[string]any{"repository": map[string]any{"databaseId": "123", "nameWithOwner": githubRepo, "item": item}}}
}

func runIntegrationGitHub(t *testing.T, bin string, pki *e2ePKI, issuer string) {
	t.Helper()
	f := newLifecycle(t, pki)
	gh, origin := startTypedGitHub(t, pki)
	plain := f.yaml(issuer, "gateway-enrollment", "groups", "idp:ops", "unlock: [\"idp:ops\"]\n", enrolled.Namespace(t, time.Now()), enrolled.Token, "")
	plain = strings.Replace(plain, "  token: ghp_enrollment_fixture\n  ssh_key: enrollment-fixture", fmt.Sprintf("  token: %q\n  api_base_url: %q\n  ssh_key: enrollment-fixture", githubToken, origin), 1)
	plain = strings.Replace(plain, "credential_groups:\n", "credential_groups:\n  fixture-github: [\"github:* acme/widgets\"]\n", 1)
	plain = strings.Replace(plain, "access:\n", "access:\n  fixture-github: none\n", 1)
	if _, err := config.ParseStrict([]byte(plain)); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "github.sops.yaml")
	cipher := encryptSOPSConfig(t, []byte(plain), []string{testSymRecipient}, map[string]string{testSymRecipient: lifecyclePassphrase})
	enrolled.WritePrivateFile(t, path, cipher)
	start := func() *gatewayProc {
		p := startGatewayProcess(t, bin, pki, path, []string{testSymRecipient}, "", githubToken, enrolled.Token, lifecyclePassphrase)
		f.wait(t)
		unlockGatewayUI(t, f, lifecyclePassphrase)
		return p
	}
	proc := start()
	bootstrap := f.agent(t, nil)
	f.expect(t, bootstrap, api.Prefix+api.IssueView, enrolled.Token, api.ViewInput{Repo: githubRepo, Number: 7}, http.StatusUnauthorized, nil)
	_, cert := f.enroll(t, bootstrap, enrolled.Token)
	client := f.agent(t, cert)
	call := func(op string, in any, status int, out any) {
		t.Helper()
		f.expect(t, client, api.Prefix+op, "", in, status, out)
	}
	grant := func(pairs ...map[string]string) {
		t.Helper()
		f.expect(t, client, "/gw/v1/requests", "", map[string]any{"pairs": pairs}, http.StatusOK, nil)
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
	call(api.PREdit, prEdit, http.StatusForbidden, &denial)
	if gh.calls.Load() != 0 || denial.Error.Code != "grant_missing" || len(denial.Error.Need) != 1 || denial.Error.Need[0]["target"] != githubRepo+"#42" {
		t.Fatalf("unexpected no-grant result: %+v, %d upstream calls", denial, gh.calls.Load())
	}
	branchPair := pair("github:pr", githubRepo+"@"+githubHead)
	grant(branchPair, pair("github:read", githubRepo), pair("github:merge", githubRepo+"@main"), pair("github:issue", githubRepo), pair("github:comment", githubRepo+"#7"), pair("github:ci-rerun", githubRepo))

	t.Run("typed operations", func(t *testing.T) {
		before := gh.calls.Load()
		call(api.IssueCreate, map[string]string{"repo": githubRepo, "title": "Missing body"}, http.StatusBadRequest, nil)
		call(api.IssueCreate, map[string]any{"repo": githubRepo, "title": "Oversized", "body": strings.Repeat("<", api.MaxRequestBytes/6+1)}, http.StatusRequestEntityTooLarge, nil)
		call(api.PRMerge, api.PRMergeInput{Repo: githubRepo, Number: 42, Method: "squash"}, http.StatusBadRequest, nil)
		call(api.CILog, api.CILogInput{Repo: githubRepo, RunID: 100, JobID: 101}, http.StatusBadRequest, nil)
		if gh.calls.Load() != before {
			t.Fatal("invalid inputs reached upstream")
		}

		var created api.PRMutationResult
		call(api.PRCreate, api.PRCreateInput{Repo: githubRepo, Title: "PR title", Body: &body, Head: githubHead, Draft: true}, http.StatusOK, &created)
		if !created.Draft || created.HeadSHA != githubSHA || created.HTMLURL == "" {
			t.Fatalf("unexpected PR result: %+v", created)
		}
		call(api.PREdit, prEdit, http.StatusOK, nil)
		call(api.PRComment, api.CommentInput{Repo: githubRepo, Number: 42, Body: "hello"}, http.StatusOK, nil)
		state := api.PREditInput{Repo: githubRepo, Number: 42, State: "closed"}
		call(api.PREdit, state, http.StatusOK, &created)
		if created.Outcome != api.StateChanged {
			t.Fatalf("changed PR state: %+v", created)
		}
		before = gh.writes.Load()
		call(api.PREdit, state, http.StatusOK, &created)
		if created.Outcome != api.StateUnchanged || gh.writes.Load() != before {
			t.Fatalf("unchanged PR state: %+v", created)
		}
		state.State = "open"
		call(api.PREdit, state, http.StatusOK, nil)
		merge := api.PRMergeInput{Repo: githubRepo, Number: 42, Method: "squash", ExpectedHeadSHA: strings.Repeat("f", 40)}
		before = gh.writes.Load()
		call(api.PRMerge, merge, http.StatusConflict, nil)
		if gh.writes.Load() != before {
			t.Fatal("stale caller SHA reached merge mutation")
		}
		merge.ExpectedHeadSHA = githubSHA
		call(api.PRMerge, merge, http.StatusOK, nil)

		var viewed api.PRViewResult
		call(api.PRView, api.ViewInput{Repo: githubRepo, Number: 42, IncludeComments: true}, http.StatusOK, &viewed)
		if viewed.Additions != 31 || viewed.Deletions != 4 || len(viewed.Assignees) != 2 || len(viewed.Reviews) != 1 || len(viewed.ReviewRequests) != 1 || len(viewed.ReviewComments) != 1 || viewed.ReviewComments[0].User == nil || viewed.ReviewComments[0].User.ID != 88 || len(viewed.Comments) != 2 || viewed.Comments[1].ID != "C2" || viewed.Milestone == nil || viewed.Milestone.DueOn != nil {
			t.Fatalf("incomplete PR view: %+v", viewed)
		}
		if len(viewed.StatusCheckRollup) != 1 || viewed.StatusCheckRollup[0].WorkflowName == nil ||
			*viewed.StatusCheckRollup[0].WorkflowName != "tests" || len(viewed.ReactionGroups) != 1 {
			t.Fatalf("PR checks and reactions: %+v, %+v", viewed.StatusCheckRollup, viewed.ReactionGroups)
		}
		var issue api.IssueViewResult
		call(api.IssueView, api.ViewInput{Repo: githubRepo, Number: 7}, http.StatusOK, &issue)
		if issue.CommentsCount != 2 || issue.Comments != nil || len(issue.ProjectItems) != 1 || len(issue.Assignees) != 2 || len(issue.Labels) != 1 || len(issue.ReactionGroups) != 1 {
			t.Fatalf("incomplete issue view: %+v", issue)
		}
		call(api.IssueCreate, api.IssueCreateInput{Repo: githubRepo, Title: "Issue title", Body: &body, Labels: []string{"bug", "DOCS"}}, http.StatusOK, nil)
		call(api.IssueComment, api.CommentInput{Repo: githubRepo, Number: 7, Body: "hello"}, http.StatusOK, nil)
		var changed api.IssueMutationResult
		issueState := api.IssueSetStateInput{Repo: githubRepo, Number: 7, State: "closed", StateReason: "not_planned"}
		call(api.IssueSetState, issueState, http.StatusOK, &changed)
		if changed.Outcome != api.StateChanged || changed.StateReason != "not_planned" {
			t.Fatalf("issue state: %+v", changed)
		}
		before = gh.writes.Load()
		call(api.IssueSetState, issueState, http.StatusOK, &changed)
		if changed.Outcome != api.StateUnchanged || gh.writes.Load() != before {
			t.Fatalf("unchanged issue state: %+v", changed)
		}
		call(api.IssueSetState, api.IssueSetStateInput{Repo: githubRepo, Number: 7, State: "open"}, http.StatusOK, nil)

		var runs api.CIRunsResult
		call(api.CIRuns, api.CIRunsInput{Repo: githubRepo, Workflow: "Workflow name", Branch: "main", Actor: "octocat", Created: ">=2024-01-01", Event: "pull_request", Status: "failure", Commit: githubSHA}, http.StatusOK, &runs)
		if len(runs.Runs) != 1 || runs.Runs[0].Name != "Run name" || runs.Runs[0].WorkflowName != "Workflow name" || runs.Runs[0].DisplayTitle != "Display title" || runs.Runs[0].StartedAt == nil || *runs.Runs[0].StartedAt == runs.Runs[0].CreatedAt {
			t.Fatalf("workflow run fields: %+v", runs)
		}
		call(api.CIRerun, api.CIRerunInput{Repo: githubRepo, RunID: 100}, http.StatusOK, nil)
		var log api.CILogResult
		call(api.CILog, api.CILogInput{Repo: githubRepo, RunID: 100}, http.StatusOK, &log)
		if !log.Truncated || !strings.Contains(log.Excerpt, "failure in 2_build.txt") || log.JobName != "build" {
			t.Fatalf("unexpected archive excerpt: truncated=%v names=%q", log.Truncated, log.JobName)
		}
		call(api.CILog, api.CILogInput{Repo: githubRepo, JobID: 101}, http.StatusOK, &log)
		if log.Truncated || log.JobID != 101 || log.Excerpt != "--- FAIL: TestWidget\n" {
			t.Fatalf("unexpected job excerpt: %+v", log)
		}
	})

	proc.stop()
	client.CloseIdleConnections()
	proc = start()
	defer proc.stop()
	before := gh.calls.Load()
	call(api.PREdit, prEdit, http.StatusForbidden, nil)
	if gh.calls.Load() != before {
		t.Fatal("restart restored grants or fetched without a live candidate")
	}
	grant(branchPair)
	call(api.PREdit, prEdit, http.StatusOK, nil)
	call(api.PRView, api.ViewInput{Repo: githubRepo, Number: 42}, http.StatusForbidden, nil)
	before = gh.writes.Load()
	for n := 43; n <= 46; n++ {
		out := denial
		in := prEdit
		in.Number = n
		call(api.PREdit, in, http.StatusForbidden, &out)
		if out.Error.Code != denial.Error.Code || out.Error.Message != denial.Error.Message || len(out.Error.Need) != 1 || out.Error.Need[0]["target"] != fmt.Sprintf("%s#%d", githubRepo, n) {
			t.Fatalf("PR %d did not return the uniform denial: %+v", n, out)
		}
	}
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
		t.Fatalf("owned PR lookup did not start: %+v", result)
	case <-time.After(5 * time.Second):
		close(gate.resume)
		t.Fatal("owned PR lookup timed out")
	}
	func() {
		defer close(gate.resume)
		f.expect(t, client, "/gw/v1/release", "", map[string]any{"pairs": []map[string]string{branchPair}}, http.StatusOK, nil)
	}()
	result := <-done
	if result.err != nil || result.response.StatusCode != http.StatusForbidden || gh.writes.Load() != before {
		t.Fatalf("withdrawn grant let PR mutation proceed: %+v", result)
	}
}
