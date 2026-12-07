package github

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

func reviewAgent(t *testing.T, mgr *credservice.Manager) (*http.Request, credservice.Identity) {
	t.Helper()
	peer, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token, "github")
	id, err := mgr.Admit(peer)
	if err != nil {
		t.Fatal(err)
	}
	return peer, id
}

func reviewCall(t *testing.T, h http.Handler, peer *http.Request, operation, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, enrolled.Origin+api.Prefix+operation, strings.NewReader(body))
	r.TLS = peer.TLS
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func reviewProvider(mgr *credservice.Manager, log *auditlog.Logger, rt roundTripFunc) *Service {
	return NewService(mgr, log, WithBaseURL(liveAPIBase), WithAllowInsecureHTTP(), WithHTTPClient(&http.Client{Transport: rt}))
}

func TestCIRerunCapturedAuthorityAndUniformDenial(t *testing.T) {
	repoID := githubrepo.ID("acme/widgets")
	currentID := repoID - 1
	mgr := newLiveManager(t, credservice.WithGitHubRepoResolver(func(context.Context, string) (int64, error) {
		return currentID, nil
	}))
	peer, id := reviewAgent(t, mgr)
	head := id.BranchPrefix().String() + "fix"
	stale := grantLive(t, mgr, id, [2]string{"github:ci-rerun", "acme/widgets"})
	currentID = repoID
	repo := &ghRunRepo{ID: repoID, FullName: "acme/widgets"}
	fork := &ghRunRepo{ID: repoID + 1, FullName: "acme/widgets"}
	unrelated := grantLive(t, mgr, id, [2]string{"github:ci-rerun", "acme/widgets@" + head + "-other"})
	covered := grantLive(t, mgr, id, [2]string{"github:ci-rerun", "acme/widgets#7"})
	grants := func() map[string]credservice.GrantView {
		t.Helper()
		caps, err := mgr.Capabilities(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		out := make(map[string]credservice.GrantView)
		for _, grant := range caps.LiveGrants {
			out[grant.ID] = grant
		}
		return out
	}
	initial := grants()
	var (
		run  *ghWorkflowRun
		pr   ghPullRequest
		post int
	)
	upstream := reviewProvider(mgr, nil, func(r *http.Request) (*http.Response, error) {
		switch r.Method + " " + r.URL.Path {
		case "GET " + concRepoPath + "/actions/runs/12":
			if run == nil {
				return notFoundReply(r), nil
			}
			return jsonResponse(r, http.StatusOK, run), nil
		case "GET " + concRepoPath:
			return jsonResponse(r, http.StatusOK, ghRepo{ID: repoID, FullName: repo.FullName, DefaultBranch: "main"}), nil
		case "GET " + concRepoPath + "/pulls/7":
			return jsonResponse(r, http.StatusOK, pr), nil
		case "POST " + concRepoPath + "/actions/runs/12/rerun":
			post++
			return jsonResponse(r, http.StatusCreated, nil), nil
		}
		t.Errorf("unexpected GitHub request %s %s", r.Method, r.URL.Path)
		return nil, ErrUpstream
	})
	h := mgr.AgentHandler(upstream.AgentOperations())
	call := func() *httptest.ResponseRecorder {
		return reviewCall(t, h, peer, api.CIRerun, `{"repo":"acme/widgets","run_id":12}`)
	}
	denial := call()
	if denial.Code != http.StatusForbidden || !strings.Contains(denial.Body.String(), "grant_missing") {
		t.Fatalf("missing run returned %d %s", denial.Code, denial.Body.String())
	}
	for _, tc := range []struct {
		name   string
		change func()
	}{
		{"unapproved event", func() { run.Event = "workflow_dispatch" }},
		{"unapproved PR number", func() { run.PullRequests[0].Number++ }},
		{"foreign branch", func() { run.HeadBranch = "main" }},
		{"head repository ID", func() { run.HeadRepository = fork }},
		{"run repository ID", func() { run.Repository = fork }},
		{"fork pull_request_target", func() { run.Event, run.HeadRepository = "pull_request_target", fork }},
		{"missing associated base repo", func() { run.PullRequests[0].Base.Repo = nil }},
		{"missing associated head repo", func() { run.PullRequests[0].Head.Repo = nil }},
		{"ambiguous association", func() { run.PullRequests = append(run.PullRequests, run.PullRequests[0]) }},
		{"retargeted PR", func() { pr.Base.Ref = "release" }},
		{"changed head repository", func() { pr.Head.Repo = fork }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pr = ghPullRequest{Number: 7, Head: ghPRRef{Ref: head, Repo: repo}, Base: ghPRRef{Ref: "main", Repo: repo}}
			run = &ghWorkflowRun{ID: 12, Event: "pull_request", HeadBranch: head, Repository: repo, HeadRepository: repo,
				PullRequests: []ghRunPR{{Number: 7, Head: pr.Head, Base: pr.Base}}}
			tc.change()
			w := call()
			if w.Code != denial.Code || w.Body.String() != denial.Body.String() || post != 0 {
				t.Fatalf("expected uniform denial, got %d %s and %d dispatches", w.Code, w.Body.String(), post)
			}
		})
	}
	for gid, grant := range grants() {
		if grant.LastUsedAt != initial[gid].LastUsedAt {
			t.Fatal("denied rerun refreshed a grant")
		}
	}
	pr.Head.Repo = repo
	if w := call(); w.Code != http.StatusOK || post != 1 {
		t.Fatalf("allowed PR rerun returned %d %s", w.Code, w.Body.String())
	}
	after := grants()
	if after[stale.grantIDs[0]].LastUsedAt != initial[stale.grantIDs[0]].LastUsedAt ||
		after[unrelated.grantIDs[0]].LastUsedAt != initial[unrelated.grantIDs[0]].LastUsedAt ||
		!after[covered.grantIDs[0]].LastUsedAt.After(initial[covered.grantIDs[0]].LastUsedAt) {
		t.Fatal("rerun must refresh exactly the grant covering the PR")
	}
	grantLive(t, mgr, id, [2]string{"github:ci-rerun", "acme/widgets"})
	run.Event, run.HeadRepository = "pull_request_target", fork
	if w := call(); w.Code != denial.Code || w.Body.String() != denial.Body.String() || post != 1 {
		t.Fatalf("repo-wide grant did not deny fork run: %d %s", w.Code, w.Body.String())
	}
}

func TestCIRunsPinsEveryPageAndHandlesDeletedWorkflow(t *testing.T) {
	const branch = "feature"
	forkID := int64(2002)
	repo := &ghRunRepo{ID: 1001, FullName: "acme/widgets"}
	fork := &ghRunRepo{ID: forkID, FullName: "fork/widgets"}
	for _, replacement := range []bool{false, true} {
		t.Run(fmt.Sprint("replacement=", replacement), func(t *testing.T) {
			var runPages, workflowPages atomic.Int64
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/repositories/1001/actions/runs":
					page := runPages.Add(1)
					row := ghWorkflowRun{ID: page, WorkflowID: 50, Number: 1, Name: "Historical name", HeadBranch: branch,
						Repository: repo, HeadRepository: repo, CreatedAt: fixtureDate, UpdatedAt: fixtureDate}
					if r.URL.Query().Get("page") == "1" {
						row.HeadRepository = fork
						w.Header().Set("Link", `<https://irrelevant.example>; rel="next"`)
					} else if replacement {
						row.Repository = &ghRunRepo{ID: forkID, FullName: repo.FullName}
					}
					_ = json.NewEncoder(w).Encode(ghWorkflowRunsResp{TotalCount: 900, WorkflowRuns: []ghWorkflowRun{row}})
				case "/repositories/1001/actions/workflows":
					workflowPages.Add(1)
					_, _ = io.WriteString(w, `{"total_count":1,"workflows":[]}`)
				default:
					t.Errorf("unexpected lookup %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			svc, _ := newTestService(t, srv.URL, nil, [2]string{"github:read", "acme/widgets@" + branch})
			out, err := svc.CIRuns(t.Context(), CIRunsInput{Repo: "acme/widgets", Branch: branch, PerPage: 2})
			if replacement {
				if out != nil || !errors.Is(err, credservice.ErrRepositoryIdentity) || workflowPages.Load() != 0 {
					t.Fatalf("expected a repository identity error, got %+v, %v", out, err)
				}
			} else if err != nil || len(out.Runs) != 1 || out.Runs[0].ID != 2 || out.Runs[0].WorkflowName != "Historical name" || workflowPages.Load() != 1 {
				t.Fatalf("run listing: %+v, %v", out, err)
			}
			if runPages.Load() != 2 {
				t.Fatalf("read %d run pages, want 2", runPages.Load())
			}
		})
	}
}

func TestLabeledIssueCreation(t *testing.T) {
	for _, tc := range []struct {
		name, permission string
		label, assigned  bool
		wantWrites       int
		wantErr          error
	}{
		{"missing label", "WRITE", false, false, 0, errLabelNotFound},
		{"cannot label", "READ", true, false, 0, errIssueLabelsRefused},
		{"assignment missing from response", "WRITE", true, false, 1, errIssueLabelsRefused},
		{"complete creation", "TRIAGE", true, true, 1, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var writes atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var payload struct {
					Query     string
					Variables map[string]json.RawMessage
				}
				if r.URL.Path != "/graphql" || json.NewDecoder(r.Body).Decode(&payload) != nil {
					t.Errorf("unexpected GitHub request %s", r.URL.Path)
					return
				}
				out := map[string]any{}
				switch {
				case strings.Contains(payload.Query, "GatewayIssueLabels"):
					labels := []map[string]string{}
					if tc.label {
						labels = append(labels, map[string]string{"id": "L1", "name": "bug"})
					}
					out["repository"] = map[string]any{"id": "R1", "databaseId": 1001, "nameWithOwner": "acme/widgets",
						"viewerPermission": tc.permission, "labels": map[string]any{
							"nodes": labels, "pageInfo": map[string]any{"hasNextPage": false},
						}}
				case strings.Contains(payload.Query, "GatewayCreateIssue"):
					writes.Add(1)
					var input struct {
						RepositoryID string
						LabelIDs     []string
					}
					if json.Unmarshal(payload.Variables["input"], &input) != nil || input.RepositoryID != "R1" ||
						len(input.LabelIDs) != 1 || input.LabelIDs[0] != "L1" {
						t.Error("creation must use pinned repository and label IDs")
					}
					labels := []map[string]string{}
					if tc.assigned {
						labels = append(labels, map[string]string{"id": "L1"})
					}
					out["createIssue"] = map[string]any{"issue": map[string]any{
						"number": 7, "title": "Issue", "state": "OPEN", "url": "https://github.com/acme/widgets/issues/7",
						"repository": map[string]any{"databaseId": 1001}, "labels": map[string]any{"nodes": labels},
					}}
				default:
					t.Error("unexpected GraphQL operation")
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"data": out})
			}))
			defer srv.Close()
			svc, _ := newTestService(t, srv.URL, nil, [2]string{"github:issue", "acme/widgets"})
			out, err := svc.IssueCreate(t.Context(), IssueCreateInput{Repo: "acme/widgets", Title: "Issue", Labels: []string{"BUG"}})
			if !errors.Is(err, tc.wantErr) || int(writes.Load()) != tc.wantWrites || (out != nil) != tc.assigned {
				t.Fatalf("got %+v, %v, %d writes", out, err, writes.Load())
			}
		})
	}
}

func TestAgentGitHubRepositoryLookupAndAudit(t *testing.T) {
	var repoErr error
	mgr := newLiveManager(t, credservice.WithGitHubRepoResolver(func(ctx context.Context, slug string) (int64, error) {
		if repoErr != nil {
			return 0, repoErr
		}
		return githubrepo.Resolve(ctx, slug)
	}))
	const repo = "acme/private-planning"
	peer, id := reviewAgent(t, mgr)
	grantLive(t, mgr, id, [2]string{"github:comment", repo + "#7"})
	var sink bytes.Buffer
	log := auditlog.New(&sink, 30)
	svc := reviewProvider(mgr, log, func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodGet {
			return jsonResponse(r, http.StatusOK, map[string]any{"number": 7}), nil
		}
		return jsonResponse(r, http.StatusCreated, map[string]any{
			"id": 13, "html_url": "https://github.com/" + repo + "/issues/7#issuecomment-13", "body": "private text", "user": map[string]any{"login": "private-user"},
		}), nil
	})
	h := mgr.AgentHandler(svc.AgentOperations())

	for _, tc := range []struct {
		err    error
		number int
		status int
		code   string
	}{
		{nil, 7, http.StatusOK, ""},
		{nil, 8, http.StatusForbidden, "grant_missing"},
		{githubpolicy.ErrRepoNotFound, 7, http.StatusForbidden, "grant_missing"},
		{errors.New("GitHub repository lookup returned HTTP 503"), 7, http.StatusBadGateway, "upstream_unavailable"},
		{context.DeadlineExceeded, 7, http.StatusBadGateway, "upstream_unavailable"},
	} {
		repoErr = tc.err
		w := reviewCall(t, h, peer, api.IssueComment, fmt.Sprintf(`{"repo":%q,"number":%d,"body":"hello"}`, repo, tc.number))
		if w.Code != tc.status || tc.code != "" && !strings.Contains(w.Body.String(), tc.code) {
			t.Fatalf("got %d %s, expected %d %s", w.Code, w.Body.String(), tc.status, tc.code)
		}
		if w.Code == http.StatusOK {
			var result map[string]string
			if json.Unmarshal(w.Body.Bytes(), &result) != nil || len(result) != 1 || !strings.HasSuffix(result["html_url"], "#issuecomment-13") {
				t.Fatal("comment mutation must return only the URL")
			}
		}
	}
	tail, err := json.Marshal(log.Tail())
	if err != nil || len(log.Tail()) == 0 || bytes.Contains(tail, []byte(repo)) || strings.Contains(sink.String(), repo) {
		t.Fatal("provider audit must omit repository names from its sink and in-memory view")
	}
}

func TestCILogUsesJobConclusions(t *testing.T) {
	for _, failure := range []bool{false, true} {
		t.Run(strconv.FormatBool(failure), func(t *testing.T) {
			var downloads atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/repositories/1001/actions/runs/77/jobs":
					jobs := []workflowJob{{ID: 1, RunID: 77, Name: "passed", Conclusion: "success"}}
					if failure {
						jobs = append(jobs, workflowJob{ID: 2, RunID: 77, Name: "failed", Conclusion: "failure"})
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"jobs": jobs})
				case "/repositories/1001/actions/jobs/2/logs":
					downloads.Add(1)
					_, _ = io.WriteString(w, "test ended without an error marker\n")
				default:
					t.Errorf("unexpected log download: %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			svc, _ := newTestService(t, srv.URL, nil, [2]string{"github:read", "acme/widgets"})
			out, err := svc.CILog(t.Context(), CILogInput{Repo: "acme/widgets", RunID: 77})
			if err != nil || out.Truncated {
				t.Fatalf("log result %+v, %v", out, err)
			}
			if failure && (downloads.Load() != 1 || out.Excerpt != "test ended without an error marker\n" || out.JobName != "failed") {
				t.Fatalf("failed logs missing: %+v", out)
			}
			if !failure && (downloads.Load() != 0 || out.Excerpt != "") {
				t.Fatalf("successful jobs should have no excerpt: %+v", out)
			}
		})
	}
}

func TestLogArchiveEntryBoundsAndRedaction(t *testing.T) {
	files := make(map[string]string)
	for i := 0; i <= maxZipEntries; i++ {
		files[fmt.Sprintf("job-%d.txt", i)] = ""
	}
	raw := makeZip(t, files)
	if err := boundedZipDirectory(raw); err == nil {
		t.Fatal("accepted excess archive entries")
	}
	end := raw[len(raw)-22:]
	binary.LittleEndian.PutUint16(end[8:], 1)
	binary.LittleEndian.PutUint16(end[10:], 1)
	if err := boundedZipDirectory(raw); err == nil {
		t.Fatal("accepted an archive whose entry count understated the records")
	}
	empty, _, truncated, err := extractLogExcerpt(makeZip(t, nil), 1024, 20, "")
	if err != nil || empty != "" || truncated {
		t.Fatalf("empty archive returned %q, %t, %v", empty, truncated, err)
	}
	ex, _, truncated, err := extractLogExcerpt([]byte("abcdé123token-value"), 1024, 13, "token-value")
	if err != nil || !truncated || !utf8.ValidString(ex) || strings.Contains(ex, "token-value") || !strings.HasSuffix(ex, "[REDACTED]") {
		t.Fatalf("redacted UTF-8 excerpt returned %q, %t, %v", ex, truncated, err)
	}
	if tail, _ := truncateTail("é123", 4); tail != "123" {
		t.Fatalf("truncation split a UTF-8 rune: %q", tail)
	}
}

func makeOrderedZip(t *testing.T, entries [][2]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		w, err := zw.Create(e[0])
		if err != nil {
			t.Fatalf("zip create %s: %v", e[0], err)
		}
		if _, err := io.WriteString(w, e[1]); err != nil {
			t.Fatalf("zip write %s: %v", e[0], err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}

func TestCILogRedactsPrivateKeyAcrossArchiveEntriesAndJobs(t *testing.T) {
	// 1. Header in ZIP entry 1, inert payload in ZIP entry 2 exceeding maxExcerpt
	// so tail truncation would discard entry 1 if redaction state were reset.
	zipCrossEntry := makeOrderedZip(t, [][2]string{
		{"1_setup.txt", "step 1 ok \xff\n-----BEGIN FOO-----BAR PRIVATE KEY-----\n"},
		{"2_test.txt", strings.Repeat("INERT_ZIP_ENTRY2_PAYLOAD_LINE==\n", 40)},
	})
	ex, _, _, err := extractLogExcerpt(zipCrossEntry, 1<<20, 96, "")
	if err != nil {
		t.Fatalf("extractLogExcerpt cross-entry: %v", err)
	}
	if !strings.HasSuffix(ex, "[REDACTED PRIVATE KEY]") || strings.Contains(ex, "INERT_ZIP_ENTRY2_PAYLOAD_LINE") || strings.Contains(ex, "PRIVATE KEY-----") {
		t.Fatalf("cross-entry ZIP excerpt leaked payload: %q", ex)
	}

	// 2. Header itself split across the seam between ZIP entry 1 and entry 2.
	zipSplitSeam := makeOrderedZip(t, [][2]string{
		{"1_setup.txt", "step 1 ok\n-----BEGIN OPENSSH "},
		{"2_test.txt", "PRIVATE KEY-----\n" + strings.Repeat("INERT_SEAM_PAYLOAD_LINE==\n", 40)},
	})
	seamEx, _, _, err := extractLogExcerpt(zipSplitSeam, 1<<20, 96, "")
	if err != nil {
		t.Fatalf("extractLogExcerpt seam-split: %v", err)
	}
	if seamEx != "step 1 ok\n[REDACTED PRIVATE KEY]" {
		t.Fatalf("seam-split ZIP excerpt = %q, want %q", seamEx, "step 1 ok\n[REDACTED PRIVATE KEY]")
	}

	// 3. Multi-job CILog run: header in failed job 2, inert payload in failed job 3
	// exceeding maxLogExcerptBytes.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repositories/1001/actions/runs/88/jobs":
			_ = json.NewEncoder(w).Encode(map[string]any{"jobs": []workflowJob{
				{ID: 2, RunID: 88, Name: "build", Conclusion: "failure"},
				{ID: 3, RunID: 88, Name: "deploy", Conclusion: "failure"},
			}})
		case "/repositories/1001/actions/jobs/2/logs":
			_, _ = w.Write(makeOrderedZip(t, [][2]string{
				{"1_key.txt", "build start\n-----BEGIN -DSA- PRIVATE KEY-----\nINERT_JOB2_PAYLOAD==\n"},
			}))
		case "/repositories/1001/actions/jobs/3/logs":
			_, _ = w.Write(makeOrderedZip(t, [][2]string{
				{"1_tail.txt", strings.Repeat("INERT_JOB3_PAYLOAD_LINE==\n", 40)},
			}))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	svc, _ := newTestService(t, srv.URL, nil, [2]string{"github:read", "acme/widgets"})
	WithLogLimits(1<<20, 2<<20, 96)(svc)
	out, err := svc.CILog(t.Context(), CILogInput{Repo: "acme/widgets", RunID: 88})
	if err != nil {
		t.Fatalf("CILog multi-job: %v", err)
	}
	if !strings.HasSuffix(out.Excerpt, "[REDACTED PRIVATE KEY]") {
		t.Fatalf("CILog multi-job missing trailing redaction marker: %q", out.Excerpt)
	}
	for _, leak := range []string{"INERT_JOB2_PAYLOAD", "INERT_JOB3_PAYLOAD_LINE", "=== deploy ===", "PRIVATE KEY-----"} {
		if strings.Contains(out.Excerpt, leak) {
			t.Fatalf("CILog multi-job leaked %q in %q", leak, out.Excerpt)
		}
	}
}

func TestOperationChecksGrantBeforePublishingProviderError(t *testing.T) {
	for _, oversized := range []bool{false, true} {
		t.Run(fmt.Sprint("oversized=", oversized), func(t *testing.T) {
			mgr := newLiveManager(t)
			peer, id := reviewAgent(t, mgr)
			g := grantLive(t, mgr, id, [2]string{"github:pr", "acme/widgets#7"})
			operation := credservice.JSONAgentOperation(1000, 100,
				func(ctx context.Context, id credservice.Identity, _ api.PRMergeInput) (string, error) {
					pair, err := grants.ParsePair("github:pr", "acme/widgets#7", nil)
					if err != nil {
						return "", err
					}
					auth, err := mgr.Authorize(ctx, id, pair)
					if err != nil {
						return "", err
					}
					if err := credservice.CheckAgentOperation(ctx, auth); err != nil {
						return "", err
					}
					if err := g.revokeGrant(); err != nil {
						t.Fatal(err)
					}
					if oversized {
						return strings.Repeat("x", 101), nil
					}
					return "", errStaleHead
				}, func(_ api.PRMergeInput, err error) credservice.AgentProblem {
					return githubProblem(err, "github:pr", "acme/widgets#7", "Invalid merge.")
				})
			h := mgr.AgentHandler(map[string]credservice.AgentOperation{api.Prefix + api.PRMerge: operation})
			w := reviewCall(t, h, peer, api.PRMerge, `{}`)
			if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "grant_missing") {
				t.Fatalf("revoked operation returned %d %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestPRViewCheckPages(t *testing.T) {
	for _, tc := range []struct {
		name     string
		rollup   string
		replaced bool
		wantErr  error
	}{
		{name: "populated and paginated", rollup: "populated"},
		{name: "empty", rollup: "empty"},
		{name: "null"},
		{name: "replaced repo on second page", rollup: "populated", replaced: true, wantErr: credservice.ErrRepositoryIdentity},
		{name: "missing PR statistic", rollup: "missing count", wantErr: ErrUpstream},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mgr := newLiveManager(t)
			g := grantLive(t, mgr, credservice.Identity{}, [2]string{"github:read", "acme/widgets#7"})
			svc := reviewProvider(mgr, nil, func(r *http.Request) (*http.Response, error) {
				req := testGraphRequest(r)
				id := githubrepo.ID("acme/widgets")
				if req.Variables.Cursor == "check-page-2" {
					if tc.replaced {
						id++
					}
					legacy := map[string]any{"id": "S1", "__typename": "StatusContext", "context": "build", "state": "SUCCESS", "createdAt": fixtureDate}
					return jsonResponse(r, http.StatusOK, graphItemResponse(id, map[string]any{
						"id": "node-id", "checks": graphCheckPage(graphPage(2, "", legacy)),
					})), nil
				}
				data := graphViewResponse(req, id)
				item := data["data"].(map[string]any)["repository"].(map[string]any)["item"].(map[string]any)
				switch tc.rollup {
				case "populated":
					check := map[string]any{"id": "CR1", "__typename": "CheckRun", "name": "tests", "status": "QUEUED", "conclusion": nil}
					item["checks"] = graphCheckPage(graphPage(2, "check-page-2", check))
				case "empty":
					item["checks"] = graphCheckPage(graphPage(0, ""))
				case "missing count":
					delete(item, "changedFiles")
				}
				return jsonResponse(r, http.StatusOK, data), nil
			})
			out, err := svc.PRView(t.Context(), PRViewInput{Identity: g.identity, Repo: "acme/widgets", Number: 7})
			if !errors.Is(err, tc.wantErr) || (out == nil) != (tc.wantErr != nil) {
				t.Fatalf("PR view %+v, %v", out, err)
			}
			if err != nil {
				return
			}
			switch tc.rollup {
			case "populated":
				if len(out.StatusCheckRollup) != 2 || out.StatusCheckRollup[0].CheckRun == nil ||
					out.StatusCheckRollup[0].Conclusion != nil || out.StatusCheckRollup[1].StatusContext == nil {
					t.Fatalf("incomplete check rollup %+v", out.StatusCheckRollup)
				}
			case "empty":
				if out.StatusCheckRollup == nil || len(out.StatusCheckRollup) != 0 {
					t.Fatalf("empty check rollup %+v", out.StatusCheckRollup)
				}
			default:
				if out.StatusCheckRollup != nil {
					t.Fatal("expected null check rollup")
				}
			}
		})
	}
}

func TestGitHubCapabilityTargetForms(t *testing.T) {
	want := map[string]string{
		"github:read":  "owner/name, owner/name@branch, or owner/name#123",
		"github:pr":    "owner/name, owner/name@branch, or owner/name#123",
		"github:issue": "owner/name or owner/name#123",
	}
	for _, cap := range githubpolicy.PermissionCapabilities() {
		if target, ok := want[cap.Permission]; ok && cap.TargetFormat != target {
			t.Errorf("%s target forms: %q", cap.Permission, cap.TargetFormat)
		}
		if cap.Permission == "github:comment" && cap.Description != "Comment on issues" {
			t.Errorf("comment capability: %q", cap.Description)
		}
	}
}
