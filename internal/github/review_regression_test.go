package github

import (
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
	return NewService(mgr, log, WithBaseURL(liveAPIBase), WithHTTPClient(&http.Client{Transport: rt}))
}

func TestCIRerunRepositoryIdentityAndGrantActivity(t *testing.T) {
	repoID := githubrepo.ID("acme/widgets")
	currentID := repoID - 1
	mgr := newLiveManager(t, credservice.WithGitHubRepoResolver(func(_ context.Context, slug string) (int64, error) {
		if strings.EqualFold(slug, "acme/widgets") {
			return currentID, nil
		}
		return githubrepo.ID(slug), nil
	}))
	peer, id := reviewAgent(t, mgr)
	stale := grantLive(t, mgr, id, [2]string{"github:actions:write", "acme/widgets"})
	other := grantLive(t, mgr, id, [2]string{"github:actions:write", "acme/other"})
	liveGrants := func() map[string]credservice.GrantView {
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
	var post int
	upstream := reviewProvider(mgr, nil, func(r *http.Request) (*http.Response, error) {
		if r.Method+" "+r.URL.Path == "POST "+concRepoPath+"/actions/runs/12/rerun" {
			post++
			return jsonResponse(r, http.StatusCreated, nil), nil
		}
		t.Errorf("unexpected GitHub request %s %s", r.Method, r.URL.Path)
		return nil, ErrUpstream
	})
	h := mgr.AgentHandler(upstream.AgentOperations())

	// Grant bound to stale repo ID cannot authorize rerun against current repo ID.
	currentID = repoID
	beforeStale := liveGrants()
	w := reviewCall(t, h, peer, api.CIRerun, `{"repo":"acme/widgets","run_id":12}`)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "repository_identity_changed") || post != 0 {
		t.Fatalf("stale repo ID rerun returned %d (posts=%d) %s, want 409 repository_identity_changed", w.Code, post, w.Body.String())
	}
	if afterStale := liveGrants(); afterStale[stale.grantIDs[0]].LastUsedAt != beforeStale[stale.grantIDs[0]].LastUsedAt {
		t.Fatal("denied stale-repo rerun refreshed stale grant")
	}

	// Releasing the stale grant allows binding the current repo ID; rerun refreshes only the matching grant.
	if err := mgr.ReleaseAccess(t.Context(), id); err != nil {
		t.Fatalf("ReleaseAccess: %v", err)
	}
	id, err := mgr.Admit(peer)
	if err != nil {
		t.Fatalf("Admit after ReleaseAccess: %v", err)
	}
	other = grantLive(t, mgr, id, [2]string{"github:actions:write", "acme/other"})
	covered := grantLive(t, mgr, id, [2]string{"github:actions:write", "acme/widgets"})
	initial := liveGrants()
	w = reviewCall(t, h, peer, api.CIRerun, `{"repo":"acme/widgets","run_id":12}`)
	if w.Code != http.StatusOK || post != 1 {
		t.Fatalf("allowed rerun returned %d %s", w.Code, w.Body.String())
	}
	after := liveGrants()
	if after[other.grantIDs[0]].LastUsedAt != initial[other.grantIDs[0]].LastUsedAt ||
		!after[covered.grantIDs[0]].LastUsedAt.After(initial[covered.grantIDs[0]].LastUsedAt) {
		t.Fatal("rerun must refresh exactly the grant matching current repo ID")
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
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			svc, _ := newTestService(t, srv, nil, [2]string{"github:actions:read", "acme/widgets"})
			out, err := svc.CIRuns(t.Context(), CIRunsInput{Repo: "acme/widgets", Branch: branch, PerPage: 2})
			if replacement {
				if out != nil || !errors.Is(err, &credservice.RepositoryError{Cause: credservice.RepositoryIdentityChanged}) || workflowPages.Load() != 0 {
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
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			svc, _ := newTestService(t, srv, nil, [2]string{"github:issues:write", "acme/widgets"})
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
	grantLive(t, mgr, id, [2]string{"github:issues:write", repo})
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
		{githubpolicy.ErrRepoNotFound, 7, http.StatusNotFound, "repo_not_found"},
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
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			svc, _ := newTestService(t, srv, nil, [2]string{"github:actions:read", "acme/widgets"})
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

func TestLogArchiveEntryBounds(t *testing.T) {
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
	empty, _, truncated, err := extractLogExcerpt(makeZip(t, nil), 1024, 20)
	if err != nil || empty != "" || truncated {
		t.Fatalf("empty archive returned %q, %t, %v", empty, truncated, err)
	}
	ex, _, truncated, err := extractLogExcerpt([]byte("abcdé1234567890"), 1024, 13)
	if err != nil || !truncated || !utf8.ValidString(ex) || !strings.HasSuffix(ex, "1234567890") {
		t.Fatalf("UTF-8 excerpt returned %q, %t, %v", ex, truncated, err)
	}
	if tail, _ := truncateTail("é123", 4); tail != "123" {
		t.Fatalf("truncation split a UTF-8 rune: %q", tail)
	}
}

func TestOperationChecksGrantBeforePublishingProviderError(t *testing.T) {
	for _, oversized := range []bool{false, true} {
		t.Run(fmt.Sprint("oversized=", oversized), func(t *testing.T) {
			mgr := newLiveManager(t)
			peer, id := reviewAgent(t, mgr)
			g := grantLive(t, mgr, id, [2]string{"github:pull-requests:write", "acme/widgets"})
			operation := credservice.JSONAgentOperation(1000, 100,
				func(ctx context.Context, id credservice.Identity, _ api.PRMergeInput) (string, error) {
					pair, err := grants.ParsePair("github:pull-requests:write", "acme/widgets", nil)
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
					return githubProblem(err, "github:pull-requests:write", "acme/widgets", "Invalid merge.")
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
		{name: "replaced repo on second page", rollup: "populated", replaced: true, wantErr: &credservice.RepositoryError{Cause: credservice.RepositoryIdentityChanged}},
		{name: "missing PR statistic", rollup: "missing count", wantErr: ErrUpstream},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mgr := newLiveManager(t)
			g := grantLive(t, mgr, credservice.Identity{}, [2]string{"github:pull-requests:read", "acme/widgets"})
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
			out, err := svc.PRView(t.Context(), IssueViewInput{Identity: g.identity, Repo: "acme/widgets", Number: 7, IncludeChecks: true})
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
		"github:read":                "owner/name",
		"github:contents:read":       "owner/name",
		"github:contents:write":      "owner/name[@<branch-pattern>][ delete] or owner/name@tag:<tag-pattern>[ delete][ update]",
		"github:pull-requests:read":  "owner/name",
		"github:pull-requests:write": "owner/name",
		"github:issues:read":         "owner/name",
		"github:issues:write":        "owner/name",
		"github:actions:read":        "owner/name",
		"github:actions:write":       "owner/name",
		"github:repos:create":        "owner/name[ public|private|internal][ template=owner/name][ init]",
	}
	seen := make(map[string]bool)
	for _, cap := range githubpolicy.PermissionCapabilities() {
		seen[cap.Permission] = true
		target, ok := want[cap.Permission]
		if !ok {
			t.Errorf("unexpected github capability: %q", cap.Permission)
			continue
		}
		if cap.TargetFormat != target {
			t.Errorf("%s target forms = %q, want %q", cap.Permission, cap.TargetFormat, target)
		}
	}
	if len(seen) != len(want) {
		t.Errorf("got %d github capabilities, want %d", len(seen), len(want))
	}
}
