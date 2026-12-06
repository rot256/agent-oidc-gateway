package mcpserver

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/github"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

type recordedReq struct {
	Method  string
	Path    string
	RawPath string
	Query   string
	Headers http.Header
	Body    string
}

type fakeGitHubAPI struct {
	t         *testing.T
	wantToken string
	blobURL   string

	mu       sync.Mutex
	requests []recordedReq
	nextPR   int
	prs      map[int]map[string]any
}

func (f *fakeGitHubAPI) record(r *http.Request) ([]byte, recordedReq) {
	bodyBytes, _ := io.ReadAll(r.Body)
	rec := recordedReq{
		Method:  r.Method,
		Path:    r.URL.Path,
		RawPath: r.URL.EscapedPath(),
		Query:   r.URL.RawQuery,
		Headers: r.Header.Clone(),
		Body:    string(bodyBytes),
	}
	f.mu.Lock()
	f.requests = append(f.requests, rec)
	f.mu.Unlock()

	// Assert token appears ONLY in Authorization header.
	if got := r.Header.Get("Authorization"); got != "Bearer "+f.wantToken {
		f.t.Errorf("GitHub API %s %s: Authorization = %q, want Bearer <token>", r.Method, r.URL.Path, got)
	}
	for k, vals := range r.Header {
		if strings.EqualFold(k, "Authorization") {
			continue
		}
		for _, v := range vals {
			if strings.Contains(v, f.wantToken) {
				f.t.Errorf("GitHub API %s %s: token leaked in header %s", r.Method, r.URL.Path, k)
			}
		}
	}
	if strings.Contains(r.URL.String(), f.wantToken) || strings.Contains(rec.Body, f.wantToken) {
		f.t.Errorf("GitHub API %s %s: token leaked in URL or body", r.Method, r.URL.Path)
	}
	return bodyBytes, rec
}

func (f *fakeGitHubAPI) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.requests)
}

func (f *fakeGitHubAPI) last() recordedReq {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.requests) == 0 {
		return recordedReq{}
	}
	return f.requests[len(f.requests)-1]
}

func (f *fakeGitHubAPI) reset() {
	f.mu.Lock()
	f.requests = nil
	f.mu.Unlock()
}

func (f *fakeGitHubAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	bodyBytes, _ := f.record(r)
	w.Header().Set("Content-Type", "application/json")

	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/widgets":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"full_name":      "acme/widgets",
			"default_branch": "main",
		})

	case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/widgets/issues/7":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"number":             7,
			"title":              "Widget rattle",
			"state":              "open",
			"body":               "Rattles under load.",
			"user":               map[string]any{"login": "alice"},
			"author_association": "MEMBER",
			"labels":             []map[string]any{{"name": "bug"}},
			"comments":           1,
			"html_url":           "https://github.com/acme/widgets/issues/7",
			"created_at":         "2026-12-01T10:00:00Z",
			"updated_at":         "2026-12-02T10:00:00Z",
		})

	case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/widgets/issues/7/comments":
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{
				"id":                 701,
				"user":               map[string]any{"login": "bob"},
				"author_association": "CONTRIBUTOR",
				"body":               "Reproduced locally.",
				"html_url":           "https://github.com/acme/widgets/issues/7#issuecomment-701",
				"created_at":         "2026-12-02T11:00:00Z",
			},
		})

	case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/widgets/issues":
		var payload map[string]any
		_ = json.Unmarshal(bodyBytes, &payload)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"number":   12,
			"title":    payload["title"],
			"state":    "open",
			"html_url": "https://github.com/acme/widgets/issues/12",
		})

	case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/widgets/issues/12":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"number":             12,
			"title":              "New issue",
			"state":              "open",
			"body":               "Details",
			"user":               map[string]any{"login": "owner"},
			"author_association": "OWNER",
			"html_url":           "https://github.com/acme/widgets/issues/12",
		})

	case r.Method == http.MethodPatch && r.URL.Path == "/repos/acme/widgets/issues/12":
		var payload map[string]any
		_ = json.Unmarshal(bodyBytes, &payload)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"number":       12,
			"title":        "New issue",
			"state":        payload["state"],
			"state_reason": payload["state_reason"],
			"html_url":     "https://github.com/acme/widgets/issues/12",
		})

	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/repos/acme/widgets/issues/") && strings.HasSuffix(r.URL.Path, "/comments"):
		var payload map[string]any
		_ = json.Unmarshal(bodyBytes, &payload)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":                 901,
			"user":               map[string]any{"login": "owner"},
			"author_association": "OWNER",
			"body":               payload["body"],
			"html_url":           "https://github.com/acme/widgets/issues/7#issuecomment-901",
			"created_at":         "2026-12-04T12:00:00Z",
		})

	case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/widgets/pulls/42":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"number":             42,
			"title":              "Tighten bolt",
			"state":              "open",
			"draft":              false,
			"merged":             false,
			"body":               "Fixes #7",
			"user":               map[string]any{"login": "carol"},
			"author_association": "COLLABORATOR",
			"head": map[string]any{
				"ref":  "feature/bolt",
				"sha":  "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				"repo": map[string]any{"id": 1001, "full_name": "acme/widgets"},
			},
			"base": map[string]any{
				"ref":  "main",
				"sha":  "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
				"repo": map[string]any{"id": 1001, "full_name": "acme/widgets"},
			},
			"html_url": "https://github.com/acme/widgets/pull/42",
		})

	case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/widgets/pulls/43":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"number":             43,
			"title":              "Release backport",
			"state":              "open",
			"user":               map[string]any{"login": "carol"},
			"author_association": "COLLABORATOR",
			"head": map[string]any{
				"ref":  "backport/1",
				"sha":  "cccccccccccccccccccccccccccccccccccccccc",
				"repo": map[string]any{"id": 1001, "full_name": "acme/widgets"},
			},
			"base": map[string]any{
				"ref":  "release",
				"sha":  "dddddddddddddddddddddddddddddddddddddddd",
				"repo": map[string]any{"id": 1001, "full_name": "acme/widgets"},
			},
			"html_url": "https://github.com/acme/widgets/pull/43",
		})

	case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/widgets/pulls/100":
		f.mu.Lock()
		prObj := f.prs[100]
		f.mu.Unlock()
		if prObj == nil {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"message": "Not Found"})
			return
		}
		_ = json.NewEncoder(w).Encode(prObj)

	case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/widgets/pulls":
		var payload map[string]any
		_ = json.Unmarshal(bodyBytes, &payload)
		f.mu.Lock()
		if f.nextPR == 0 {
			f.nextPR = 100
		}
		if f.prs == nil {
			f.prs = make(map[int]map[string]any)
		}
		num := f.nextPR
		f.nextPR++
		prObj := map[string]any{
			"number": num,
			"title":  payload["title"],
			"state":  "open",
			"draft":  payload["draft"],
			"head": map[string]any{
				"ref":  payload["head"],
				"sha":  "1111111111111111111111111111111111111111",
				"repo": map[string]any{"id": 1001, "full_name": "acme/widgets"},
			},
			"base": map[string]any{
				"ref":  payload["base"],
				"sha":  "2222222222222222222222222222222222222222",
				"repo": map[string]any{"id": 1001, "full_name": "acme/widgets"},
			},
			"html_url": "https://github.com/acme/widgets/pull/100",
		}
		f.prs[num] = prObj
		f.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(prObj)

	case r.Method == http.MethodPatch && r.URL.Path == "/repos/acme/widgets/pulls/100":
		var payload map[string]any
		_ = json.Unmarshal(bodyBytes, &payload)
		title := "Updated PR"
		if tVal, ok := payload["title"].(string); ok {
			title = tVal
		}
		state := "open"
		if sVal, ok := payload["state"].(string); ok && sVal != "" {
			state = sVal
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"number":   100,
			"title":    title,
			"state":    state,
			"html_url": "https://github.com/acme/widgets/pull/100",
		})

	case r.Method == http.MethodPut && r.URL.Path == "/repos/acme/widgets/pulls/42/merge":
		var payload struct {
			MergeMethod string `json:"merge_method"`
			SHA         string `json:"sha"`
		}
		_ = json.Unmarshal(bodyBytes, &payload)
		if payload.SHA != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]any{"message": "Head branch was modified"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"merged":  true,
			"sha":     "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
			"message": "Pull Request successfully merged",
		})

	case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/widgets/actions/runs":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"total_count": 1,
			"workflow_runs": []map[string]any{
				{
					"id":                 501,
					"name":               "CI",
					"event":              "pull_request",
					"status":             "completed",
					"conclusion":         "failure",
					"head_branch":        "main",
					"head_sha":           "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
					"actor":              map[string]any{"login": "alice"},
					"author_association": "MEMBER",
					"pull_requests":      []map[string]any{{"number": 42}},
					"html_url":           "https://github.com/acme/widgets/actions/runs/501",
				},
			},
		})

	case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/widgets/actions/runs/501/logs":
		http.Redirect(w, r, f.blobURL+"/run-501.zip?sig=super-secret-blob-sas-token", http.StatusFound)

	case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/widgets/actions/runs/501":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":              501,
			"name":            "CI",
			"event":           "pull_request",
			"head_branch":     "main",
			"head_repository": map[string]any{"id": 1001, "full_name": "acme/widgets"},
			"repository":      map[string]any{"id": 1001, "full_name": "acme/widgets"},
			"pull_requests": []map[string]any{{
				"number": 42,
				"base":   map[string]any{"ref": "main", "repo": map[string]any{"id": 1001, "name": "widgets"}},
			}},
		})

	case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/widgets/actions/runs/502":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":              502,
			"name":            "Nightly",
			"event":           "schedule",
			"head_branch":     "main",
			"head_repository": map[string]any{"id": 1001, "full_name": "acme/widgets"},
			"repository":      map[string]any{"id": 1001, "full_name": "acme/widgets"},
		})

	case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/widgets/actions/runs/503":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":              503,
			"name":            "Feature CI",
			"event":           "pull_request",
			"head_branch":     "other-branch",
			"head_repository": map[string]any{"id": 1001, "full_name": "acme/widgets"},
			"repository":      map[string]any{"id": 1001, "full_name": "acme/widgets"},
			"pull_requests": []map[string]any{{
				"number": 99,
				"base":   map[string]any{"ref": "main", "repo": map[string]any{"id": 1001, "name": "widgets"}},
			}},
		})

	case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/widgets/actions/runs/501/rerun":
		w.WriteHeader(http.StatusCreated)

	default:
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{"message": "Not Found"})
	}
}

func makeTestLogZip(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range map[string]string{
		"0_lint.txt": "golangci-lint passed\n",
		"1_test.txt": "running go test\n--- FAIL: TestBolt (0.02s)\n    bolt_test.go:19: torque too low\nFAIL\tacme/widgets\n",
	} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(content))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func requestAndApprove(
	t *testing.T,
	ctx context.Context,
	session *mcp.ClientSession,
	svc *credservice.Manager,
	actorUsername string,
	actorGroups []string,
	sessionKey string,
	pairs []map[string]any,
) (newSessionKey, branchPrefix string) {
	t.Helper()
	args := map[string]any{"pairs": pairs}
	if sessionKey != "" {
		args["session_key"] = sessionKey
	}
	reqRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "request_access",
		Arguments: args,
	})
	if err != nil || reqRes.IsError {
		t.Fatalf("request_access failed: err=%v res=%+v", err, reqRes)
	}
	raw, _ := json.Marshal(reqRes.StructuredContent)
	var out RequestAccessOutput
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal request_access output: %v", err)
	}
	key := sessionKey
	if out.SessionKey != "" {
		key = out.SessionKey
	}
	if out.Status == "pending" {
		// An unauthorized user not listed in the access list MUST be refused.
		if _, err := svc.ApproveRequest(ctx, out.RequestID, "unlisted-user", nil); err == nil {
			t.Fatalf("expected ACL denial for unlisted-user approving github:* pairs")
		}
		view, err := svc.ApprovePageView(ctx, out.RequestID)
		if err != nil {
			t.Fatalf("ApprovePageView: %v", err)
		}
		if _, err := svc.ApproveRequest(credservice.WithApprovalTerms(ctx, view.Terms), out.RequestID, actorUsername, actorGroups); err != nil {
			t.Fatalf("ApproveRequest(%q): %v", actorUsername, err)
		}
		stRes, err := session.CallTool(ctx, &mcp.CallToolParams{
			Name: "access_status",
			Arguments: map[string]any{
				"session_key":  key,
				"request":      out.RequestID,
				"wait_seconds": 0,
			},
		})
		if err != nil || stRes.IsError {
			t.Fatalf("access_status failed: err=%v res=%+v", err, stRes)
		}
		stRaw, _ := json.Marshal(stRes.StructuredContent)
		var stOut AccessStatusOutput
		_ = json.Unmarshal(stRaw, &stOut)
		if stOut.Status != "approved" {
			t.Fatalf("access_status = %q, want approved", stOut.Status)
		}
	}
	return key, out.BranchPrefix
}

func callToolDecoded[T any](t *testing.T, ctx context.Context, session *mcp.ClientSession, name string, args map[string]any) T {
	t.Helper()
	res, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      name,
		Arguments: args,
	})
	if err != nil || res.IsError {
		t.Fatalf("tool %s failed: err=%v res=%+v", name, err, res)
	}
	raw, mErr := json.Marshal(res.StructuredContent)
	if mErr != nil {
		t.Fatalf("marshal structured content: %v", mErr)
	}
	var out T
	if uErr := json.Unmarshal(raw, &out); uErr != nil {
		t.Fatalf("unmarshal structured content: %v", uErr)
	}
	return out
}

func assertToolError(t *testing.T, res *mcp.CallToolResult, err error, substr string) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected transport error: %v", err)
	}
	if !res.IsError {
		t.Fatalf("expected tool error containing %q, got success: %+v", substr, res.StructuredContent)
	}
	msg := ""
	if len(res.Content) > 0 {
		if tc, ok := res.Content[0].(*mcp.TextContent); ok {
			msg = tc.Text
		}
	}
	if substr != "" && !strings.Contains(strings.ToLower(msg), strings.ToLower(substr)) {
		t.Fatalf("tool error = %q, want substring %q", msg, substr)
	}
}

func TestMCPGitHubTools_EndToEnd(t *testing.T) {
	const ghSecretToken = "ghp_super_secret_github_token_999"

	var (
		blobMu        sync.Mutex
		blobRequests  int
		blobHadAuth   bool
		blobAuthValue string
	)
	logZip := makeTestLogZip(t)
	blobSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		blobMu.Lock()
		blobRequests++
		if auth := r.Header.Get("Authorization"); auth != "" {
			blobHadAuth = true
			blobAuthValue = auth
		}
		blobMu.Unlock()
		w.Header().Set("Content-Type", "application/zip")
		_, _ = w.Write(logZip)
	}))
	defer blobSrv.Close()

	fakeGH := &fakeGitHubAPI{
		t:         t,
		wantToken: ghSecretToken,
		blobURL:   blobSrv.URL,
	}
	ghSrv := httptest.NewServer(fakeGH)
	defer ghSrv.Close()

	var (
		clockMu sync.Mutex
		now     = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advanceClock := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	var logBuf bytes.Buffer
	log := auditlog.New(&logBuf, 200)
	cfg := sampleConfig()
	cfg.GitHub.Token = ghSecretToken
	// Scope github:* approval via the access list to user:approver-1 and idp:github-maintainers.
	cfg.CredentialGroups["widgets-github"] = []string{"github:* acme/widgets"}
	cfg.Access["widgets-github"] = &config.AccessEntry{
		Principals: []string{"user:approver-1", "idp:github-maintainers"},
	}
	delete(cfg.CredentialGroups, "all-github")
	delete(cfg.Access, "all-github")
	svc, err := credservice.NewUnlocked(cfg, log, credservice.WithGitHubRepoResolver(githubrepo.Resolve), credservice.WithClock(nowFn))
	if err != nil {
		t.Fatalf("NewUnlocked: %v", err)
	}
	defer svc.Close()

	mux := http.NewServeMux()
	mux.Handle("/mcp", NewHTTPHandler(svc, log, WithGitHubOptions(
		github.WithBaseURL(ghSrv.URL),
		github.WithAllowInsecureHTTP(),
	)))
	ts := httptest.NewServer(mux)
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	client := mcp.NewClient(&mcp.Implementation{Name: "test-agent", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             ts.URL + "/mcp",
		HTTPClient:           clientWithToken(ts.Client(), testClientAToken),
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("MCP Connect: %v", err)
	}
	defer session.Close()

	// 1. Request and approve grants on acme/widgets through the access list.
	sessKey, branchPrefix := requestAndApprove(t, ctx, session, svc, "approver-1", nil, "", []map[string]any{
		{"permission": "github:read", "target": "acme/widgets"},
		{"permission": "github:comment", "target": "acme/widgets#7"},
		{"permission": "github:issue", "target": "acme/widgets"},
		{"permission": "github:pr", "target": "acme/widgets"},
		{"permission": "github:merge", "target": "acme/widgets#42"},
		{"permission": "github:ci-rerun", "target": "acme/widgets"},
	})
	if !strings.HasPrefix(branchPrefix, "agent/") || !strings.HasSuffix(branchPrefix, "/") {
		t.Fatalf("unexpected branchPrefix: %q", branchPrefix)
	}

	// 2. Repo outside the grant MUST be refused BEFORE any request hits fake GitHub.
	fakeGH.reset()
	res, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "issue_view",
		Arguments: map[string]any{
			"session_key": sessKey,
			"repo":        "acme/other",
			"number":      1,
		},
	})
	assertToolError(t, res, err, "access denied")
	if fakeGH.count() != 0 {
		t.Fatalf("expected 0 requests for out-of-grant repo, got %d", fakeGH.count())
	}

	// 3. Path injection attempts MUST be refused BEFORE any request hits fake GitHub.
	for _, badRepo := range []string{
		"../secret/widgets",
		"acme/..",
		"acme/widgets%2F..%2Fother",
		"acme%2Fwidgets/x",
		"acme/widgets/extra",
	} {
		fakeGH.reset()
		res, err := session.CallTool(ctx, &mcp.CallToolParams{
			Name: "issue_view",
			Arguments: map[string]any{
				"session_key": sessKey,
				"repo":        badRepo,
				"number":      7,
			},
		})
		assertToolError(t, res, err, "invalid")
		if fakeGH.count() != 0 {
			t.Fatalf("path injection %q reached fake GitHub (%d requests)", badRepo, fakeGH.count())
		}
	}

	// 4. github:read tools: issue_view (with comments), pr_view, ci_runs, ci_log.
	fakeGH.reset()
	issueRes := callToolDecoded[github.IssueViewResult](t, ctx, session, "issue_view", map[string]any{
		"session_key":      sessKey,
		"repo":             "acme/widgets",
		"number":           7,
		"include_comments": true,
	})
	if issueRes.Author != "alice" || issueRes.AuthorAssociation != "MEMBER" || len(issueRes.Comments) != 1 ||
		issueRes.Comments[0].Author != "bob" || issueRes.Comments[0].AuthorAssociation != "CONTRIBUTOR" {
		t.Fatalf("unexpected issue_view result: %+v", issueRes)
	}

	prRes := callToolDecoded[github.PRViewResult](t, ctx, session, "pr_view", map[string]any{
		"session_key": sessKey,
		"repo":        "acme/widgets",
		"number":      42,
	})
	if prRes.Author != "carol" || prRes.AuthorAssociation != "COLLABORATOR" || prRes.HeadSHA != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Fatalf("unexpected pr_view result: %+v", prRes)
	}

	runsRes := callToolDecoded[github.CIRunsResult](t, ctx, session, "ci_runs", map[string]any{
		"session_key": sessKey,
		"repo":        "acme/widgets",
		"branch":      "main",
	})
	if len(runsRes.Runs) != 1 || runsRes.Runs[0].Author != "alice" || runsRes.Runs[0].AuthorAssociation != "MEMBER" {
		t.Fatalf("unexpected ci_runs result: %+v", runsRes)
	}

	logRes := callToolDecoded[github.CILogResult](t, ctx, session, "ci_log", map[string]any{
		"session_key": sessKey,
		"repo":        "acme/widgets",
		"run_id":      501,
	})
	if logRes.JobName != "1_test.txt" || !strings.Contains(logRes.Excerpt, "TestBolt") || strings.Contains(logRes.Excerpt, "golangci-lint") {
		t.Fatalf("unexpected ci_log result: %+v", logRes)
	}
	blobMu.Lock()
	if blobRequests != 1 || blobHadAuth {
		t.Fatalf("ci_log redirect check failed: requests=%d hadAuth=%v auth=%q", blobRequests, blobHadAuth, blobAuthValue)
	}
	blobMu.Unlock()

	// 5. github:comment: allowed on #7, refused on #8 before any request.
	fakeGH.reset()
	cmtRes := callToolDecoded[github.CommentResult](t, ctx, session, "issue_comment", map[string]any{
		"session_key": sessKey,
		"repo":        "acme/widgets",
		"number":      7,
		"body":        "Investigating.",
	})
	if cmtRes.ID != 901 || fakeGH.last().Method != http.MethodPost || fakeGH.last().Path != "/repos/acme/widgets/issues/7/comments" {
		t.Fatalf("unexpected issue_comment: res=%+v req=%+v", cmtRes, fakeGH.last())
	}

	fakeGH.reset()
	res, err = session.CallTool(ctx, &mcp.CallToolParams{
		Name: "issue_comment",
		Arguments: map[string]any{
			"session_key": sessKey,
			"repo":        "acme/widgets",
			"number":      8,
			"body":        "Wrong issue.",
		},
	})
	assertToolError(t, res, err, "access denied")
	if fakeGH.count() != 0 {
		t.Fatalf("expected 0 requests for #8 outside #7 target, got %d", fakeGH.count())
	}

	// 6. github:issue: issue_create and issue_set_state.
	fakeGH.reset()
	icRes := callToolDecoded[github.IssueMutationResult](t, ctx, session, "issue_create", map[string]any{
		"session_key": sessKey,
		"repo":        "acme/widgets",
		"title":       "New issue",
		"body":        "Details",
		"labels":      []string{"triage"},
	})
	if icRes.Number != 12 || fakeGH.last().Method != http.MethodPost || fakeGH.last().Path != "/repos/acme/widgets/issues" {
		t.Fatalf("unexpected issue_create: res=%+v req=%+v", icRes, fakeGH.last())
	}

	isRes := callToolDecoded[github.IssueMutationResult](t, ctx, session, "issue_set_state", map[string]any{
		"session_key":  sessKey,
		"repo":         "acme/widgets",
		"number":       12,
		"state":        "closed",
		"state_reason": "completed",
	})
	if isRes.State != "closed" || fakeGH.last().Method != http.MethodPatch || fakeGH.last().Path != "/repos/acme/widgets/issues/12" {
		t.Fatalf("unexpected issue_set_state: res=%+v req=%+v", isRes, fakeGH.last())
	}

	// 7. github:pr: pr_create enforces session branch prefix + default base; pr_edit and pr_comment only on own PRs.
	fakeGH.reset()
	res, err = session.CallTool(ctx, &mcp.CallToolParams{
		Name: "pr_create",
		Arguments: map[string]any{
			"session_key": sessKey,
			"repo":        "acme/widgets",
			"title":       "Bad head",
			"head":        "feature/not-my-prefix",
		},
	})
	assertToolError(t, res, err, "policy denied")
	if fakeGH.count() != 0 {
		t.Fatalf("expected 0 requests for bad head prefix, got %d", fakeGH.count())
	}

	fakeGH.reset()
	res, err = session.CallTool(ctx, &mcp.CallToolParams{
		Name: "pr_create",
		Arguments: map[string]any{
			"session_key": sessKey,
			"repo":        "acme/widgets",
			"title":       "Bad base",
			"head":        branchPrefix + "fix-bolt",
			"base":        "release",
		},
	})
	assertToolError(t, res, err, "default branch")
	if fakeGH.last().Method != http.MethodGet {
		t.Fatalf("expected only GET repo metadata before refusing non-default base, last=%+v", fakeGH.last())
	}

	fakeGH.reset()
	pcRes := callToolDecoded[github.PRMutationResult](t, ctx, session, "pr_create", map[string]any{
		"session_key": sessKey,
		"repo":        "acme/widgets",
		"title":       "Fix bolt",
		"head":        branchPrefix + "fix-bolt",
		"body":        "Tightens bolt",
	})
	if pcRes.Number != 100 || pcRes.BaseRef != "main" || fakeGH.last().Method != http.MethodPost || fakeGH.last().Path != "/repos/acme/widgets/pulls" {
		t.Fatalf("unexpected pr_create: res=%+v req=%+v", pcRes, fakeGH.last())
	}

	// Edit & comment on PR #42 (not created by this session) MUST be refused before any request.
	fakeGH.reset()
	res, err = session.CallTool(ctx, &mcp.CallToolParams{
		Name: "pr_edit",
		Arguments: map[string]any{
			"session_key": sessKey,
			"repo":        "acme/widgets",
			"number":      42,
			"title":       "Hijack",
		},
	})
	assertToolError(t, res, err, "not created by this session")
	res, err = session.CallTool(ctx, &mcp.CallToolParams{
		Name: "pr_comment",
		Arguments: map[string]any{
			"session_key": sessKey,
			"repo":        "acme/widgets",
			"number":      42,
			"body":        "Hijack comment",
		},
	})
	assertToolError(t, res, err, "not created by this session")
	if fakeGH.count() != 0 {
		t.Fatalf("expected 0 requests when editing/commenting unowned PR, got %d", fakeGH.count())
	}

	// Edit & comment on PR #100 (created by this session) succeed.
	peRes := callToolDecoded[github.PRMutationResult](t, ctx, session, "pr_edit", map[string]any{
		"session_key": sessKey,
		"repo":        "acme/widgets",
		"number":      100,
		"title":       "Fix bolt (revised)",
	})
	if peRes.Title != "Fix bolt (revised)" || fakeGH.last().Method != http.MethodPatch || fakeGH.last().Path != "/repos/acme/widgets/pulls/100" {
		t.Fatalf("unexpected pr_edit: res=%+v req=%+v", peRes, fakeGH.last())
	}
	if strings.Contains(fakeGH.last().Body, `"base"`) {
		t.Fatalf("pr_edit PATCH unexpectedly sent base: %s", fakeGH.last().Body)
	}

	// Passing an unauthorized "base" field to pr_edit via MCP must never send base to GitHub.
	fakeGH.reset()
	res, err = session.CallTool(ctx, &mcp.CallToolParams{
		Name: "pr_edit",
		Arguments: map[string]any{
			"session_key": sessKey,
			"repo":        "acme/widgets",
			"number":      100,
			"title":       "Try retarget",
			"base":        "release",
		},
	})
	if err == nil && !res.IsError {
		if strings.Contains(fakeGH.last().Body, `"base"`) {
			t.Fatalf("pr_edit forwarded base field to GitHub: %s", fakeGH.last().Body)
		}
	}

	prcRes := callToolDecoded[github.CommentResult](t, ctx, session, "pr_comment", map[string]any{
		"session_key": sessKey,
		"repo":        "acme/widgets",
		"number":      100,
		"body":        "Ready for review.",
	})
	if prcRes.ID != 901 || fakeGH.last().Method != http.MethodPost || fakeGH.last().Path != "/repos/acme/widgets/issues/100/comments" {
		t.Fatalf("unexpected pr_comment: res=%+v req=%+v", prcRes, fakeGH.last())
	}

	// 8. github:merge: #42 allowed and sends expected_head_sha; #43 refused before any request.
	fakeGH.reset()
	res, err = session.CallTool(ctx, &mcp.CallToolParams{
		Name: "pr_merge",
		Arguments: map[string]any{
			"session_key":       sessKey,
			"repo":              "acme/widgets",
			"number":            43,
			"method":            "squash",
			"expected_head_sha": "cccccccccccccccccccccccccccccccccccccccc",
		},
	})
	assertToolError(t, res, err, "access denied")
	if fakeGH.count() != 0 {
		t.Fatalf("expected 0 requests for PR #43 outside #42 target, got %d", fakeGH.count())
	}

	mergeRes := callToolDecoded[github.PRMergeResult](t, ctx, session, "pr_merge", map[string]any{
		"session_key":       sessKey,
		"repo":              "acme/widgets",
		"number":            42,
		"method":            "squash",
		"expected_head_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	})
	if !mergeRes.Merged || fakeGH.last().Method != http.MethodPut || fakeGH.last().Path != "/repos/acme/widgets/pulls/42/merge" {
		t.Fatalf("unexpected pr_merge: res=%+v req=%+v", mergeRes, fakeGH.last())
	}
	var mergeBody map[string]string
	_ = json.Unmarshal([]byte(fakeGH.last().Body), &mergeBody)
	if mergeBody["sha"] != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" || mergeBody["merge_method"] != "squash" {
		t.Fatalf("pr_merge body = %+v, want sha + squash", mergeBody)
	}

	// Stale SHA returns GitHub 409 error.
	res, err = session.CallTool(ctx, &mcp.CallToolParams{
		Name: "pr_merge",
		Arguments: map[string]any{
			"session_key":       sessKey,
			"repo":              "acme/widgets",
			"number":            42,
			"method":            "squash",
			"expected_head_sha": "ffffffffffffffffffffffffffffffffffffffff",
		},
	})
	assertToolError(t, res, err, "409")

	// 9. github:ci-rerun: allowed for PR run #501; refused for schedule run #502 without POST /rerun.
	fakeGH.reset()
	rrRes := callToolDecoded[github.CIRerunResult](t, ctx, session, "ci_rerun", map[string]any{
		"session_key": sessKey,
		"repo":        "acme/widgets",
		"run_id":      501,
	})
	if !rrRes.RerunRequested || fakeGH.last().Method != http.MethodPost || fakeGH.last().Path != "/repos/acme/widgets/actions/runs/501/rerun" {
		t.Fatalf("unexpected ci_rerun: res=%+v req=%+v", rrRes, fakeGH.last())
	}

	fakeGH.reset()
	res, err = session.CallTool(ctx, &mcp.CallToolParams{
		Name: "ci_rerun",
		Arguments: map[string]any{
			"session_key": sessKey,
			"repo":        "acme/widgets",
			"run_id":      502,
		},
	})
	assertToolError(t, res, err, "schedule")
	if fakeGH.last().Method != http.MethodGet {
		t.Fatalf("POST /rerun must not be called for schedule run, last=%+v", fakeGH.last())
	}

	// 10. Narrowed @branch targets for pr_merge and ci_rerun in a second session (approved via idp group ACL).
	sessBranch, _ := requestAndApprove(t, ctx, session, svc, "maintainer-2", []string{"github-maintainers"}, "", []map[string]any{
		{"permission": "github:merge", "target": "acme/widgets@main"},
		{"permission": "github:ci-rerun", "target": "acme/widgets@main"},
	})
	// PR #42 has base=main -> allowed; PR #43 has base=release -> refused before PUT /merge.
	fakeGH.reset()
	_ = callToolDecoded[github.PRMergeResult](t, ctx, session, "pr_merge", map[string]any{
		"session_key":       sessBranch,
		"repo":              "acme/widgets",
		"number":            42,
		"method":            "merge",
		"expected_head_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	})
	fakeGH.reset()
	res, err = session.CallTool(ctx, &mcp.CallToolParams{
		Name: "pr_merge",
		Arguments: map[string]any{
			"session_key":       sessBranch,
			"repo":              "acme/widgets",
			"number":            43,
			"method":            "merge",
			"expected_head_sha": "cccccccccccccccccccccccccccccccccccccccc",
		},
	})
	assertToolError(t, res, err, "access denied")
	if fakeGH.last().Method != http.MethodGet {
		t.Fatalf("PUT /merge must not be called for base=release outside @main target, last=%+v", fakeGH.last())
	}

	// Run #503 has head_branch=other-branch -> refused before POST /rerun.
	fakeGH.reset()
	res, err = session.CallTool(ctx, &mcp.CallToolParams{
		Name: "ci_rerun",
		Arguments: map[string]any{
			"session_key": sessBranch,
			"repo":        "acme/widgets",
			"run_id":      503,
		},
	})
	assertToolError(t, res, err, "access denied")
	if fakeGH.last().Method != http.MethodGet {
		t.Fatalf("POST /rerun must not be called for head_branch=other-branch outside @main target, last=%+v", fakeGH.last())
	}

	// Narrowed #42 target for ci_rerun: run #501 (PR #42) allowed, run #503 (PR #99) refused.
	sessPRTarget, _ := requestAndApprove(t, ctx, session, svc, "approver-1", nil, "", []map[string]any{
		{"permission": "github:ci-rerun", "target": "acme/widgets#42"},
	})
	fakeGH.reset()
	_ = callToolDecoded[github.CIRerunResult](t, ctx, session, "ci_rerun", map[string]any{
		"session_key": sessPRTarget,
		"repo":        "acme/widgets",
		"run_id":      501,
	})
	fakeGH.reset()
	res, err = session.CallTool(ctx, &mcp.CallToolParams{
		Name: "ci_rerun",
		Arguments: map[string]any{
			"session_key": sessPRTarget,
			"repo":        "acme/widgets",
			"run_id":      503,
		},
	})
	assertToolError(t, res, err, "access denied")
	if fakeGH.last().Method != http.MethodGet {
		t.Fatalf("POST /rerun must not be called for PR #99 outside #42 target, last=%+v", fakeGH.last())
	}

	// 11. Revoked grant (via release_access) MUST be refused before any GitHub request.
	relRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "release_access",
		Arguments: map[string]any{"session_key": sessBranch},
	})
	if err != nil || relRes.IsError {
		t.Fatalf("release_access failed: err=%v res=%+v", err, relRes)
	}
	fakeGH.reset()
	res, err = session.CallTool(ctx, &mcp.CallToolParams{
		Name: "pr_merge",
		Arguments: map[string]any{
			"session_key":       sessBranch,
			"repo":              "acme/widgets",
			"number":            42,
			"method":            "merge",
			"expected_head_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		},
	})
	assertToolError(t, res, err, "access denied")
	if fakeGH.count() != 0 {
		t.Fatalf("expected 0 requests after grant revocation, got %d", fakeGH.count())
	}

	// 12. Expired grant MUST be refused before any GitHub request.
	advanceClock(13 * time.Hour)
	fakeGH.reset()
	res, err = session.CallTool(ctx, &mcp.CallToolParams{
		Name: "issue_view",
		Arguments: map[string]any{
			"session_key": sessKey,
			"repo":        "acme/widgets",
			"number":      7,
		},
	})
	assertToolError(t, res, err, "invalid or expired session key")
	if fakeGH.count() != 0 {
		t.Fatalf("expected 0 requests after grant expiry, got %d", fakeGH.count())
	}

	// 13. Audit log checks: contains session, grant, tool, repo, status; contains NO secrets.
	rawLog := logBuf.String()
	for _, secret := range []string{
		ghSecretToken,
		sessKey,
		sessBranch,
		sessPRTarget,
		"super-secret-blob-sas-token",
	} {
		if strings.Contains(rawLog, secret) {
			t.Fatalf("secret %q leaked into audit log!", secret)
		}
	}

	sawToolCall := false
	for _, e := range log.Tail() {
		if e.Message == "github_tool_call" {
			attrs := make(map[string]string, len(e.Attrs))
			for _, a := range e.Attrs {
				attrs[a.Key] = a.Value
			}
			if attrs["session"] != "" && attrs["grant"] != "" && attrs["tool"] != "" && attrs["repo"] == "acme/widgets" && attrs["status"] != "" {
				sawToolCall = true
				break
			}
		}
	}
	if !sawToolCall {
		t.Fatalf("expected github_tool_call entry with session, grant, tool, repo, status in audit log")
	}
}
