package github

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

func TestGitHubPermissionMappingAndWriteImpliesRead(t *testing.T) {
	const repo = "acme/widgets"
	repoID := githubrepo.ID(repo)
	mgr := newLiveManager(t)
	peer, id := reviewAgent(t, mgr)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/graphql":
			var req graphTestRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			switch {
			case strings.Contains(req.Query, "GatewayMergeGuard"):
				_ = json.NewEncoder(w).Encode(graphMergeResponse(7, repoID, "foreign/head", "main", concHeadSHA, false))
			case strings.Contains(req.Query, "GatewayRepoView"):
				_ = json.NewEncoder(w).Encode(map[string]any{
					"data": map[string]any{
						"repository": map[string]any{
							"databaseId":     repoID,
							"id":             "R_repo1",
							"nameWithOwner":  repo,
							"name":           "widgets",
							"owner":          map[string]any{"id": "O_acme", "login": "acme"},
							"url":            "https://github.com/acme/widgets",
							"sshUrl":         "git@github.com:acme/widgets.git",
							"visibility":     "PRIVATE",
							"isPrivate":      true,
							"isArchived":     false,
							"isFork":         false,
							"isEmpty":        false,
							"stargazerCount": 0,
							"forkCount":      0,
							"defaultBranchRef": map[string]any{
								"name": "main",
							},
						},
					},
				})
			default:
				_ = json.NewEncoder(w).Encode(graphViewResponse(req, repoID))
			}
		case r.Method == http.MethodGet && r.URL.Path == concRepoPath+"/pulls/7":
			repoObj := map[string]any{"id": repoID, "full_name": repo}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number": 7, "title": "PR", "state": "open",
				"head": map[string]any{"ref": "other-contributor/branch", "sha": concHeadSHA, "repo": map[string]any{"id": repoID + 1, "full_name": "fork/widgets"}},
				"base": map[string]any{"ref": "main", "sha": concHeadSHA, "repo": repoObj},
			})
		case r.Method == http.MethodPost && r.URL.Path == concRepoPath+"/issues/7/comments":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 1, "html_url": "https://github.com/acme/widgets/pull/7#issuecomment-1"})
		case r.Method == http.MethodPut && r.URL.Path == concRepoPath+"/pulls/7/merge":
			_ = json.NewEncoder(w).Encode(ghMergeResp{Merged: true, SHA: concHeadSHA})
		case r.Method == http.MethodGet && r.URL.Path == concRepoPath+"/actions/runs":
			_ = json.NewEncoder(w).Encode(ghWorkflowRunsResp{TotalCount: 0, WorkflowRuns: []ghWorkflowRun{}})
		case r.Method == http.MethodPost && r.URL.Path == concRepoPath+"/actions/runs/5/rerun":
			w.WriteHeader(http.StatusCreated)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	svc := NewService(mgr, auditlog.New(&bytes.Buffer{}, 50), WithBaseURL(srv.URL), WithHTTPClient(srv.Client()))
	h := mgr.AgentHandler(svc.AgentOperations())

	// 1. Granting only github:issues:write allows issue-view (write implies read),
	//    but denies pr-view, ci-runs, repo-view, and pr-comment with exact Needs.
	grantLive(t, mgr, id, [2]string{"github:issues:write", repo})
	if w := reviewCall(t, h, peer, api.IssueView, `{"repo":"acme/widgets","number":7}`); w.Code != http.StatusOK {
		t.Fatalf("issues:write should cover issue-view: %d %s", w.Code, w.Body)
	}
	for _, tc := range []struct {
		op, body, wantNeed string
	}{
		{api.PRView, `{"repo":"acme/widgets","number":7}`, "github:pull-requests:read"},
		{api.PRComment, `{"repo":"acme/widgets","number":7,"body":"hi"}`, "github:pull-requests:write"},
		{api.CIRuns, `{"repo":"acme/widgets"}`, "github:actions:read"},
		{api.CIRerun, `{"repo":"acme/widgets","run_id":5}`, "github:actions:write"},
		{api.RepoView, `{"repo":"acme/widgets"}`, "github:contents:read"},
	} {
		w := reviewCall(t, h, peer, tc.op, tc.body)
		if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), tc.wantNeed) {
			t.Errorf("%s without %s: got %d %s", tc.op, tc.wantNeed, w.Code, w.Body)
		}
	}

	// 2. Granting github:pull-requests:write allows pr-view AND pr-comment on a fork PR,
	//    while pr-merge still fails requesting github:contents:write=acme/widgets@main.
	grantLive(t, mgr, id, [2]string{"github:pull-requests:write", repo})
	if w := reviewCall(t, h, peer, api.PRView, `{"repo":"acme/widgets","number":7}`); w.Code != http.StatusOK {
		t.Fatalf("pull-requests:write should cover pr-view: %d %s", w.Code, w.Body)
	}
	if w := reviewCall(t, h, peer, api.PRComment, `{"repo":"acme/widgets","number":7,"body":"hi"}`); w.Code != http.StatusOK {
		t.Fatalf("pull-requests:write should cover pr-comment on fork PR: %d %s", w.Code, w.Body)
	}
	wMerge := reviewCall(t, h, peer, api.PRMerge, `{"repo":"acme/widgets","number":7,"method":"squash","expected_head_sha":"`+concHeadSHA+`"}`)
	if wMerge.Code != http.StatusForbidden || !strings.Contains(wMerge.Body.String(), `"permission":"github:contents:write"`) || !strings.Contains(wMerge.Body.String(), `"target":"acme/widgets@main"`) {
		t.Fatalf("pr-merge without contents:write on main = %d %s", wMerge.Code, wMerge.Body)
	}

	// 3. Granting github:contents:write on acme/widgets@main enables BOTH pr-merge AND repo-view (write implies contents:read).
	grantLive(t, mgr, id, [2]string{"github:contents:write", repo + "@main"})
	if w := reviewCall(t, h, peer, api.RepoView, `{"repo":"acme/widgets"}`); w.Code != http.StatusOK {
		t.Fatalf("contents:write should cover repo-view: %d %s", w.Code, w.Body)
	}
	if w := reviewCall(t, h, peer, api.PRMerge, `{"repo":"acme/widgets","number":7,"method":"squash","expected_head_sha":"`+concHeadSHA+`"}`); w.Code != http.StatusOK {
		t.Fatalf("pr-merge with pull-requests:write + contents:write@main = %d %s", w.Code, w.Body)
	}

	// 4. Granting github:actions:write enables BOTH ci-runs (write implies read) AND ci-rerun.
	grantLive(t, mgr, id, [2]string{"github:actions:write", repo})
	if w := reviewCall(t, h, peer, api.CIRuns, `{"repo":"acme/widgets"}`); w.Code != http.StatusOK {
		t.Fatalf("actions:write should cover ci-runs: %d %s", w.Code, w.Body)
	}
	if w := reviewCall(t, h, peer, api.CIRerun, `{"repo":"acme/widgets","run_id":5}`); w.Code != http.StatusOK {
		t.Fatalf("actions:write should cover ci-rerun: %d %s", w.Code, w.Body)
	}

	// 5. Ensure mergeContentsGrantError unwraps to credservice.ErrAccessDenied.
	var mergeErr error = &mergeContentsGrantError{Permission: "github:contents:write", Target: "acme/widgets@main"}
	if !errors.Is(mergeErr, credservice.ErrAccessDenied) {
		t.Fatal("mergeContentsGrantError must unwrap to credservice.ErrAccessDenied")
	}
	_ = context.Background()
	_ = enrolled.Origin
}
