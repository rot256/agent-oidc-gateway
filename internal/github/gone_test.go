package github

import (
	"encoding/json"
	"net/http"
	"testing"

	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

// upstream_gone is for logs past their retention period (a log download
// GitHub answers 410). GitHub's other 410s are not about logs: an issue
// it deleted is not_found, and an issue call in a repository with issues
// disabled is issues_disabled.
func TestGitHubGoneOutsideLogsIsTyped(t *testing.T) {
	mgr := newLiveManager(t)
	peer, id := reviewAgent(t, mgr)
	grantLive(t, mgr, id, [2]string{"github:actions:write", "acme/widgets"}, [2]string{"github:issues:write", "acme/widgets"})
	gone := map[string]any{"message": "gone", "documentation_url": "https://docs.github.com/rest", "status": "410"}
	for _, tc := range []struct {
		name       string
		operation  string
		body       string
		hasIssues  bool
		wantStatus int
		wantCode   string
	}{
		{"deleted issue", api.IssueComment, `{"repo":"acme/widgets","number":7,"body":"hi"}`, true, http.StatusNotFound, "not_found"},
		{"issues disabled, comment", api.IssueComment, `{"repo":"acme/widgets","number":7,"body":"hi"}`, false, http.StatusConflict, "issues_disabled"},
		{"issues disabled, close", api.IssueSetState, `{"repo":"acme/widgets","number":7,"state":"closed"}`, false, http.StatusConflict, "issues_disabled"},
		{"issues disabled, create", api.IssueCreate, `{"repo":"acme/widgets","title":"t","body":"b"}`, false, http.StatusConflict, "issues_disabled"},
		{"re-run", api.CIRerun, `{"repo":"acme/widgets","run_id":12}`, true, http.StatusNotFound, "not_found"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := reviewProvider(mgr, nil, func(r *http.Request) (*http.Response, error) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/widgets":
					return jsonResponse(r, http.StatusOK, map[string]any{"id": githubrepo.ID("acme/widgets"), "full_name": "acme/widgets"}), nil
				case r.Method == http.MethodGet && r.URL.Path == concRepoPath:
					return jsonResponse(r, http.StatusOK, map[string]any{"id": githubrepo.ID("acme/widgets"), "full_name": "acme/widgets", "has_issues": tc.hasIssues}), nil
				}
				return jsonResponse(r, http.StatusGone, gone), nil
			})
			w := reviewCall(t, mgr.AgentHandler(svc.AgentOperations()), peer, tc.operation, tc.body)
			var out struct{ Error struct{ Code string } }
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != tc.wantStatus || out.Error.Code != tc.wantCode {
				t.Fatalf("HTTP %d %s (%v), want %d %s", w.Code, w.Body.String(), err, tc.wantStatus, tc.wantCode)
			}
		})
	}
}
