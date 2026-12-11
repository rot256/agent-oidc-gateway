package github

import (
	"net/http"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

// forbiddenChecksGitHub answers like GitHub does for a fine-grained personal
// access token, which cannot have Checks read access: a query that selects
// the head commit's statusCheckRollup gets its data with the rollup null
// plus a FORBIDDEN error at that path (captured from the real API on
// gw-test-user/gw-canary). Other queries succeed.
func forbiddenChecksGitHub(t *testing.T, queries *[]string) roundTripFunc {
	return func(r *http.Request) (*http.Response, error) {
		req := testGraphRequest(r)
		*queries = append(*queries, req.Query)
		data := graphViewResponse(req, githubrepo.ID("acme/widgets"))
		if !strings.Contains(req.Query, "statusCheckRollup") {
			return jsonResponse(r, http.StatusOK, data), nil
		}
		item := data["data"].(map[string]any)["repository"].(map[string]any)["item"].(map[string]any)
		item["checks"] = map[string]any{"nodes": []any{map[string]any{"commit": map[string]any{"oid": concHeadSHA, "statusCheckRollup": nil}}}}
		data["errors"] = []any{map[string]any{
			"type":       "FORBIDDEN",
			"path":       []any{"repository", "item", "checks", "nodes", 0, "commit", "statusCheckRollup"},
			"extensions": map[string]any{"saml_failure": false, "ip_allow_list_failure": false},
			"locations":  []any{map[string]any{"line": 8, "column": 186}},
			"message":    "Resource not accessible by personal access token",
		}}
		return jsonResponse(r, http.StatusOK, data), nil
	}
}

// Regression: `gw gh pr view` failed with 502 upstream_unavailable on real
// GitHub because the PR view always selected statusCheckRollup, which
// GitHub refuses a fine-grained token. A view that does not ask for checks
// must not select them.
func TestPRViewWithoutChecksIgnoresForbiddenChecks(t *testing.T) {
	mgr := newLiveManager(t)
	g := grantLive(t, mgr, credservice.Identity{}, [2]string{"github:pull-requests:read", "acme/widgets"})
	var queries []string
	svc := reviewProvider(mgr, nil, forbiddenChecksGitHub(t, &queries))
	out, err := svc.PRView(t.Context(), IssueViewInput{Identity: g.identity, Repo: "acme/widgets", Number: 7})
	if err != nil {
		t.Fatalf("PR view without checks: %v", err)
	}
	if out.Number != 7 || out.HeadRefOID != concHeadSHA || out.StatusCheckRollup != nil {
		t.Fatalf("PR view %+v", out)
	}
	for _, q := range queries {
		if strings.Contains(q, "statusCheckRollup") {
			t.Fatalf("PR view without checks selected statusCheckRollup: %s", q)
		}
	}
}
