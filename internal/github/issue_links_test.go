package github

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

func linkedIssueNode(repo string, number int) map[string]any {
	return map[string]any{"number": number, "repository": map[string]any{"nameWithOwner": repo}}
}

// recordingAuth records every pair the service asks about.
type recordingAuth struct {
	*stubAuth
	mu    sync.Mutex
	asked []grants.Pair
}

func (a *recordingAuth) Authorize(ctx context.Context, id credservice.Identity, pair grants.Pair) (*credservice.AuthorizationResult, error) {
	a.mu.Lock()
	a.asked = append(a.asked, pair)
	a.mu.Unlock()
	return a.stubAuth.Authorize(ctx, id, pair)
}

// Regression: issue view forwarded linked issues from every repository
// GitHub returned, so an agent holding issues:read on acme/widgets saw the
// parent in an ungranted private repository.
func TestIssueViewKeepsOnlyReadableLinkedIssues(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var req graphTestRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode GraphQL request: %v", err)
		}
		resp := graphViewResponse(req, 1001)
		item := resp["data"].(map[string]any)["repository"].(map[string]any)["item"].(map[string]any)
		item["issueType"] = map[string]any{"name": "Bug"}
		item["parent"] = linkedIssueNode("acme/secret-project", 3)
		item["subIssues"] = map[string]any{"nodes": []any{
			linkedIssueNode("acme/widgets", 8),
			nil,
			linkedIssueNode("acme/secret-project", 4),
			linkedIssueNode("acme/docs", 9),
		}}
		item["subIssuesSummary"] = map[string]any{"total": 3, "completed": 1}
		item["blockedBy"] = map[string]any{"nodes": []any{linkedIssueNode("other/private", 1)}}
		item["blocking"] = map[string]any{"nodes": []any{linkedIssueNode("Acme/Docs", 10), linkedIssueNode("ACME/WIDGETS", 11)}}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	svc, stub := newTestService(t, srv, nil,
		[2]string{"github:issues:read", "acme/widgets"},
		[2]string{"github:issues:read", "acme/docs"},
	)
	auth := &recordingAuth{stubAuth: stub}
	svc.auth = auth
	got, err := svc.IssueView(context.Background(), IssueViewInput{Identity: credservice.Identity{}, Repo: "acme/widgets", Number: 7})
	if err != nil {
		t.Fatalf("IssueView: %v", err)
	}
	link := func(repo string, n int) api.LinkedIssue {
		var l api.LinkedIssue
		l.Number, l.Repository.NameWithOwner = n, repo
		return l
	}
	if got.Parent != nil {
		t.Errorf("parent = %+v, want none (acme/secret-project is not granted)", *got.Parent)
	}
	if want := []api.LinkedIssue{link("acme/widgets", 8), link("acme/docs", 9)}; !slices.Equal(got.SubIssues, want) {
		t.Errorf("subIssues = %+v, want %+v", got.SubIssues, want)
	}
	if got.BlockedBy != nil {
		t.Errorf("blockedBy = %+v, want none", got.BlockedBy)
	}
	if want := []api.LinkedIssue{link("Acme/Docs", 10), link("ACME/WIDGETS", 11)}; !slices.Equal(got.Blocking, want) {
		t.Errorf("blocking = %+v, want %+v", got.Blocking, want)
	}
	// One check per distinct repository (case-insensitive), each with the
	// permission a direct issue view there needs.
	var repos []string
	for _, p := range auth.asked {
		if p.Permission != "github:issues:read" {
			t.Errorf("asked for %s, want github:issues:read", p.Permission)
		}
		repos = append(repos, p.Target.Owner+"/"+p.Target.Repo)
	}
	if want := []string{"acme/widgets", "acme/secret-project", "acme/docs", "other/private"}; !slices.Equal(repos, want) {
		t.Errorf("authorized repositories = %v, want %v", repos, want)
	}
}

// Regression: relations were tagged omitzero, which keeps an empty slice
// on the wire as [] although the field is documented as omitted when empty.
func TestIssueViewResultOmitsEmptyRelations(t *testing.T) {
	raw, err := json.Marshal(api.IssueViewResult{BlockedBy: []api.LinkedIssue{}, SubIssues: []api.LinkedIssue{}, Blocking: []api.LinkedIssue{}})
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"parent", "subIssues", "blockedBy", "blocking", "issueType", "subIssuesSummary"} {
		if v, ok := fields[k]; ok {
			t.Errorf("empty %s on the wire: %s", k, v)
		}
	}
}
