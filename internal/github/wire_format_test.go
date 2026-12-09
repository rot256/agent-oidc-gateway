package github

import (
	"context"
	jsonv2 "encoding/json/v2"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/strictjson"
)

// TestWireFormatGoldenV2 verifies exact JSON v2 wire encodings for the main
// request/response payloads: gw->gateway request, gateway->gw response,
// GitHub REST request body, and GitHub GraphQL variables payload.
func TestWireFormatGoldenV2(t *testing.T) {
	t.Run("gw_to_gateway_request", func(t *testing.T) {
		empty := ""
		req := api.PREditInput{
			Repo:   "Acme/widgets",
			Number: 42,
			Title:  nil,    // omitted via omitzero
			Body:   &empty, // preserved as "" via omitzero (not dropped by v2 omitempty)
			State:  "",     // omitted via omitempty
			Draft:  nil,    // omitted via omitzero
		}
		got, err := gwclient.EncodeGitHubRequest(req)
		if err != nil {
			t.Fatalf("EncodeGitHubRequest(PREditInput): %v", err)
		}
		want := `{"repo":"Acme/widgets","number":42,"body":""}`
		if string(got) != want {
			t.Fatalf("PREditInput wire JSON:\n got: %s\nwant: %s", got, want)
		}

		bodyText := "a < b & c > d"
		createReq := api.PRCreateInput{
			Repo:  "Acme/widgets",
			Title: "Fix <tag>",
			Body:  &bodyText,
			Head:  "feat/v2",
			Base:  "",
			Draft: false, // omitted via omitzero
		}
		gotCreate, err := gwclient.EncodeGitHubRequest(createReq)
		if err != nil {
			t.Fatalf("EncodeGitHubRequest(PRCreateInput): %v", err)
		}
		wantCreate := `{"repo":"Acme/widgets","title":"Fix <tag>","body":"a < b & c > d","head":"feat/v2"}`
		if string(gotCreate) != wantCreate {
			t.Fatalf("PRCreateInput wire JSON:\n got: %s\nwant: %s", gotCreate, wantCreate)
		}

		refreshFalse := false
		gwReq := gwclient.RequestSubmissionInput{
			Pairs: []gwclient.PairInput{{
				Permission: "github:pull-requests:write",
				Target:     "Acme/widgets",
				Refresh:    &refreshFalse,
			}},
		}
		gotGWReq, err := strictjson.Marshal(gwReq)
		if err != nil {
			t.Fatalf("Marshal(RequestSubmissionInput): %v", err)
		}
		wantGWReq := `{"pairs":[{"permission":"github:pull-requests:write","target":"Acme/widgets","refresh":false}]}`
		if string(gotGWReq) != wantGWReq {
			t.Fatalf("RequestSubmissionInput wire JSON:\n got: %s\nwant: %s", gotGWReq, wantGWReq)
		}
	})

	t.Run("gateway_to_gw_response", func(t *testing.T) {
		empty := ""
		emptyFiles := []string{}
		diffResp := api.PRDiffResult{
			Diff:  &empty,
			Files: &emptyFiles,
		}
		gotDiff, err := strictjson.Marshal(diffResp)
		if err != nil {
			t.Fatalf("Marshal(PRDiffResult): %v", err)
		}
		wantDiff := `{"diff":"","files":[]}`
		if string(gotDiff) != wantDiff {
			t.Fatalf("PRDiffResult wire JSON:\n got: %s\nwant: %s", gotDiff, wantDiff)
		}

		// ItemView keeps Comments null when not requested and [] when loaded and empty,
		// while other nil slices marshal as [] under json/v2 defaults.
		view := api.IssueViewResult{
			ItemView: api.ItemView{
				ID:            "I_1",
				Number:        7,
				Title:         "A & B",
				State:         "OPEN",
				URL:           "https://github.com/acme/widgets/issues/7",
				CommentsCount: 0,
				Comments:      nil,
			},
		}
		gotView, err := strictjson.Marshal(view)
		if err != nil {
			t.Fatalf("Marshal(IssueViewResult): %v", err)
		}
		wantView := `{"id":"I_1","number":7,"title":"A & B","body":"","state":"OPEN","closed":false,"url":"https://github.com/acme/widgets/issues/7","author":null,"authorAssociation":"","assignees":[],"labels":[],"milestone":null,"projectItems":[],"createdAt":"","updatedAt":"","closedAt":null,"reactionGroups":[],"commentsCount":0,"comments":null,"stateReason":null}`
		if string(gotView) != wantView {
			t.Fatalf("IssueViewResult wire JSON:\n got: %s\nwant: %s", gotView, wantView)
		}

		emptyComments := []api.ConversationComment{}
		view.Comments = &emptyComments
		gotLoaded, err := strictjson.Marshal(view)
		if err != nil {
			t.Fatalf("Marshal(IssueViewResult loaded empty comments): %v", err)
		}
		wantLoaded := `{"id":"I_1","number":7,"title":"A & B","body":"","state":"OPEN","closed":false,"url":"https://github.com/acme/widgets/issues/7","author":null,"authorAssociation":"","assignees":[],"labels":[],"milestone":null,"projectItems":[],"createdAt":"","updatedAt":"","closedAt":null,"reactionGroups":[],"commentsCount":0,"comments":[],"stateReason":null}`
		if string(gotLoaded) != wantLoaded {
			t.Fatalf("IssueViewResult (loaded empty comments) wire JSON:\n got: %s\nwant: %s", gotLoaded, wantLoaded)
		}
	})

	t.Run("github_rest_request_body", func(t *testing.T) {
		var captured []string
		upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/repositories/1001/pulls/7":
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"number":7,"title":"Old","state":"open","draft":false,"html_url":"https://github.com/acme/widgets/pull/7","head":{"ref":"feat","sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"base":{"ref":"main"}}`)
			case r.Method == http.MethodPost && r.URL.Path == "/repositories/1001/pulls":
				b, _ := io.ReadAll(r.Body)
				captured = append(captured, string(b))
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"number":8,"title":"New <PR>","state":"open","draft":false,"html_url":"https://github.com/acme/widgets/pull/8","head":{"ref":"feat","sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"base":{"ref":"main"}}`)
			case r.Method == http.MethodPatch && r.URL.Path == "/repositories/1001/pulls/7":
				b, _ := io.ReadAll(r.Body)
				captured = append(captured, string(b))
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"number":7,"title":"Old","state":"open","draft":false,"html_url":"https://github.com/acme/widgets/pull/7","head":{"ref":"feat","sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"base":{"ref":"main"}}`)
			default:
				http.NotFound(w, r)
			}
		}))
		defer upstream.Close()

		svc, _ := newTestService(t, upstream, nil, [2]string{githubpolicy.PermPullRequestsWrite, "acme/widgets"})

		// 1. PRCreate with Draft=false omits "draft" and does not HTML-escape "<PR>".
		if _, err := svc.PRCreate(context.Background(), PRCreateInput{
			Identity: credservice.Identity{},
			Repo:     "acme/widgets",
			Title:    "New <PR>",
			Head:     "feat",
			Base:     "main",
			Draft:    false,
		}); err != nil {
			t.Fatalf("PRCreate: %v", err)
		}
		// 2. PREdit with Body=ptr("") sends {"body":""} and omits nil Title.
		empty := ""
		if _, err := svc.PREdit(context.Background(), PREditInput{
			Identity: credservice.Identity{},
			Repo:     "acme/widgets",
			Number:   7,
			Body:     &empty,
		}); err != nil {
			t.Fatalf("PREdit: %v", err)
		}

		if len(captured) != 2 {
			t.Fatalf("captured %d REST bodies, want 2: %v", len(captured), captured)
		}
		wantCreateREST := `{"title":"New <PR>","head":"feat","base":"main"}`
		if captured[0] != wantCreateREST {
			t.Fatalf("POST /pulls body:\n got: %s\nwant: %s", captured[0], wantCreateREST)
		}
		wantEditREST := `{"body":""}`
		if captured[1] != wantEditREST {
			t.Fatalf("PATCH /pulls/7 body:\n got: %s\nwant: %s", captured[1], wantEditREST)
		}
	})

	t.Run("github_graphql_variables_payload", func(t *testing.T) {
		var captured string
		upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == "/graphql" {
				b, _ := io.ReadAll(r.Body)
				captured = string(b)
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"data":{"ok":true}}`)
				return
			}
			http.NotFound(w, r)
		}))
		defer upstream.Close()

		svc, _ := newTestService(t, upstream, nil, [2]string{githubpolicy.PermPullRequestsRead, "acme/widgets"})
		pair := grants.Pair{
			Permission: githubpolicy.PermPullRequestsRead,
			Target:     grants.Target{Kind: grants.TargetRepo, Owner: "acme", Repo: "widgets"},
		}
		auth, err := svc.authorizePair(context.Background(), credservice.Identity{}, "pr_view", pair)
		if err != nil {
			t.Fatalf("authorizePair: %v", err)
		}

		vars := map[string]any{
			"owner":    "acme",
			"name":     "widgets",
			"number":   42,
			"comments": false,
			"cursor":   nil,
		}
		var out struct {
			OK bool `json:"ok"`
		}
		if err := svc.graphQL(context.Background(), auth, "pr_view", "acme", "widgets", "query($owner:String!){ok}", vars, &out); err != nil {
			t.Fatalf("graphQL: %v", err)
		}
		if !out.OK {
			t.Fatal("graphQL did not decode data.ok=true")
		}

		var decoded struct {
			Query     string         `json:"query"`
			Variables map[string]any `json:"variables"`
		}
		if err := strictjson.Unmarshal([]byte(captured), &decoded, jsonv2.RejectUnknownMembers(true)); err != nil {
			t.Fatalf("unmarshal captured GraphQL body %q: %v", captured, err)
		}
		canonical, err := strictjson.Marshal(decoded, jsonv2.Deterministic(true))
		if err != nil {
			t.Fatalf("canonical marshal GraphQL body: %v", err)
		}
		want := `{"query":"query($owner:String!){ok}","variables":{"comments":false,"cursor":null,"name":"widgets","number":42,"owner":"acme"}}`
		if string(canonical) != want {
			t.Fatalf("GraphQL variables wire JSON:\n got: %s\nwant: %s", canonical, want)
		}
	})
}
