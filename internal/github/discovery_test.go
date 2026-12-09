package github

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

func TestScopedListSearch(t *testing.T) {
	f := listFilters{state: "closed", search: "socket timeout", head: "feature/x", base: "main", author: "octocat"}
	got, err := scopedListSearch("Org/Repo", f, true)
	want := `"socket" "timeout" repo:Org/Repo is:pr is:closed author:"octocat" head:"feature/x" base:"main"`
	if err != nil || got != want {
		t.Fatalf("got %q with %v, want %q", got, err, want)
	}
	for _, query := range []string{
		`head:other`, `-head:feature/x`, `base:other`, `-base:main`, `draft:true`, `state:closed`, `is:closed`, `type:issue`,
		`repo:Org/Other`, `-repo:Org/Other`, `user:Other`, `foo OR bar`, `foo and bar`, `foo Not bar`, `(foo bar)`,
		`"unterminated`, `foo\bar`, "foo	bar", "foo bar",
		`@ME`, `author:@me`, `author:"@Me"`, `-author:@me`, `involves:@me`, `commenter:@me`, `reviewed-by:@me`, `review-requested:@me`,
	} {
		f.search = query
		if _, err := scopedListSearch("Org/Repo", f, true); err == nil {
			t.Errorf("accepted out-of-scope search %q", query)
		}
	}
	for _, fields := range []listFilters{
		{author: "@ME"}, {assignee: " @Me "}, {mention: `"@me"`}, {milestone: "track @Me now"},
		{labels: []string{"@mE"}}, {labels: []string{`bug" repo:Org/Other`}},
	} {
		if _, err := scopedListSearch("Org/Repo", fields, false); err == nil {
			t.Errorf("accepted an unsafe typed filter: %+v", fields)
		}
	}
}

func TestGitHubDiscoveryRejectsWrongPagesAndOversizedDiff(t *testing.T) {
	const repo = "acme/widgets"
	mgr := newLiveManager(t)
	peer, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token, "discover")
	identity, err := mgr.Admit(peer)
	if err != nil {
		t.Fatal(err)
	}
	grantLive(t, mgr, identity, [2]string{"github:read", repo})
	id := githubrepo.ID(repo)

	for _, tc := range []struct {
		name, op, body, code string
		status               int
		transport            func(*http.Request) (*http.Response, error)
	}{
		{
			name: "repo replaced while listing", op: api.IssueList, body: `{"repo":"acme/widgets"}`, code: "grant_missing", status: 403,
			transport: func(r *http.Request) (*http.Response, error) {
				return jsonResponse(r, http.StatusOK, map[string]any{"data": map[string]any{"repository": map[string]any{
					"databaseId": id + 1, "nameWithOwner": repo,
				}}}), nil
			},
		},
		{
			name: "search result from another repository", op: api.IssueList, body: `{"repo":"acme/widgets","search":"bug"}`,
			code: "grant_missing", status: 403,
			transport: func(r *http.Request) (*http.Response, error) {
				node := map[string]any{"repository": map[string]any{"databaseId": id + 1, "nameWithOwner": repo}, "title": "private sibling"}
				return jsonResponse(r, http.StatusOK, map[string]any{"data": map[string]any{
					"repository": map[string]any{"databaseId": id, "nameWithOwner": repo, "hasIssuesEnabled": true},
					"search":     graphPage(1, "", node),
				}}), nil
			},
		},
		{
			name: "provider diff limit", op: api.PRDiff, body: `{"repo":"acme/widgets","number":42}`,
			code: "result_too_large", status: 502,
			transport: func(r *http.Request) (*http.Response, error) {
				return jsonResponse(r, http.StatusNotAcceptable, map[string]string{"message": "large diff"}), nil
			},
		},
		{
			name: "raw diff contains a gateway credential", op: api.PRDiff, body: `{"repo":"acme/widgets","number":42}`,
			code: "diff_contains_credentials", status: 422,
			transport: rawTestDiff(t, id, "+gwc_"+strings.Repeat("1", 43)+"\n"),
		},
		{
			name: "non-UTF-8 diff contains provider token", op: api.PRDiff, body: `{"repo":"acme/widgets","number":42}`,
			code: "diff_contains_credentials", status: 422,
			transport: rawTestDiff(t, id, "+\xff "+liveGitHubToken+"\n"),
		},
		{
			name: "issue tracking disabled", op: api.IssueList, body: `{"repo":"acme/widgets"}`, code: "issues_disabled", status: 409,
			transport: func(r *http.Request) (*http.Response, error) {
				return jsonResponse(r, http.StatusOK, map[string]any{"data": map[string]any{"repository": map[string]any{
					"databaseId": id, "nameWithOwner": repo, "hasIssuesEnabled": false,
				}}}), nil
			},
		},
		{
			name: "milestone overflows before dispatch", op: api.IssueList, body: `{"repo":"acme/widgets","milestone":"999999999999999999999999"}`,
			code: "invalid_input", status: 400,
			transport: func(r *http.Request) (*http.Response, error) {
				t.Errorf("invalid milestone reached %s", r.URL)
				return nil, ErrUpstream
			},
		},
		{
			name: "changed file cap wins over mismatched count", op: api.PRDiff, body: `{"repo":"acme/widgets","number":42,"name_only":true}`,
			code: "result_too_large", status: 502,
			transport: func(r *http.Request) (*http.Response, error) {
				item := map[string]any{"id": "P", "number": 42, "headRefOid": concHeadSHA, "baseRefOid": concHeadSHA,
					"changedFiles": 3001, "filesPage": graphPage(3000, "")}
				return jsonResponse(r, http.StatusOK, graphItemResponse(id, item)), nil
			},
		},
		{
			name: "diff file pages pin head and base", op: api.PRDiff, body: `{"repo":"acme/widgets","number":42,"name_only":true}`,
			code: "pr_revision_changed", status: 409,
			transport: func(r *http.Request) (*http.Response, error) {
				g := testGraphRequest(r)
				if !strings.Contains(g.Query, "headRefOid baseRefOid") {
					t.Errorf("file page did not request both revisions: %s", g.Query)
				}
				var item map[string]any
				if g.Variables.Cursor == "" {
					item = map[string]any{"id": "P", "number": 42, "headRefOid": concHeadSHA, "baseRefOid": concHeadSHA,
						"changedFiles": 2, "filesPage": graphPage(2, "next", map[string]any{"path": "old.go"})}
				} else {
					item = map[string]any{"id": "P", "headRefOid": concHeadSHA, "baseRefOid": strings.Repeat("e", 40),
						"page": graphPage(2, "", map[string]any{"path": "new.go"})}
				}
				return jsonResponse(r, http.StatusOK, graphItemResponse(id, item)), nil
			},
		},
		{
			name: "diff download exceeds cap", op: api.PRDiff, body: `{"repo":"acme/widgets","number":42}`,
			code: "result_too_large", status: 502,
			transport: rawTestDiff(t, id, strings.Repeat("x", api.MaxResultBytes+1)),
		},
		{
			name: "escaped diff exceeds encoded cap", op: api.PRDiff, body: `{"repo":"acme/widgets","number":42}`,
			code: "result_too_large", status: 502,
			transport: rawTestDiff(t, id, strings.Repeat("<", api.MaxResultBytes/6+1)),
		},
		{
			name: "diff preserves non-UTF-8 bytes", op: api.PRDiff, body: `{"repo":"acme/widgets","number":42}`,
			status: 200, transport: rawTestDiff(t, id, "diff\n+\xff\n"),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := NewService(mgr, nil, WithBaseURL(liveAPIBase),
				WithHTTPClient(&http.Client{Transport: roundTripFunc(tc.transport)}))
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, enrolled.Origin+api.Prefix+tc.op, strings.NewReader(tc.body))
			r.TLS = peer.TLS
			w := httptest.NewRecorder()
			mgr.AgentHandler(svc.AgentOperations()).ServeHTTP(w, r)
			if w.Code != tc.status || strings.Contains(w.Body.String(), "private sibling") ||
				strings.Contains(w.Body.String(), liveGitHubToken) || strings.Contains(w.Body.String(), "gwc_"+strings.Repeat("1", 43)) {
				t.Fatalf("unexpected result: status %d, body %s", w.Code, w.Body)
			}
			if tc.code != "" {
				var result struct{ Error struct{ Code string } }
				if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || result.Error.Code != tc.code {
					t.Fatalf("expected %q, got %s", tc.code, w.Body)
				}
			} else {
				var diff api.PRDiffResult
				if err := json.Unmarshal(w.Body.Bytes(), &diff); err != nil || string(diff.DiffBase64) != "diff\n+\xff\n" {
					t.Fatalf("non-UTF-8 diff changed: %q, %v", diff.DiffBase64, err)
				}
			}
		})
	}
}

func rawTestDiff(t *testing.T, id int64, raw string) func(*http.Request) (*http.Response, error) {
	t.Helper()
	return func(r *http.Request) (*http.Response, error) {
		path := fmt.Sprintf("/repositories/%d/pulls/42", id)
		if r.Method != http.MethodGet || r.URL.Path != path || r.Header.Get("Accept") != "application/vnd.github.diff" {
			t.Errorf("unexpected diff request: %s %s %q", r.Method, r.URL, r.Header.Get("Accept"))
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(raw)), Request: r}, nil
	}
}

func TestGitHubOutputScrubsDecodedText(t *testing.T) {
	token := "gwc_" + strings.Repeat("A", 43)
	wrapped := token[:12] + "\n  " + token[12:]
	for _, input := range []string{token, wrapped, "gwd%5F" + strings.Repeat("B", 43), "gwh_" + strings.Repeat("C", 60), liveGitHubToken} {
		raw, err := json.Marshal(map[string]string{"body": "before \"quoted\" " + input + "\r\nafter"})
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]string
		if err := json.Unmarshal(scrubGitHubJSON(raw, providerTokens{liveGitHubToken: {}}), &out); err != nil ||
			!strings.Contains(out["body"], "[REDACTED]") || strings.Contains(out["body"], input) ||
			!strings.HasPrefix(out["body"], "before \"quoted\" ") || !strings.HasSuffix(out["body"], "\r\nafter") {
			t.Fatalf("scrub did not preserve the surrounding text: %q, %v", out["body"], err)
		}
	}
}

func TestPRListProjectsOnlyRequestedFields(t *testing.T) {
	fields, err := listSelection([]string{"number"}, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, unrequested := range []string{"autoMergeRequest", "authorEmail", "reactionGroups", " body", "mergeability", "commentPage"} {
		if strings.Contains(fields.selection, unrequested) {
			t.Errorf("number-only query requested %q: %s", unrequested, fields.selection)
		}
	}
	out := api.PRListResult{Fields: []string{"number"}, PullRequests: []api.PRListItem{{
		PRViewResult: api.PRViewResult{ItemView: api.ItemView{Number: 42, Body: "hidden body"},
			AutoMergeRequest: &api.AutoMergeRequest{AuthorEmail: "owner@example.com"}},
	}}}
	body, err := json.Marshal(out)
	if want := `{"pull_requests":[{"number":42}]}`; err != nil || string(body) != want {
		t.Fatalf("got %s with %v, want %s", body, err, want)
	}
}

func TestPRListSkipsOutgoingPullRequestsFromBranchRef(t *testing.T) {
	const repo, head = "acme/widgets", "feature/fix"
	mgr := newLiveManager(t)
	peer, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token, "discover")
	identity, err := mgr.Admit(peer)
	if err != nil {
		t.Fatal(err)
	}
	grantLive(t, mgr, identity, [2]string{"github:read", repo + "@" + head})

	id := githubrepo.ID(repo)
	localRepo := map[string]any{"databaseId": id, "nameWithOwner": repo}
	outgoing := map[string]any{
		"id": "outgoing-node", "number": 42, "state": "OPEN", "headRefName": head, "baseRefName": "main",
		"repository": map[string]any{"databaseId": id + 1, "nameWithOwner": "upstream/widgets"}, "scope": localRepo,
	}
	outgoingEMU := map[string]any{
		"id": "outgoing-emu-node", "number": 42, "state": "OPEN", "headRefName": head, "baseRefName": "main",
		"repository": map[string]any{"databaseId": id + 2, "nameWithOwner": "upstream_emu/widgets"}, "scope": localRepo,
	}
	outgoingLegacy := map[string]any{
		"id": "outgoing-legacy-node", "number": 99, "state": "OPEN", "headRefName": head, "baseRefName": "main",
		"repository": map[string]any{"databaseId": id + 3, "nameWithOwner": "_legacy_owner/widgets"}, "scope": localRepo,
	}
	local := map[string]any{
		"id": "local-node", "number": 42, "state": "OPEN", "headRefName": head, "baseRefName": "main",
		"title": "Local PR", "repository": localRepo, "scope": localRepo,
	}
	for _, tc := range []struct {
		name      string
		first     []any
		mixed     bool
		wantCode  int
		want      string
		wantCalls int
	}{
		{name: "outgoing only", first: []any{outgoing}, wantCode: http.StatusOK, want: `{"pull_requests":[]}`, wantCalls: 1},
		{name: "outgoing to EMU and legacy underscore owners", first: []any{outgoingEMU, outgoingLegacy},
			wantCode: http.StatusOK, want: `{"pull_requests":[]}`, wantCalls: 1},
		{name: "overlapping local number on next page", first: []any{outgoing, outgoingEMU}, mixed: true,
			wantCode: http.StatusOK, want: `{"pull_requests":[{"number":42,"title":"Local PR"}]}`, wantCalls: 3},
		{name: "replaced same-slug repository still rejected", first: []any{map[string]any{
			"id": "replaced-node", "number": 42, "state": "OPEN", "headRefName": head, "baseRefName": "main",
			"repository": map[string]any{"databaseId": id + 1, "nameWithOwner": "ACME/Widgets"}, "scope": localRepo,
		}}, wantCode: http.StatusForbidden, wantCalls: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			upstream := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				g := testGraphRequest(r)
				repository := map[string]any{"databaseId": id, "nameWithOwner": repo}
				switch calls {
				case 1:
					if !strings.Contains(g.Query, "associatedPullRequests") || g.Variables.Cursor != "" {
						t.Errorf("unexpected first ref page: %+v", g)
					}
					page := graphPage(len(tc.first), "", tc.first...)
					if tc.mixed {
						page = graphPage(len(tc.first)+1, "local-page", tc.first...)
					}
					repository["ref"] = map[string]any{"list": page}
				case 2:
					if !tc.mixed || !strings.Contains(g.Query, "associatedPullRequests") || g.Variables.Cursor != "local-page" {
						t.Errorf("expected next ref page, got %+v", g)
					}
					repository["ref"] = map[string]any{"list": graphPage(len(tc.first)+1, "", local)}
				case 3:
					if !strings.Contains(g.Query, "scope:pullRequest") || g.Variables.Number != 42 {
						t.Errorf("expected local PR hydration, got %+v", g)
					}
					repository["item"] = local
					repository["scope"] = map[string]any{"id": "local-node", "headRefName": head, "scope": localRepo}
				default:
					return nil, fmt.Errorf("unexpected upstream call %d", calls)
				}
				return jsonResponse(r, http.StatusOK, map[string]any{"data": map[string]any{"repository": repository}}), nil
			})
			svc := NewService(mgr, nil, WithBaseURL(liveAPIBase), WithHTTPClient(&http.Client{Transport: upstream}))
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, enrolled.Origin+api.Prefix+api.PRList,
				strings.NewReader(`{"repo":"acme/widgets","head":"feature/fix","limit":1,"fields":["number","title"]}`))
			r.TLS = peer.TLS
			w := httptest.NewRecorder()
			mgr.AgentHandler(svc.AgentOperations()).ServeHTTP(w, r)
			if w.Code != tc.wantCode || tc.want != "" && strings.TrimSpace(w.Body.String()) != tc.want || calls != tc.wantCalls {
				t.Fatalf("got HTTP %d after %d upstream calls: %s", w.Code, calls, w.Body)
			}
		})
	}
}

func TestRepoIdentityIsOtherRepository(t *testing.T) {
	const id = 100
	const slug = "acme/widgets"
	var nilRepo *repoIdentity
	if nilRepo.isOtherRepository(id, slug) {
		t.Fatal("nil repoIdentity matched as other repository")
	}
	for _, tc := range []struct {
		id   json.Number
		name string
		want bool
	}{
		{"101", "upstream/widgets", true},
		{"101", "enterprise_emu/widgets", true},
		{"101", "_legacy_owner/widgets", true},
		{"101", "invalid..owner/..", true},
		{"101", "non-matching-invalid", true},
		{"101", "acme/widgets", false},
		{"101", "ACME/Widgets", false},
		{"100", "renamed/widgets", false},
		{"101", "", false},
		{"101", "   ", false},
		{"0", "upstream/widgets", false},
		{"-5", "upstream/widgets", false},
		{"bad", "upstream/widgets", false},
	} {
		r := &repoIdentity{ID: tc.id, Name: tc.name}
		if got := r.isOtherRepository(id, slug); got != tc.want {
			t.Fatalf("repoIdentity{%q, %q}.isOtherRepository(%d, %q) = %v, want %v", tc.id, tc.name, id, slug, got, tc.want)
		}
	}
}
