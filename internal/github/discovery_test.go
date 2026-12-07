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
	for _, query := range []string{
		`status:success review:required`, `"foo repo:bar" -label:"help wanted" sort:created-asc`,
		`01234567 linked:issue updated:2024-01-01T22:44:00`,
	} {
		got, err := scopedListSearch("Org/Repo", listFilters{state: "all", search: query, head: "feature/x"}, true)
		if want := query + ` repo:Org/Repo is:pr head:"feature/x"`; err != nil || got != want {
			t.Errorf("query %q: got %q with %v, want %q", query, got, err, want)
		}
	}
	for _, query := range []string{
		`repo:Org/Other`, `-repo:Org/Other`, `Org:Other`, `user:Other`, `foo OR bar`, `(foo bar)`,
		`"unterminated`, `"repo":Org/Other`, `label:"bug"repo:Org/Other`, `foo\bar`, "foo\tbar", "foo\u00a0bar",
	} {
		if safeSearch(query) {
			t.Errorf("accepted out-of-scope or malformed search %q", query)
		}
	}
	if _, err := scopedListSearch("Org/Repo", listFilters{labels: []string{`bug" repo:Org/Other`}}, false); err == nil {
		t.Error("accepted a label that could introduce another qualifier")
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
					"repository": map[string]any{"databaseId": id, "nameWithOwner": repo},
					"search":     graphPage(1, "", node),
				}}), nil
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
			svc := NewService(mgr, nil, WithBaseURL(liveAPIBase), WithAllowInsecureHTTP(),
				WithHTTPClient(&http.Client{Transport: roundTripFunc(tc.transport)}))
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, enrolled.Origin+api.Prefix+tc.op, strings.NewReader(tc.body))
			r.TLS = peer.TLS
			w := httptest.NewRecorder()
			mgr.AgentHandler(svc.AgentOperations()).ServeHTTP(w, r)
			if w.Code != tc.status || strings.Contains(w.Body.String(), "private sibling") {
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
	for _, input := range []string{token, wrapped, "gwd%5Fabcdefghijk", "gwh_abcdefghijk"} {
		raw, err := json.Marshal(map[string]string{"body": "before \"quoted\" " + input + "\r\nafter"})
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]string
		if err := json.Unmarshal(scrubGitHubJSON(raw), &out); err != nil ||
			!strings.Contains(out["body"], "[REDACTED]") || strings.Contains(out["body"], input) ||
			!strings.HasPrefix(out["body"], "before \"quoted\" ") || !strings.HasSuffix(out["body"], "\r\nafter") {
			t.Fatalf("scrub did not preserve the surrounding text: %q, %v", out["body"], err)
		}
	}
}
