package github

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

func TestGitHubAgentRoutesStrictInputsAndExactEncodedLimit(t *testing.T) {
	mgr := newLiveManager(t)
	peer, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token, "requests")
	identity, err := mgr.Admit(peer)
	if err != nil {
		t.Fatal(err)
	}
	writes, calls := 0, 0
	upstream := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != http.MethodPost || r.URL.Path != concRepoPath+"/issues" {
			return nil, fmt.Errorf("unexpected provider method or path %s %s", r.Method, r.URL.Path)
		}
		writes++
		var body struct {
			Body string `json:"body"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || !strings.HasPrefix(body.Body, "<<<<") {
			t.Errorf("escaped body was not decoded: %v", err)
		}
		return jsonResponse(r, http.StatusCreated, map[string]any{"number": 7, "html_url": "https://github.com/acme/widgets/issues/7"}), nil
	})
	svc := NewService(mgr, nil, WithBaseURL(liveAPIBase), WithHTTPClient(&http.Client{Transport: upstream}))
	h := mgr.AgentHandler(svc.AgentOperations())
	send := func(method, path, body string, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), method, enrolled.Origin+api.Prefix+path, strings.NewReader(body))
		r.TLS = peer.TLS
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
		}
		return w
	}
	withoutGrant, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token, "no-grant")
	grantLive(t, mgr, identity, [2]string{"github:issues:write", "acme/widgets"}, [2]string{"github:actions:read", "acme/widgets"})
	for _, tc := range []struct {
		route, body string
	}{
		{api.IssueCreate, `{"repo":"acme/widgets","title":"Title","body":"<<<<done"}`},
		{api.IssueCreate, `{"repo":"acme/widgets","title":"Title","body":"<<<<done","labels":["bug"]}`},
		{api.CILog, `{"repo":"acme/widgets","run_id":42}`},
	} {
		for _, want := range []int{http.StatusForbidden, http.StatusUpgradeRequired} {
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, enrolled.Origin+api.Prefix+tc.route, strings.NewReader(tc.body))
			r.TLS = peer.TLS
			if want == http.StatusForbidden {
				r.TLS = withoutGrant.TLS
			}
			r.Header.Set("User-Agent", "gw/v0.1.0")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != want {
				t.Fatalf("outdated client %s: HTTP %d %q, want %d", tc.route, w.Code, w.Body, want)
			}
			if want == http.StatusForbidden {
				if w.Header().Get(gwcompat.MinimumHeader) != "" || !strings.Contains(w.Body.String(), "grant_missing") {
					t.Fatalf("unexpected denial: %v %q", w.Header(), w.Body)
				}
			} else if w.Header().Get(gwcompat.MinimumHeader) != gwcompat.Minimum {
				t.Fatal("authorized upgrade response omitted the minimum version")
			}
		}
	}
	if calls != 0 {
		t.Fatalf("outdated clients made %d upstream calls", calls)
	}
	if w := send(http.MethodGet, api.IssueCreate, "", http.StatusMethodNotAllowed); w.Header().Get("Allow") != http.MethodPost {
		t.Fatal("wrong Allow header")
	}
	send(http.MethodPost, "api", `{}`, http.StatusNotFound)
	send(http.MethodPost, api.IssueCreate+"?a=b", `{}`, http.StatusBadRequest)
	for _, body := range []string{
		`{"repo":"acme/widgets","title":"Title"}`,
		`{"repo":"acme/widgets","title":"Title","body":null}`,
		`{"repo":"acme/widgets","title":"Title","body":"","Body":""}`,
		`{"repo":"acme/widgets","title":"Title","body":"","body":""}`,
		`{"repo":"acme/widgets","title":"Title","body":"","identity":"not allowed"}`,
		`{"repo":"acme/widgets","title":"Title","body":""}{}`,
	} {
		send(http.MethodPost, api.IssueCreate, body, http.StatusBadRequest)
	}
	const prefix = `{"repo":"acme/widgets","title":"Title","body":"`
	const suffix = `"}`
	n := api.MaxRequestBytes - len(prefix) - len(suffix)
	wire := prefix + strings.Repeat(`\u003c`, n/6) + strings.Repeat("a", n%6) + suffix
	send(http.MethodPost, api.IssueCreate, wire+" ", http.StatusRequestEntityTooLarge)
	if writes != 0 {
		t.Fatal("invalid inputs made a write")
	}
	send(http.MethodPost, api.IssueCreate, wire, http.StatusOK)
	if writes != 1 {
		t.Fatalf("gateway made %d writes for one exact-limit request", writes)
	}
}

func TestOutdatedGWChecksPROwnershipBeforeRejectingDraftChanges(t *testing.T) {
	const repo = "acme/widgets"
	id := githubrepo.ID(repo)
	mgr := newLiveManager(t)
	peer, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token, "draft")
	identity, err := mgr.Admit(peer)
	if err != nil {
		t.Fatal(err)
	}
	branch := identity.BranchPrefix().String() + "topic"
	draft, owned := false, true
	lookups, mutations := 0, 0
	upstream := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodGet {
			mutations++
			return nil, fmt.Errorf("unexpected mutation %s %s", r.Method, r.URL.Path)
		}
		lookups++
		ref := branch
		if !owned {
			ref = "agent/someone-else/topic"
		}
		repoInfo := map[string]any{"id": id, "full_name": repo, "default_branch": "main"}
		switch r.URL.Path {
		case concRepoPath:
			return jsonResponse(r, http.StatusOK, repoInfo), nil
		case concRepoPath + "/pulls/7":
			return jsonResponse(r, http.StatusOK, map[string]any{
				"number": 7, "node_id": "PR_7", "title": "Title", "state": "open", "draft": draft,
				"head": map[string]any{"ref": ref, "sha": concHeadSHA, "repo": repoInfo},
				"base": map[string]any{"ref": "main", "sha": concHeadSHA, "repo": repoInfo},
			}), nil
		default:
			return nil, fmt.Errorf("unexpected lookup %s", r.URL.Path)
		}
	})
	svc := NewService(mgr, nil, WithBaseURL(liveAPIBase), WithHTTPClient(&http.Client{Transport: upstream}))
	h := mgr.AgentHandler(svc.AgentOperations())
	send := func(want int) {
		t.Helper()
		body := fmt.Sprintf(`{"repo":"%s","number":7,"draft":%t}`, repo, !draft)
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, enrolled.Origin+api.Prefix+api.PREdit, strings.NewReader(body))
		r.TLS = peer.TLS
		r.Header.Set("User-Agent", "gw/v0.1.0")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want || (w.Header().Get(gwcompat.MinimumHeader) != "") != (want == http.StatusUpgradeRequired) || mutations != 0 {
			t.Fatalf("draft change: HTTP %d %v %q, %d mutation calls", w.Code, w.Header(), w.Body, mutations)
		}
	}
	send(http.StatusForbidden)
	if lookups != 0 {
		t.Fatalf("caller without a grant made %d lookups", lookups)
	}
	grantLive(t, mgr, identity, [2]string{"github:pull-requests:write", repo})
	owned = false
	send(http.StatusUpgradeRequired)
	owned = true
	send(http.StatusUpgradeRequired)
	draft = true
	send(http.StatusUpgradeRequired)
	if lookups != 3 {
		t.Fatalf("got %d lookups, want three", lookups)
	}
}

func TestOutdatedGWChecksCIRunRepositoryBeforeUpgrade(t *testing.T) {
	const repo = "acme/widgets"
	id := githubrepo.ID(repo)
	mgr := newLiveManager(t)
	peer, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token, "run-view")
	identity, err := mgr.Admit(peer)
	if err != nil {
		t.Fatal(err)
	}
	grantLive(t, mgr, identity, [2]string{"github:actions:read", repo})
	for _, tc := range []struct {
		name                 string
		upstreamStatus, want int
		headRepo             string
	}{
		{"missing run", http.StatusNotFound, http.StatusForbidden, ""},
		{"fork-owned run", http.StatusOK, http.StatusForbidden, "fork/widgets"},
		{"same-repository run", http.StatusOK, http.StatusUpgradeRequired, repo},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			upstream := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.Method != http.MethodGet || r.URL.Path != concRepoPath+"/actions/runs/42" {
					t.Errorf("unexpected upstream call: %s %s", r.Method, r.URL.Path)
				}
				return jsonResponse(r, tc.upstreamStatus, map[string]any{
					"id":              42,
					"repository":      map[string]any{"id": id, "full_name": repo},
					"head_repository": map[string]any{"id": githubrepo.ID(tc.headRepo), "full_name": tc.headRepo},
				}), nil
			})
			svc := NewService(mgr, nil, WithBaseURL(liveAPIBase), WithHTTPClient(&http.Client{Transport: upstream}))
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, enrolled.Origin+api.Prefix+api.CIRunView,
				strings.NewReader(`{"repo":"acme/widgets","run_id":42}`))
			r.TLS = peer.TLS
			r.Header.Set("User-Agent", "gw/v0.1.0")
			w := httptest.NewRecorder()
			mgr.AgentHandler(svc.AgentOperations()).ServeHTTP(w, r)
			if w.Code != tc.want || calls != 1 {
				t.Fatalf("got HTTP %d %q and %d upstream calls, want HTTP %d and one run lookup", w.Code, w.Body, calls, tc.want)
			}
			if tc.want == http.StatusForbidden && (w.Header().Get(gwcompat.MinimumHeader) != "" || !strings.Contains(w.Body.String(), "grant_missing")) {
				t.Fatalf("unexpected denial: %v %q", w.Header(), w.Body)
			}
		})
	}
}

func TestGitHubViewNeverReturnsPartialResults(t *testing.T) {
	mgr := newLiveManager(t)
	peer, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token, "view")
	identity, err := mgr.Admit(peer)
	if err != nil {
		t.Fatal(err)
	}
	grantLive(t, mgr, identity, [2]string{"github:issues:read", "acme/widgets"})
	for _, tc := range []struct {
		name   string
		change func(graphTestRequest, map[string]any)
		code   string
		calls  int
	}{
		{name: "collection capacity", change: func(r graphTestRequest, item map[string]any) {
			item["commentPage"].(map[string]any)["totalCount"] = 1001
		}, code: "result_too_large", calls: 1},
		{name: "missing page data", change: func(r graphTestRequest, item map[string]any) {
			if r.Variables.Cursor != "" {
				item["page"].(map[string]any)["nodes"] = []any{}
			}
		}, code: "upstream_unavailable", calls: 2},
		{name: "null node with matching total", change: func(r graphTestRequest, item map[string]any) {
			if r.Variables.Cursor != "" {
				item["page"].(map[string]any)["nodes"] = []any{nil}
			}
		}, code: "upstream_unavailable", calls: 2},
		{name: "duplicate node with matching total", change: func(r graphTestRequest, item map[string]any) {
			if r.Variables.Cursor != "" {
				item["page"].(map[string]any)["nodes"] = []any{graphComment("C1", "duplicate")}
			}
		}, code: "upstream_unavailable", calls: 2},
		{name: "missing item URL", change: func(r graphTestRequest, item map[string]any) {
			if r.Variables.Cursor == "" {
				delete(item, "url")
			}
		}, code: "upstream_unavailable", calls: 1},
		{name: "encoded result cap", change: func(r graphTestRequest, item map[string]any) {
			if r.Variables.Cursor == "" {
				item["body"] = strings.Repeat("\x01", api.MaxResultBytes/6+1)
			}
		}, code: "result_too_large", calls: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			upstream := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.URL.Path != "/graphql" {
					return nil, fmt.Errorf("unexpected route %s", r.URL.Path)
				}
				g := testGraphRequest(r)
				out := graphViewResponse(g, githubrepo.ID("acme/widgets"))
				tc.change(g, out["data"].(map[string]any)["repository"].(map[string]any)["item"].(map[string]any))
				return jsonResponse(r, http.StatusOK, out), nil
			})
			svc := NewService(mgr, nil, WithBaseURL(liveAPIBase), WithHTTPClient(&http.Client{Transport: upstream}))
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, enrolled.Origin+api.Prefix+api.IssueView, strings.NewReader(`{"repo":"acme/widgets","number":7,"include_comments":true}`))
			r.TLS = peer.TLS
			w := httptest.NewRecorder()
			mgr.AgentHandler(svc.AgentOperations()).ServeHTTP(w, r)
			var out struct{ Error struct{ Code string } }
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != http.StatusBadGateway || out.Error.Code != tc.code || calls != tc.calls {
				t.Fatalf("view limit case returned HTTP %d, code %q, %d calls, decode error %v", w.Code, out.Error.Code, calls, err)
			}
			if strings.Contains(w.Body.String(), "first comment") {
				t.Fatal("error disclosed partial content")
			}
		})
	}
}

func TestAgentHTTPRejectsNonUTF8JSON(t *testing.T) {
	mgr := newLiveManager(t)
	peer, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token, "utf8")
	identity, err := mgr.Admit(peer)
	if err != nil {
		t.Fatal(err)
	}
	grantLive(t, mgr, identity, [2]string{"github:pull-requests:write", "acme/widgets"})

	upstream := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("unexpected upstream call %s %s", r.Method, r.URL.Path)
	})
	svc := NewService(mgr, nil, WithBaseURL(liveAPIBase), WithHTTPClient(&http.Client{Transport: upstream}))
	h := mgr.AgentHandler(svc.AgentOperations())

	for _, tc := range []struct {
		op   string
		body string
	}{
		{api.PRCreate, "{\"repo\":\"acme/widgets\",\"title\":\"T\",\"body\":\"\",\"head\":\"work-\xff\"}"},
		{api.PRList, "{\"repo\":\"acme/widgets\",\"head\":\"work-\xff\"}"},
		{api.CIRuns, "{\"repo\":\"acme/widgets\",\"branch\":\"work-\xff\"}"},
		{api.RepoView, "{\"repo\":\"acme/widgets\",\"include_readme\":true,\"branch\":\"work-\xff\"}"},
	} {
		t.Run(tc.op, func(t *testing.T) {
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, enrolled.Origin+api.Prefix+tc.op, strings.NewReader(tc.body))
			r.TLS = peer.TLS
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			var out struct{ Error struct{ Code string } }
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != http.StatusBadRequest || out.Error.Code != "invalid_json" {
				t.Fatalf("%s returned HTTP %d code=%q err=%v body=%s", tc.op, w.Code, out.Error.Code, err, w.Body.String())
			}
		})
	}
}
