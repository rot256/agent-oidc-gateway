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

func TestGitHubAgentRoutesStrictInputsAndExactEncodedLimit(t *testing.T) {
	mgr := newLiveManager(t)
	peer, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token, "requests")
	identity, err := mgr.Admit(peer)
	if err != nil {
		t.Fatal(err)
	}
	grantLive(t, mgr, identity, [2]string{"github:issue", "acme/widgets"})
	writes := 0
	upstream := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodPost || r.URL.Path != "/repos/acme/widgets/issues" {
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
	svc := NewService(mgr, nil, WithBaseURL(liveAPIBase), WithAllowInsecureHTTP(), WithHTTPClient(&http.Client{Transport: upstream}))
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

func TestGitHubViewNeverReturnsPartialResults(t *testing.T) {
	mgr := newLiveManager(t)
	peer, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token, "view")
	identity, err := mgr.Admit(peer)
	if err != nil {
		t.Fatal(err)
	}
	grantLive(t, mgr, identity, [2]string{"github:read", "acme/widgets#7"})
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
				item["body"] = strings.Repeat("<", api.MaxResultBytes/6+1)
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
			svc := NewService(mgr, nil, WithBaseURL(liveAPIBase), WithAllowInsecureHTTP(), WithHTTPClient(&http.Client{Transport: upstream}))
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

func TestGitHubLogRedactsGatewayBearer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "provider: ghp_secret\nerr: gwc_"+strings.Repeat("x", 40)+"\n")
	}))
	defer srv.Close()
	s, _ := newTestService(t, srv.URL, nil, [2]string{"github:read", "acme/widgets"})
	out, err := s.CILog(t.Context(), CILogInput{Repo: "acme/widgets", JobID: 1})
	if err != nil || out.Excerpt != "provider: [REDACTED]\nerr: gwc_[REDACTED]\n" {
		t.Fatalf("expected a redacted excerpt (error %v)", err)
	}
}
