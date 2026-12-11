package github

import (
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

// GitHub refusals reach the agent as typed errors: a REST 403 that is not
// a rate limit, and a GraphQL response whose errors are all FORBIDDEN
// outside the checks selection, are upstream_forbidden (403, no retry), not
// a retryable 502 upstream_unavailable. GitHub signals rate limits on 403
// through headers, which keep them rate_limited.
func TestGitHubRefusalsAreTyped(t *testing.T) {
	mgr := newLiveManager(t)
	peer, id := reviewAgent(t, mgr)
	grantLive(t, mgr, id, [2]string{"github:actions:write", "acme/widgets"}, [2]string{"github:issues:read", "acme/widgets"})

	refusal := map[string]any{"message": "Resource not accessible by integration", "documentation_url": "https://docs.github.com/rest", "status": "403"}
	graphErrors := func(entries ...map[string]any) map[string]any {
		return map[string]any{"data": map[string]any{"repository": nil}, "errors": entries}
	}
	forbiddenAt := func(path ...any) map[string]any {
		return map[string]any{"type": "FORBIDDEN", "path": path, "message": "Resource not accessible by integration"}
	}
	for _, tc := range []struct {
		name       string
		operation  string
		body       string
		respond    func(r *http.Request) *http.Response
		wantStatus int
		wantCode   string
	}{
		{
			name: "REST 403", operation: api.CIRerun, body: `{"repo":"acme/widgets","run_id":12}`,
			respond:    func(r *http.Request) *http.Response { return jsonResponse(r, http.StatusForbidden, refusal) },
			wantStatus: http.StatusForbidden, wantCode: "upstream_forbidden",
		},
		{
			name: "REST 403 with remaining quota", operation: api.CIRerun, body: `{"repo":"acme/widgets","run_id":12}`,
			respond: func(r *http.Request) *http.Response {
				resp := jsonResponse(r, http.StatusForbidden, refusal)
				resp.Header.Set("X-RateLimit-Remaining", "4999")
				return resp
			},
			wantStatus: http.StatusForbidden, wantCode: "upstream_forbidden",
		},
		{
			name: "REST 403 primary rate limit", operation: api.CIRerun, body: `{"repo":"acme/widgets","run_id":12}`,
			respond: func(r *http.Request) *http.Response {
				resp := jsonResponse(r, http.StatusForbidden, refusal)
				resp.Header.Set("X-RateLimit-Remaining", "0")
				return resp
			},
			wantStatus: http.StatusTooManyRequests, wantCode: "rate_limited",
		},
		{
			name: "REST 403 secondary rate limit", operation: api.CIRerun, body: `{"repo":"acme/widgets","run_id":12}`,
			respond: func(r *http.Request) *http.Response {
				resp := jsonResponse(r, http.StatusForbidden, refusal)
				resp.Header.Set("Retry-After", "60")
				return resp
			},
			wantStatus: http.StatusTooManyRequests, wantCode: "rate_limited",
		},
		{
			name: "REST 429", operation: api.CIRerun, body: `{"repo":"acme/widgets","run_id":12}`,
			respond:    func(r *http.Request) *http.Response { return jsonResponse(r, http.StatusTooManyRequests, refusal) },
			wantStatus: http.StatusTooManyRequests, wantCode: "rate_limited",
		},
		{
			name: "REST 500", operation: api.CIRerun, body: `{"repo":"acme/widgets","run_id":12}`,
			respond:    func(r *http.Request) *http.Response { return jsonResponse(r, http.StatusInternalServerError, refusal) },
			wantStatus: http.StatusBadGateway, wantCode: "upstream_unavailable",
		},
		{
			name: "GraphQL FORBIDDEN outside checks", operation: api.IssueView, body: `{"repo":"acme/widgets","number":7}`,
			respond: func(r *http.Request) *http.Response {
				return jsonResponse(r, http.StatusOK, graphErrors(forbiddenAt("repository")))
			},
			wantStatus: http.StatusForbidden, wantCode: "upstream_forbidden",
		},
		{
			name: "GraphQL FORBIDDEN and INTERNAL", operation: api.IssueView, body: `{"repo":"acme/widgets","number":7}`,
			respond: func(r *http.Request) *http.Response {
				return jsonResponse(r, http.StatusOK, graphErrors(forbiddenAt("repository"), map[string]any{"type": "INTERNAL", "path": []any{"repository"}}))
			},
			wantStatus: http.StatusBadGateway, wantCode: "upstream_unavailable",
		},
		{
			name: "GraphQL NOT_FOUND", operation: api.IssueView, body: `{"repo":"acme/widgets","number":7}`,
			respond: func(r *http.Request) *http.Response {
				return jsonResponse(r, http.StatusOK, graphErrors(map[string]any{"type": "NOT_FOUND", "path": []any{"repository"}}))
			},
			wantStatus: http.StatusNotFound, wantCode: "not_found",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := reviewProvider(mgr, nil, func(r *http.Request) (*http.Response, error) {
				if r.Method == http.MethodGet && r.URL.Path == "/repos/acme/widgets" {
					return jsonResponse(r, http.StatusOK, map[string]any{"id": githubrepo.ID("acme/widgets"), "full_name": "acme/widgets"}), nil
				}
				return tc.respond(r), nil
			})
			w := reviewCall(t, mgr.AgentHandler(svc.AgentOperations()), peer, tc.operation, tc.body)
			var out struct{ Error struct{ Code string } }
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != tc.wantStatus || out.Error.Code != tc.wantCode {
				t.Fatalf("HTTP %d %s (%v), want %d %s", w.Code, w.Body.String(), err, tc.wantStatus, tc.wantCode)
			}
		})
	}
}

// Only a GraphQL response whose errors are all FORBIDDEN, and not all at
// the checks selection, is an upstream refusal.
func TestGraphQLForbiddenClassification(t *testing.T) {
	checks := GraphQLErrorEntry{Type: "FORBIDDEN", Path: []string{"repository", "item", "checks", "nodes", "0", "commit", "statusCheckRollup"}}
	elsewhere := GraphQLErrorEntry{Type: "FORBIDDEN", Path: []string{"repository", "item", "projectPage"}}
	for _, tc := range []struct {
		name      string
		err       *GraphQLError
		forbidden bool
		checks    bool
	}{
		{"forbidden elsewhere", &GraphQLError{Errors: []GraphQLErrorEntry{elsewhere}}, true, false},
		{"forbidden without path", &GraphQLError{Errors: []GraphQLErrorEntry{{Type: "FORBIDDEN"}}}, true, false},
		{"checks and elsewhere", &GraphQLError{Errors: []GraphQLErrorEntry{checks, elsewhere}}, true, false},
		{"checks only", &GraphQLError{Errors: []GraphQLErrorEntry{checks}}, false, true},
		{"forbidden and internal", &GraphQLError{Errors: []GraphQLErrorEntry{elsewhere, {Type: "INTERNAL"}}}, false, false},
		{"not found", &GraphQLError{Errors: []GraphQLErrorEntry{{Type: "NOT_FOUND", Path: []string{"repository"}}}}, false, false},
		{"no errors", &GraphQLError{}, false, false},
	} {
		if got := errors.Is(tc.err, errUpstreamForbidden); got != tc.forbidden {
			t.Errorf("%s: upstream forbidden = %v, want %v", tc.name, got, tc.forbidden)
		}
		if got := errors.Is(tc.err, errChecksForbidden); got != tc.checks {
			t.Errorf("%s: checks forbidden = %v, want %v", tc.name, got, tc.checks)
		}
	}
}

// GitHub documents secondary rate limits that answer 403 with neither
// Retry-After nor X-RateLimit-Remaining: 0; only GitHub's message, which
// the gateway does not read, tells them apart from a refusal. So
// upstream_forbidden allows for one and says only that retrying
// immediately will not help.
func TestUpstreamForbiddenAllowsSecondaryRateLimit(t *testing.T) {
	mgr := newLiveManager(t)
	peer, id := reviewAgent(t, mgr)
	grantLive(t, mgr, id, [2]string{"github:actions:write", "acme/widgets"})
	svc := reviewProvider(mgr, nil, func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodGet && r.URL.Path == "/repos/acme/widgets" {
			return jsonResponse(r, http.StatusOK, map[string]any{"id": githubrepo.ID("acme/widgets"), "full_name": "acme/widgets"}), nil
		}
		return jsonResponse(r, http.StatusForbidden, map[string]any{
			"message":           "You have exceeded a secondary rate limit. Please wait a few minutes before you try again.",
			"documentation_url": "https://docs.github.com/rest/using-the-rest-api/rate-limits-for-the-rest-api#about-secondary-rate-limits",
		}), nil
	})
	w := reviewCall(t, mgr.AgentHandler(svc.AgentOperations()), peer, api.CIRerun, `{"repo":"acme/widgets","run_id":12}`)
	var out struct {
		Error struct{ Code, Message string }
	}
	const want = "GitHub refused the request: the gateway's GitHub credential may lack the permission, GitHub may not allow this action on the target, or GitHub may be applying a secondary rate limit. Retrying immediately will not help."
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != http.StatusForbidden || out.Error.Code != "upstream_forbidden" || out.Error.Message != want {
		t.Fatalf("HTTP %d %s (%v), want 403 upstream_forbidden with %q", w.Code, w.Body.String(), err, want)
	}
}
