package github

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

// These tests answer the gateway with responses shaped as GitHub sends
// them in situations the other fixtures never produce: rate limits (REST
// and GraphQL) and a transferred issue.

type agentAnswer struct {
	status     int
	code       string
	retryAfter string
	body       string
}

func callAgent(t *testing.T, rt roundTripFunc, operation, body string, pairs ...[2]string) agentAnswer {
	t.Helper()
	mgr := newLiveManager(t)
	peer, id := reviewAgent(t, mgr)
	grantLive(t, mgr, id, pairs...)
	svc := reviewProvider(mgr, nil, rt)
	w := reviewCall(t, mgr.AgentHandler(svc.AgentOperations()), peer, operation, body)
	var out struct{ Error struct{ Code string } }
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return agentAnswer{status: w.Code, code: out.Error.Code, retryAfter: w.Header().Get("Retry-After"), body: w.Body.String()}
}

func withHeaders(resp *http.Response, kv ...string) *http.Response {
	for i := 0; i < len(kv); i += 2 {
		resp.Header.Set(kv[i], kv[i+1])
	}
	return resp
}

// GitHub rate limits reach the agent as 429 rate_limited with the wait
// GitHub's headers give, for REST (403 or 429) and for GraphQL, which
// answers an exhausted primary limit with HTTP 200 and a RATE_LIMITED
// error.
func TestGitHubRateLimitsCarryGitHubsWait(t *testing.T) {
	reset := func(d time.Duration) string { return strconv.FormatInt(time.Now().Add(d).Unix(), 10) }
	limitBody := map[string]any{"message": "API rate limit exceeded for installation ID 1.", "documentation_url": "https://docs.github.com/rest/overview/rate-limits-for-the-rest-api"}
	for _, tc := range []struct {
		name               string
		operation, body    string
		pair               [2]string
		respond            func(r *http.Request) *http.Response
		minWait, maxWait   int
		wantStatus         int
		wantCode           string
		wantNoRetryHeaders bool
	}{
		{
			name: "REST primary limit 403", operation: api.CIRerun, body: `{"repo":"acme/widgets","run_id":12}`, pair: [2]string{"github:actions:write", "acme/widgets"},
			respond: func(r *http.Request) *http.Response {
				return withHeaders(jsonResponse(r, http.StatusForbidden, limitBody), "X-RateLimit-Remaining", "0", "X-RateLimit-Reset", reset(150*time.Second))
			},
			minWait: 140, maxWait: 151, wantStatus: http.StatusTooManyRequests, wantCode: "rate_limited",
		},
		{
			name: "REST secondary limit 429", operation: api.CIRerun, body: `{"repo":"acme/widgets","run_id":12}`, pair: [2]string{"github:actions:write", "acme/widgets"},
			respond: func(r *http.Request) *http.Response {
				return withHeaders(jsonResponse(r, http.StatusTooManyRequests, limitBody), "Retry-After", "42")
			},
			minWait: 42, maxWait: 42, wantStatus: http.StatusTooManyRequests, wantCode: "rate_limited",
		},
		{
			name: "GraphQL RATE_LIMITED with HTTP 200", operation: api.IssueView, body: `{"repo":"acme/widgets","number":7}`, pair: [2]string{"github:issues:read", "acme/widgets"},
			respond: func(r *http.Request) *http.Response {
				return withHeaders(jsonResponse(r, http.StatusOK, map[string]any{"errors": []any{map[string]any{
					"type": "RATE_LIMITED", "message": "API rate limit already exceeded for installation ID 1.",
				}}}), "X-RateLimit-Remaining", "0", "X-RateLimit-Reset", reset(300*time.Second), "X-RateLimit-Resource", "graphql")
			},
			minWait: 290, maxWait: 301, wantStatus: http.StatusTooManyRequests, wantCode: "rate_limited",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := callAgent(t, func(r *http.Request) (*http.Response, error) { return tc.respond(r), nil }, tc.operation, tc.body, tc.pair)
			wait, err := strconv.Atoi(got.retryAfter)
			if got.status != tc.wantStatus || got.code != tc.wantCode || err != nil || wait < tc.minWait || wait > tc.maxWait {
				t.Fatalf("HTTP %d %s, Retry-After %q; want %d %s and Retry-After in [%d, %d]", got.status, got.body, got.retryAfter, tc.wantStatus, tc.wantCode, tc.minWait, tc.maxWait)
			}
		})
	}
}

// GitHub answers 301 for an issue transferred to another repository. The
// gateway does not follow it into a repository the grant does not name; the
// agent learns the issue moved, and nothing is written.
func TestTransferredIssueIsTyped(t *testing.T) {
	repoID := githubrepo.ID("acme/widgets")
	issuePath := fmt.Sprintf("/repositories/%d/issues/7", repoID)
	for _, tc := range []struct{ operation, body string }{
		{api.IssueComment, `{"repo":"acme/widgets","number":7,"body":"hello"}`},
		{api.IssueSetState, `{"repo":"acme/widgets","number":7,"state":"closed","state_reason":"completed"}`},
	} {
		t.Run(tc.operation, func(t *testing.T) {
			var writes, followed atomic.Int32
			got := callAgent(t, func(r *http.Request) (*http.Response, error) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == issuePath:
					return withHeaders(jsonResponse(r, http.StatusMovedPermanently, map[string]any{
						"message": "Moved Permanently", "url": liveAPIBase + "/repositories/999/issues/3", "documentation_url": "https://docs.github.com/rest/issues/issues#get-an-issue",
					}), "Location", liveAPIBase+"/repositories/999/issues/3"), nil
				case strings.HasPrefix(r.URL.Path, "/repositories/999/"):
					followed.Add(1)
				default:
					writes.Add(1)
				}
				return jsonResponse(r, http.StatusInternalServerError, map[string]any{}), nil
			}, tc.operation, tc.body, [2]string{"github:issues:write", "acme/widgets"})
			if got.status != http.StatusNotFound || got.code != "issue_transferred" || writes.Load() != 0 || followed.Load() != 0 {
				t.Fatalf("HTTP %d %s (%d writes, %d followed), want 404 issue_transferred and nothing else", got.status, got.body, writes.Load(), followed.Load())
			}
		})
	}
}
