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
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubscopes"
)

// These tests answer Baxter with responses shaped as GitHub sends
// them in situations the other fixtures never produce: rate limits (REST
// and GraphQL), a transferred issue, offset pages that shift while they
// are read, and project items the credential may not read.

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
// Baxter does not follow it into a repository the grant does not name; the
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

// Only GitHub's permanent moves are reported as moves. A temporary
// redirect (302, 307) is for that request only, and a redirect of a call
// that does not read an existing issue (creating one) is no transfer:
// both are unexpected redirects, not followed and not called a transfer.
func TestRedirectsThatAreNoTransfer(t *testing.T) {
	repoID := githubrepo.ID("acme/widgets")
	issues := fmt.Sprintf("/repositories/%d/issues", repoID)
	for _, tc := range []struct {
		name, operation, body string
		redirected            func(*http.Request) bool
		status                int
	}{
		{"temporary redirect of an issue", api.IssueComment, `{"repo":"acme/widgets","number":7,"body":"hello"}`,
			func(r *http.Request) bool { return r.Method == http.MethodGet && r.URL.Path == issues+"/7" }, http.StatusTemporaryRedirect},
		{"found redirect of an issue", api.IssueSetState, `{"repo":"acme/widgets","number":7,"state":"closed","state_reason":"completed"}`,
			func(r *http.Request) bool { return r.Method == http.MethodGet && r.URL.Path == issues+"/7" }, http.StatusFound},
		{"permanent redirect of a new issue", api.IssueCreate, `{"repo":"acme/widgets","title":"t","body":"b"}`,
			func(r *http.Request) bool { return r.Method == http.MethodPost && r.URL.Path == issues }, http.StatusMovedPermanently},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var followed atomic.Int32
			got := callAgent(t, func(r *http.Request) (*http.Response, error) {
				switch {
				case tc.redirected(r):
					return withHeaders(jsonResponse(r, tc.status, map[string]any{"message": http.StatusText(tc.status)}), "Location", liveAPIBase+"/elsewhere"), nil
				case r.URL.Path == "/elsewhere":
					followed.Add(1)
				}
				return jsonResponse(r, http.StatusInternalServerError, map[string]any{}), nil
			}, tc.operation, tc.body, [2]string{"github:issues:write", "acme/widgets"})
			if got.status != http.StatusBadGateway || got.code != "upstream_unavailable" || followed.Load() != 0 {
				t.Fatalf("HTTP %d %s (%d followed), want 502 upstream_unavailable without following", got.status, got.body, followed.Load())
			}
		})
	}
}

// GitHub pages runs, workflows and jobs by offset. An item created while
// the pages are read shifts the list, so the next page repeats the last
// item of the one before. gh tolerates that; so does Baxter, listing
// each item once.
func TestOffsetPagesThatShift(t *testing.T) {
	repoID := githubrepo.ID("acme/widgets")
	base := fmt.Sprintf("/repositories/%d/actions", repoID)
	repo := map[string]any{"id": repoID, "full_name": "acme/widgets"}
	run := func(id int64, branch string) map[string]any {
		return map[string]any{"id": id, "name": "CI", "display_title": "CI", "workflow_id": 88, "run_number": id, "event": "push",
			"status": "completed", "conclusion": "success", "head_branch": branch, "head_sha": strings.Repeat("a", 40),
			"html_url":   "https://github.com/acme/widgets/actions/runs/" + strconv.FormatInt(id, 10),
			"created_at": fixtureDate, "updated_at": fixtureDate, "repository": repo, "head_repository": repo}
	}
	next := func(resp *http.Response) *http.Response {
		return withHeaders(resp, "Link", `<`+liveAPIBase+`/next>; rel="next"`)
	}
	pageOf := func(r *http.Request) string { return r.URL.Query().Get("page") }

	t.Run("ci_runs", func(t *testing.T) {
		got := callAgent(t, func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case base + "/runs":
				// Run 6 was created after page 1 was read: page 2 starts
				// with run 4 again.
				if pageOf(r) == "1" {
					return next(jsonResponse(r, http.StatusOK, map[string]any{"total_count": 4, "workflow_runs": []any{run(5, "other"), run(4, "main")}})), nil
				}
				return jsonResponse(r, http.StatusOK, map[string]any{"total_count": 5, "workflow_runs": []any{run(4, "main"), run(3, "main")}}), nil
			case base + "/workflows":
				return jsonResponse(r, http.StatusOK, map[string]any{"total_count": 1, "workflows": []any{map[string]any{"id": 88, "name": "CI", "state": "active"}}}), nil
			}
			return jsonResponse(r, http.StatusNotFound, map[string]any{}), nil
		}, api.CIRuns, `{"repo":"acme/widgets","branch":"main","limit":2}`, [2]string{"github:actions:read", "acme/widgets"})
		var out api.CIRunsResult
		if got.status != http.StatusOK || json.Unmarshal([]byte(got.body), &out) != nil || len(out.Runs) != 2 || out.Runs[0].ID != 4 || out.Runs[1].ID != 3 {
			t.Fatalf("HTTP %d %s, want runs 4 and 3", got.status, got.body)
		}
	})

	t.Run("workflows", func(t *testing.T) {
		wf := func(id int64, name string) map[string]any {
			return map[string]any{"id": id, "name": name, "state": "active"}
		}
		got := callAgent(t, func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case base + "/workflows":
				if pageOf(r) == "1" {
					return next(jsonResponse(r, http.StatusOK, map[string]any{"total_count": 2, "workflows": []any{wf(87, "Lint"), wf(88, "CI")}})), nil
				}
				return jsonResponse(r, http.StatusOK, map[string]any{"total_count": 3, "workflows": []any{wf(88, "CI"), wf(89, "Deploy")}}), nil
			case base + "/workflows/89/runs":
				deploy := run(9, "main")
				deploy["workflow_id"] = 89
				return jsonResponse(r, http.StatusOK, map[string]any{"total_count": 1, "workflow_runs": []any{deploy}}), nil
			}
			return jsonResponse(r, http.StatusNotFound, map[string]any{}), nil
		}, api.CIRuns, `{"repo":"acme/widgets","workflow":"Deploy"}`, [2]string{"github:actions:read", "acme/widgets"})
		if got.status != http.StatusOK || !strings.Contains(got.body, `"id":9`) {
			t.Fatalf("HTTP %d %s, want run 9 of workflow Deploy", got.status, got.body)
		}
	})

	t.Run("review comments", func(t *testing.T) {
		comment := func(id int64) map[string]any {
			return map[string]any{"id": id, "node_id": "RC" + strconv.FormatInt(id, 10), "body": "note", "path": "main.go",
				"html_url": "https://github.com/acme/widgets/pull/42#discussion_r" + strconv.FormatInt(id, 10), "created_at": fixtureDate, "updated_at": fixtureDate}
		}
		got := callAgent(t, func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == fmt.Sprintf("/repositories/%d/pulls/42/comments", repoID) {
				if pageOf(r) == "1" {
					return next(jsonResponse(r, http.StatusOK, []any{comment(1), comment(2)})), nil
				}
				return jsonResponse(r, http.StatusOK, []any{comment(2), comment(3)}), nil
			}
			return jsonResponse(r, http.StatusOK, graphViewResponse(testGraphRequest(r), repoID)), nil
		}, api.PRView, `{"repo":"acme/widgets","number":42,"include_comments":true}`, [2]string{"github:pull-requests:read", "acme/widgets"})
		var out struct {
			ReviewComments []struct{ ID int64 } `json:"reviewComments"`
		}
		if got.status != http.StatusOK || json.Unmarshal([]byte(got.body), &out) != nil || len(out.ReviewComments) != 3 {
			t.Fatalf("HTTP %d %s, want review comments 1, 2 and 3 once each", got.status, got.body)
		}
	})

	t.Run("failed jobs", func(t *testing.T) {
		job := func(id int64, conclusion string) map[string]any {
			return map[string]any{"id": id, "run_id": 100, "name": "job-" + strconv.FormatInt(id, 10), "status": "completed", "conclusion": conclusion}
		}
		var logs atomic.Int32
		got := callAgent(t, func(r *http.Request) (*http.Response, error) {
			switch {
			case r.URL.Path == base+"/runs/100/jobs":
				if pageOf(r) == "1" {
					return next(jsonResponse(r, http.StatusOK, map[string]any{"total_count": 2, "jobs": []any{job(1, "success"), job(2, "failure")}})), nil
				}
				return jsonResponse(r, http.StatusOK, map[string]any{"total_count": 3, "jobs": []any{job(2, "failure"), job(3, "failure")}}), nil
			case strings.HasPrefix(r.URL.Path, base+"/jobs/") && strings.HasSuffix(r.URL.Path, "/logs"):
				logs.Add(1)
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
			}
			return jsonResponse(r, http.StatusNotFound, map[string]any{}), nil
		}, api.CILog, `{"repo":"acme/widgets","run_id":100}`, [2]string{"github:actions:read", "acme/widgets"})
		if got.status != http.StatusOK || logs.Load() != 2 {
			t.Fatalf("HTTP %d %s with %d job logs read, want the logs of jobs 2 and 3 once each", got.status, got.body, logs.Load())
		}
	})
}

// A credential without access to a project (a fine-grained token or GitHub
// App without the Projects permission) gets a FORBIDDEN error for the
// issue's project items, with the rest of the data. gh shows the issue
// without its projects; so does Baxter.
func TestViewWithForbiddenProjectItems(t *testing.T) {
	repoID := githubrepo.ID("acme/widgets")
	var queries atomic.Int32
	got := callAgent(t, func(r *http.Request) (*http.Response, error) {
		queries.Add(1)
		req := testGraphRequest(r)
		out := graphViewResponse(req, repoID)
		if strings.Contains(req.Query, "projectItems") {
			item := out["data"].(map[string]any)["repository"].(map[string]any)["item"].(map[string]any)
			item["projectPage"] = graphPage(1, "", nil)
			out["errors"] = []any{map[string]any{
				"type": "FORBIDDEN", "message": "Resource not accessible by personal access token",
				"path": []any{"repository", "item", "projectPage", "nodes", 0},
			}}
		}
		return jsonResponse(r, http.StatusOK, out), nil
	}, api.IssueView, `{"repo":"acme/widgets","number":7}`, [2]string{"github:issues:read", "acme/widgets"})
	var out struct {
		Title        string            `json:"title"`
		ProjectItems []json.RawMessage `json:"projectItems"`
	}
	if got.status != http.StatusOK || json.Unmarshal([]byte(got.body), &out) != nil || out.Title != "title" || out.ProjectItems == nil || len(out.ProjectItems) != 0 {
		t.Fatalf("HTTP %d %s, want the issue with no project items", got.status, got.body)
	}
	if queries.Load() != 2 {
		t.Fatalf("%d GraphQL queries, want the view and the view without project items", queries.Load())
	}
}

// A fine-grained token without either Projects or Checks read gets both
// projectPage and checks.nodes.0.commit.statusCheckRollup refused as
// FORBIDDEN in one response. Dropping the ignorable project errors and
// classifying the remaining errors directly avoids a second query whose
// response could differ (e.g. a clean 200 or transient 503) while keeping
// the typed classification (checks_forbidden, upstream_forbidden, etc.).
func TestViewWithForbiddenProjectsAndOtherErrors(t *testing.T) {
	repoID := githubrepo.ID("acme/widgets")
	for _, tc := range []struct {
		name           string
		extraErr       map[string]any
		headers        []string
		secondStatus   int
		wantStatus     int
		wantCode       string
		wantRetryAfter string
	}{
		{
			name: "projects and checks forbidden",
			extraErr: map[string]any{
				"type": "FORBIDDEN", "message": "Resource not accessible by personal access token",
				"path": []any{"repository", "item", "checks", "nodes", 0, "commit", "statusCheckRollup"},
			},
			secondStatus: http.StatusOK,
			wantStatus:   http.StatusBadGateway,
			wantCode:     "checks_forbidden",
		},
		{
			name: "projects and checks forbidden when retry would 503",
			extraErr: map[string]any{
				"type": "FORBIDDEN", "message": "Resource not accessible by personal access token",
				"path": []any{"repository", "item", "checks", "nodes", 0, "commit", "statusCheckRollup"},
			},
			secondStatus: http.StatusServiceUnavailable,
			wantStatus:   http.StatusBadGateway,
			wantCode:     "checks_forbidden",
		},
		{
			name: "projects and unrelated field forbidden",
			extraErr: map[string]any{
				"type": "FORBIDDEN", "message": "Resource not accessible by personal access token",
				"path": []any{"repository", "item", "reviewPage"},
			},
			secondStatus: http.StatusOK,
			wantStatus:   http.StatusForbidden,
			wantCode:     "upstream_forbidden",
		},
		{
			name: "projects forbidden and internal error",
			extraErr: map[string]any{
				"type": "INTERNAL", "message": "Something went wrong",
				"path": []any{"repository", "item", "title"},
			},
			secondStatus: http.StatusOK,
			wantStatus:   http.StatusBadGateway,
			wantCode:     "upstream_unavailable",
		},
		{
			name: "projects forbidden and not found",
			extraErr: map[string]any{
				"type": "NOT_FOUND", "message": "Could not resolve to a PullRequest",
				"path": []any{"repository", "item"},
			},
			secondStatus: http.StatusOK,
			wantStatus:   http.StatusNotFound,
			wantCode:     "not_found",
		},
		{
			name: "projects forbidden and rate limited",
			extraErr: map[string]any{
				"type": "RATE_LIMITED", "message": "API rate limit already exceeded",
			},
			headers:        []string{"Retry-After", "42"},
			secondStatus:   http.StatusOK,
			wantStatus:     http.StatusTooManyRequests,
			wantCode:       "rate_limited",
			wantRetryAfter: "42",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var queries atomic.Int32
			got := callAgent(t, func(r *http.Request) (*http.Response, error) {
				n := queries.Add(1)
				req := testGraphRequest(r)
				if n > 1 {
					// If the service retried, return a deliberately different
					// result (clean 200 or HTTP 503) so a retry cannot hide
					// behind a matching second response.
					if tc.secondStatus != http.StatusOK {
						return jsonResponse(r, tc.secondStatus, map[string]any{"message": "unavailable"}), nil
					}
					return jsonResponse(r, http.StatusOK, graphViewResponse(req, repoID)), nil
				}
				out := graphViewResponse(req, repoID)
				item := out["data"].(map[string]any)["repository"].(map[string]any)["item"].(map[string]any)
				item["projectPage"] = graphPage(1, "", nil)
				out["errors"] = []any{
					map[string]any{
						"type": "FORBIDDEN", "message": "Resource not accessible by personal access token",
						"path": []any{"repository", "item", "projectPage", "nodes", 0},
					},
					tc.extraErr,
				}
				return withHeaders(jsonResponse(r, http.StatusOK, out), tc.headers...), nil
			}, api.PRView, `{"repo":"acme/widgets","number":7,"include_checks":true}`, [2]string{"github:pull-requests:read", "acme/widgets"})
			if got.status != tc.wantStatus || got.code != tc.wantCode {
				t.Fatalf("HTTP %d %s (%s), want HTTP %d %s", got.status, got.code, got.body, tc.wantStatus, tc.wantCode)
			}
			if tc.wantRetryAfter != "" && got.retryAfter != tc.wantRetryAfter {
				t.Fatalf("Retry-After = %q, want %q", got.retryAfter, tc.wantRetryAfter)
			}
			if queries.Load() != 1 {
				t.Fatalf("%d GraphQL queries, want 1 (classify remaining first-response errors directly)", queries.Load())
			}
		})
	}
}

// When page 1 of projectItems succeeds and page 2 returns an ignorable
// project refusal (FORBIDDEN under repository.item.page, or
// INSUFFICIENT_SCOPES for read:project), the view discards partial project
// data and returns empty projectItems, matching gh. A non-project error on
// page 2 still fails the view.
func TestViewWithForbiddenProjectItemsOnSecondPage(t *testing.T) {
	repoID := githubrepo.ID("acme/widgets")
	projectItem := func(id, title string) map[string]any {
		return map[string]any{
			"id":      id,
			"project": map[string]any{"id": "PVT_" + id, "title": title},
			"status":  map[string]any{"name": "In Progress"},
		}
	}
	for _, tc := range []struct {
		name, operation, body string
		pair                  [2]string
		page2Err              func(query string) []any
		page2Headers          []string
		wantStatus            int
		wantCode              string
		wantRetryAfter        string
	}{
		{
			name:      "issue view page 2 forbidden",
			operation: api.IssueView, body: `{"repo":"acme/widgets","number":7}`,
			pair: [2]string{"github:issues:read", "acme/widgets"},
			page2Err: func(string) []any {
				return []any{map[string]any{
					"type": "FORBIDDEN", "message": "Resource not accessible by personal access token",
					"path": []any{"repository", "item", "page", "nodes", 0},
				}}
			},
			wantStatus: http.StatusOK,
		},
		{
			name:      "pr view page 2 forbidden",
			operation: api.PRView, body: `{"repo":"acme/widgets","number":7}`,
			pair: [2]string{"github:pull-requests:read", "acme/widgets"},
			page2Err: func(string) []any {
				return []any{map[string]any{
					"type": "FORBIDDEN", "message": "Resource not accessible by personal access token",
					"path": []any{"repository", "item", "page", "nodes", 0},
				}}
			},
			wantStatus: http.StatusOK,
		},
		{
			name:      "pr view page 2 read:project insufficient scopes",
			operation: api.PRView, body: `{"repo":"acme/widgets","number":7}`,
			pair: [2]string{"github:pull-requests:read", "acme/widgets"},
			page2Err: func(query string) []any {
				answer, ok := githubscopes.ProjectRefusal(query)
				if !ok {
					t.Fatalf("expected projectItems in page 2 query: %s", query)
				}
				return answer["errors"].([]any)
			},
			wantStatus: http.StatusOK,
		},
		{
			name:      "pr view page 2 forbidden plus internal error still fails",
			operation: api.PRView, body: `{"repo":"acme/widgets","number":7}`,
			pair: [2]string{"github:pull-requests:read", "acme/widgets"},
			page2Err: func(string) []any {
				return []any{
					map[string]any{
						"type": "FORBIDDEN", "message": "Resource not accessible by personal access token",
						"path": []any{"repository", "item", "page", "nodes", 0},
					},
					map[string]any{
						"type": "INTERNAL", "message": "Something went wrong",
						"path": []any{"repository", "item", "id"},
					},
				}
			},
			wantStatus: http.StatusBadGateway,
			wantCode:   "upstream_unavailable",
		},
		{
			name:      "pr view page 2 forbidden plus not found",
			operation: api.PRView, body: `{"repo":"acme/widgets","number":7}`,
			pair: [2]string{"github:pull-requests:read", "acme/widgets"},
			page2Err: func(string) []any {
				return []any{
					map[string]any{
						"type": "FORBIDDEN", "message": "Resource not accessible by personal access token",
						"path": []any{"repository", "item", "page", "nodes", 0},
					},
					map[string]any{
						"type": "NOT_FOUND", "message": "Could not resolve to a PullRequest",
						"path": []any{"repository", "item"},
					},
				}
			},
			wantStatus: http.StatusNotFound,
			wantCode:   "not_found",
		},
		{
			name:      "pr view page 2 forbidden plus rate limited",
			operation: api.PRView, body: `{"repo":"acme/widgets","number":7}`,
			pair: [2]string{"github:pull-requests:read", "acme/widgets"},
			page2Err: func(string) []any {
				return []any{
					map[string]any{
						"type": "FORBIDDEN", "message": "Resource not accessible by personal access token",
						"path": []any{"repository", "item", "page", "nodes", 0},
					},
					map[string]any{
						"type": "RATE_LIMITED", "message": "API rate limit already exceeded",
					},
				}
			},
			page2Headers:   []string{"Retry-After", "42"},
			wantStatus:     http.StatusTooManyRequests,
			wantCode:       "rate_limited",
			wantRetryAfter: "42",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var queries atomic.Int32
			got := callAgent(t, func(r *http.Request) (*http.Response, error) {
				queries.Add(1)
				req := testGraphRequest(r)
				if req.Variables.Cursor == "" {
					out := graphViewResponse(req, repoID)
					item := out["data"].(map[string]any)["repository"].(map[string]any)["item"].(map[string]any)
					item["projectPage"] = graphPage(2, "p2", projectItem("PVTI_1", "Visible Project"))
					return jsonResponse(r, http.StatusOK, out), nil
				}
				if req.Variables.Cursor != "p2" {
					t.Fatalf("unexpected cursor %q", req.Variables.Cursor)
				}
				return withHeaders(jsonResponse(r, http.StatusOK, map[string]any{
					"data": map[string]any{
						"repository": map[string]any{
							"databaseId":    repoID,
							"nameWithOwner": "acme/widgets",
							"item": map[string]any{
								"id":   "item-id",
								"page": graphPage(2, "", nil),
							},
						},
					},
					"errors": tc.page2Err(req.Query),
				}), tc.page2Headers...), nil
			}, tc.operation, tc.body, tc.pair)
			if got.status != tc.wantStatus {
				t.Fatalf("HTTP %d %s (%s), want HTTP %d", got.status, got.code, got.body, tc.wantStatus)
			}
			if queries.Load() != 2 {
				t.Fatalf("%d GraphQL queries, want 2 (initial view + page 2)", queries.Load())
			}
			if tc.wantStatus != http.StatusOK {
				if got.code != tc.wantCode {
					t.Fatalf("code = %q, want %q (%s)", got.code, tc.wantCode, got.body)
				}
				if tc.wantRetryAfter != "" && got.retryAfter != tc.wantRetryAfter {
					t.Fatalf("Retry-After = %q, want %q", got.retryAfter, tc.wantRetryAfter)
				}
				return
			}
			var out struct {
				Title        string            `json:"title"`
				ProjectItems []json.RawMessage `json:"projectItems"`
			}
			if json.Unmarshal([]byte(got.body), &out) != nil || out.Title != "title" || out.ProjectItems == nil || len(out.ProjectItems) != 0 {
				t.Fatalf("HTTP %d %s, want title with partial project items discarded (empty projectItems)", got.status, got.body)
			}
		})
	}
}

// A classic personal access token without the read:project scope gets
// every query that selects project items refused whole, before it runs:
// HTTP 200, no data, and an INSUFFICIENT_SCOPES error located in the
// project selection (githubscopes.ProjectRefusal). gh reads project items
// with a query of its own and ignores that refusal, so pr view, issue view
// and the views behind pr checks and pr merge show the item without its
// projects; so does Baxter.
func TestViewWithoutProjectScope(t *testing.T) {
	repoID := githubrepo.ID("acme/widgets")
	for _, tc := range []struct {
		name, operation, body string
		pair                  [2]string
	}{
		{"issue view", api.IssueView, `{"repo":"acme/widgets","number":7}`, [2]string{"github:issues:read", "acme/widgets"}},
		{"pr view", api.PRView, `{"repo":"acme/widgets","number":7}`, [2]string{"github:pull-requests:read", "acme/widgets"}},
		{"pr view with checks", api.PRView, `{"repo":"acme/widgets","number":7,"include_checks":true}`, [2]string{"github:pull-requests:read", "acme/widgets"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var queries, refused atomic.Int32
			got := callAgent(t, func(r *http.Request) (*http.Response, error) {
				queries.Add(1)
				req := testGraphRequest(r)
				if answer, ok := githubscopes.ProjectRefusal(req.Query); ok {
					refused.Add(1)
					return jsonResponse(r, http.StatusOK, answer), nil
				}
				return jsonResponse(r, http.StatusOK, graphViewResponse(req, repoID)), nil
			}, tc.operation, tc.body, tc.pair)
			var out struct {
				Title        string            `json:"title"`
				ProjectItems []json.RawMessage `json:"projectItems"`
			}
			if got.status != http.StatusOK || json.Unmarshal([]byte(got.body), &out) != nil || out.Title != "title" || out.ProjectItems == nil || len(out.ProjectItems) != 0 {
				t.Fatalf("HTTP %d %s, want the item with no project items", got.status, got.body)
			}
			if queries.Load() != 2 || refused.Load() != 1 {
				t.Fatalf("%d GraphQL queries (%d refused), want the view and the view without project items", queries.Load(), refused.Load())
			}
		})
	}
}

func TestViewUnlocatedScopeRefusal(t *testing.T) {
	for _, tc := range []struct {
		name, operation, permission, body string
		want                              int
	}{
		{"issue", api.IssueView, "github:issues:read", `{"repo":"acme/widgets","number":7}`, http.StatusOK},
		{"pr without team reviewers", api.PRView, "github:pull-requests:read", `{"repo":"acme/widgets","number":7,"omit_review_requests":true}`, http.StatusOK},
		{"required field", api.IssueView, "github:issues:read", `{"repo":"acme/widgets","number":7}`, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			got := callAgent(t, func(r *http.Request) (*http.Response, error) {
				calls.Add(1)
				req := testGraphRequest(r)
				if strings.Contains(req.Query, "projectItems") || tc.want == http.StatusForbidden {
					return jsonResponse(r, http.StatusOK, map[string]any{
						"errors": []any{map[string]any{"type": "INSUFFICIENT_SCOPES"}},
					}), nil
				}
				return jsonResponse(r, http.StatusOK, graphViewResponse(req, githubrepo.ID("acme/widgets"))), nil
			}, tc.operation, tc.body, [2]string{tc.permission, "acme/widgets"})
			if got.status != tc.want || calls.Load() != 2 {
				t.Fatalf("HTTP %d after %d queries, want %d after 2", got.status, calls.Load(), tc.want)
			}
		})
	}
}

// A scope refusal can name the required scope even when its location
// doesn't identify a field. Only a project-only refusal permits a retry.
func TestViewScopeDiagnostic(t *testing.T) {
	for _, tc := range []struct {
		name, operation, permission string
		wantStatus, wantCalls       int
	}{
		{"issue", api.IssueView, "github:issues:read", http.StatusOK, 2},
		{"pull request with team reviewers", api.PRView, "github:pull-requests:read", http.StatusForbidden, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			got := callAgent(t, func(r *http.Request) (*http.Response, error) {
				calls.Add(1)
				req := testGraphRequest(r)
				if answer, refused := githubscopes.Refusal(req.Query, githubscopes.RepoWorkflow...); refused {
					for _, entry := range answer["errors"].([]any) {
						delete(entry.(map[string]any), "locations")
					}
					return jsonResponse(r, http.StatusOK, answer), nil
				}
				return jsonResponse(r, http.StatusOK, graphViewResponse(req, githubrepo.ID("acme/widgets"))), nil
			}, tc.operation, `{"repo":"acme/widgets","number":7}`, [2]string{tc.permission, "acme/widgets"})
			if got.status != tc.wantStatus || int(calls.Load()) != tc.wantCalls {
				t.Fatalf("HTTP %d after %d queries, want %d after %d", got.status, calls.Load(), tc.wantStatus, tc.wantCalls)
			}
			if tc.wantStatus == http.StatusOK {
				var out struct {
					Title    string            `json:"title"`
					Projects []json.RawMessage `json:"projectItems"`
				}
				if json.Unmarshal([]byte(got.body), &out) != nil || out.Title != "title" || out.Projects == nil || len(out.Projects) != 0 {
					t.Fatalf("want issue with empty projects, got %s", got.body)
				}
			} else if !strings.Contains(got.body, "lacks the read:org scope") {
				t.Fatalf("want missing read:org, got %s", got.body)
			}
		})
	}
}

func TestTeamScopeFromResponseHeader(t *testing.T) {
	for _, scopes := range []string{"repo, workflow", "repo, read:org", "repo, read:discussion"} {
		t.Run(scopes, func(t *testing.T) {
			got := callAgent(t, func(r *http.Request) (*http.Response, error) {
				resp := jsonResponse(r, http.StatusOK, map[string]any{
					"errors": []any{map[string]any{"type": "INSUFFICIENT_SCOPES"}},
				})
				resp.Header.Set("X-OAuth-Scopes", scopes)
				return resp, nil
			}, api.PRView, `{"repo":"acme/widgets","number":7}`, [2]string{"github:pull-requests:read", "acme/widgets"})
			if got.status != http.StatusForbidden || strings.Contains(got.body, "lacks the read:org scope") != (scopes == "repo, workflow") {
				t.Fatalf("unexpected scope diagnosis: HTTP %d %s", got.status, got.body)
			}
		})
	}
}

// A refusal located outside the project selection, or with neither a
// usable location nor a recognized scope diagnostic, is not
// retried: like gh, the view fails, as a typed refusal that a retry will
// not fix rather than an unavailable upstream.
func TestViewWithOtherScopeMissing(t *testing.T) {
	for _, tc := range []struct {
		name  string
		error func(query string) map[string]any
	}{
		{"located outside the projects", func(query string) map[string]any {
			offset := strings.Index(query, "login")
			line, column := githubscopes.Location(query, offset)
			return map[string]any{"type": "INSUFFICIENT_SCOPES", "message": "Your token has not been granted the required scopes to execute this query. The 'login' field requires one of the following scopes: ['read:org'], but your token has only been granted the: ['repo'] scopes.",
				"locations": []any{map[string]any{"line": line, "column": column}}}
		}},
		{"without a location", func(string) map[string]any {
			return map[string]any{"type": "INSUFFICIENT_SCOPES", "message": "Your token has not been granted the required scopes to execute this query."}
		}},
		{"past the end of a line", func(string) map[string]any {
			return map[string]any{"type": "INSUFFICIENT_SCOPES", "message": "Your token has not been granted the required scopes to execute this query.",
				"locations": []any{map[string]any{"line": 1, "column": 100000}}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var queries atomic.Int32
			got := callAgent(t, func(r *http.Request) (*http.Response, error) {
				queries.Add(1)
				req := testGraphRequest(r)
				return jsonResponse(r, http.StatusOK, map[string]any{"errors": []any{tc.error(req.Query)}}), nil
			}, api.PRView, `{"repo":"acme/widgets","number":7}`, [2]string{"github:pull-requests:read", "acme/widgets"})
			if got.status != http.StatusForbidden || got.code != "upstream_forbidden" || !strings.Contains(got.body, "lacks an OAuth scope") {
				t.Fatalf("HTTP %d %s, want 403 upstream_forbidden naming the missing scope", got.status, got.body)
			}
			if queries.Load() != 1 {
				t.Fatalf("%d GraphQL queries, want one", queries.Load())
			}
		})
	}
}

// A classic token with neither read:project nor read:org (scopes repo and
// workflow) gets a pull request view refused for both: the project items
// and the team reviewers of the review requests. gh selects review requests
// for pr view and fails; Baxter fails too, naming the read:org scope
// from where GitHub's errors point in its own query. Reads that leave
// review requests out (pr checks, pr merge, pr view --json without
// reviewRequests) work, as in gh, without projects.
func TestViewWithoutOrgScope(t *testing.T) {
	repoID := githubrepo.ID("acme/widgets")
	for _, tc := range []struct {
		name, operation, body string
		pair                  [2]string
		wantStatus            int
		wantQueries           int32
	}{
		{"pr view", api.PRView, `{"repo":"acme/widgets","number":7}`, [2]string{"github:pull-requests:read", "acme/widgets"}, http.StatusForbidden, 1},
		{"pr view with checks", api.PRView, `{"repo":"acme/widgets","number":7,"include_checks":true}`, [2]string{"github:pull-requests:read", "acme/widgets"}, http.StatusForbidden, 1},
		{"pr view without review requests", api.PRView, `{"repo":"acme/widgets","number":7,"omit_review_requests":true}`, [2]string{"github:pull-requests:read", "acme/widgets"}, http.StatusOK, 2},
		{"pr checks", api.PRView, `{"repo":"acme/widgets","number":7,"include_checks":true,"omit_review_requests":true}`, [2]string{"github:pull-requests:read", "acme/widgets"}, http.StatusOK, 2},
		{"issue view", api.IssueView, `{"repo":"acme/widgets","number":7}`, [2]string{"github:issues:read", "acme/widgets"}, http.StatusOK, 2},
		{"issue view without review requests", api.IssueView, `{"repo":"acme/widgets","number":7,"omit_review_requests":true}`, [2]string{"github:issues:read", "acme/widgets"}, http.StatusBadRequest, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var queries atomic.Int32
			got := callAgent(t, func(r *http.Request) (*http.Response, error) {
				queries.Add(1)
				req := testGraphRequest(r)
				if answer, refused := githubscopes.Refusal(req.Query, githubscopes.RepoWorkflow...); refused {
					return jsonResponse(r, http.StatusOK, answer), nil
				}
				return jsonResponse(r, http.StatusOK, graphViewResponse(req, repoID)), nil
			}, tc.operation, tc.body, tc.pair)
			if got.status != tc.wantStatus || queries.Load() != tc.wantQueries {
				t.Fatalf("HTTP %d %s after %d queries, want %d after %d", got.status, got.body, queries.Load(), tc.wantStatus, tc.wantQueries)
			}
			switch tc.wantStatus {
			case http.StatusForbidden:
				if got.code != "upstream_forbidden" || !strings.Contains(got.body, "Baxter's GitHub token lacks the read:org scope that this read needs") {
					t.Fatalf("HTTP %d %s, want upstream_forbidden naming read:org", got.status, got.body)
				}
			case http.StatusOK:
				var out struct {
					Title          string            `json:"title"`
					ProjectItems   []json.RawMessage `json:"projectItems"`
					ReviewRequests []json.RawMessage `json:"reviewRequests"`
				}
				if json.Unmarshal([]byte(got.body), &out) != nil || out.Title != "title" || out.ProjectItems == nil || len(out.ProjectItems) != 0 || len(out.ReviewRequests) != 0 {
					t.Fatalf("HTTP %d %s, want the item without projects and review requests", got.status, got.body)
				}
			}
		})
	}
}

// List reads take only the first 100 projectItems without following endCursor,
// and must reject contradictory continuation metadata (hasNextPage=true with
// empty nodes, totalCount <= len(nodes), or missing cursor) instead of
// returning a successful empty or partial list.
func TestListProjectItemsRejectsImpossibleContinuation(t *testing.T) {
	repoID := githubrepo.ID("acme/widgets")
	makeProjects := func(n int) []any {
		out := make([]any, 0, n)
		for i := 1; i <= n; i++ {
			out = append(out, map[string]any{
				"id": fmt.Sprintf("PVTI_%03d", i),
				"project": map[string]any{
					"id": fmt.Sprintf("PVT_%03d", i), "title": fmt.Sprintf("Project %d", i), "number": i,
					"owner": map[string]any{"__typename": "Organization", "login": "list-page-fixture"},
				},
				"status": nil,
			})
		}
		return out
	}
	for _, tc := range []struct {
		name        string
		total       int
		nodeCount   int
		hasNextPage bool
		endCursor   string
		wantStatus  int
		wantCount   int
	}{
		{"hasNextPage true with 0 nodes and total 101", 101, 0, true, "p2", http.StatusBadGateway, 0},
		{"hasNextPage true with 0 nodes and total 0", 0, 0, true, "p2", http.StatusBadGateway, 0},
		{"hasNextPage true with 1 node and total 1", 1, 1, true, "p2", http.StatusBadGateway, 0},
		{"hasNextPage true with empty cursor", 101, 100, true, "", http.StatusBadGateway, 0},
		{"valid empty", 0, 0, false, "", http.StatusOK, 0},
		{"valid single", 1, 1, false, "", http.StatusOK, 1},
		{"valid 100 of 101 does not follow cursor", 101, 100, true, "p2", http.StatusOK, 100},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var queries atomic.Int32
			got := callAgent(t, func(r *http.Request) (*http.Response, error) {
				queries.Add(1)
				item := map[string]any{
					"id":          "PR_42",
					"number":      42,
					"state":       "OPEN",
					"headRefName": "feature",
					"baseRefName": "main",
					"isDraft":     false,
					"repository":  map[string]any{"databaseId": repoID, "nameWithOwner": "acme/widgets"},
					"scope":       map[string]any{"databaseId": repoID, "nameWithOwner": "acme/widgets"},
					"projectPage": map[string]any{
						"totalCount": tc.total,
						"nodes":      makeProjects(tc.nodeCount),
						"pageInfo":   map[string]any{"hasNextPage": tc.hasNextPage, "endCursor": tc.endCursor},
					},
				}
				return jsonResponse(r, http.StatusOK, map[string]any{
					"data": map[string]any{
						"repository": map[string]any{
							"databaseId":    repoID,
							"nameWithOwner": "acme/widgets",
							"list":          graphPage(1, "", item),
						},
					},
				}), nil
			}, api.PRList, `{"repo":"acme/widgets","fields":["number","projectItems"]}`, [2]string{"github:pull-requests:read", "acme/widgets"})
			if got.status != tc.wantStatus {
				t.Fatalf("HTTP %d %s (%s), want HTTP %d", got.status, got.code, got.body, tc.wantStatus)
			}
			if queries.Load() != 1 {
				t.Fatalf("%d GraphQL queries, want 1 (never follow projectItems cursor on lists)", queries.Load())
			}
			if tc.wantStatus == http.StatusOK {
				var out struct {
					PullRequests []struct {
						Number       int               `json:"number"`
						ProjectItems []json.RawMessage `json:"projectItems"`
					} `json:"pull_requests"`
				}
				if err := json.Unmarshal([]byte(got.body), &out); err != nil || len(out.PullRequests) != 1 || len(out.PullRequests[0].ProjectItems) != tc.wantCount {
					t.Fatalf("body %s (err=%v), want 1 PR with %d projectItems", got.body, err, tc.wantCount)
				}
			}
		})
	}
}
