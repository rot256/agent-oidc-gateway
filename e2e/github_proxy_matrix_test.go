//go:build e2e

package e2e_test

import (
	"bytes"
	"encoding/json"

	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/ghproxy/policy"
	"github.com/rot256/agent-oidc-gateway/internal/ghproxy/wire"
	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/parser"
)

// Record structure only. Never dump raw headers, mutation inputs or response bodies.
type ghTrace struct {
	mu     sync.Mutex
	events []ghRequest
}

type ghRequest struct {
	side, method, path, operation string
	keys                          []string
}

func (g *ghTrace) observe(r *http.Request, native bool) {
	e := ghRequest{side: "upstream", method: r.Method}
	u := r.URL
	if native {
		e.side, e.method = "gh", r.Header.Get(wire.MethodHeader)
		var err error
		u, err = url.ParseRequestURI(r.Header.Get(wire.TargetHeader))
		if err != nil {
			return
		}
	}
	e.path = u.EscapedPath()
	e.keys = slices.Sorted(maps.Keys(u.Query()))
	if e.path == "/graphql" {
		body, _ := io.ReadAll(r.Body)
		r.Body.Close()
		r.Body = io.NopCloser(bytes.NewReader(body))
		var q policy.Request
		if json.Unmarshal(body, &q) == nil {
			if doc, err := parser.ParseQuery(&ast.Source{Input: q.Query}); err == nil && len(doc.Operations) == 1 {
				op := doc.Operations[0]
				e.operation = op.Name
				if e.operation == "" && len(op.SelectionSet) == 1 {
					if field, ok := op.SelectionSet[0].(*ast.Field); ok {
						e.operation = field.Name
					}
				}
				e.keys = slices.Sorted(maps.Keys(q.Variables))
				if input, ok := q.Variables["input"].(map[string]any); ok {
					e.keys = slices.Sorted(maps.Keys(input))
				}
			}
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.events = append(g.events, e)
}

func (g *ghTrace) take() []ghRequest {
	g.mu.Lock()
	defer g.mu.Unlock()
	events := g.events
	g.events = nil
	return events
}

func (g *ghTrace) check(t *testing.T, expected string, write bool) {
	t.Helper()
	var seen, upstream bool
	for _, e := range g.take() {
		t.Logf("%s %s %s %s %v", e.side, e.method, e.path, e.operation, e.keys)
		if e.side == "upstream" {
			upstream = true
			continue
		}
		if expected == "" {
			seen = true
			continue
		}
		path, key, _ := strings.Cut(expected, "?")
		if !strings.HasPrefix(path, "/") {
			seen = seen || e.path == "/graphql" && e.method == "POST" && e.operation == expected
			continue
		}
		method := "GET"
		if write {
			method = "POST"
		}
		// Follow-up requests may use the canonical slug returned by Bxtion.
		const prefix = "/repos/Acme/widgets"
		if len(e.path) >= len(prefix) && strings.EqualFold(e.path[:len(prefix)], prefix) && e.path[len(prefix):] == strings.TrimSuffix(path, "/") && e.method == method && (key == "" || slices.Contains(e.keys, key)) {
			seen = true
		}
	}
	if !seen || expected != "" && !upstream {
		t.Errorf("missing request for %q (upstream=%t)", expected, upstream)
	}
}

func scopedCommandMatrix(t *testing.T, run func(...string) commandResult, trace *ghTrace) {
	const repo = "Acme/widgets"
	cases := []struct{ cmd, request, want string }{
		{"repo view Acme/widgets --json nameWithOwner", "RepositoryInfo", "Acme/widgets"},
		{"repo view Acme/widgets --json name --jq .name", "RepositoryInfo", "widgets"},
		{"repo view Acme/widgets --branch dev", "/readme?ref", "dev"},
		{"api repos/Acme/widgets --jq .full_name", "/", "Acme/widgets"},
		{"api repos/Acme/widgets/readme --jq .name", "/readme", "README.txt"},
		{"issue view 7", "IssueByNumber", "Fixture issue"},
		{"issue view 7 --json author,title", "IssueByNumber", "octo"},
		{"issue view 7 --json number --jq .number", "IssueByNumber", "7"},
		{"issue view 7 --json body", "IssueByNumber", "Issue body"},
		{"issue view 7 --json labels,assignees", "IssueByNumber", "labels"},
		{"issue list", "IssueList", "Fixture issue"},
		{"issue list --state all", "IssueList", "Second fixture issue"},
		{"issue list --limit 1", "IssueList", "Fixture issue"},
		{"issue list --json number,title", "IssueList", "Fixture issue"},
		{"pr view 42", "PullRequestByNumber", "Fixture pull request"},
		{"pr view 42 --json number,url", "PullRequestByNumber", "pull/42"},
		{"pr view 42 --json headRefName,baseRefName", "PullRequestByNumber", "topic"},
		{"pr view 42 --json author,reviewRequests", "PullRequestByNumber", "Review Team"},
		{"pr view 42 --json title --jq .title", "PullRequestByNumber", "Fixture pull request"},
		{"pr list", "PullRequestList", "Fixture pull request"},
		{"pr list --state all", "PullRequestList", "Second fixture pull request"},
		{"pr list --limit 1", "PullRequestList", "Fixture pull request"},
		{"pr list --base main", "PullRequestList", "Fixture pull request"},
		{"pr list --head topic", "PullRequestList", "Fixture pull request"},
		{"pr list --json number,title", "PullRequestList", "Fixture pull request"},
		{"release view", "/releases/latest", "Fixture release"},
		{"release view v1 --json name", "/releases/tags/v1", "Fixture release"},
		{"release view sdk/v1.2.3 --json tagName", "/releases/tags/sdk%2Fv1.2.3", "sdk/v1.2.3"},
		{"release view draft --json name", "/releases/17", "Fixture draft"},
		{"api repos/Acme/widgets/releases/17 --jq .name", "/releases/17", "Fixture draft"},
		{"workflow list", "/actions/workflows", "Fixture workflow"},
		{"workflow list --all --json id,name", "/actions/workflows", "Fixture workflow"},
		{"workflow view checks.yml", "/actions/workflows/checks.yml", "Fixture workflow"},
		{"api repos/Acme/widgets/actions/workflows/45 --jq .name", "/actions/workflows/45", "Fixture workflow"},
		{"run view 43", "/check-runs/46/annotations", "Fixture annotation"},
		{"run view 43 --exit-status", "/check-runs/46/annotations", "Fixture annotation"},
		{"run view --job 46", "/actions/jobs/46", "Fixture job"},
		{"run view 43 --json displayTitle", "/actions/runs/43", "Fixture run"},
		{"run view 43 --json jobs", "/actions/runs/43/jobs", "Fixture job"},
		{"run list --limit 2", "/actions/runs?per_page", "Second fixture run"},
		{"run list --limit 2 --branch main", "/actions/runs?branch", "Second fixture run"},
		{"run list --limit 2 --commit " + strings.Repeat("b", 40), "/actions/runs?head_sha", "Second fixture run"},
		{"run list --limit 2 --event push", "/actions/runs?event", "Fixture run"},
		{"run list --limit 2 --workflow checks.yml", "/actions/workflows/45/runs", "Fixture run"},
		{"run list --limit 2 --created 2026-01-02", "/actions/runs?created", "Fixture run"},
		{"run list --limit 2 --status completed", "/actions/runs?status", "Fixture run"},
		{"run list --limit 2 --user octo", "/actions/runs?actor", "Fixture run"},
		{"run list --limit 2 --json databaseId,displayTitle", "/actions/runs?per_page", "Fixture run"},
		{"api repos/Acme/widgets/actions/runs/43/artifacts", "/actions/runs/43/artifacts", "Fixture artifact"},
		{"api repos/Acme/widgets/actions/runs/43/jobs", "/actions/runs/43/jobs", "Fixture job"},
	}
	for _, tc := range cases {
		t.Run(tc.cmd, func(t *testing.T) {
			args := strings.Fields(tc.cmd)
			if args[0] != "api" && args[0] != "repo" {
				args = append(args, "-R", repo)
			}
			trace.take()
			got := run(args...)
			trace.check(t, tc.request, false)
			if got.code != 0 || !strings.Contains(got.out+got.err, tc.want) {
				t.Errorf("want %q and %q, got %+v", tc.request, tc.want, got)
			}
		})
	}
}

func scopedWrites(t *testing.T, run func(...string) commandResult, trace *ghTrace, writes *atomic.Int32) {
	for _, tc := range []struct{ cmd, request, reply string }{
		{"issue create -t Hello -b Text", "IssueCreate", "/issues/7"},
		{"issue comment 7 -b Text", "CommentCreate", "#issuecomment-1"},
		{"pr comment 42 -b Text", "CommentCreate", "#issuecomment-2"},
		{"pr create --head topic --base main -t Hello -b Text", "PullRequestCreate", "/pull/42"},
		{"pr create --head topic --base main -t Hello -b Text --draft", "PullRequestCreate", "/pull/42"},
		{"run rerun 43", "/actions/runs/43/rerun", ""},
		{"run rerun 43 --failed", "/actions/runs/43/rerun-failed-jobs", ""},
		{"workflow run checks.yml --ref dev -f suite=smoke", "/actions/workflows/45/dispatches", ""},
		{"workflow run 45 --ref dev -f suite=smoke", "/actions/workflows/45/dispatches", ""},
	} {
		t.Run(tc.cmd, func(t *testing.T) {
			trace.take()
			n := writes.Load()
			got := run(append(strings.Fields(tc.cmd), "-R", "Acme/widgets")...)
			trace.check(t, tc.request, true)
			if got.code != 0 || !strings.Contains(got.out+got.err, tc.reply) || writes.Load() != n+1 {
				t.Errorf("want one write and %q, got %+v", tc.reply, got)
			}
		})
	}
}

func scopedRefusals(t *testing.T, run func(...string) commandResult, trace *ghTrace, writes *atomic.Int32, commands []string, reason string) {
	for _, cmd := range commands {
		t.Run("refuse "+cmd, func(t *testing.T) {
			trace.take()
			n := writes.Load()
			got := run(append(strings.Fields(cmd), "-R", "Acme/widgets")...)
			trace.check(t, "", false)
			if got.code == 0 || !strings.Contains(got.err, reason) || writes.Load() != n {
				t.Errorf("want %q without a write, got %+v", reason, got)
			}
		})
	}
}
