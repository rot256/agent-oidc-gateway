//go:build e2e

package e2e_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/ghproxy"
	"github.com/rot256/agent-oidc-gateway/internal/ghproxy/policy"
	"github.com/rot256/agent-oidc-gateway/internal/ghproxy/wire"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/parser"
)

func TestNativeGitHubReadPolicyParity(t *testing.T) {
	gh := os.Getenv("GW_GH_ORACLE")
	if gh == "" {
		t.Skip("set GW_GH_ORACLE to gh 2.107.0")
	}
	if v := runCommand(t, t.TempDir(), nil, gh, "--version"); v.code != 0 || !strings.HasPrefix(v.out, "gh version 2.107.0 ") {
		t.Fatal("expected pinned gh 2.107.0")
	}
	for _, tc := range []struct {
		name      string
		args      []string
		perm      string
		operation policy.Operation
		calls     int32
		output    string
		tty       bool
		related   bool
	}{
		{"issue view", []string{"issue", "view", "7", "-R", "Acme/widgets"}, githubpolicy.PermIssuesRead, policy.IssueView, 2, "Fixture project", false, true},
		{"issue view fields", []string{"issue", "view", "7", "-R", "Acme/widgets", "--json", "number,title,state,author"}, githubpolicy.PermIssuesRead, policy.IssueView, 1, `"state":"OPEN"`, false, false},
		{"issue view template", []string{"issue", "view", "7", "-R", "Acme/widgets", "--json", "author", "--template", "{{.author.login}}"}, githubpolicy.PermIssuesRead, policy.IssueView, 1, "octo", false, false},
		{"issue list", []string{"issue", "list", "-R", "Acme/widgets"}, githubpolicy.PermIssuesRead, policy.IssueList, 2, "Second fixture issue", false, false},
		{"pr view", []string{"pr", "view", "42", "-R", "Acme/widgets"}, githubpolicy.PermPullRequestsRead, policy.PullRequestView, 2, "Fixture project", false, true},
		{"pr view fields", []string{"pr", "view", "42", "-R", "Acme/widgets", "--json", "number,title,author,reviewRequests"}, githubpolicy.PermPullRequestsRead, policy.PullRequestView, 1, `"name":"Review Team"`, false, false},
		{"pr view tty", []string{"pr", "view", "42", "-R", "Acme/widgets"}, githubpolicy.PermPullRequestsRead, policy.PullRequestView, 2, "Fixture pull request", true, true},
		{"pr list", []string{"pr", "list", "-R", "Acme/widgets"}, githubpolicy.PermPullRequestsRead, policy.PullRequestList, 2, "Second fixture pull request", false, true},
		{"repo view", []string{"repo", "view", "Acme/widgets"}, githubpolicy.PermContentsRead, policy.RepositoryView, 2, "Fixture readme", false, false},
		{"repo view jq", []string{"repo", "view", "Acme/widgets", "--json", "nameWithOwner,isFork,parent", "--jq", ".parent.name"}, githubpolicy.PermContentsRead, policy.RepositoryView, 1, "upstream", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var baselineCalls, policyCalls atomic.Int32
			run := runCommand
			if tc.tty {
				run = runCommandTTY
			}
			invoke := func(scoped bool) commandResult {
				return invokeReadGH(t, gh, tc.args, run, func(_ context.Context, host string, r *http.Request) (*http.Response, error) {
					if host != wire.APIHost {
						return nil, fmt.Errorf("unexpected fake GitHub host: %s", host)
					}
					if !scoped {
						baselineCalls.Add(1)
						return readPolicyFake(r, nil)
					}
					policyCalls.Add(1)
					var read policy.Read
					var plan *policy.GraphQL
					var err error
					if r.URL.Path == "/graphql" && r.Method == http.MethodPost {
						dec := json.NewDecoder(r.Body)
						dec.UseNumber()
						var request policy.Request
						if err := dec.Decode(&request); err != nil {
							return nil, err
						}
						plan, err = policy.PlanGraphQL(request)
						if err != nil {
							t.Logf("unaccepted query: %s", request.Query)
							return nil, err
						}
						read = plan.Read
					} else {
						rest, err := policy.PlanREST(r.Method, r.URL.EscapedPath(), r.URL.RawQuery)
						if err != nil {
							return nil, err
						}
						read = rest.Read
					}
					if read.Grant.Permission != tc.perm || read.Grant.Target.Owner != "acme" || read.Grant.Target.Repo != "widgets" || (len(read.Related) > 0) != tc.related ||
						(read.Operation != tc.operation && !(tc.operation == policy.RepositoryView && read.Operation == policy.RepositoryREADME)) {
						return nil, fmt.Errorf("unexpected registration: %+v", read)
					}
					return readPolicyFake(r, plan)
				})
			}
			baseline, scoped := invoke(false), invoke(true)
			if baseline.code != 0 || !strings.Contains(baseline.out, tc.output) {
				t.Fatalf("fake direct GitHub: %+v", baseline)
			}
			if baseline != scoped {
				t.Errorf("native output mismatch\n baseline exit %d, stdout %q, stderr %q\n   policy exit %d, stdout %q, stderr %q", baseline.code, baseline.out, baseline.err, scoped.code, scoped.out, scoped.err)
			}
			if baselineCalls.Load() != tc.calls || policyCalls.Load() != tc.calls {
				t.Errorf("requests baseline=%d policy=%d expected=%d", baselineCalls.Load(), policyCalls.Load(), tc.calls)
			}
		})
	}
}

func invokeReadGH(t *testing.T, gh string, args []string, run func(*testing.T, string, []string, string, ...string) commandResult, relay ghproxy.Relay) commandResult {
	t.Helper()
	proxy, err := ghproxy.Start(t.Context(), time.Now().Add(time.Minute), func(ctx context.Context, host string, r *http.Request) (*http.Response, error) {
		resp, err := relay(ctx, host, r)
		if err != nil {
			t.Error(err)
		}
		return resp, err
	})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	home := t.TempDir()
	return run(t, home, []string{"HOME=" + home, "GH_CONFIG_DIR=" + home, "PATH=/usr/bin:/bin", "TERM=dumb", "NO_COLOR=1", "GH_PROMPT_DISABLED=1", "GH_TOKEN=" + proxy.Token, "HTTPS_PROXY=" + proxy.URL, "SSL_CERT_FILE=" + proxy.CAPath}, gh, args...)
}

// The fake projects the requested selection from the same object graph for
// both runs. It implements the two disjoint native fragment cases that GitHub
// accepts, while the policy run supplies a query validated against the SDL.
func readPolicyFake(r *http.Request, plan *policy.GraphQL) (*http.Response, error) {
	response := httptest.NewRecorder()
	if r.Method == http.MethodGet && r.URL.Path == "/repos/Acme/widgets/readme" {
		response.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(response, `{"name":"README.md","path":"README.md","url":"https://api.github.com/repos/Acme/widgets/contents/README.md?ref=main","content":"Rml4dHVyZSByZWFkbWUK","encoding":"base64"}`)
		return response.Result(), nil
	}
	if r.Method != http.MethodPost || r.URL.Path != "/graphql" {
		return nil, fmt.Errorf("unexpected fake GitHub route: %s %s", r.Method, r.URL.Path)
	}
	var input policy.Request
	if plan == nil {
		if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
			return nil, err
		}
	} else {
		input = plan.Request
	}
	doc, err := parser.ParseQuery(&ast.Source{Input: input.Query})
	if err != nil || len(doc.Operations) != 1 {
		return nil, errors.New("invalid fake GitHub document")
	}
	fixture := readPolicyFixture(input.Variables["endCursor"] == "page2")
	data := projectReadFixture(doc, doc.Operations[0].SelectionSet, fixture)
	body, err := json.Marshal(map[string]any{"data": data})
	if err != nil {
		return nil, err
	}
	if plan != nil {
		body, err = plan.RestoreResponse(body)
		if err != nil {
			return nil, err
		}
	}
	response.Header().Set("Content-Type", "application/json")
	_, _ = response.Write(body)
	return response.Result(), nil
}

func projectReadFixture(doc *ast.QueryDocument, set ast.SelectionSet, value any) any {
	if len(set) == 0 || value == nil {
		return value
	}
	if values, ok := value.([]any); ok {
		out := make([]any, len(values))
		for i, v := range values {
			out[i] = projectReadFixture(doc, set, v)
		}
		return out
	}
	obj := value.(map[string]any)
	out := make(map[string]any)
	for _, sel := range set {
		switch s := sel.(type) {
		case *ast.Field:
			if skip := s.Directives.ForName("skip"); skip != nil && skip.Arguments.ForName("if").Value.Raw == "true" {
				continue
			}
			name := s.Name
			if name == "issueOrPullRequest" {
				name = "issue"
			}
			out[s.Alias] = projectReadFixture(doc, s.SelectionSet, obj[name])
		case *ast.InlineFragment:
			if obj["__typename"] == s.TypeCondition {
				for k, v := range projectReadFixture(doc, s.SelectionSet, obj).(map[string]any) {
					out[k] = v
				}
			}
		case *ast.FragmentSpread:
			fragment := doc.Fragments.ForName(s.Name)
			if obj["__typename"] == fragment.TypeCondition {
				for k, v := range projectReadFixture(doc, fragment.SelectionSet, obj).(map[string]any) {
					out[k] = v
				}
			}
		}
	}
	return out
}

func readPolicyFixture(secondPage bool) map[string]any {
	user := map[string]any{"__typename": "User", "login": "octo", "id": "U1", "name": "Octo"}
	team := map[string]any{"__typename": "Team", "name": "Review Team", "slug": "review-team", "organization": map[string]any{"login": "acme"}}
	empty := map[string]any{"nodes": []any{}, "totalCount": 0, "pageInfo": map[string]any{"hasNextPage": false}}
	projects := map[string]any{"nodes": []any{map[string]any{
		"id": "PI1", "project": map[string]any{"id": "P1", "title": "Fixture project"},
		"fieldValueByName": map[string]any{"__typename": "ProjectV2ItemFieldSingleSelectValue", "optionId": "O1", "name": "In Progress"},
	}}, "totalCount": 1, "pageInfo": map[string]any{"hasNextPage": false}}
	const repoURL = "https://github.com/Acme/widgets"
	issue := map[string]any{"__typename": "Issue", "id": "I7", "number": 7, "title": "Fixture issue", "url": repoURL + "/issues/7", "state": "OPEN", "body": "Issue body", "author": user, "labels": empty, "assignees": empty, "comments": empty, "subIssues": empty, "blockedBy": empty, "blocking": empty, "projectItems": projects, "reactionGroups": []any{}, "createdAt": "2025-01-02T03:04:05Z", "updatedAt": "2025-01-02T03:04:05Z"}
	pr := map[string]any{"__typename": "PullRequest", "id": "PR42", "number": 42, "title": "Fixture pull request", "url": repoURL + "/pull/42", "state": "OPEN", "body": "PR body", "author": user, "labels": empty, "assignees": empty, "comments": empty, "projectItems": projects, "reviews": empty, "reviewRequests": map[string]any{"nodes": []any{map[string]any{"requestedReviewer": user}, map[string]any{"requestedReviewer": team}}}, "reactionGroups": []any{}, "baseRefName": "main", "headRefName": "topic", "headRepositoryOwner": user, "isCrossRepository": false, "isDraft": false, "createdAt": "2025-01-02T03:04:05Z"}
	if secondPage {
		issue["number"], issue["title"], issue["id"] = 8, "Second fixture issue", "I8"
		pr["number"], pr["title"], pr["id"] = 43, "Second fixture pull request", "PR43"
	}
	connection := func(item map[string]any) map[string]any {
		return map[string]any{"nodes": []any{item}, "totalCount": 2, "pageInfo": map[string]any{"hasNextPage": !secondPage, "endCursor": "page2"}}
	}
	return map[string]any{"repository": map[string]any{"__typename": "Repository", "name": "widgets", "nameWithOwner": "Acme/widgets", "owner": user, "description": "Fixture repository", "isFork": true, "parent": map[string]any{"__typename": "Repository", "id": "R2", "name": "upstream", "owner": user}, "hasIssuesEnabled": true, "issue": issue, "issues": connection(issue), "pullRequest": pr, "pullRequests": connection(pr)}}
}
