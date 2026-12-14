package ghproxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/parser"

	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

const (
	fakeRepo  = "Acme/Widgets"
	fakeToken = "fixture-upstream-credential"
	fakeBase  = "agent/spike/base"
	fakeHead  = "agent/spike/head"
)

func TestNativeFake(t *testing.T) {
	var created, merged atomic.Bool
	var gotUpstream atomic.Int32
	root := t.TempDir()
	cgiGit := &cgi.Handler{
		Path: "/usr/bin/git", Args: []string{"http-backend"},
		Env: []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1", "REMOTE_USER=fixture", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null"},
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUpstream.Add(1)
		if strings.Contains(r.URL.Path, ".git/") {
			user, token, ok := r.BasicAuth()
			if !ok || user != "x-access-token" || token != fakeToken {
				t.Error("git upstream did not receive the fixture credential")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			cgiGit.ServeHTTP(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+fakeToken {
			t.Error("API upstream did not receive the fixture credential")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		write := func(v any) {
			w.Header().Set("Content-Type", "application/json")
			if err := json.NewEncoder(w).Encode(v); err != nil {
				t.Error(err)
			}
		}
		repoPath := "/repos/" + fakeRepo
		switch r.URL.Path {
		case repoPath:
			resp, err := githubrepo.Transport.RoundTrip(r)
			if err != nil {
				t.Error(err)
				return
			}
			defer resp.Body.Close()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(resp.StatusCode)
			_, _ = io.Copy(w, resp.Body)
		case repoPath + "/actions/runs":
			write(map[string]any{"total_count": 1, "workflow_runs": []any{
				map[string]any{"id": 100, "workflow_id": 25, "status": "completed", "name": "Canary"},
			}})
		case repoPath + "/actions/workflows":
			write(map[string]any{"total_count": 1, "workflows": []any{
				map[string]any{"id": 25, "name": "Canary"},
			}})
		case repoPath + "/releases":
			write([]any{})
		case "/graphql":
			var req graphRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Error(err)
				return
			}
			gql, err := parser.ParseQuery(&ast.Source{Input: req.Query})
			if err != nil || len(gql.Operations) != 1 {
				t.Error("invalid rewritten GraphQL request")
				return
			}
			var data map[string]any
			url := "https://github.com/" + fakeRepo
			pr := map[string]any{
				"id": "PR42", "number": 42, "title": "Fixture proxy proof", "state": "OPEN",
				"url": url + "/pull/42", "baseRefName": fakeBase, "headRefName": fakeHead,
				"mergeStateStatus": "CLEAN", "isCrossRepository": false,
			}
			switch gql.Operations[0].Name {
			case "RepositoryInfo":
				data = map[string]any{"repository": map[string]any{
					"id": "REPO123", "databaseId": 123, "name": "Widgets", "nameWithOwner": fakeRepo,
					"owner": map[string]string{"login": "Acme"}, "viewerPermission": "ADMIN",
					"defaultBranchRef": map[string]string{"name": "main"}, "url": url,
				}}
			case "IssueByNumber":
				data = map[string]any{"repository": map[string]any{"hasIssuesEnabled": true,
					"issue": map[string]any{"__typename": "Issue", "id": "I7", "number": 7, "title": "Issue title"},
				}}
			case "Release_fields", "PullRequest_fields", "PullRequest_fields2":
				gotUpstream.Add(-1) // Public schema metadata is independent of repository grants.
				data = make(map[string]any)
				for _, selection := range gql.Operations[0].SelectionSet {
					f := selection.(*ast.Field)
					data[f.Alias] = map[string]any{"fields": []any{
						map[string]string{"name": "tagName"},
						map[string]string{"name": "isInMergeQueue"},
					}}
				}
			case "RepositoryReleaseList":
				data = map[string]any{"repository": map[string]any{"releases": map[string]any{
					"nodes": []any{}, "pageInfo": map[string]bool{"hasNextPage": false},
				}}}
			case "PullRequestForBranch":
				data = map[string]any{"repository": map[string]any{
					"pullRequests":     map[string]any{"nodes": []any{}},
					"defaultBranchRef": map[string]string{"name": "main"},
				}}
			case "PullRequestCreate":
				created.Store(true)
				data = map[string]any{"createPullRequest": map[string]any{"pullRequest": pr}}
			case "PullRequestMerge":
				merged.Store(true)
				data = map[string]any{"mergePullRequest": map[string]string{"clientMutationId": ""}}
			default:
				field := gql.Operations[0].SelectionSet[0].(*ast.Field)
				if field.Name != "repository" {
					t.Errorf("unexpected fake GraphQL operation %q", gql.Operations[0].Name)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				data = map[string]any{"repository": map[string]any{"pullRequest": pr}}
			}
			write(map[string]any{"data": data})
		default:
			t.Errorf("unexpected fake REST operation %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(upstream.Close)
	p := testGateway(t, fakeRepo, "REPO123", fakeToken, upstream.URL, upstream.URL, upstream.Client().Transport)
	p.mergeTarget = func(_ context.Context, id string) (grantval.Target, error) {
		if id != "PR42" || !created.Load() {
			return grantval.Target{}, errUnmapped
		}
		return githubpolicy.ParseContentsWriteTarget(fakeRepo + "@" + fakeBase)
	}
	n := startNative(t, p)
	pairs := testGrants(t, fakeRepo, "agent/spike/*")
	p.grants.replace(pairs)
	testReads(n, fakeRepo, "7", true)
	p.grants.replace(nil)
	before := gotUpstream.Load()
	testReads(n, fakeRepo, "7", false)
	if calls := gotUpstream.Load() - before; calls != 0 {
		t.Fatalf("refused reads reached fake upstream: captured %d requests", calls)
	}
	p.grants.replace(pairs)
	seed := filepath.Join(n.dir, "seed")
	n.must(n.dir, n.git, "init", "--initial-branch=main", seed)
	n.must(seed, n.git, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
		"commit", "--allow-empty", "-m", "fixture main")
	if err := os.Mkdir(filepath.Join(root, "Acme"), 0700); err != nil {
		t.Fatal(err)
	}
	n.must(n.dir, n.git, "clone", "--bare", seed, filepath.Join(root, fakeRepo+".git"))
	origin, checkout := "https://github.com/"+fakeRepo+".git", filepath.Join(n.dir, "working")
	n.must(n.dir, n.git, "clone", origin, checkout)
	defaultOID := n.must(checkout, n.git, "rev-parse", "origin/main")
	n.must(checkout, n.git, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
		"commit", "--allow-empty", "-m", "fixture push")
	headOID := n.must(checkout, n.git, "rev-parse", "HEAD")

	p.grants.replace(nil)
	n.denied(n.dir, n.git, "403", "clone", origin, filepath.Join(n.dir, "no-grant"))
	n.denied(checkout, n.git, "403", "push", "origin", "HEAD:refs/heads/"+fakeHead)
	p.grants.replace(pairs)
	n.denied(checkout, n.git, "403", "push", "origin", "HEAD:refs/heads/foreign")
	n.must(checkout, n.git, "push", "origin", defaultOID+":refs/heads/"+fakeBase, "HEAD:refs/heads/"+fakeHead)
	create := []string{"pr", "create", "-R", fakeRepo, "--base", fakeBase, "--head", fakeHead,
		"--title", "Fixture proxy proof", "--body", "Disposable canary pull request."}
	p.grants.replace(append(selectExcept(pairs, prWrite), require(prRead, p.repoTarget)))
	n.denied(checkout, n.gh, "missing grant", create...)
	p.grants.replace(pairs)
	n.must(checkout, n.gh, create...)
	merge := []string{"pr", "merge", "42", "-R", fakeRepo, "--merge", "--match-head-commit", headOID}
	p.grants.replace(selectExcept(pairs, contentsWrite))
	n.denied(checkout, n.gh, "missing grant", merge...)
	p.grants.replace(pairs)
	n.must(checkout, n.gh, merge...)
	if !created.Load() || !merged.Load() {
		t.Fatal("expected admitted mutations at the fake")
	}
	n.denied(checkout, n.gh, "unmapped GitHub operation", "api", "graphql",
		"-f", `query=mutation($id: ID!) { createPullRequest(input: {repositoryId: $id, headRefName:"other", baseRefName:"main", title:"blocked"}) { clientMutationId } }`,
		"-f", "id=R_ungranted")
	n.must(checkout, n.git, "push", "origin", ":refs/heads/"+fakeHead, ":refs/heads/"+fakeBase)
	n.denied(checkout, n.gh, "unmapped GitHub operation", "api", "-X", "DELETE", fmt.Sprintf("repos/%s", fakeRepo))
}
