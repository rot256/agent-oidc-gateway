//go:build e2e

package e2e_test

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/ghproxy/policy"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/parser"
)

func TestNativeGitHubScopedReads(t *testing.T) {
	gh := os.Getenv("GW_GH_ORACLE")
	if gh == "" {
		t.Skip("set GW_GH_ORACLE to gh 2.107.0")
	}
	if v := runCommand(t, t.TempDir(), nil, gh, "--version"); v.code != 0 || !strings.HasPrefix(v.out, "gh version 2.107.0 ") {
		t.Fatal("expected pinned gh 2.107.0")
	}
	root := t.TempDir()
	gw := buildRunGW(t, root)
	native, home, work := filepath.Join(root, "native"), filepath.Join(root, "home"), filepath.Join(root, "work")
	for _, dir := range []string{native, home, work} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(gh, filepath.Join(native, "gh")); err != nil {
		t.Fatal(err)
	}
	const slug, parent = "Acme/widgets", "Other/upstream"
	const repositoryNode = "R_widgets_fixture"
	id, relatedID := githubrepo.ID(slug), githubrepo.ID(parent)
	var calls atomic.Int32
	var wrongMetadata, wrongRoot, wrongFork, pauseRead atomic.Bool
	var graphCalls atomic.Int32
	readStarted, readStopped := make(chan struct{}), make(chan struct{})
	fake := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+proxyFixtureToken {
			t.Error("scoped request did not receive the gateway credential")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			switch r.URL.Path {
			case fmt.Sprintf("/repositories/%d", id):
				metadataID := id
				if wrongMetadata.Load() {
					metadataID++
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"id": metadataID, "node_id": repositoryNode, "full_name": slug, "default_branch": "main", "parent": map[string]any{"full_name": parent}})
			case fmt.Sprintf("/repositories/%d/readme", id):
				_ = json.NewEncoder(w).Encode(map[string]string{
					"name": "README.txt", "encoding": "base64", "content": base64.StdEncoding.EncodeToString([]byte("Fixture readme\n" + proxyFixtureToken)),
				})
			default:
				t.Errorf("unexpected pinned REST route %s", r.URL.Path)
				w.WriteHeader(http.StatusNotFound)
			}
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != "/graphql" {
			t.Errorf("unregistered operation reached fake GitHub: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var request policy.Request
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			return
		}
		graphCalls.Add(1)
		if !strings.Contains(request.Query, "repository: node(id: $gwProxyRepositoryNode)") || !strings.Contains(request.Query, "gwProxyRepositoryID: fullDatabaseId") || request.Variables["gwProxyRepositoryNode"] != repositoryNode {
			t.Error("scoped query arrived without the pinned repository node and evidence")
		}
		if pauseRead.Load() {
			close(readStarted)
			<-r.Context().Done()
			close(readStopped)
			return
		}
		doc, err := parser.ParseQuery(&ast.Source{Input: request.Query})
		if err != nil || len(doc.Operations) != 1 || doc.Operations[0].Operation != ast.Query {
			t.Error("unexpected fake GitHub GraphQL operation")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		data := readPolicyFixture(request.Variables["endCursor"] == "page2")
		repo := data["repository"].(map[string]any)
		data["node"] = repo
		repo["fullDatabaseId"] = id
		if wrongRoot.Load() {
			repo["fullDatabaseId"] = id + 1
		}
		fork := repo["parent"].(map[string]any)
		fork["fullDatabaseId"], fork["nameWithOwner"] = relatedID, parent
		if wrongFork.Load() {
			fork["fullDatabaseId"] = relatedID + 1
		}
		if strings.Contains(request.Query, "projectItems") && !strings.Contains(request.Query, "@skip(if: true)") {
			t.Error("a provider Projects read escaped suppression")
		}
		projected := projectReadFixture(doc, doc.Operations[0].SelectionSet, data)
		_ = json.NewEncoder(w).Encode(map[string]any{"data": projected})
	}))
	t.Cleanup(fake.Close)
	fixture := newProxyGateway(t, fake, false)
	env := append(runTestEnv(home, fixture.gateway), "PATH="+native+":/usr/bin:/bin", "TMPDIR="+root, "HTTPS_PROXY=http://127.0.0.1:1")
	if got := runCommand(t, work, append(env, "GW_CLIENT_TOKEN="+enrolled.Token), gw, "init", "--name", "scoped-github"); got.code != 0 {
		t.Fatalf("enrollment failed: %s", got.err)
	}
	getenv := make(map[string]string, len(env))
	for _, entry := range env {
		k, v, _ := strings.Cut(entry, "=")
		getenv[k] = v
	}
	session, err := gwclient.OpenGatewaySession(t.Context(), gwclient.SessionOptions{Cwd: work, Getenv: func(key string) string { return getenv[key] }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	fixture.owner = session.HTTPClient
	run := func(args ...string) commandResult {
		t.Helper()
		got := runCommand(t, work, env, gw, append([]string{"run", "gh"}, args...)...)
		if strings.Contains(got.out+got.err, proxyFixtureToken) || strings.Contains(got.out+got.err, "gwProxyRepository") {
			t.Fatal("a scoped GitHub response exposed the credential or identity evidence")
		}
		return got
	}
	if got := run("issue", "view", "7", "-R", slug); got.code == 0 || !strings.Contains(got.err, "gw add github:issues:read=acme/widgets") || calls.Load() != 0 {
		t.Fatalf("missing root grant: %+v", got)
	}
	issueGrant := fixture.grant(t, githubpolicy.PermIssuesRead, slug)
	if got := run("issue", "view", "7", "-R", slug); got.code != 0 || !strings.Contains(got.out, "Fixture issue") || strings.Contains(got.out, "Fixture project") {
		t.Fatalf("default issue with Issues read: %+v", got)
	}
	if got := run("issue", "list", "-R", slug); got.code != 0 || !strings.Contains(got.out, "Second fixture issue") {
		t.Fatalf("scoped issue pagination: %+v", got)
	}
	if got := run("pr", "view", "42", "-R", slug); got.code == 0 || !strings.Contains(got.err, "gw add github:pull-requests:read=acme/widgets") {
		t.Fatalf("PR access was implied by Issues read: %+v", got)
	}
	fixture.grant(t, githubpolicy.PermPullRequestsWrite, slug)
	if got := run("pr", "view", "42", "-R", slug); got.code != 0 || !strings.Contains(got.out, "Review Team") && !strings.Contains(got.out, "acme/review-team") {
		t.Fatalf("default PR with PR read authority: %+v", got)
	}
	if got := run("pr", "list", "-R", slug); got.code != 0 || !strings.Contains(got.out, "Second fixture pull request") {
		t.Fatalf("scoped PR pagination: %+v", got)
	}
	fixture.grant(t, githubpolicy.PermContentsRead, slug)
	if got := run("repo", "view", slug); got.code != 0 || !strings.Contains(got.out, "Fixture readme") || !strings.Contains(got.out, "[redacted]") {
		t.Fatalf("scoped README: %+v", got)
	}
	if got := run("api", "repos/"+slug); got.code != 0 || !strings.Contains(got.out, slug) || strings.Contains(got.out, parent) {
		t.Fatalf("scoped REST metadata: %+v", got)
	}
	fork := func() commandResult { return run("repo", "view", slug, "--json", "nameWithOwner,parent") }
	if got := fork(); got.code != 0 || !strings.Contains(got.out, `"parent":null`) {
		t.Fatalf("ungranted fork parent: %+v", got)
	}
	parentGrant := fixture.grant(t, githubpolicy.PermContentsRead, parent)
	if got := fork(); got.code != 0 || !strings.Contains(got.out, `"name":"upstream"`) {
		t.Fatalf("authorized fork parent: %+v", got)
	}
	wrongFork.Store(true)
	if got := fork(); got.code != 0 || !strings.Contains(got.out, `"parent":null`) {
		t.Fatalf("related repo name matched a different ID: %+v", got)
	}
	wrongFork.Store(false)
	fixture.revoke(t, parentGrant)
	if got := fork(); got.code != 0 || !strings.Contains(got.out, `"parent":null`) {
		t.Fatalf("revoked fork parent: %+v", got)
	}
	wrongMetadata.Store(true)
	beforeGraphs := graphCalls.Load()
	if got := run("issue", "view", "7", "-R", slug, "--json", "title"); got.code == 0 || !strings.Contains(got.err, "authorized repository") || graphCalls.Load() != beforeGraphs {
		t.Fatalf("wrong numeric metadata dispatched a GraphQL query: %+v", got)
	}
	wrongMetadata.Store(false)
	wrongRoot.Store(true)
	if got := run("issue", "view", "7", "-R", slug, "--json", "title"); got.code == 0 || !strings.Contains(got.err, "authorized repository") || strings.Contains(got.out, "Fixture issue") {
		t.Fatalf("root ID mismatch disclosed a response: %+v", got)
	}
	wrongRoot.Store(false)
	before := calls.Load()
	for _, command := range [][]string{
		{"api", "graphql", "-f", `query=mutation { mergePullRequest(input:{pullRequestId:"PR42"}){clientMutationId} }`},
		{"api", "graphql", "-f", `query=query { node(id:"another"){id} }`},
		{"api", "--method", "PATCH", "repos/" + slug + "/git/refs/heads/main", "-f", "sha=fixture"},
	} {
		got := run(command...)
		if got.code == 0 || !strings.Contains(got.err, "not supported with scoped grants") || calls.Load() != before {
			t.Fatalf("unmapped scoped operation contacted GitHub: %+v", got)
		}
	}
	p, err := session.StartGitHubProxy(t.Context(), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	client := proxyFixtureClient(t, p.URL, p.CAPath)
	pauseRead.Store(true)
	reply := make(chan error, 1)
	go func() {
		const request = `{"query":"{repository(owner:\"Acme\",name:\"widgets\"){issue(number:7){title}}}"}`
		resp, err := client.Post("https://api.github.com/graphql", "application/json", strings.NewReader(request))
		if err == nil {
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden {
				err = fmt.Errorf("after revoke got HTTP %d", resp.StatusCode)
			}
		}
		reply <- err
	}()
	select {
	case <-readStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("the scoped read did not reach fake GitHub")
	}
	fixture.revoke(t, issueGrant)
	select {
	case <-readStopped:
	case <-time.After(5 * time.Second):
		t.Fatal("revocation did not cancel the scoped provider request")
	}
	select {
	case err := <-reply:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("revoked read did not finish")
	}
}
