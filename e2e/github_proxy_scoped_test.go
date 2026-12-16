//go:build e2e

package e2e_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/decider"
	"github.com/rot256/agent-oidc-gateway/internal/ghproxy"
	"github.com/rot256/agent-oidc-gateway/internal/ghproxy/policy"
	"github.com/rot256/agent-oidc-gateway/internal/ghproxy/wire"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/parser"
)

func TestNativeGitHubScopedCommands(t *testing.T) {
	gh := nativeGHBinary(t)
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
	const slug, parent, source = "Acme/widgets", "Other/upstream", "Other/source"
	const repoAPI = "https://api.github.com/repos/" + slug
	const defaultBranch = "main"
	const repositoryNode = "R_widgets_fixture"
	const slashTag = "sdk/v1.2.3"
	const escapedSlashTag = "sdk%2Fv1.2.3"
	const tagsRoute = "/releases/tags/"
	slashRelease := map[string]any{
		"id": 18, "tag_name": slashTag, "name": "SDK release", "body": "SDK release notes",
		"created_at": "2026-01-02T03:04:05Z", "published_at": "2026-01-02T03:04:06Z",
		"url": repoAPI + "/releases/18", "html_url": "https://github.com/acme/widgets/releases/tag/" + slashTag, "assets": []any{},
	}
	id, relatedID := githubrepo.ID(slug), githubrepo.ID(parent)
	sourceID := githubrepo.ID(source)
	pinned := fmt.Sprintf("/repositories/%d", id)
	var calls, slashReleaseCalls atomic.Int32
	var wrongMetadata, wrongRoot, wrongFork, transferredIssue, pauseRead atomic.Bool
	var graphCalls, writes atomic.Int32
	var createdIssue, createdPR, issueComment, prComment atomic.Bool
	var attempt atomic.Int32
	var mismatch atomic.Bool
	var trace ghTrace
	readStarted, readStopped := make(chan struct{}), make(chan struct{})
	fake := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		trace.observe(r, false)
		calls.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+proxyFixtureToken {
			t.Error("scoped request did not receive the gateway credential")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			switch r.URL.Path {
			case pinned:
				metadataID := id
				if wrongMetadata.Load() {
					metadataID++
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"id": metadataID, "node_id": repositoryNode, "full_name": slug, "default_branch": defaultBranch, "parent": map[string]any{"full_name": parent}})
			case pinned + "/readme":
				content := "Fixture readme"
				if ref := r.URL.Query().Get("ref"); ref != "" {
					content = ref
				}
				_ = json.NewEncoder(w).Encode(map[string]string{
					"name": "README.txt", "path": "README.txt", "url": repoAPI + "/contents/README.txt?ref=" + defaultBranch,
					"html_url": "https://github.com/" + slug + "/blob/" + defaultBranch + "/README.txt",
					"encoding": "base64", "content": base64.StdEncoding.EncodeToString([]byte(content + "\n" + proxyFixtureToken)),
				})
			case pinned + "/releases/latest", pinned + "/releases/tags/v1", pinned + "/releases/17":
				tag, name := "v1", "Fixture release"
				draft := strings.HasSuffix(r.URL.Path, "/17")
				var published any = "2026-01-02T03:04:06Z"
				if draft {
					tag, name = "draft", "Fixture draft"
					published = nil
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id": 17, "tag_name": tag, "name": name, "body": "Release notes", "created_at": "2026-01-02T03:04:05Z",
					"draft": draft, "published_at": published, "url": repoAPI + "/releases/17",
					"upload_url": "https://uploads.github.com/sensitive-url", "assets": []map[string]any{{"name": "example.zip", "size": 20}},
				})
			case pinned + "/releases/tags/draft":
				w.WriteHeader(http.StatusNotFound)
			case pinned + tagsRoute + slashTag:
				if got := r.URL.EscapedPath(); got != pinned+tagsRoute+escapedSlashTag {
					t.Errorf("pinned release path = %q", got)
					w.WriteHeader(http.StatusNotFound)
					return
				}
				slashReleaseCalls.Add(1)
				_ = json.NewEncoder(w).Encode(slashRelease)
			case pinned + "/actions/runs", pinned + "/actions/runs/43", pinned + "/actions/runs/88", pinned + "/actions/workflows/45/runs":
				run := map[string]any{
					"id": 43, "name": "build", "display_title": "Fixture run", "workflow_id": 45, "run_number": 2, "run_attempt": 1,
					"created_at": "2026-01-02T03:04:05Z", "updated_at": "2026-01-02T03:04:06Z",
					"status": "completed", "conclusion": "success", "event": "push",
					"head_branch": "source-branch", "head_sha": strings.Repeat("a", 40), "head_commit": map[string]any{"message": "source-commit"},
					"repository": map[string]any{"id": id, "full_name": slug}, "head_repository": map[string]any{"id": sourceID, "full_name": source},
					"jobs_url": "https://api.github.com/repos/Unrelated/unknown/actions/runs/43/jobs",
				}
				if n := attempt.Load(); n != 0 && (r.URL.Path == pinned+"/actions/runs/88" || r.URL.Path == pinned+"/actions/workflows/45/runs") {
					run["id"], run["jobs_url"] = 88, repoAPI+"/actions/runs/88/jobs"
					run["event"], run["display_title"], run["run_attempt"] = "workflow_dispatch", "baxter-smoke", n
					run["head_repository"], run["head_branch"] = run["repository"], "dev"
				}
				if r.URL.Path == pinned+"/actions/workflows/45/runs" {
					rows := []any{}
					if attempt.Load() > 0 || r.URL.Query().Get("event") == "" {
						rows = append(rows, run)
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"total_count": len(rows), "workflow_runs": rows})
					return
				}
				if q := r.URL.Query(); q.Has("branch") || q.Has("head_sha") {
					run["head_repository"] = run["repository"]
					run["head_branch"], run["head_sha"] = "main", strings.Repeat("b", 40)
					if q.Has("branch") && q.Get("branch") != "main" || q.Has("head_sha") && q.Get("head_sha") != strings.Repeat("b", 40) {
						t.Error("wrong run filter")
					}
				}
				if r.URL.Query().Get("exclude_pull_requests") != "true" {
					t.Error("pinned workflow run request lost the pull request filter")
				}
				if r.URL.Path != pinned+"/actions/runs" {
					_ = json.NewEncoder(w).Encode(run)
					return
				}
				switch r.URL.Query().Get("page") {
				case "":
					w.Header().Set("Link", `<https://uploads.github.com/untrusted?marker=private>; rel="next"`)
				case "2":
					run["id"], run["display_title"] = 44, "Second fixture run"
				case "10":
					w.Header().Set("Link", "<"+repoAPI+"/actions/runs?page=11>"+`; rel="next"`)
					run["id"], run["display_title"] = 45, "Fixture run on final page"
				default:
					t.Error("unexpected workflow run page")
				}
				if r.URL.Query().Get("per_page") != "2" {
					t.Error("pinned workflow run request lost its page size")
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"total_count": 2, "workflow_runs": []any{run}})
			case pinned + "/issues/7", pinned + "/issues/42":
				if strings.HasSuffix(r.URL.Path, "/7") {
					fmt.Fprint(w, `{"number":7,"node_id":"I7"}`)
				} else {
					fmt.Fprint(w, `{"number":42,"node_id":"PR42","pull_request":{"url":"fixture"}}`)
				}
			case pinned + "/actions/workflows/45", pinned + "/actions/workflows/checks.yml":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id": 45, "path": ".github/workflows/checks.yml", "name": "Fixture workflow", "state": "active", "url": repoAPI + "/actions/workflows/45",
				})
			case pinned + "/actions/workflows":
				if r.URL.Query().Get("page") == "10" {
					w.Header().Set("Link", "<"+repoAPI+"/actions/workflows?page=11>"+`; rel="next"`)
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"total_count": 1, "workflows": []map[string]any{{
					"id": 45, "path": ".github/workflows/checks.yml", "name": "Fixture workflow", "state": "active", "url": repoAPI + "/actions/workflows/45",
				}}})
			case pinned + "/check-runs/46/annotations", pinned + "/check-runs/89/annotations":
				fmt.Fprint(w, `[{"annotation_level":"warning","message":"Fixture annotation","path":"main.go","start_line":7,"end_line":7}]`)
			case pinned + "/actions/jobs/46", pinned + "/actions/jobs/89", pinned + "/actions/runs/43/jobs", pinned + "/actions/runs/88/jobs":
				runID, jobID := 43, 46
				if r.URL.Path == pinned+"/actions/jobs/89" || r.URL.Path == pinned+"/actions/runs/88/jobs" {
					runID, jobID = 88, 89
				}
				job := map[string]any{
					"id": jobID, "run_id": runID, "name": "Fixture job", "status": "completed", "conclusion": "success", "run_url": fmt.Sprintf("%s/actions/runs/%d", repoAPI, runID),
					"steps": []map[string]any{{"name": "Fixture step", "number": 1}},
				}
				if strings.HasSuffix(r.URL.Path, "/jobs") {
					_ = json.NewEncoder(w).Encode(map[string]any{"total_count": 1, "jobs": []any{job}})
				} else {
					_ = json.NewEncoder(w).Encode(job)
				}
			case pinned + "/actions/runs/88/artifacts":
				fmt.Fprint(w, `{"total_count":0,"artifacts":[]}`)
			case pinned + "/actions/runs/43/artifacts":
				_ = json.NewEncoder(w).Encode(map[string]any{"total_count": 1, "artifacts": []map[string]any{{
					"id": 47, "name": "Fixture artifact", "size_in_bytes": 64, "archive_download_url": "https://uploads.github.com/sensitive-url",
					"url": repoAPI + "/actions/artifacts/47", "workflow_run": map[string]any{"id": 43, "repository_id": id},
				}}})
			default:
				t.Errorf("unexpected pinned REST route %s", r.URL.Path)
				w.WriteHeader(http.StatusNotFound)
			}
			return
		}
		if r.Method == http.MethodPost && r.URL.Path != "/graphql" {
			writes.Add(1)
			b, _ := io.ReadAll(r.Body)
			switch r.URL.Path {
			case pinned + "/actions/runs/43/rerun", pinned + "/actions/runs/43/rerun-failed-jobs", pinned + "/actions/runs/88/rerun":
				if len(b) != 0 {
					t.Error("unexpected rerun options")
				}
				if r.URL.Path == pinned+"/actions/runs/88/rerun" {
					attempt.Add(1)
				}
				w.WriteHeader(201)
			case pinned + "/actions/workflows/45/dispatches":
				var in map[string]any
				if json.Unmarshal(b, &in) != nil || !reflect.DeepEqual(in, map[string]any{"ref": "dev", "inputs": map[string]any{"suite": "smoke"}, "return_run_details": true}) {
					t.Error("wrong workflow inputs")
				}
				attempt.Store(1)
				fmt.Fprint(w, `{"workflow_run_id":88,"run_url":"https://api.github.com/repos/Acme/widgets/actions/runs/88","html_url":"https://github.com/Acme/widgets/actions/runs/88"}`)
			case pinned + "/issues/7/comments", pinned + "/issues/42/comments":
				if string(b) != `{"body":"Text"}` {
					t.Error("wrong comment")
				}
				w.WriteHeader(201)
				if strings.Contains(r.URL.Path, "/7/") {
					issueComment.Store(true)
					fmt.Fprint(w, `{"html_url":"https://github.com/Acme/widgets/issues/7#issuecomment-1"}`)
				} else {
					prComment.Store(true)
					fmt.Fprint(w, `{"html_url":"https://github.com/Acme/widgets/pull/42#issuecomment-2"}`)
				}
			default:
				t.Errorf("unexpected write %s", r.URL.Path)
				w.WriteHeader(403)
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
		if in, ok := request.Variables["input"].(map[string]any); ok {
			writes.Add(1)
			if in["repositoryId"] != repositoryNode || in["title"] != "Hello" || in["body"] != "Text" {
				t.Error("wrong creation input")
			}
			if strings.Contains(request.Query, "createPullRequest") {
				if in["baseRefName"] != "main" || in["headRefName"] != "topic" {
					t.Error("wrong PR refs")
				}
				createdPR.Store(true)
				fmt.Fprint(w, `{"data":{"createPullRequest":{"pullRequest":{"id":"PR42","url":"https://github.com/Acme/widgets/pull/42"}}}}`)
			} else if strings.Contains(request.Query, "createIssue") {
				createdIssue.Store(true)
				fmt.Fprint(w, `{"data":{"createIssue":{"issue":{"id":"I7","url":"https://github.com/Acme/widgets/issues/7"}}}}`)
			} else {
				t.Error("unregistered mutation")
			}
			return
		}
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
		if request.Variables["endCursor"] != "page2" {
			applyWrites := func(key string, created, commented bool) {
				item := repo[key].(map[string]any)
				if created {
					item["title"], item["body"] = "Hello", "Text"
				}
				if commented {
					item["comments"] = map[string]any{"totalCount": 1, "nodes": []any{map[string]any{"id": "C1", "body": "Text", "author": item["author"]}}}
				}
			}
			applyWrites("issue", createdIssue.Load(), issueComment.Load())
			applyWrites("pullRequest", createdPR.Load(), prComment.Load())
		}
		data["node"] = repo
		repo["id"], repo["databaseId"], repo["viewerPermission"] = repositoryNode, 123, "ADMIN"
		if mismatch.Load() {
			repo["id"] = "R_other"
			repo["issue"].(map[string]any)["id"] = "I_other"
			repo["pullRequest"].(map[string]any)["id"] = "PR_other"
		}
		repo["owner"] = map[string]any{"login": "Acme", "__typename": "Organization"}
		repo["defaultBranchRef"] = map[string]any{"name": "main"}
		repo["sshUrl"] = "git@github.com:Acme/widgets.git"
		for _, key := range []string{"hasWikiEnabled", "mergeCommitAllowed", "squashMergeAllowed", "rebaseMergeAllowed"} {
			repo[key] = true
		}
		if request.Variables["headRefName"] == "topic" {
			repo["pullRequests"] = map[string]any{"nodes": []any{}}
		}
		repo["fullDatabaseId"] = id
		itemRepo := map[string]any{"fullDatabaseId": id, "nameWithOwner": slug}
		issue := repo["issue"].(map[string]any)
		if request.Variables["number"] == float64(9) {
			issue["number"], issue["state"], issue["id"] = 9, "CLOSED", "I9"
		}
		if request.Variables["pr_number"] == float64(44) {
			pr := repo["pullRequest"].(map[string]any)
			pr["number"], pr["state"], pr["closed"], pr["id"], pr["url"] = 44, "CLOSED", true, "PR44", "https://github.com/"+slug+"/pull/44"
		}
		issue["repository"] = itemRepo
		repo["pullRequest"].(map[string]any)["repository"] = itemRepo
		if transferredIssue.Load() {
			issue["repository"] = map[string]any{"fullDatabaseId": id + 1, "nameWithOwner": "Acme/other"}
			issue["title"], issue["body"], issue["url"] = "moved fixture title", "moved fixture body", "https://github.com/Acme/other/issues/3"
			issue["comments"] = map[string]any{"nodes": []any{map[string]any{"id": "C1", "body": "moved fixture comment"}}}
		}
		if request.Variables["tagName"] == "draft" {
			repo["release"] = map[string]any{"databaseId": 17, "isDraft": true}
		} else {
			repo["release"] = nil
		}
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
	var nativeReadme atomic.Bool
	fixture := newConfiguredProxyGateway(t, fake, proxyOptions{observe: func(r *http.Request) {
		trace.observe(r, true)
		target, err := url.ParseRequestURI(r.Header.Get(wire.TargetHeader))
		if err == nil && r.Header.Get(wire.HostHeader) == wire.APIHost && r.Header.Get(wire.MethodHeader) == http.MethodGet &&
			target.Path == "/repos/"+slug+"/readme" && target.Query().Get("ref") == "agent/canary/heartbeat" {
			nativeReadme.Store(true)
		}
	}})
	env := append(runTestEnv(home, fixture.gateway), "PATH="+native+":/usr/bin:/bin", "TMPDIR="+root, "HTTPS_PROXY=http://127.0.0.1:1")
	if got := runCommand(t, work, append(env, "BX_CLIENT_TOKEN="+enrolled.Token), gw, "init"); got.code != 0 {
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
		got := runCommand(t, work, env, gw, append([]string{"gh"}, args...)...)
		if strings.Contains(got.out+got.err, proxyFixtureToken) || strings.Contains(got.out+got.err, "gwProxy") {
			t.Fatal("a scoped GitHub response exposed the credential or identity evidence")
		}
		return got
	}
	if got := run("issue", "view", "7", "-R", slug); got.code == 0 || !strings.Contains(got.err, "bx add github:issues:read=acme/widgets") || calls.Load() != 0 {
		t.Fatalf("missing root grant: %+v", got)
	}
	issueGrant := fixture.grant(t, githubpolicy.PermIssuesRead, slug)
	if got := run("issue", "view", "7", "-R", slug); got.code != 0 || !strings.Contains(got.out, "Fixture issue") || strings.Contains(got.out, "Fixture project") {
		t.Fatalf("default issue with Issues read: %+v", got)
	}
	if got := run("issue", "list", "-R", slug); got.code != 0 || !strings.Contains(got.out, "Second fixture issue") {
		t.Fatalf("scoped issue pagination: %+v", got)
	}
	transferredIssue.Store(true)
	for _, flags := range [][]string{nil, {"--comments"}, {"--json", "title,body,url"}} {
		got := run(append([]string{"issue", "view", "7", "-R", slug}, flags...)...)
		if got.code == 0 || got.out != "" || !strings.Contains(got.err, "requested scoped resource") ||
			strings.Contains(got.err, "moved fixture") || strings.Contains(got.err, "Acme/other") {
			t.Errorf("transferred issue with flags %v: %+v", flags, got)
		}
	}
	transferredIssue.Store(false)
	if got := run("pr", "view", "42", "-R", slug); got.code == 0 || !strings.Contains(got.err, "bx add github:pull-requests:read=acme/widgets") {
		t.Fatalf("PR access was implied by Issues read: %+v", got)
	}
	fixture.grant(t, githubpolicy.PermPullRequestsWrite, slug)
	if got := run("pr", "view", "42", "-R", slug); got.code != 0 || !strings.Contains(got.out, "Review Team") && !strings.Contains(got.out, "acme/review-team") {
		t.Fatalf("default PR with PR read authority: %+v", got)
	}
	if got := run("pr", "list", "-R", slug); got.code != 0 || !strings.Contains(got.out, "Second fixture pull request") {
		t.Fatalf("scoped PR pagination: %+v", got)
	}
	if got := run("release", "view", "-R", slug); got.code == 0 || !strings.Contains(got.err, "bx add github:contents:read=acme/widgets") {
		t.Fatalf("release view without Contents read: %+v", got)
	}
	if got := run("run", "list", "-R", slug); got.code == 0 || !strings.Contains(got.err, "bx add github:actions:read=acme/widgets") {
		t.Fatalf("run list without Actions read: %+v", got)
	}
	fixture.grant(t, githubpolicy.PermContentsRead, slug)
	beforeGit := calls.Load()
	if got := runCommand(t, work, env, gw, "run", "git", "ls-remote", "https://github.com/"+slug+".git"); got.code == 0 ||
		!strings.Contains(got.err, "bx add github:full") || calls.Load() != beforeGit {
		t.Fatalf("repository grant admitted a blanket Git request: %+v", got)
	}
	// Run the live smoke test's reads through the installed gh symlink.
	wrapper := filepath.Join(root, "wrapper")
	if err := os.Mkdir(wrapper, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(wrapper, "gh")
	if err := os.Symlink(gw, link); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"repo", "view", slug, "--json", "nameWithOwner,isPrivate"}, slug},
		{[]string{"repo", "view", slug, "--branch", "agent/canary/heartbeat"}, "agent/canary/heartbeat"},
	} {
		args := tc.args
		got := runCommand(t, work, env, link, args...)
		if got.code != 0 || !strings.Contains(got.out, tc.want) || strings.Contains(got.out+got.err, proxyFixtureToken) {
			t.Fatalf("native gh symlink failed for %v (exit %d)", args, got.code)
		}
	}
	if !nativeReadme.Load() {
		t.Fatal("expected native gh to request the branch README by owner/name before repository ID pinning")
	}
	if got := run("repo", "view", slug); got.code != 0 || !strings.Contains(got.out, "Fixture readme") || !strings.Contains(got.out, "[redacted]") {
		t.Fatalf("scoped README: %+v", got)
	}
	if got := run("api", "repos/"+slug); got.code != 0 || !strings.Contains(got.out, slug) || strings.Contains(got.out, parent) {
		t.Fatalf("scoped REST metadata: %+v", got)
	}
	for _, tag := range []string{"", "v1", "draft"} {
		args := []string{"release", "view", "-R", slug, "--json", "name,body,assets,uploadUrl"}
		want := "Fixture release"
		if tag != "" {
			args = append(args, tag)
		}
		if tag == "draft" {
			want = "Fixture draft"
		}
		if got := run(args...); got.code != 0 || !strings.Contains(got.out, want) ||
			!strings.Contains(got.out, "example.zip") || strings.Contains(got.out, "sensitive-url") {
			t.Fatalf("scoped release view (%s): %+v", tag, got)
		}
	}
	if got := run("release", "view", "-R", slug); got.code != 0 || !strings.Contains(got.out, "Fixture release") {
		t.Fatalf("default scoped release view: %+v", got)
	}
	for _, tt := range []struct {
		name  string
		flags []string
	}{
		{name: "text"},
		{name: "JSON", flags: []string{"--json", "tagName,name"}},
	} {
		t.Run("published slash tag "+tt.name, func(t *testing.T) {
			args := append([]string{"release", "view", slashTag, "-R", slug}, tt.flags...)
			native := invokeReadGH(t, gh, args, runCommand, func(_ context.Context, host string, r *http.Request) (*http.Response, error) {
				response := httptest.NewRecorder()
				response.Header().Set("Content-Type", "application/json")
				switch {
				case host == wire.APIHost && r.Method == http.MethodGet && r.URL.EscapedPath() == "/repos/"+slug+tagsRoute+escapedSlashTag:
					_ = json.NewEncoder(response).Encode(slashRelease)
				case host == wire.APIHost && r.Method == http.MethodPost && r.URL.Path == "/graphql":
					_, _ = response.WriteString(`{"data":{"repository":{"release":{"databaseId":18,"isDraft":false}}}}`)
				default:
					return nil, fmt.Errorf("unexpected native release request %s %s", r.Method, r.URL.EscapedPath())
				}
				return response.Result(), nil
			})
			if native.code != 0 || !strings.Contains(native.out, slashTag) {
				t.Fatalf("native slash-tag reference: %+v", native)
			}
			before := slashReleaseCalls.Load()
			got := run(args...)
			requireCommandResult(t, got, native)
			if slashReleaseCalls.Load() != before+1 {
				t.Fatal("expected one request with the escaped tag at the numeric repository URL")
			}
		})
	}
	fixture.grant(t, githubpolicy.PermActionsRead, slug)
	if got := run("run", "list", "-R", slug, "--limit", "2"); got.code != 0 || !strings.Contains(got.out, "Second fixture run") ||
		!strings.Contains(got.out, "Fixture workflow") || strings.Contains(got.out, "source-branch") {
		t.Fatalf("scoped run list pagination: %+v", got)
	}
	viewRun := func() commandResult {
		return run("run", "view", "43", "-R", slug, "--json", "displayTitle,headBranch,headSha,jobs")
	}
	if got := viewRun(); got.code != 0 || !strings.Contains(got.out, "Fixture job") || strings.Contains(got.out, "source-branch") {
		t.Fatalf("scoped run view without source repository grant: %+v", got)
	}
	if got := run("run", "view", "43", "-R", slug); got.code != 0 ||
		!strings.Contains(got.out, "Fixture job") || !strings.Contains(got.out, "Fixture artifact") || !strings.Contains(got.out, "Fixture annotation") || strings.Contains(got.out, "sensitive-url") {
		t.Fatalf("default scoped run view: %+v", got)
	}
	scopedCommandMatrix(t, run, &trace)
	scopedRefusals(t, run, &trace, &writes, []string{"issue create -t Hello -b Text", "issue comment 7 -b Text"}, "github:issues:write=acme/widgets")
	scopedRefusals(t, run, &trace, &writes, []string{"run rerun 43", "workflow run checks.yml --ref dev -f suite=smoke"}, "github:actions:write=acme/widgets")
	iw := fixture.grant(t, githubpolicy.PermIssuesWrite, slug)
	aw := fixture.grant(t, githubpolicy.PermActionsWrite, slug)
	t.Run("shared", func(t *testing.T) {
		scopedGitHubScenario{
			run: run, repo: slug, readmeRef: "dev", readmeMarker: "dev", releaseTag: "draft",
			head: "topic", base: "main", title: "Hello", body: "Text",
			workflowFile: "checks.yml", workflowID: 45, workflowName: "Fixture workflow",
			ref: "dev", suite: "smoke", job: "Fixture job", annotation: "Fixture annotation",
		}.exercise(t)
	})
	scopedWrites(t, run, &trace, &writes)
	scopedRefusals(t, run, &trace, &writes, []string{
		"issue close 7", "issue reopen 9", "pr review 42 --approve", "pr review 42 --comment -b Text", "pr review 42 --request-changes -b Text",
		"pr close 42", "pr reopen 44", "pr diff 42", "pr checks 42", "pr create --base dev --head topic -t Hello -b Text",
		"workflow run checks.yml --ref main -f suite=smoke", "workflow run checks.yml --ref dev -f suite=other", "workflow run 45 --ref dev -f suite=smoke -f extra=true",
		"run rerun 43 --debug", "run cancel 43", "run delete 43", "workflow disable checks.yml", "workflow enable checks.yml",
	}, "not supported with scoped grants")
	mismatch.Store(true)
	scopedRefusals(t, run, &trace, &writes, []string{"issue comment 7 -b Text", "pr comment 42 -b Text", "issue create -t Hello -b Text", "pr create --base main --head topic -t Hello -b Text"}, "target could not be verified")
	mismatch.Store(false)
	fixture.revoke(t, iw)
	fixture.revoke(t, aw)
	scopedRefusals(t, run, &trace, &writes, []string{"run rerun 43 --failed"}, "github:actions:write=acme/widgets")
	sourceGrant := fixture.grant(t, githubpolicy.PermContentsRead, source)
	if got := viewRun(); got.code != 0 || !strings.Contains(got.out, "source-branch") || strings.Contains(got.out, "Unrelated") {
		t.Fatalf("scoped run view with source repository grant: %+v", got)
	}
	fixture.revoke(t, sourceGrant)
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
		{"release", "list", "-R", slug},
		{"api", "graphql", "-f", `query=mutation { mergePullRequest(input:{pullRequestId:"PR42"}){clientMutationId} }`},
		{"api", "graphql", "-f", `query=query { node(id:"another"){id} }`},
		{"api", "--method", "PATCH", "repos/" + slug + "/git/refs/heads/main", "-f", "sha=fixture"},
		{"api", "--method", "PUT", "repos/" + slug + "/pulls/42/merge"},
		{"api", "--method", "PUT", "repos/" + slug + "/pulls/42/update-branch"},
		{"api", "graphql", "-f", `query=mutation { enablePullRequestAutoMerge(input:{pullRequestId:"PR42"}){clientMutationId} }`},
		{"api", "graphql", "-f", `query=mutation { enqueuePullRequest(input:{pullRequestId:"PR42"}){clientMutationId} }`},
		{"api", "repos/" + slug + "/actions/runs/43/logs"},
		{"api", "repos/" + slug + "/actions/artifacts/46/zip"},
		{"api", "repos/" + slug + "/releases/assets/99"},
		{"api", "repos/" + slug + "/actions/runs?advanced_search=private"},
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
	for _, tt := range []struct{ path, key, title string }{
		{"/actions/runs?page=10&per_page=2", "workflow_runs", "Fixture run on final page"},
		{"/actions/workflows?page=10", "workflows", "Fixture workflow"},
	} {
		resp, err := client.Get(repoAPI + tt.path)
		if err != nil {
			t.Fatal(err)
		}
		var data map[string]json.RawMessage
		err = json.NewDecoder(resp.Body).Decode(&data)
		_ = resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK || resp.Header.Get("Link") != "" ||
			!strings.Contains(string(data[tt.key]), tt.title) {
			t.Errorf("final page %s returned HTTP %d, Link %q and data %s: %v", tt.path, resp.StatusCode, resp.Header.Get("Link"), data[tt.key], err)
		}
	}
	for _, suffix := range []string{
		tagsRoute + "sdk%2F..%2Fv1.2.3",
		tagsRoute + "sdk%252Fv1.2.3",
		tagsRoute + "sdk%2fv1.2.3",
		tagsRoute + "sdk/v1.2.3",
		"/releases%2Flatest",
		"/actions/runs/43%2Fjobs",
	} {
		before := calls.Load()
		resp, err := client.Get("https://api.github.com/repos/" + slug + suffix)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden || calls.Load() != before {
			t.Errorf("ambiguous request path %q returned HTTP %d and made %d provider calls", suffix, resp.StatusCode, calls.Load()-before)
		}
	}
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

// Both workspaces enroll with the same bootstrap client. Each must still
// have its own agent identity, even when running the same command concurrently.
func TestNativeGitHubAgentIsolation(t *testing.T) {
	gh := nativeGHBinary(t)
	root := t.TempDir()
	gw := buildRunGW(t, root)
	if err := os.Symlink(gh, filepath.Join(root, "gh")); err != nil {
		t.Fatal(err)
	}
	repos := [2]string{"acme/widgets", "acme/tools"}
	var calls [2]atomic.Int32
	fake := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for i, slug := range repos {
			id := githubrepo.ID(slug)
			if r.Method == http.MethodGet && r.URL.Path == fmt.Sprintf("/repositories/%d", id) {
				calls[i].Add(1)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "full_name": slug, "default_branch": "main", "node_id": fmt.Sprintf("R_%d", id)})
				return
			}
		}
		t.Error("unexpected upstream request")
		http.NotFound(w, r)
	}))
	t.Cleanup(fake.Close)
	fixture := newProxyGateway(t, fake, false)
	for i, slug := range repos {
		work := t.TempDir()
		env := append(runTestEnv(t.TempDir(), fixture.gateway), "PATH="+root+":/usr/bin:/bin", "HTTPS_PROXY=http://127.0.0.1:1")
		if got := runCommand(t, work, append(env, "BX_CLIENT_TOKEN="+enrolled.Token), gw, "init"); got.code != 0 {
			t.Fatal("agent enrollment failed")
		}
		fixture.approveAdd(t, runCommand(t, work, env, gw, "add", "github:contents:read="+slug))
		got := runCommand(t, work, env, gw, "gh", "auth", "token", "--hostname", "github.com")
		if got.code != 0 || strings.TrimSpace(got.out) != ghproxy.PlaceholderToken {
			t.Fatal("expected the shared gh placeholder")
		}
		t.Run(slug, func(t *testing.T) {
			t.Parallel()
			read := func(repo string) commandResult {
				return runCommand(t, work, env, gw, "gh", "api", "repos/"+repo, "--jq", ".full_name")
			}
			if got := read(slug); got.code != 0 || strings.TrimSpace(got.out) != slug {
				t.Fatalf("own repository read failed: %s", got.err)
			}
			other := repos[1-i]
			if got := read(other); got.code == 0 || !strings.Contains(got.err, "github:contents:read="+other) {
				t.Fatalf("expected a missing grant for %s: %s", other, got.err)
			}
		})
	}
	t.Cleanup(func() {
		for i := range repos {
			if got := calls[i].Load(); got != 1 {
				t.Errorf("%s reached upstream %d times, want only its owner's request", repos[i], got)
			}
		}
	})
}

func TestNativeGitHubIntent(t *testing.T) {
	gh := nativeGHBinary(t)
	root, work := t.TempDir(), t.TempDir()
	bx := buildRunGW(t, root)
	if err := os.Symlink(gh, filepath.Join(root, "gh")); err != nil {
		t.Fatal(err)
	}
	const slug = "acme/widgets"
	const intent = "Read repository metadata for acme/widgets."
	// Hold the first decision until all commands reach Baxter. Hold the
	// provider responses until all requests arrive there too. This proves
	// overlap even when go test runs only one parallel subtest at a time.
	const workers = 4
	var pending, decisions, reads atomic.Int32
	atGateway, atGitHub := make(chan struct{}), make(chan struct{})
	await := func(r *http.Request, ready <-chan struct{}, where string) {
		select {
		case <-ready:
		case <-r.Context().Done():
			t.Errorf("request cancelled waiting at %s", where)
		case <-time.After(15 * time.Second):
			t.Errorf("same-agent requests did not overlap at %s", where)
		}
	}
	jev := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		decisions.Add(1)
		await(r, atGateway, "Baxter")
		var payload struct{ State decider.Input }
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Error(err)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		req := payload.State.Request
		if payload.State.Intent != intent || req.Operation != "repo.view" || req.Permission != githubpolicy.PermContentsRead || req.Target != slug {
			t.Errorf("unexpected intent decision: %+v", payload.State)
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"answers":{"decision":{"choice":"approve","probabilities":{"approve":0.95,"deny":0.05},"confidence":0.95}},"model":"jev-1.14.0"}`)
	}))
	t.Cleanup(jev.Close)
	fake := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if reads.Add(1) == workers {
			close(atGitHub)
		}
		await(r, atGitHub, "GitHub")
		id := githubrepo.ID(slug)
		if r.Method != http.MethodGet || r.URL.Path != fmt.Sprintf("/repositories/%d", id) {
			t.Error("unexpected upstream request")
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"id":%d,"full_name":"%s","default_branch":"main","node_id":"R_widgets"}`, id, slug)
	}))
	t.Cleanup(fake.Close)
	f := newConfiguredProxyGateway(t, fake, proxyOptions{decider: jev, observe: func(*http.Request) {
		if pending.Add(1) == workers {
			close(atGateway)
		}
	}})
	env := append(runTestEnv(t.TempDir(), f.gateway), "PATH="+root+":/usr/bin:/bin", "HTTPS_PROXY=http://127.0.0.1:1")
	if got := runCommand(t, work, append(env, "BX_CLIENT_TOKEN="+enrolled.Token), bx, "init"); got.code != 0 {
		t.Fatal("agent enrollment failed")
	}
	run := func(args ...string) commandResult {
		t.Helper()
		return runCommand(t, work, env, bx, args...)
	}
	read := func() commandResult { return run("gh", "api", "repos/"+slug, "--jq", ".full_name") }
	if got := read(); got.code == 0 || !strings.Contains(got.err, "bx intent") || strings.Contains(got.err, "bx add") {
		t.Errorf("expected intent-only advice: %+v", got)
	}
	request := run("intent", intent)
	if request.code != 10 {
		t.Fatalf("request intent: %+v", request)
	}
	f.approve(t, extractCLIField(t, request.out, "request_id: "))
	if got := run("wait"); got.code != 0 {
		t.Fatalf("wait for approval: %+v", got)
	}
	if got := run("add", githubpolicy.PermContentsRead+"="+slug); got.code == 0 || got.code == 10 {
		t.Errorf("explicit request for an auto-only permission: %+v", got)
	}
	if decisions.Load() != 0 || reads.Load() != 0 {
		t.Fatal("unexpected decision or GitHub read before tool use")
	}
	pending.Store(0) // exclude the initial request without an intent
	var group sync.WaitGroup
	for i := range workers {
		group.Go(func() {
			cmd := exec.CommandContext(t.Context(), bx, "gh", "api", "repos/"+slug, "--jq", fmt.Sprintf(`.full_name + "-%d"`, i))
			cmd.Dir, cmd.Env = work, env
			out, err := cmd.CombinedOutput()
			if err != nil || strings.TrimSpace(string(out)) != fmt.Sprintf("%s-%d", slug, i) {
				t.Errorf("concurrent read %d: %v, output %q", i, err, out)
			}
		})
	}
	group.Wait()
	if got := read(); got.code != 0 || strings.TrimSpace(got.out) != slug {
		t.Fatalf("read after concurrent commands: %+v", got)
	}
	if decisions.Load() != 1 || reads.Load() != workers+1 {
		t.Fatalf("got %d decisions, %d reads", decisions.Load(), reads.Load())
	}
}
