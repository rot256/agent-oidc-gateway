//go:build e2e

package e2e_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/ghproxy"
	"github.com/rot256/agent-oidc-gateway/internal/ghproxy/wire"
	"github.com/rot256/agent-oidc-gateway/internal/github"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/tcptest"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

const proxyFixtureToken = "fixture-github-proxy-credential"
const storedGHFixtureToken = "fixture-gh-hosts-credential"

func nativeGHBinary(t *testing.T) string {
	t.Helper()
	gh := os.Getenv("GW_GH_ORACLE")
	if gh == "" {
		if os.Getenv("GW_REQUIRE_GH_ORACLE") != "" {
			t.Fatal("GW_GH_ORACLE is required")
		}
		t.Skip("set GW_GH_ORACLE to the provisioned gh binary")
	}
	verifyRealGitHubGHOracle(t, gh)
	return gh
}

func TestNativeGitHubProxy(t *testing.T) {
	gh := nativeGHBinary(t)
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	gw := buildRunGW(t, root)
	work, home, native, gitRoot := filepath.Join(root, "work"), filepath.Join(root, "home"), filepath.Join(root, "native"), filepath.Join(root, "git")
	for _, dir := range []string{work, home, native, filepath.Join(gitRoot, "Acme")} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(gh, filepath.Join(native, "gh")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(git, filepath.Join(native, "git")); err != nil {
		t.Fatal(err)
	}

	t.Run("session errors", func(t *testing.T) {
		env := []string{"HOME=" + home, "PATH=" + native + ":/usr/bin:/bin", "TMPDIR=" + root,
			"BX_DIR=" + filepath.Join(work, "not-enrolled"), "GIT_CONFIG_NOSYSTEM=1"}
		for _, args := range [][]string{
			{"run", "gh", "api", "user"},
			{"run", "git", "ls-remote", "https://github.com/Acme/widgets"},
		} {
			got := runCommand(t, work, env, gw, args...)
			if got.code == 0 || !strings.Contains(got.err, `bx run: workspace not found; run "bx init" to enroll`) {
				t.Fatalf("%v did not report the enrollment error: %+v", args, got)
			}
		}
	})

	t.Run("configuration", func(t *testing.T) {
		for _, nesting := range []struct{ name, variable, relativeConfig string }{
			{"explicit", "GH_CONFIG_DIR", "config"},
			{"xdg", "XDG_CONFIG_HOME", "config/gh"},
		} {
			t.Run(nesting.name, func(t *testing.T) {
				check := func(wrapped bool) {
					t.Helper()
					home := t.TempDir()
					cfg := filepath.Join(home, nesting.relativeConfig)
					if err := os.MkdirAll(cfg, 0700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(cfg, "config.yml"), []byte("git_protocol: ssh\neditor: nano\n"), 0600); err != nil {
						t.Fatal(err)
					}
					env := []string{"HOME=" + home, nesting.variable + "=" + filepath.Join(home, "config"), "PATH=" + native + ":/usr/bin:/bin", "TMPDIR=" + root}
					invoke := func(args ...string) commandResult {
						t.Helper()
						if wrapped {
							return runCommand(t, home, env, gw, append([]string{"run", "gh"}, args...)...)
						}
						return runCommand(t, home, env, gh, args...)
					}
					for _, probe := range []struct{ key, value string }{{"git_protocol", "ssh"}, {"editor", "nano"}} {
						if got := invoke("config", "get", probe.key); got.code != 0 || got.out != probe.value+"\n" {
							t.Fatalf("pre-existing %s, wrapped=%t: %+v", probe.key, wrapped, got)
						}
					}
					if got := invoke("config", "set", "git_protocol", "https"); got.code != 0 {
						t.Fatalf("set git_protocol, wrapped=%t: %+v", wrapped, got)
					}
					if got := invoke("config", "get", "git_protocol"); got.code != 0 || got.out != "https\n" {
						t.Fatalf("fresh read of git_protocol, wrapped=%t: %+v", wrapped, got)
					}
					if got := runCommand(t, home, env, gh, "config", "get", "git_protocol"); got.code != 0 || got.out != "https\n" {
						t.Fatalf("native read of persisted git_protocol, wrapped=%t: %+v", wrapped, got)
					}
				}
				check(false)
				check(true)
			})
		}
	})

	const slug, other = "Acme/widgets", "Acme/other"
	seed := filepath.Join(work, "seed")
	runGit := func(dir string, args ...string) {
		t.Helper()
		if got := runCommand(t, dir, []string{"HOME=" + home, "PATH=/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM=1"}, git, args...); got.code != 0 {
			t.Fatalf("fixture git %s failed: %s", args[0], got.err)
		}
	}
	runGit(work, "init", "--initial-branch=main", seed)
	runGit(seed, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "--allow-empty", "-m", "seed")
	runGit(work, "clone", "--bare", seed, filepath.Join(gitRoot, slug+".git"))
	runGit(work, "clone", "--bare", seed, filepath.Join(gitRoot, other+".git"))

	stopped := make(chan struct{})
	draftStarted, draftCanceled := make(chan struct{}), make(chan struct{})
	var prs, merges, storage, uploads, calls, dispatches, lookups atomic.Int32
	var widgetsRequests, otherRequests atomic.Int32
	recordRepo := func(name string) {
		switch name {
		case slug:
			widgetsRequests.Add(1)
		case other:
			otherRequests.Add(1)
		}
	}
	repoCGI := &cgi.Handler{Path: git, Args: []string{"http-backend"}, Env: []string{
		"GIT_PROJECT_ROOT=" + gitRoot, "GIT_HTTP_EXPORT_ALL=1", "REMOTE_USER=fixture", "GIT_CONFIG_NOSYSTEM=1",
	}}
	fake := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path == "/storage/asset" {
			if r.Header.Get("Authorization") != "" || r.URL.Query().Get("sig") != "fixture" {
				t.Error("storage did not receive an anonymous signed request")
			}
			storage.Add(1)
			_, _ = io.WriteString(w, "release fixture\n")
			return
		}
		if strings.Contains(r.URL.Path, ".git/") {
			repo, suffix, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), ".git/")
			recordRepo(repo)
			name, password, ok := r.BasicAuth()
			if !ok || name != "x-access-token" || password != proxyFixtureToken {
				t.Error("Git did not receive Bxtion credential")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			var redirectHost string
			switch repo {
			case "Acme/redirect-same":
				redirectHost = "github.com"
			case "Acme/redirect-other":
				redirectHost = "outside.invalid"
			}
			if redirectHost != "" {
				target := url.URL{Scheme: "https", Host: redirectHost, Path: "/" + slug + ".git/" + suffix, RawQuery: r.URL.RawQuery}
				http.Redirect(w, r, target.String(), http.StatusFound)
				return
			}
			repoCGI.ServeHTTP(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+proxyFixtureToken {
			t.Error("API did not receive Bxtion credential")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		jsonReply := func(v any) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(v)
		}
		switch r.URL.Path {
		case "/repos/" + slug + "/actions/workflows/checks.yml":
			if r.Method != "GET" || r.URL.RawQuery != "" {
				t.Error("unexpected workflow lookup")
			}
			lookups.Add(1)
			jsonReply(map[string]any{"id": 81, "state": "active", "path": ".github/workflows/checks.yml", "name": "Checks"})
		case "/repos/" + slug + "/actions/workflows/81/dispatches":
			var body map[string]any
			if r.Method != "POST" || r.URL.RawQuery != "" || json.NewDecoder(r.Body).Decode(&body) != nil || !reflect.DeepEqual(body, map[string]any{"ref": "dev", "inputs": map[string]any{"suite": "smoke"}, "return_run_details": true}) {
				t.Errorf("unexpected workflow dispatch: %s %v", r.Method, body)
			}
			dispatches.Add(1)
			w.WriteHeader(http.StatusNoContent)
		case "/repos/" + slug:
			recordRepo(slug)
			jsonReply(map[string]any{"full_name": slug, "id": 123, "default_branch": "main"})
		case "/repos/" + other:
			recordRepo(other)
			jsonReply(map[string]any{"full_name": other, "id": 124, "default_branch": "main"})
		case "/repos/Acme/other.git":
			w.WriteHeader(http.StatusNotFound)
		case "/repos/" + slug + "/releases/tags/v1":
			// gh races this published lookup against GraphQL for a draft.
			// Start both so this response deterministically cancels the draft.
			select {
			case <-draftStarted:
			case <-time.After(15 * time.Second):
				t.Error("release draft lookup never reached the fixture")
				w.WriteHeader(http.StatusGatewayTimeout)
				return
			}
			jsonReply(map[string]any{"tag_name": "v1", "assets": []map[string]any{
				{"id": 7, "name": "sample.txt", "url": "https://api.github.com/repos/" + slug + "/releases/assets/7"},
			}})
		case "/repos/" + slug + "/releases/assets/7":
			http.Redirect(w, r, "https://release-assets.githubusercontent.com/storage/asset?sig=fixture", http.StatusFound)
		case "/repos/" + slug + "/releases/7/assets":
			data, err := io.ReadAll(r.Body)
			if r.Method != http.MethodPost || err != nil || string(data) != "upload fixture" {
				t.Error("upload request did not reach GitHub intact")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			uploads.Add(1)
			w.WriteHeader(http.StatusCreated)
		case "/echo":
			w.Header().Set("X-Echo", proxyFixtureToken)
			jsonReply(map[string]string{"echo": proxyFixtureToken})
		case "/stream":
			defer close(stopped)
			_, _ = io.WriteString(w, "ready\n")
			_ = http.NewResponseController(w).Flush()
			<-r.Context().Done()
		case "/graphql":
			var in struct {
				Query     string
				Variables map[string]any
			}
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				t.Error("invalid fake GraphQL request")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			owner, _ := in.Variables["owner"].(string)
			name, _ := in.Variables["repo"].(string)
			if name == "" {
				name, _ = in.Variables["name"].(string)
			}
			recordRepo(owner + "/" + name)
			url := "https://github.com/" + slug + "/pull/42"
			pr := map[string]any{"id": "PR42", "number": 42, "title": "Fixture", "state": "OPEN", "url": url,
				"baseRefName": "main", "headRefName": "topic", "mergeStateStatus": "CLEAN", "isCrossRepository": false}
			var data map[string]any
			switch {
			case strings.Contains(in.Query, "RepositoryInfo"):
				data = map[string]any{"repository": map[string]any{
					"id": "R123", "databaseId": 123, "name": "widgets", "nameWithOwner": slug, "viewerPermission": "ADMIN",
					"owner": map[string]string{"login": "Acme"}, "defaultBranchRef": map[string]string{"name": "main"},
				}}
			case strings.Contains(in.Query, "PullRequestForBranch"):
				data = map[string]any{"repository": map[string]any{"pullRequests": map[string]any{"nodes": []any{}}, "defaultBranchRef": map[string]string{"name": "main"}}}
			case strings.Contains(in.Query, "createPullRequest"):
				input, _ := in.Variables["input"].(map[string]any)
				if r.Method != "POST" || input["repositoryId"] != "R123" || input["baseRefName"] != "main" || input["headRefName"] != "topic" || input["title"] != "Fixture" || input["body"] != "Fixture" {
					t.Errorf("unexpected createPullRequest input: %v", input)
				}
				prs.Add(1)
				data = map[string]any{"createPullRequest": map[string]any{"pullRequest": pr}}
			case strings.Contains(in.Query, "mergePullRequest"):
				input, _ := in.Variables["input"].(map[string]any)
				if r.Method != "POST" || input["pullRequestId"] != "PR42" || input["mergeMethod"] != "MERGE" {
					t.Errorf("unexpected mergePullRequest input: %v", input)
				}
				merges.Add(1)
				data = map[string]any{"mergePullRequest": map[string]string{"clientMutationId": ""}}
			case strings.Contains(in.Query, "PullRequest_fields2"):
				data = map[string]any{"WorkflowRun": map[string]any{"fields": []any{}}}
			case strings.Contains(in.Query, "PullRequest_fields"):
				fields := map[string]any{"fields": []any{}}
				data = map[string]any{"PullRequest": fields, "StatusCheckRollupContextConnection": fields}
			case strings.Contains(in.Query, "PullRequestByNumber"):
				data = map[string]any{"repository": map[string]any{"pullRequest": pr}}
			case strings.Contains(in.Query, "PullRequestProjectItems"):
				data = map[string]any{"repository": map[string]any{"pullRequest": map[string]any{
					"projectItems": map[string]any{"nodes": []any{}, "totalCount": 0},
				}}}
			case strings.Contains(in.Query, "RepositoryReleaseByTag"):
				close(draftStarted)
				select {
				case <-r.Context().Done():
					close(draftCanceled)
				case <-time.After(15 * time.Second):
					t.Error("the published lookup did not cancel its draft lookup")
				}
				return
			default:
				t.Error("unexpected fake GraphQL operation")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			jsonReply(map[string]any{"data": data})
		default:
			t.Errorf("unexpected fake GitHub path %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(fake.Close)

	fixture := newProxyGateway(t, fake, false)
	env := append(runTestEnv(home, fixture.gateway), "PATH="+native+":/usr/bin:/bin", "TMPDIR="+root,
		"HTTPS_PROXY=http://127.0.0.1:1", "GIT_CONFIG_NOSYSTEM=1", "GIT_SSH_COMMAND=false", "GIT_TERMINAL_PROMPT=0")
	run := func(dir string, args ...string) commandResult {
		t.Helper()
		got := runCommand(t, dir, env, gw, args...)
		if strings.Contains(got.out+got.err, proxyFixtureToken) {
			t.Fatal("GitHub token was exposed to a native child")
		}
		return got
	}
	const enrollmentNotice = "bx: enrolled with Bxtion as "
	bootstrapEnv := append(slices.Clone(env), "BX_CLIENT_TOKEN="+enrolled.Token)
	if got := runCommand(t, work, bootstrapEnv, gw, "run", "gh", "--version"); got.code != 0 || got.err != "" {
		t.Fatalf("offline native gh: %+v", got)
	}
	if _, err := os.Lstat(filepath.Join(work, ".bx")); !os.IsNotExist(err) {
		t.Fatalf("offline native gh changed the workspace: %v", err)
	}
	const tokenAdvice = "bx add github:full"
	const scopedAdvice = "bx add github:contents:read=acme/widgets"
	if got := runCommand(t, work, bootstrapEnv, gw, "run", "gh", "api", "repos/"+slug); got.code != 1 ||
		strings.Count(got.err, enrollmentNotice) != 1 || strings.Count(got.err, scopedAdvice) != 1 ||
		strings.Contains(got.err, tokenAdvice) || calls.Load() != 0 {
		t.Fatalf("first native gh request did not enroll and report missing access: %+v", got)
	}
	if got := run(work, "run", "git", "clone", seed, "local-clone"); got.code != 0 {
		t.Errorf("local clone with no GitHub grant: %s", got.err)
	}
	collision := filepath.Join(work, "collision")
	runGit(work, "init", "--initial-branch=main", collision)
	runGit(collision, "remote", "add", "origin", "https://github.com/"+slug+".git")
	runGit(collision, "remote", "add", "local", seed)
	runGit(collision, "clone", "--bare", seed, "origin")
	if got := run(collision, "run", "git", "clone", "origin", "local-without-grant"); got.code != 0 {
		t.Errorf("local clone named like an HTTPS remote, without a grant: %s", got.err)
	}
	if got := run(collision, "run", "git", "ls-remote", "-b", "local"); got.code != 0 || !strings.Contains(got.out, "refs/heads/main") {
		t.Errorf("local ls-remote -b with an HTTPS default: %+v", got)
	}
	if got := run(work, "run", "git", "ls-remote", "https://github.com/"+slug+".git"); got.code == 0 || !strings.Contains(got.err, "bx add github:full") || calls.Load() != 0 {
		t.Fatalf("Git HTTPS request without a grant: %+v", got)
	}
	for _, command := range [][]string{
		{"--version"}, {"help", "pr"}, {"extension", "list"}, {"pr", "view", "--help"},
		{"pr", "view", "-R", slug, "--help"}, {"pr", "view", "--json", "number", "--help"}, {"pr", "view", "--comments", "--help"},
		{"pr", "view", "42", "--json", "number", "--template", "--", "--help"},
		{"pr", "view", "42", "-cR=" + slug, "--help=true"}, {"pr", "view", "42", "--json", "--help"},
	} {
		got := run(work, append([]string{"run", "gh"}, command...)...)
		want := runCommand(t, work, append(env, "GH_TOKEN=offline-fixture"), gh, command...)
		if got != want {
			t.Errorf("local gh %v: got %+v, want %+v", command, got, want)
		}
	}
	testNativeGitLookup(t, env, gw, gh)
	nestedGitEnv := nestedGitExtensionEnv(t, env, work, gw)
	repoURL := "https://github.com/" + slug + ".git"
	markedEnv := append(append([]string(nil), env...), "BX_INTERNAL_NATIVE_GH_GIT=1")
	if got := runCommand(t, collision, markedEnv, gw, "git", "remote", "get-url", "origin"); got.code != 0 ||
		got.out != "ssh://git@bx.invalid/"+slug+".git\n" {
		t.Errorf("the gh marker changed explicit bx git routing: %+v", got)
	}
	if got := runCommand(t, work, markedEnv, gw, "run", "git", "ls-remote", repoURL); got.code == 0 ||
		!strings.Contains(got.err, "bx add github:full") || calls.Load() != 0 {
		t.Errorf("the gh marker changed explicit bx run git authorization: %+v", got)
	}
	checkNestedDenial := func() {
		t.Helper()
		before := calls.Load()
		got := runCommand(t, work, nestedGitEnv, gw, "run", "gh", "fixture-remote", repoURL)
		if got.code != 128 || !strings.Contains(got.err, "403") ||
			strings.Count(got.err, tokenAdvice) != 1 || calls.Load() != before {
			t.Errorf("expected a nested Git 403 with exactly one grant hint: %+v", got)
		}
	}
	beforeNestedAudit := len(fixture.log.String())
	checkNestedDenial()
	var nestedRefusals int
	for _, line := range strings.Split(fixture.log.String()[beforeNestedAudit:], "\n") {
		var event struct {
			Msg, Method, Host, Result string
			Status                    int
		}
		if json.Unmarshal([]byte(line), &event) == nil && event.Msg == "github_proxy_request" &&
			event.Method == http.MethodGet && event.Host == "github.com" &&
			event.Status == http.StatusForbidden && event.Result == "refused" {
			nestedRefusals++
		}
	}
	if nestedRefusals != 1 {
		t.Errorf("outer proxy recorded %d refusals for nested Git, want 1", nestedRefusals)
	}
	summary := run(work, "caps")
	if summary.code != 0 || !strings.Contains(summary.out, "github-native") ||
		strings.Contains(summary.out, "permissions:") || strings.Contains(summary.out, "github:full") {
		t.Errorf("bx caps named capability summary: %+v", summary)
	}
	const warning = "Gives full access to everything Bxtion’s GitHub token can reach, as that account."
	caps := run(work, "caps", "--full")
	if caps.code != 0 || !strings.Contains(caps.out, "\n  github:full — GitHub:Full (Dangerous) - "+warning+"\n") ||
		!strings.Contains(caps.out, "github-native") {
		t.Errorf("bx caps --full omits the targetless token warning or named capability: %+v", caps)
	}
	jsonCaps := run(work, "caps", "--full", "--json")
	var catalog struct {
		Permissions []struct {
			Permission, Label, Description string
			TargetFormat                   string `json:"target_format"`
			Dangerous                      bool
		}
	}
	if jsonCaps.code != 0 || json.Unmarshal([]byte(jsonCaps.out), &catalog) != nil {
		t.Errorf("capabilities JSON failed: %s", jsonCaps.err)
	}
	var marksToken bool
	for _, p := range catalog.Permissions {
		if p.Permission == githubpolicy.PermFull && p.Label == "GitHub:Full" && p.Dangerous && p.Description == warning && p.TargetFormat == "" {
			marksToken = true
		}
	}
	if !marksToken {
		t.Error("capabilities JSON omits the GitHub token warning")
	}
	fixture.gateway.expect(t, fixture.plain, wire.Route+"/check", "", nil, http.StatusNotFound, nil)
	fixture.gateway.expect(t, fixture.plain, wire.Route, "", nil, http.StatusUnauthorized, nil)

	opened, err := gwclient.OpenGatewaySession(t.Context(), gwclient.SessionOptions{Cwd: work, Getenv: func(key string) string {
		for i := len(env) - 1; i >= 0; i-- {
			k, v, _ := strings.Cut(env[i], "=")
			if k == key {
				return v
			}
		}
		return ""
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = opened.Close() })
	fixture.owner = opened.HTTPClient
	grant := fixture.grant(t, githubpolicy.PermFull, "")
	if got := run(work, "caps"); got.code != 0 || !strings.Contains(got.out, "access:\n") || !strings.Contains(got.out, " github:full ") {
		t.Errorf("bx caps does not list the live token grant: %+v", got)
	}
	beforeNested := calls.Load()
	if got := runCommand(t, work, nestedGitEnv, gw, "run", "gh", "fixture-remote", repoURL); got.code != 0 ||
		!strings.Contains(got.out, "\tHEAD") || calls.Load() == beforeNested {
		t.Errorf("nested Git did not use the outer HTTPS transport with a live grant: %+v", got)
	}
	testNativeGitProxyContainment(t, env, work, gw, repoURL, &calls)
	p, err := opened.StartGitHubProxy(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	t.Run("stored token precedence", func(t *testing.T) {
		cfg := t.TempDir()
		if err := os.WriteFile(filepath.Join(cfg, "hosts.yml"), []byte("github.com:\n    user: fixture\n    oauth_token: "+storedGHFixtureToken+"\n"), 0600); err != nil {
			t.Fatal("could not write the synthetic hosts file")
		}
		configEnv := append(env, "GH_CONFIG_DIR="+cfg)
		nativeToken := runCommand(t, work, configEnv, gh, "auth", "token", "--hostname", "github.com")
		if nativeToken.code != 0 || strings.TrimSpace(nativeToken.out) != storedGHFixtureToken {
			t.Fatal("native gh did not read the fixture token from hosts.yml")
		}
		wrappedToken := runCommand(t, work, configEnv, gw, "run", "gh", "auth", "token", "--hostname", "github.com")
		token := strings.TrimSpace(wrappedToken.out)
		if wrappedToken.code != 0 || token != ghproxy.PlaceholderToken {
			t.Fatal("wrapped gh did not select the proxy placeholder")
		}
		before := calls.Load()
		got := runCommand(t, work, configEnv, gw, "run", "gh", "api", "repos/"+slug, "--jq", ".full_name")
		if got.code != 0 || strings.TrimSpace(got.out) != slug || calls.Load() != before+1 {
			t.Fatal("wrapped gh did not read through the token-checking upstream fixture")
		}
		if strings.Contains(got.out+got.err+fixture.log.String(), storedGHFixtureToken) {
			t.Fatal("the stored credential reached child output or the audit log")
		}
	})
	for _, probe := range []struct {
		args []string
		repo string
		want string
	}{
		{[]string{"-R", slug, "pr", "view", "42", "--json", "number"}, "", `{"number":42}`},
		{[]string{"pr", "view", "42", "--json", "number"}, slug, `{"number":42}`},
		{[]string{"api", "repos/{owner}/{repo}", "--jq", ".full_name"}, slug, slug},
	} {
		got := runCommand(t, work, append(env, "GH_REPO="+probe.repo), gw, append([]string{"run", "gh"}, probe.args...)...)
		if got.code != 0 || strings.TrimSpace(got.out) != probe.want {
			t.Errorf("repository selection for gh %v: %+v", probe.args, got)
		}
	}
	must := func(dir string, args ...string) commandResult {
		t.Helper()
		got := run(dir, args...)
		if got.code != 0 {
			t.Fatalf("gw %v: %s", args, got.err)
		}
		return got
	}
	got := must(work, "run", "gh", "api", "repos/"+slug, "--jq", ".full_name")
	if strings.TrimSpace(got.out) != slug {
		t.Fatalf("wrong repository: %q", got.out)
	}
	got = must(work, "run", "gh", "api", "echo?secret=fixture-query-marker", "--include")
	if !strings.Contains(got.out, "[redacted]") {
		t.Fatal("expected redaction in response")
	}

	checkout := filepath.Join(work, "checkout")
	must(work, "run", "git", "clone", "https://github.com/"+slug+".git", checkout)
	if got := run(collision, "run", "git", "clone", "origin", "local-with-grant"); got.code != 0 {
		t.Errorf("local clone named like an HTTPS remote, with a grant: %s", got.err)
	}

	// Configure the native reference independently. Reusing the wrapper's
	// environment builder can make its configuration regressions match.
	reference := func(program string, extra []string) []string {
		base := append(append([]string(nil), env...), extra...)
		if program == "git" {
			return append(base, "GIT_CONFIG_COUNT=2",
				"GIT_CONFIG_KEY_0=http.https://github.com/.proxy", "GIT_CONFIG_VALUE_0="+p.URL,
				"GIT_CONFIG_KEY_1=http.https://github.com/.sslCAInfo", "GIT_CONFIG_VALUE_1="+p.CAPath)
		}
		return append(base, "HTTPS_PROXY="+p.URL, "HTTP_PROXY="+p.URL, "SSL_CERT_FILE="+p.CAPath, "SSL_CERT_DIR="+os.DevNull, "GH_TOKEN="+ghproxy.PlaceholderToken)
	}

	t.Run("native routing parity", func(t *testing.T) {
		counts := func() [3]int32 { return [3]int32{widgetsRequests.Load(), otherRequests.Load(), calls.Load()} }
		compare := func(dir, program string, extra []string, args ...string) ([3]int32, commandResult) {
			t.Helper()
			base := reference(program, extra)
			path := git
			if program == "gh" {
				path = gh
			}
			before := counts()
			want := runCommand(t, dir, base, path, args...)
			middle := counts()
			got := runCommand(t, dir, append(append([]string(nil), env...), extra...), gw, append([]string{"run", program}, args...)...)
			after := counts()
			if strings.Contains(got.out+got.err+want.out+want.err, proxyFixtureToken) {
				t.Fatal("proxy credential reached the child output")
			}
			var direct, via [3]int32
			for i := range direct {
				direct[i], via[i] = middle[i]-before[i], after[i]-middle[i]
			}
			if got != want || via != direct {
				t.Errorf("%s %q: native %+v, requests %v; wrapped %+v, requests %v", program, args, want, direct, got, via)
			}
			return via, got
		}

		cfg := t.TempDir()
		if err := os.WriteFile(filepath.Join(cfg, "config.yml"), []byte("editor: nano\n"), 0600); err != nil {
			t.Fatal(err)
		}
		configEnv := []string{"GH_CONFIG_DIR=" + cfg}
		delta, got := compare(checkout, "gh", configEnv, "config", "get", "editor")
		if got.code != 0 || got.out != "nano\n" || delta[2] != 0 {
			t.Fatal("native comparison did not preserve the caller's gh configuration")
		}
		for _, repo := range []string{
			other, "github.com/" + other, "https://github.com/" + other,
			"https://www.github.com/" + other + ".git/", "ssh://git@github.com/" + other + ".git",
			"git@github.com:" + other + ".git", "https://github.com:8443/" + other,
			"https://github.com/" + other + "?tab=readme", "https://github.com/" + other + "#readme",
			"www.github.com/" + other, other + ".git", "github.com/" + other + ".git",
			other + "/", "https://github.com/" + other + "/extra", "git+https://github.com/" + other + ".git",
			"https://example.invalid/" + other,
		} {
			delta, got := compare(checkout, "gh", []string{"GH_REPO=" + repo}, "api", "repos/{owner}/{repo}", "--jq", ".full_name")
			if repo == other && (delta[0] != 0 || delta[1] != 1 || got.code != 0 || strings.TrimSpace(got.out) != other) {
				t.Errorf("GH_REPO did not select the other repository: %+v, requests %v", got, delta)
			}
		}
		if delta, _ := compare(checkout, "gh", []string{"GH_HOST=example.invalid"}, "api", "repos/"+slug); delta[2] != 0 {
			t.Errorf("a non-GitHub GH_HOST was redirected to GitHub: %v", delta)
		}
		for _, opts := range [][]string{
			{"-R", other}, {"-R=" + other}, {"--repo=" + other}, {"-R", "github.com/" + other},
			{"-R", "https://github.com/" + other}, {"--repo=https://github.com/" + other + ".git"},
			{"-cR=https://github.com/" + other}, {"-R", ""}, {"--repo="}, {"--repo", "example.invalid/" + other},
			{"--repo", "https://github.com/" + other + "/extra"},
			{"--template", "--", "--repo="}, {"--template", "--", "-R", ""},
			{"--template", "--", "--repo", other}, {"--template", "--", "--repo", "https://github.com/" + other + "/extra"},
			{"--template", "--", "--repo", "https://example.invalid/" + other},
		} {
			compare(checkout, "gh", nil, append([]string{"pr", "view", "42", "--json", "number"}, opts...)...)
		}
		compare(checkout, "gh", nil, "-R", other, "pr", "view", "42", "--json", "number")
		compare(checkout, "gh", nil, "-R="+other, "pr", "view", "42", "--json", "number")

		dest := filepath.Join(work, "dest")
		runGit(work, "clone", seed, dest)
		widgetsURL, otherURL := "https://github.com/"+slug+".git", "https://github.com/"+other+".git"
		runGit(dest, "remote", "set-url", "origin", widgetsURL)
		runGit(dest, "remote", "add", "other", otherURL)
		runGit(dest, "remote", "add", "local", seed)
		gitCompare := func(dir string, args ...string) [3]int32 {
			t.Helper()
			delta, _ := compare(dir, "git", nil, args...)
			return delta
		}
		for _, args := range [][]string{
			{"-C", "dest", "ls-remote", "origin", "HEAD"},
			{"-C", dest, "ls-remote", "origin", "HEAD"},
			{"-C", "dest", "-C", "../dest", "ls-remote", "-b", "other"},
			{"-C", "dest", "ls-remote", "--sor", "refname", "other"},
			{"-C", "dest", "ls-remote", "other", "--get-url"},
			{"-C", "dest", "ls-remote", "other", "--help"},
			{"-C", "dest", "ls-remote", "-h", "other"},
			{"-C", "dest", "ls-remote", "--heads", "other"},
			{"-C", "dest", "ls-remote", "--branches", "other"},
			{"-c", "color.ui=false", "ls-remote", widgetsURL, "HEAD"},
			{"-c", "url.https://github.com/.insteadOf=gh:", "ls-remote", "gh:" + other + ".git", "HEAD"},
		} {
			gitCompare(work, args...)
		}
		gitCompare(dest, "-c", "remote.more.url="+otherURL, "ls-remote", "more", "HEAD")
		if err := os.WriteFile(filepath.Join(home, ".gitconfig"), []byte("[url \"https://github.com/\"]\n\tinsteadOf = gh:\n"), 0600); err != nil {
			t.Fatal(err)
		}
		gitCompare(work, "ls-remote", "gh:"+other+".git", "HEAD")
		runGit(dest, "remote", "set-url", "origin", "gh:"+slug+".git")
		runGit(dest, "config", "url.file://"+seed+".insteadOf", widgetsURL)
		gitCompare(dest, "fetch", "--dry-run", "origin")
		runGit(dest, "config", "--unset-all", "url.file://"+seed+".insteadOf")
		runGit(dest, "remote", "set-url", "origin", widgetsURL)

		runGit(dest, "config", "remotes.origin", "other")
		if delta := gitCompare(dest, "fetch", "--dry-run", "origin"); delta[0] == 0 || delta[1] != 0 {
			t.Errorf("plain fetch did not select the remote named origin: %v", delta)
		}
		if delta := gitCompare(dest, "fetch", "--multiple", "--dry-run", "origin"); delta[0] != 0 || delta[1] == 0 {
			t.Errorf("multiple fetch did not select the group named origin: %v", delta)
		}
		runGit(dest, "config", "--unset", "remotes.origin")
		runGit(dest, "config", "remotes.team", "origin other")
		gitCompare(dest, "fetch", "--dry-run", "team")
		gitCompare(dest, "fetch", "--multiple", "--dry-run", "team")
		for _, args := range [][]string{
			{"fetch", "--all", "--dry-run"}, {"fetch", "--multiple", "--dry-run", "origin", "local"},
			{"fetch", "-m", "--dry-run", "local", "origin"}, {"fetch", "--mult", "--dry-run", "origin", "local"},
			{"fetch", "--mult", "--dry-run", "local", "origin"},
			{"-c", "remote.origin.skipFetchAll=true", "-c", "remote.local.skipFetchAll=true", "fetch", "--all", "--dry-run"},
		} {
			gitCompare(dest, args...)
		}
		for _, order := range [][]string{{"origin", "local"}, {"local", "origin"}} {
			runGit(dest, "update-ref", "-d", "refs/remotes/local/main")
			if got := run(dest, "run", "git", "fetch", "--mult", order[0], order[1]); got.code != 0 {
				t.Errorf("mixed fetch failed: %+v", got)
			}
			runGit(dest, "show-ref", "--verify", "refs/remotes/local/main")
		}

		runGit(dest, "config", "branch.main.remote", "other")
		runGit(dest, "config", "branch.main.pushRemote", "other")
		runGit(dest, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "--allow-empty", "-m", "routing check")
		for _, ambig := range []bool{false, true} {
			if ambig {
				runGit(dest, "tag", "main")
			}
			gitCompare(dest, "ls-remote")
			gitCompare(dest, "fetch", "--dry-run")
			if delta := gitCompare(dest, "push", "--dry-run"); delta[0] != 0 || delta[1] == 0 {
				t.Errorf("default push chose the wrong remote, tag present=%v: %v", ambig, delta)
			}
		}
		refspec := "HEAD:refs/heads/routing-check"
		pushRewrite := "url." + otherURL + ".pushInsteadOf"
		assertOtherPush := func(args ...string) {
			t.Helper()
			if delta := gitCompare(dest, args...); delta[0] != 0 || delta[1] == 0 {
				t.Errorf("push did not select Acme/other: %v, requests %v", args, delta)
			}
		}
		for _, configFile := range []string{"--local", "--global"} {
			runGit(dest, "config", configFile, pushRewrite, widgetsURL)
			assertOtherPush("push", "--dry-run", widgetsURL, refspec)
			runGit(dest, "config", configFile, "--unset-all", pushRewrite)
		}
		assertOtherPush("-c", pushRewrite+"="+widgetsURL, "push", "--dry-run", widgetsURL, refspec)
		assertOtherPush("-c", "remote.cli.url="+widgetsURL, "-c", "remote.cli.pushurl="+otherURL, "push", "--dry-run", "cli", refspec)
		runGit(dest, "remote", "set-url", "--push", "origin", otherURL)
		assertOtherPush("push", "--dry-run", "origin", refspec)

		if err := os.MkdirAll(filepath.Join(work, "gh:"+other+".git"), 0700); err != nil {
			t.Fatal(err)
		}
		for i, args := range [][]string{
			{"clone", "gh:" + slug + ".git"}, {"clone", "gh:" + other + ".git"},
			{"clone", "-c", "url.https://github.com/.insteadOf=repo:", "repo:" + other + ".git"},
			{"-c", "url.https://github.com/.insteadOf=repo:", "clone", "repo:" + other + ".git"},
		} {
			target := filepath.Join(work, fmt.Sprintf("clone-parity-%d", i))
			base := reference("git", nil)
			args = append(args, target)
			before := counts()
			want := runCommand(t, work, base, git, args...)
			middle := counts()
			if err := os.RemoveAll(target); err != nil {
				t.Fatal(err)
			}
			got := run(work, append([]string{"run", "git"}, args...)...)
			after := counts()
			for i := range before {
				if after[i]-middle[i] != middle[i]-before[i] {
					t.Errorf("clone selected a different repository: %v", args)
				}
			}
			if got != want || got.code != 0 {
				t.Errorf("clone %v: native %+v, wrapped %+v", args, want, got)
			}
		}

		t.Run("more specific proxy", func(t *testing.T) {
			var bypassed atomic.Int32
			separate, err := ghproxy.Start(t.Context(), time.Now().Add(time.Minute), func(_ context.Context, host string, req *http.Request) (*http.Response, error) {
				if host != wire.GitHost || req.Header.Get("Authorization") != "" || req.Header.Get("Proxy-Authorization") != "" {
					t.Error("non-gateway upstream received authentication")
				}
				bypassed.Add(1)
				return &http.Response{StatusCode: http.StatusForbidden, Body: io.NopCloser(strings.NewReader("no GitHub credentials"))}, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = separate.Close() })
			key := "http." + widgetsURL
			before := counts()
			got := run(dest, "run", "git", "-c", key+".proxy="+separate.URL, "-c", key+".sslCAInfo="+separate.CAPath, "ls-remote", widgetsURL)
			if got.code == 0 || !strings.Contains(got.err, "403") || bypassed.Load() == 0 || before != counts() {
				t.Errorf("more specific proxy did not fail without Bxtion credential: %+v", got)
			}
		})
	})
	must(checkout, "run", "git", "fetch", "origin")
	must(checkout, "run", "git", "fetch")
	runGit(checkout, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "--allow-empty", "-m", "topic")
	must(checkout, "run", "git", "push", "origin", "HEAD:refs/heads/topic")
	bare := filepath.Join(gitRoot, slug+".git")
	wantTip := runCommand(t, checkout, env, git, "rev-parse", "HEAD")
	gotTip := runCommand(t, bare, env, git, "rev-parse", "refs/heads/topic")
	if gotTip.code != 0 || wantTip.code != 0 || gotTip.out != wantTip.out {
		t.Fatalf("fake origin did not store the pushed commit: %s", gotTip.err)
	}
	for _, repo := range []string{slug, other} {
		ref := runCommand(t, filepath.Join(gitRoot, repo+".git"), env, git, "rev-parse", "refs/heads/main")
		seedTip := runCommand(t, seed, env, git, "rev-parse", "HEAD")
		if ref.code != 0 || ref.out != seedTip.out {
			t.Fatalf("unexpected change to %s main: %+v", repo, ref)
		}
	}
	if got := runCommand(t, filepath.Join(gitRoot, other+".git"), env, git, "for-each-ref", "--format=%(refname)", "refs/heads"); got.code != 0 || got.out != "refs/heads/main\n" {
		t.Fatalf("push or dry run changed the other repository: %+v", got)
	}
	must(checkout, "gh", "pr", "create", "-R", slug, "--base", "main", "--head", "topic", "--title", "Fixture", "--body", "Fixture")
	must(checkout, "gh", "pr", "merge", "42", "-R", slug, "--merge")
	must(checkout, "gh", "workflow", "run", "checks.yml", "-R", slug, "--ref", "dev", "-f", "suite=smoke")
	if lookups.Load() != 1 || dispatches.Load() != 1 {
		t.Fatalf("workflow lookups=%d dispatches=%d, want one each", lookups.Load(), dispatches.Load())
	}
	releaseAudit := len(fixture.log.String())
	must(work, "run", "gh", "release", "download", "v1", "-R", slug, "--pattern", "sample.txt")
	b, err := os.ReadFile(filepath.Join(work, "sample.txt"))
	if err != nil || string(b) != "release fixture\n" || storage.Load() != 1 || prs.Load() != 1 || merges.Load() != 1 {
		t.Fatalf("native mutations and download did not reach the fake: %v", err)
	}
	select {
	case <-draftCanceled:
	case <-time.After(5 * time.Second):
		t.Fatal("the draft lookup was still running after the release downloaded")
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		found := false
		for _, line := range strings.Split(fixture.log.String()[releaseAudit:], "\n") {
			var event struct {
				Msg, Method, Path, Result string
				Status                    int
			}
			if json.Unmarshal([]byte(line), &event) == nil && event.Msg == "github_proxy_request" && event.Method == http.MethodPost && event.Path == "/graphql" {
				if event.Result != "interrupted" || event.Status != http.StatusRequestTimeout {
					t.Fatalf("canceled release lookup audit = %d %s, want 408 interrupted", event.Status, event.Result)
				}
				found = true
				break
			}
		}
		if found {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("missing audit for the canceled release lookup")
		}
	}

	client := proxyFixtureClient(t, p.URL, p.CAPath)
	upload, err := client.Post("https://uploads.github.com/repos/"+slug+"/releases/7/assets", "application/octet-stream", strings.NewReader("upload fixture"))
	if err != nil {
		t.Fatal(err)
	}
	_ = upload.Body.Close()
	if upload.StatusCode != http.StatusCreated || uploads.Load() != 1 {
		t.Fatalf("release asset upload status %d", upload.StatusCode)
	}
	idle := proxyFixtureClient(t, p.URL, p.CAPath)
	idleResp, err := idle.Get("https://api.github.com/repos/" + slug)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, idleResp.Body); err != nil {
		t.Fatal(err)
	}
	_ = idleResp.Body.Close()
	if idleResp.StatusCode != http.StatusOK {
		t.Fatalf("idle request status %d", idleResp.StatusCode)
	}
	resp, err := client.Get("https://api.github.com/stream")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var sample [6]byte
	if _, err := io.ReadFull(resp.Body, sample[:]); err != nil {
		t.Fatal(err)
	}
	if string(sample[:]) != "ready\n" {
		t.Fatalf("unexpected first progress frame %q", sample)
	}
	fixture.revoke(t, grant)
	if _, err := io.Copy(io.Discard, resp.Body); err == nil {
		t.Fatal("revocation completed an interrupted response as success")
	}
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("revocation did not stop the upstream stream")
	}
	var reused atomic.Bool
	ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) { reused.Store(info.Reused) },
	})
	next, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/repos/"+slug, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err = idle.Do(next)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !reused.Load() {
		t.Fatalf("revoked proxy returned %d on reused connection=%v", resp.StatusCode, reused.Load())
	}
	checkNestedDenial()
	if log := fixture.log.String(); strings.Contains(log, proxyFixtureToken) || strings.Contains(log, "fixture-query-marker") {
		t.Fatal("GitHub token or query field reached the audit log")
	}
	if !strings.Contains(fixture.log.String(), `"result":"revoked"`) {
		t.Fatal("revocation was not recorded as a terminal outcome")
	}
	if strings.Count(fixture.log.String(), `"path":"/echo"`) != 1 {
		t.Fatal("expected one terminal audit event for the echo request")
	}
	t.Run("explicit standing rule", func(t *testing.T) {
		standing := newProxyGateway(t, fake, true)
		home := t.TempDir()
		work := t.TempDir()
		env := append(runTestEnv(home, standing.gateway), "PATH="+native+":/usr/bin:/bin", "TMPDIR="+root, "HTTPS_PROXY=http://127.0.0.1:1")
		bootstrapEnv := append(slices.Clone(env), "BX_CLIENT_TOKEN="+enrolled.Token)
		first := runCommand(t, work, bootstrapEnv, gw, "run", "git", "ls-remote", repoURL, "HEAD")
		if first.code != 0 || !strings.Contains(first.out, "\tHEAD\n") ||
			strings.Count(first.err, enrollmentNotice) != 1 {
			t.Fatalf("first native HTTPS Git request with standing access: %+v", first)
		}
		got := runCommand(t, work, bootstrapEnv, gw, "run", "gh", "api", "repos/"+slug, "--jq", ".full_name")
		if got.code != 0 || got.err != "" || strings.TrimSpace(got.out) != slug {
			t.Fatalf("named standing grant failed: %+v", got)
		}
	})
	t.Log("pinned gh read, create, merge and signed redirect download; native git clone and push; refusals and mid-stream revocation")
}

func proxyFixtureClient(t *testing.T, proxyURL, caPath string) *http.Client {
	t.Helper()
	proxy, err := url.Parse(proxyURL)
	if err != nil {
		t.Fatal(err)
	}
	pem, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		t.Fatal("proxy certificate missing")
	}
	tr := &http.Transport{Proxy: http.ProxyURL(proxy), TLSClientConfig: &tls.Config{RootCAs: pool}}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
}

func newProxyGateway(t *testing.T, fake *httptest.Server, standing bool) *bearerFixture {
	t.Helper()
	return newConfiguredProxyGateway(t, fake, proxyOptions{standing: standing})
}

type proxyOptions struct {
	standing bool
	observe  func(*http.Request)
	decider  *httptest.Server
}

func newConfiguredProxyGateway(t *testing.T, fake *httptest.Server, opts proxyOptions) *bearerFixture {
	t.Helper()
	log := &syncBuffer{}
	logger := auditlog.New(log, 1000)
	access := &config.AccessEntry{Principals: []string{"user:approver"}}
	if opts.standing {
		access = &config.AccessEntry{None: true}
	}
	cfg := enrolled.Config(t, &config.Config{
		Instance:  "github-proxy-e2e",
		Lifetimes: config.LifetimesConfig{LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(time.Hour))}},
		GitHub: githubpolicy.GitHubConfig{
			Repos: map[string]githubpolicy.RepoPolicy{"acme/widgets": {AllowedBases: []string{"main"}, Dispatches: []githubpolicy.DispatchRule{{WorkflowID: 45, Ref: "dev", Inputs: map[string]string{"suite": "smoke"}}}}},
			Token: secret.New(proxyFixtureToken), SSHKey: secret.New("fixture"),
			Identity: githubpolicy.GitIdentity{Name: "Fixture", Email: "fixture@example.invalid"},
		},
		Capabilities: map[string]config.CapabilityConfig{
			"github-native": {Description: "Use native GitHub tools.", Pairs: []string{githubpolicy.PermFull}},
		},
		CredentialGroups: map[string][]string{
			"github-token":  {githubpolicy.PermFull},
			"github-scoped": {"github:* */*"},
		},
		Access: map[string]*config.AccessEntry{
			"github-token":           access,
			"github-scoped":          {Principals: []string{"user:approver"}},
			config.BuiltinPermRevoke: {Principals: []string{"user:approver"}},
		},
	}, time.Now())
	options := []credservice.ManagerOption{credservice.WithGitHubRepoIdentityResolver(func(ctx context.Context, slug string) (githubpolicy.RepoIdentity, error) {
		id, err := githubrepo.Resolve(ctx, slug)
		return githubpolicy.RepoIdentity{ID: id, DefaultBranch: "main"}, err
	})}
	if d := opts.decider; d != nil {
		cfg.Deciders = map[string]config.DeciderConfig{
			"fixture": {Kind: config.DeciderKindJev, Endpoint: d.URL + "/v1/systemone", Model: "jev-latest", APIKey: secret.New("fixture")},
		}
		cfg.Access["github-scoped"] = &config.AccessEntry{Auto: true, Decider: "fixture"}
		options = append(options, credservice.WithDeciderHTTPClient(d.Client()))
	}
	svc, err := credservice.NewUnlocked(cfg, logger, options...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Close() })
	s := github.NewService(svc, logger, github.WithHTTPClient(fake.Client()), github.WithProxyOrigins(map[string]string{
		wire.APIHost: fake.URL, wire.GitHost: fake.URL, wire.UploadHost: fake.URL,
		"release-assets.githubusercontent.com": fake.URL,
	}))
	t.Cleanup(s.CloseIdleConnections)
	pki := newE2EPKI(t, t.TempDir())
	cert, err := tls.LoadX509KeyPair(pki.leafCertFn, pki.leafKeyFn)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tlsutil.WrapAgent(tcptest.Listen(t), cert, svc.AgentTLSOptions())
	if err != nil {
		t.Fatal(err)
	}
	handler := svc.AgentHandler(s.AgentOperations())
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == wire.Route {
			for _, key := range []string{"Authorization", "Proxy-Authorization", "Cookie"} {
				if len(r.Header.Values(key)) != 0 {
					t.Errorf("%s reached the gateway", key)
				}
			}
			if opts.observe != nil {
				opts.observe(r)
			}
		}
		handler.ServeHTTP(w, r)
	})}
	t.Cleanup(func() { _ = srv.Close() })
	go func() { _ = srv.Serve(ln) }()
	f := lifecycle{pki: pki, agentOrigin: fmt.Sprintf("https://%s", ln.Addr())}
	return &bearerFixture{gateway: f, service: svc, plain: f.agent(t, nil), log: log}
}
