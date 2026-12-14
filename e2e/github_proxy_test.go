//go:build e2e

package e2e_test

import (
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
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/ghproxy/wire"
	"github.com/rot256/agent-oidc-gateway/internal/github"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/tcptest"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

const proxyFixtureToken = "fixture-github-proxy-credential"

func TestNativeGitHubProxy(t *testing.T) {
	gh := os.Getenv("GW_GH_ORACLE")
	if gh == "" {
		t.Skip("set GW_GH_ORACLE to gh 2.107.0")
	}
	if v := runCommand(t, t.TempDir(), nil, gh, "--version"); v.code != 0 || !strings.HasPrefix(v.out, "gh version 2.107.0 ") {
		t.Fatal("expected pinned gh 2.107.0")
	}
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

	const slug = "Acme/widgets"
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

	stopped := make(chan struct{})
	var prs, merges, storage, uploads, calls atomic.Int32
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
			name, password, ok := r.BasicAuth()
			if !ok || name != "x-access-token" || password != proxyFixtureToken {
				t.Error("Git did not receive the gateway credential")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			repoCGI.ServeHTTP(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+proxyFixtureToken {
			t.Error("API did not receive the gateway credential")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		jsonReply := func(v any) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(v)
		}
		switch r.URL.Path {
		case "/repos/" + slug:
			jsonReply(map[string]any{"full_name": slug, "id": 123, "default_branch": "main"})
		case "/repos/Acme/other":
			jsonReply(map[string]any{"full_name": "Acme/other", "id": 124, "default_branch": "main"})
		case "/repos/" + slug + "/releases/tags/v1":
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
			var in struct{ Query string }
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				t.Error("invalid fake GraphQL request")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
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
				prs.Add(1)
				data = map[string]any{"createPullRequest": map[string]any{"pullRequest": pr}}
			case strings.Contains(in.Query, "mergePullRequest"):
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
				data = map[string]any{"repository": map[string]any{"release": nil}}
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
	env := append(runTestEnv(home, fixture.gateway), "PATH="+native+":/usr/bin:/bin", "TMPDIR="+root, "HTTPS_PROXY=http://127.0.0.1:1")
	run := func(dir string, args ...string) commandResult {
		t.Helper()
		got := runCommand(t, dir, env, gw, args...)
		if strings.Contains(got.out+got.err, proxyFixtureToken) {
			t.Fatal("GitHub token was exposed to a native child")
		}
		return got
	}
	if got := runCommand(t, work, append(env, "GW_CLIENT_TOKEN="+enrolled.Token), gw, "init", "--name", "native-github"); got.code != 0 {
		t.Fatalf("enrollment failed: %s", got.err)
	}
	if got := run(work, "run", "gh", "api", "repos/"+slug); got.code == 0 || !strings.Contains(got.err, "gw add github:token") || calls.Load() != 0 {
		t.Fatalf("missing grant was not refused: %+v", got)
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
	for _, command := range [][]string{{"--version"}, {"help", "pr"}, {"pr", "view", "--help"}, {"pr", "view", "-R", slug, "--help"}, {"pr", "view", "--json", "number", "--help"}, {"pr", "view", "--comments", "--help"}} {
		got := run(work, append([]string{"run", "gh"}, command...)...)
		want := runCommand(t, work, env, gh, command...)
		if got != want {
			t.Errorf("local gh %v: got %+v, want %+v", command, got, want)
		}
	}
	for _, command := range [][]string{{"pr", "view", "--json", "--help"}, {"pr", "view", "--", "--help"}} {
		if got := run(work, append([]string{"run", "gh"}, command...)...); got.code != 4 {
			t.Errorf("help token used as a value or positional argument ran locally: %+v", got)
		}
	}
	if got := run(work, "run", "gh", "extension", "list"); got.code != 2 || !strings.Contains(got.err, "supported") {
		t.Errorf("unsupported gh command: %+v", got)
	}
	const warning = "Gives full access to everything the gateway’s GitHub token can reach, as that account."
	caps := run(work, "caps")
	if caps.code != 0 || !strings.Contains(caps.out, "GitHub:Token") || !strings.Contains(caps.out, "Dangerous") || !strings.Contains(caps.out, warning) {
		t.Errorf("capabilities text omits the GitHub token warning")
	}
	jsonCaps := run(work, "caps", "--json")
	var catalog struct {
		Permissions []struct {
			Permission, Label, Description string
			Dangerous                      bool
		}
	}
	if jsonCaps.code != 0 || json.Unmarshal([]byte(jsonCaps.out), &catalog) != nil {
		t.Errorf("capabilities JSON failed: %s", jsonCaps.err)
	}
	var marksToken bool
	for _, p := range catalog.Permissions {
		if p.Permission == githubpolicy.PermToken && p.Label == "GitHub:Token" && p.Dangerous && p.Description == warning {
			marksToken = true
		}
	}
	if !marksToken {
		t.Error("capabilities JSON omits the GitHub token warning")
	}
	fixture.gateway.expect(t, fixture.plain, wire.CheckRoute, "", nil, http.StatusUnauthorized, nil)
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
	grant := fixture.grant(t, githubpolicy.PermToken, "")
	p, err := opened.StartGitHubProxy(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	nativeEnv, err := gwclient.GitHubProxyEnvironment(p, env)
	if err != nil {
		t.Fatal(err)
	}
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
	runGit(checkout, "remote", "add", "local", seed)
	for _, args := range [][]string{
		{"-C", checkout, "ls-remote", "-h", "origin", "refs/heads/main"},
		{"-c", "color.ui=false", "ls-remote", "-b", "https://github.com/" + slug + ".git", "refs/heads/main"},
		{"-C", checkout, "-c", "remote.local.url=" + seed, "ls-remote", "-b", "local", "refs/heads/main"},
	} {
		got := run(work, append([]string{"run", "git"}, args...)...)
		if got.code != 0 || !strings.Contains(got.out, "\t") {
			t.Errorf("git %v: %+v", args, got)
		}
	}
	if err := os.WriteFile(filepath.Join(home, ".gitconfig"), []byte("[url \"https://github.com/\"]\n\tinsteadOf = gh:\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := run(work, "run", "git", "ls-remote", "gh:"+slug+".git", "HEAD"); got.code != 0 || !strings.Contains(got.out, "\tHEAD") {
		t.Errorf("GitHub insteadOf without ambient config in the child: %+v", got)
	}
	runGit(checkout, "remote", "set-url", "origin", "gh:"+slug+".git")
	// Git expands a URL only once. The caller's alias resolves to GitHub;
	// the isolated Git must not apply a different local rewrite to it.
	localRewrite := "url.file://" + seed + ".insteadOf"
	runGit(checkout, "config", localRewrite, "https://github.com/"+slug+".git")
	if got := run(checkout, "run", "git", "fetch", "origin"); got.code != 0 {
		t.Errorf("fetch named remote using insteadOf: %+v", got)
	}
	runGit(checkout, "config", "--unset-all", localRewrite)
	runGit(checkout, "remote", "set-url", "origin", "https://github.com/"+slug+".git")
	for _, args := range [][]string{{"fetch", "--all"}, {"fetch", "--multiple", "origin", "local"}, {"fetch", "-m", "local", "origin"}} {
		before := calls.Load()
		got := run(checkout, append([]string{"run", "git"}, args...)...)
		localRef := runCommand(t, checkout, env, git, "for-each-ref", "refs/remotes/local")
		if got.code != 2 || !strings.Contains(got.err, "mixed") || calls.Load() != before || localRef.out != "" {
			t.Errorf("mixed fetch %v started a leg: %+v, local refs %q", args, got, localRef.out)
		}
		runGit(checkout, "update-ref", "-d", "refs/remotes/local/main")
	}
	for _, repo := range []string{"Acme/other", "github.com/Acme/other", "https://github.com/Acme/other", "https://www.github.com/Acme/other.git/", "ssh://git@github.com/Acme/other.git", "git@github.com:Acme/other.git"} {
		got := runCommand(t, checkout, append(env, "GH_REPO="+repo), gw, "run", "gh", "api", "repos/{owner}/{repo}", "--jq", ".full_name")
		want := runCommand(t, checkout, append(nativeEnv, "GH_REPO="+repo), gh, "api", "repos/{owner}/{repo}", "--jq", ".full_name")
		if got != want || got.code != 0 || strings.TrimSpace(got.out) != "Acme/other" {
			t.Errorf("in checkout %s, GH_REPO=%q: wrapped %+v, native %+v", slug, repo, got, want)
		}
	}
	for _, args := range [][]string{{"-R=" + slug, "pr", "view", "42", "--json", "number"}, {"-R", "https://github.com/" + slug, "pr", "view", "42", "--json", "number"}, {"pr", "view", "42", "--repo=https://github.com/" + slug + ".git", "--json", "number"}} {
		got := run(checkout, append([]string{"run", "gh"}, args...)...)
		if got.code != 0 || strings.TrimSpace(got.out) != `{"number":42}` {
			t.Errorf("gh %v: %+v", args, got)
		}
	}
	clustered := []string{"pr", "view", "42", "-cR=https://github.com/" + slug}
	gotClustered := run(checkout, append([]string{"run", "gh"}, clustered...)...)
	wantClustered := runCommand(t, checkout, nativeEnv, gh, clustered...)
	if gotClustered != wantClustered || gotClustered.code != 0 {
		t.Errorf("clustered repository option: wrapped %+v, native %+v", gotClustered, wantClustered)
	}
	before := calls.Load()
	if got := runCommand(t, checkout, append(env, "GH_REPO=https://example.invalid/Acme/other"), gw, "run", "gh", "api", "repos/{owner}/{repo}"); got.code != 2 || !strings.Contains(got.err, "GH_REPO") || calls.Load() != before {
		t.Errorf("unsupported GH_REPO fell back to the checkout: %+v", got)
	}
	if got := run(checkout, "run", "gh", "pr", "view", "42", "-cR=https://example.invalid/Acme/other", "--json", "number"); got.code != 2 || !strings.Contains(got.err, "--repo") || calls.Load() != before {
		t.Errorf("unsupported short repository selection reached gh: %+v", got)
	}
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
	must(checkout, "run", "gh", "pr", "create", "-R", slug, "--base", "main", "--head", "topic", "--title", "Fixture", "--body", "Fixture")
	must(checkout, "run", "gh", "pr", "merge", "42", "-R", slug, "--merge")
	must(work, "run", "gh", "release", "download", "v1", "-R", slug, "--pattern", "sample.txt")
	b, err := os.ReadFile(filepath.Join(work, "sample.txt"))
	if err != nil || string(b) != "release fixture\n" || storage.Load() != 1 || prs.Load() != 1 || merges.Load() != 1 {
		t.Fatalf("native mutations and download did not reach the fake: %v", err)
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
		if got := runCommand(t, work, append(env, "GW_CLIENT_TOKEN="+enrolled.Token), gw, "init", "--name", "native-standing"); got.code != 0 {
			t.Fatalf("standing agent enrollment: %s", got.err)
		}
		got := runCommand(t, work, env, gw, "run", "gh", "api", "repos/"+slug, "--jq", ".full_name")
		if got.code != 0 || strings.TrimSpace(got.out) != slug {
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
	log := &syncBuffer{}
	logger := auditlog.New(log, 1000)
	access := &config.AccessEntry{Principals: []string{"user:approver"}}
	if standing {
		access = &config.AccessEntry{None: true}
	}
	cfg := enrolled.Config(t, &config.Config{
		Instance:  "github-proxy-e2e",
		Lifetimes: config.LifetimesConfig{LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(time.Hour))}},
		GitHub: githubpolicy.GitHubConfig{
			Token: secret.New(proxyFixtureToken), SSHKey: secret.New("fixture"),
			Identity: githubpolicy.GitIdentity{Name: "Fixture", Email: "fixture@example.invalid"},
		},
		CredentialGroups: map[string][]string{"github-token": {githubpolicy.PermToken}},
		Access: map[string]*config.AccessEntry{
			"github-token":           access,
			config.BuiltinPermRevoke: {Principals: []string{"user:approver"}},
		},
	}, time.Now())
	svc, err := credservice.NewUnlocked(cfg, logger)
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
	srv := &http.Server{Handler: svc.AgentHandler(s.AgentOperations())}
	t.Cleanup(func() { _ = srv.Close() })
	go func() { _ = srv.Serve(ln) }()
	f := lifecycle{pki: pki, agentOrigin: fmt.Sprintf("https://%s", ln.Addr())}
	return &bearerFixture{gateway: f, service: svc, plain: f.agent(t, nil), log: log}
}
