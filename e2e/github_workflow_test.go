//go:build e2e

package e2e_test

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

// workflowGitHub models the GitHub REST API the skill's workflow reaches
// as GitHub behaves: repository names match case-insensitively and answer
// with the canonical name, unknown repositories are 404, and a pull request
// needs its head branch to exist in the repository (the upstream git
// server's bare repository). fault, when set, answers matching requests
// first, as GitHub does in a situation such as a rate limit.
type workflowGitHub struct {
	t         *testing.T
	token     string
	canonical string // owner/repo as GitHub spells it
	id        int64
	bare      string
	fault     atomic.Pointer[func(http.ResponseWriter, *http.Request) bool]
	mu        sync.Mutex
	pulls     []map[string]any
}

func (gh *workflowGitHub) setFault(t *testing.T, respond func(http.ResponseWriter, *http.Request) bool) {
	gh.fault.Store(&respond)
	t.Cleanup(func() { gh.fault.Store(nil) })
}

func (gh *workflowGitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reply := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	if r.Header.Get("Authorization") != "Bearer "+gh.token {
		reply(http.StatusUnauthorized, map[string]any{"message": "Bad credentials"})
		return
	}
	if fault := gh.fault.Load(); fault != nil && (*fault)(w, r) {
		return
	}
	repo := map[string]any{"id": gh.id, "full_name": gh.canonical, "default_branch": "main"}
	byID := "/repositories/" + strconv.FormatInt(gh.id, 10)
	switch {
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/repos/"):
		if strings.EqualFold(strings.TrimPrefix(r.URL.Path, "/repos/"), gh.canonical) {
			reply(http.StatusOK, repo)
			return
		}
		reply(http.StatusNotFound, map[string]any{"message": "Not Found", "documentation_url": "https://docs.github.com/rest/repos/repos#get-a-repository"})
	case r.Method == http.MethodGet && r.URL.Path == byID:
		reply(http.StatusOK, repo)
	case r.Method == http.MethodPost && r.URL.Path == byID+"/pulls":
		var in struct {
			Title, Head, Base, Body string
			Draft                   bool
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			reply(http.StatusBadRequest, map[string]any{"message": "Problems parsing JSON"})
			return
		}
		tip, err := exec.Command("git", "-C", gh.bare, "rev-parse", "--verify", "refs/heads/"+in.Head).Output()
		if err != nil {
			reply(http.StatusUnprocessableEntity, map[string]any{"message": "Validation Failed",
				"errors": []any{map[string]any{"resource": "PullRequest", "field": "head", "code": "invalid"}}})
			return
		}
		gh.mu.Lock()
		defer gh.mu.Unlock()
		n := len(gh.pulls) + 1
		pr := map[string]any{"number": n, "title": in.Title, "body": in.Body, "state": "open", "draft": in.Draft,
			"html_url": "https://github.com/" + gh.canonical + "/pull/" + strconv.Itoa(n),
			"head":     map[string]any{"ref": in.Head, "sha": strings.TrimSpace(string(tip)), "repo": repo},
			"base":     map[string]any{"ref": in.Base, "repo": repo}}
		gh.pulls = append(gh.pulls, pr)
		reply(http.StatusCreated, pr)
	case r.Method == http.MethodGet && r.URL.Path == "/rate_limit":
		// The gateway's token scope check at startup and reload; a
		// fine-grained token gets no X-OAuth-Scopes header.
		reply(http.StatusOK, map[string]any{"resources": map[string]any{}})
	default:
		gh.t.Errorf("unexpected GitHub call: %s %s", r.Method, r.URL.Path)
		reply(http.StatusNotFound, map[string]any{"message": "Not Found"})
	}
}

// TestIntegrationSkillWorkflow runs the workflow the agent skill teaches
// (skill/SKILL.md) through the real gateway process, the gw
// binary and models of GitHub's API and git server: gw add for pull
// requests and signing, human approval in the browser form, gw wait, clone,
// an own branch, a signed commit, push, gw gh pr create and gw rm --all.
// Reading and pushing the agent's own branches is standing access, as under
// the usual policy. GitHub spells the repository Acme/Widgets while the
// agent names it in lowercase throughout (gw add, the clone's remote, gw
// gh), as grant targets are lowercased: GitHub matches names in any case.
// It then checks what the agent sees when GitHub rate limits the repository
// lookup that precedes each operation.
func TestIntegrationSkillWorkflow(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Fatalf("git for the gw git tests: %v", err)
	}
	const (
		owner = "acme"
		repo  = "widgets"
		slug  = owner + "/" + repo
		// canonical is the repository as GitHub spells it.
		canonical = "Acme/Widgets"
		ghToken   = "ghp_skill_workflow_fixture"
		repoID    = 4242
	)
	root := t.TempDir()
	work := filepath.Join(root, "work")
	home := filepath.Join(root, "home")
	for _, d := range []string{work, home} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	pki := newE2EPKI(t, t.TempDir())
	f := newLifecycle(t, pki)
	sshPort := f.sshPort(t)
	sshAddr := fmt.Sprintf("127.0.0.1:%d", sshPort)
	issuer := integrationIssuer(t, pki)
	gwBin := buildRunGW(t, root)
	gatewayBin := buildGatewayBinary(t)
	upGit := startIntegrationUpstreamGit(t, owner, repo)
	gh := &workflowGitHub{t: t, token: ghToken, canonical: canonical, id: repoID, bare: upGit.bare}
	srv := httptest.NewUnstartedServer(gh)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pki.leafCert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	gwHost := makeSSHKeyPair(t)
	gwCA := makeSSHKeyPair(t)
	signKey := makeSSHKeyPair(t)
	knownHosts := filepath.Join(root, "known_hosts")
	enrolled.WritePrivateFile(t, knownHosts, []byte(fmt.Sprintf("[127.0.0.1]:%d %s\n", sshPort, gwHost.pubAuth)))
	ca := enrolled.Namespace(t, time.Now())
	identity := agekey.NewX25519(t)
	keyPath := filepath.Join(root, "identity.age")
	enrolled.WritePrivateFile(t, keyPath, []byte(identity.String()+"\n"))
	recipient := identity.Recipient().String()

	plain := fmt.Sprintf(`# gateway-bootstrap
instance: skill-workflow-e2e
# gateway-bootstrap
listen: {addr: %q, cert: %q, key: %q}
# gateway-bootstrap
status_page: {addr: %q, cert: %q, key: %q, base_url: %q}
agent:
  https_origin: %q
  ssh_host: 127.0.0.1
  ssh_port: %d
  known_hosts_path: %q
lifetimes: {idle: 1h}
ssh:
  addr: %q
  host_key: %q
  ca_key: %q
signing:
  key: %q
github:
  token: %q
  api_base_url: %q
  ssh_key: %q
  ssh_upstream_addr: %q
  host_keys: [%q]
  identity: {name: Fixture Owner, email: owner@example.com}
# gateway-bootstrap
idp:
  issuer: %q
  client_id: gateway-enrollment
  groups_claim: groups
  groups_scope: groups
  username_claim: preferred_username
  username_claim_unique: true
credential_groups:
  own-work:
    - "github:contents:read %[21]s"
    - "github:contents:write %[21]s@agent/{agent}/*"
  reviewable:
    - "github:pull-requests:write %[21]s"
    - "sign:commit"
access:
  "gateway:sessions": ["idp:ops"]
  "gateway:revoke": ["idp:ops"]
  own-work: none
  reviewable: ["idp:ops"]
clients:
  test-agent:
    token_hash: %q
`, strings.TrimPrefix(f.agentOrigin, "https://"), f.pki.leafCertFn, f.pki.leafKeyFn,
		strings.TrimPrefix(f.uiOrigin, "https://"), f.pki.leafCertFn, f.pki.leafKeyFn, f.uiOrigin,
		f.agentOrigin, sshPort, knownHosts,
		sshAddr, gwHost.privPEM, gwCA.privPEM,
		signKey.privPEM,
		ghToken, srv.URL, upGit.owner.privPEM, upGit.addr, upGit.host.pubAuth,
		issuer, slug, config.HashClientToken(enrolled.Token)) + enrolled.YAML(ca)
	if _, err := config.ParseStrict([]byte(plain)); err != nil {
		t.Fatalf("ParseStrict: %v", err)
	}
	cfgPath := filepath.Join(root, "gateway.yaml")
	enrolled.WritePrivateFile(t, cfgPath, encryptSOPSConfig(t, []byte(plain), []string{recipient}, nil))
	startGatewayProcess(t, gatewayBin, f, cfgPath, []string{recipient}, keyPath)
	f.wait(t)
	waitForSSHListener(t, sshAddr)

	ui := pki.httpClient(t, "localhost")
	ui.Jar, _ = cookiejar.New(nil)
	submitForm(t, ui, f.uiOrigin, loadForm(t, ui, f.uiOrigin+"/", "/login"), http.StatusOK)

	// The agent's own git configuration: the one-time signing opt-in of
	// references/signing.md and the gateway's commit identity.
	gitConfig := filepath.Join(home, ".gitconfig")
	if err := os.WriteFile(gitConfig, []byte("[user]\n\tname = Fixture Owner\n\temail = owner@example.com\n\tsigningKey = "+
		gwclient.GitSigningKeySentinel+"\n[gpg]\n\tformat = ssh\n[commit]\n\tgpgSign = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := append(runTestEnv(home, f), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+gitConfig, "GIT_TERMINAL_PROMPT=0")
	gw := func(t *testing.T, dir string, args ...string) commandResult {
		t.Helper()
		return runSSHBoxCommand(t, dir, env, nil, gwBin, args...)
	}
	must := func(t *testing.T, dir string, args ...string) commandResult {
		t.Helper()
		res := gw(t, dir, args...)
		if res.code != 0 {
			t.Fatalf("gw %v: exit %d\nstdout:\n%s\nstderr:\n%s", args, res.code, res.out, res.err)
		}
		return res
	}
	init := runSSHBoxCommand(t, work, append(slices.Clone(env), "GW_CLIENT_TOKEN="+enrolled.Token), nil, gwBin, "init")
	if init.code != 0 || init.err != "" {
		t.Fatalf("gw init: %+v", init)
	}
	name := extractCLIField(t, init.out, "name: ")

	// 1. gw add the pairs that need approval; the human approves.
	add := gw(t, work, "add", "github:pull-requests:write="+slug, "sign:commit")
	if add.code != 10 || add.err != "" {
		t.Fatalf("gw add: %+v, want exit 10 (needs approval)", add)
	}
	link := extractCLIField(t, add.out, "approval_url: ")
	id := strings.TrimPrefix(link, f.uiOrigin+"/approve/")
	// The approval rechecks the repository with GitHub. A rate limit, a
	// move or a refusal blocks it with its own reason, never as a
	// different repository, and the request stays pending.
	for _, tc := range []struct {
		status int
		header map[string]string
		want   string
	}{
		{http.StatusTooManyRequests, map[string]string{"Retry-After": "42"}, "GitHub is rate limiting the gateway&#39;s GitHub credential, so the gateway could not check this repository. Try again after 42s."},
		{http.StatusMovedPermanently, map[string]string{"Location": "https://api.github.com/repositories/4242"}, "GitHub reports that this repository was renamed or transferred."},
		{http.StatusForbidden, map[string]string{"X-RateLimit-Remaining": "4999"}, "GitHub refused the gateway&#39;s lookup of this repository"},
	} {
		form := loadForm(t, ui, link, "/approve/"+id+"/continue")
		gh.setFault(t, func(w http.ResponseWriter, r *http.Request) bool {
			if !strings.HasPrefix(r.URL.Path, "/repos/") {
				return false
			}
			for k, v := range tc.header {
				w.Header().Set(k, v)
			}
			w.WriteHeader(tc.status)
			return true
		})
		body := submitForm(t, ui, f.uiOrigin, form, http.StatusConflict)
		gh.fault.Store(nil)
		if !strings.Contains(body, tc.want) || strings.Contains(body, "leads to a different repository") {
			t.Fatalf("approval with GitHub answering %d: page does not say %q, or reports a different repository:\n%s", tc.status, tc.want, body)
		}
	}
	if body := submitForm(t, ui, f.uiOrigin, loadForm(t, ui, link, "/approve/"+id+"/continue"), http.StatusOK); !strings.Contains(body, "Access Approved") {
		t.Fatal("approval page did not confirm approval")
	}
	if got := must(t, work, "wait"); !strings.Contains(got.out, "status: approved") {
		t.Fatalf("gw wait: %+v", got)
	}

	// 2. Clone, branch, commit (signed by the gateway), push, open the PR.
	must(t, work, "git", "clone", "https://github.com/"+slug+".git")
	clone := filepath.Join(work, repo)
	if got := strings.TrimSpace(must(t, clone, "git", "remote", "get-url", "origin").out); !strings.HasSuffix(got, "/"+slug+".git") {
		t.Fatalf("origin = %q, want the lowercase remote", got)
	}
	branch := "agent/" + name + "/fix-typo"
	must(t, clone, "git", "checkout", "-b", branch)
	if err := os.WriteFile(filepath.Join(clone, "README.md"), []byte("hello, widgets\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	must(t, clone, "git", "commit", "-am", "fix: correct typo")
	head := strings.TrimSpace(must(t, clone, "git", "rev-parse", "HEAD").out)
	must(t, clone, "git", "push", "-u", "origin", "HEAD")
	if got := strings.TrimSpace(mustIntegrationGit(t, upGit.bare, nil, "rev-parse", "refs/heads/"+branch)); got != head {
		t.Fatalf("upstream %s = %s, want the pushed commit %s", branch, got, head)
	}
	if commit := mustIntegrationGit(t, upGit.bare, nil, "cat-file", "commit", head); !strings.Contains(commit, "\ngpgsig -----BEGIN SSH SIGNATURE-----\n") {
		t.Fatalf("pushed commit is not signed:\n%s", commit)
	}
	pr := must(t, clone, "gh", "pr", "create", "-R", slug, "--title", "fix: correct typo", "--body", "Fixes a typo.")
	if !strings.Contains(pr.out, "https://github.com/"+canonical+"/pull/1") {
		t.Fatalf("gw gh pr create:\n%s", pr.out)
	}
	gh.mu.Lock()
	if len(gh.pulls) != 1 || gh.pulls[0]["head"].(map[string]any)["ref"] != branch || gh.pulls[0]["head"].(map[string]any)["sha"] != head ||
		gh.pulls[0]["base"].(map[string]any)["ref"] != "main" {
		t.Errorf("pull requests on GitHub: %v, want one from %s at %s into main", gh.pulls, branch, head)
	}
	gh.mu.Unlock()
	must(t, work, "rm", "--all")

	// 3. GitHub rate limits the repository lookup that precedes every
	// operation (here with its primary limit: 403, no requests left, and
	// the reset time). The agent learns it is a rate limit and when to
	// retry, not that GitHub is down or that the repository is not its.
	t.Run("rate limited lookup", func(t *testing.T) {
		reset := time.Now().Add(150 * time.Second)
		gh.setFault(t, func(w http.ResponseWriter, r *http.Request) bool {
			if !strings.HasPrefix(r.URL.Path, "/repos/") {
				return false
			}
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(reset.Unix(), 10))
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{"message": "API rate limit exceeded for installation ID 1.",
				"documentation_url": "https://docs.github.com/rest/overview/rate-limits-for-the-rest-api"})
			return true
		})
		if got := gw(t, clone, "git", "fetch", "origin"); got.code == 0 || !strings.Contains(got.err, "gateway: GitHub is rate limiting the gateway's GitHub credential; retry after ") {
			t.Fatalf("gw git fetch: %+v, want a rate limit with GitHub's retry time", got)
		}
		// The batch is refused for the rate limit (429 with GitHub's wait),
		// not as invalid input.
		add := gw(t, work, "add", "github:pull-requests:write="+slug)
		first, _, _ := strings.Cut(add.err, "\n")
		if add.code == 0 || !strings.HasPrefix(first, "gw add: request rejected; nothing was changed (retry after ") ||
			!strings.Contains(add.err, "pair[0] (rate_limited): GitHub is rate limiting the gateway's GitHub credential, so the gateway could not verify the repository") ||
			!strings.Contains(add.err, "Run the same gw add again after ") {
			t.Fatalf("gw add: %+v, want the batch refused for GitHub's rate limit with its wait", add)
		}
		if m := regexp.MustCompile(`\(retry after (\d+)s\)`).FindStringSubmatch(first); m == nil {
			t.Fatalf("gw add: %q names no retry time", first)
		} else if wait, _ := strconv.Atoi(m[1]); wait < 140 || wait > 151 {
			t.Fatalf("gw add: retry after %ds, want GitHub's reset in about 150s", wait)
		}
		if got := gw(t, clone, "gh", "repo", "view", slug); got.code != 1 || !strings.Contains(got.err, "(429 rate_limited)") || !strings.Contains(got.err, "(retry after ") {
			t.Fatalf("gw gh repo view: %+v, want 429 rate_limited with GitHub's retry time", got)
		}
	})

	// 4. GitHub refuses the lookup outright (403 with requests left: the
	// credential lacks access). The agent learns it is a refusal that a
	// retry will not fix, not an outage to retry.
	t.Run("refused lookup", func(t *testing.T) {
		gh.setFault(t, func(w http.ResponseWriter, r *http.Request) bool {
			if !strings.HasPrefix(r.URL.Path, "/repos/") {
				return false
			}
			w.Header().Set("X-RateLimit-Remaining", "4999")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{"message": "Resource not accessible by integration",
				"documentation_url": "https://docs.github.com/rest/repos/repos#get-a-repository", "status": "403"})
			return true
		})
		if got := gw(t, clone, "git", "fetch", "origin"); got.code == 0 || !strings.Contains(got.err, "gateway: GitHub refused the repository lookup") || strings.Contains(got.err, "; retry\n") {
			t.Fatalf("gw git fetch: %+v, want the refusal named without retry advice", got)
		}
		if got := gw(t, work, "add", "github:pull-requests:write="+slug); got.code == 0 || !strings.Contains(got.err, "pair[0] (upstream_forbidden): GitHub refused the gateway's lookup of the repository") {
			t.Fatalf("gw add: %+v, want the pair refused as upstream_forbidden", got)
		}
		if got := gw(t, clone, "gh", "repo", "view", slug); got.code != 1 || !strings.Contains(got.err, "(403 upstream_forbidden)") {
			t.Fatalf("gw gh repo view: %+v, want 403 upstream_forbidden", got)
		}
	})

	// 5. The repository was renamed or transferred: GitHub redirects the
	// lookup to the repository's new location. The gateway does not follow
	// it, and says why.
	t.Run("renamed repository", func(t *testing.T) {
		gh.setFault(t, func(w http.ResponseWriter, r *http.Request) bool {
			if !strings.HasPrefix(r.URL.Path, "/repos/") {
				return false
			}
			w.Header().Set("Location", "https://api.github.com/repositories/"+strconv.Itoa(repoID))
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusMovedPermanently)
			_ = json.NewEncoder(w).Encode(map[string]any{"message": "Moved Permanently", "url": "https://api.github.com/repositories/" + strconv.Itoa(repoID)})
			return true
		})
		if got := gw(t, clone, "git", "fetch", "origin"); got.code == 0 || !strings.Contains(got.err, "gateway: GitHub reports that this repository was renamed or transferred; use its current name") {
			t.Fatalf("gw git fetch: %+v, want the move named", got)
		}
		if got := gw(t, work, "add", "github:pull-requests:write="+slug); got.code == 0 || !strings.Contains(got.out+got.err, "(repository_moved): GitHub reports that this repository was renamed or transferred.") {
			t.Fatalf("gw add: %+v, want the pair refused as moved", got)
		}
		if got := gw(t, clone, "gh", "repo", "view", slug); got.code != 1 || !strings.Contains(got.err, "(404 repository_moved)") {
			t.Fatalf("gw gh repo view: %+v, want 404 repository_moved", got)
		}
	})

	// The repository is replaced while only a pending request names it:
	// gw add says to clear the pending request (there is no grant to
	// remove), and after gw clear the same add starts a new request.
	t.Run("repository replaced while pending", func(t *testing.T) {
		if got := gw(t, work, "add", "github:pull-requests:write="+slug); got.code != 10 {
			t.Fatalf("gw add: %+v, want a pending request", got)
		}
		gh.setFault(t, func(w http.ResponseWriter, r *http.Request) bool {
			if !strings.HasPrefix(r.URL.Path, "/repos/") {
				return false
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"id": repoID + 1, "full_name": canonical, "default_branch": "main"})
			return true
		})
		got := gw(t, work, "add", "github:pull-requests:write="+slug)
		if got.code == 0 || !strings.Contains(got.err, `clear the pending request with "gw clear" and run "gw add" again`) || strings.Contains(got.err, `"gw rm"`) {
			t.Fatalf("gw add after the replacement: %+v, want advice to clear the pending request", got)
		}
		must(t, work, "clear")
		if got := gw(t, work, "add", "github:pull-requests:write="+slug); got.code != 10 {
			t.Fatalf("gw add after gw clear: %+v, want a new pending request", got)
		}
		must(t, work, "clear")
	})
}
