//go:build e2e

package e2e_test

import (
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

// repoGateway is a real gateway process in front of a fake GitHub that
// knows one repository, with an enrolled gw workspace named "gitter".
type repoGateway struct {
	f      lifecycle
	ui     *http.Client
	gwBin  string
	work   string
	env    []string
	upGit  *integrationUpstreamGit
	gwLogs func() string
}

// startRepoGateway starts a gateway whose fake GitHub serves owner/repo,
// spelled as given: like GitHub, both the API and git match the name in any
// case and answer with this spelling. rules are the credential group's
// entries and access its approvers ("none" for approval-free).
func startRepoGateway(t *testing.T, owner, repo, access string, rules ...string) *repoGateway {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Fatalf("git for the gw git tests: %v", err)
	}
	const ghToken = "ghp_git_repo_fixture"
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
	ghAPI := startFakeGitHubAPI(t, pki, ghToken, owner, repo, 4242)

	gwHost := makeSSHKeyPair(t)
	gwCA := makeSSHKeyPair(t)
	knownHosts := filepath.Join(root, "known_hosts")
	enrolled.WritePrivateFile(t, knownHosts, []byte(fmt.Sprintf("[127.0.0.1]:%d %s\n", sshPort, gwHost.pubAuth)))
	ca := enrolled.Namespace(t, time.Now())
	identity := agekey.NewX25519(t)
	keyPath := filepath.Join(root, "identity.age")
	enrolled.WritePrivateFile(t, keyPath, []byte(identity.String()+"\n"))
	recipient := identity.Recipient().String()

	var group strings.Builder
	for _, r := range rules {
		fmt.Fprintf(&group, "    - %q\n", r)
	}
	plain := fmt.Sprintf(`# gateway-bootstrap
instance: git-repo-e2e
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
  git:
%saccess:
  "gateway:sessions": ["idp:ops"]
  "gateway:revoke": ["idp:ops"]
  git: %s
clients:
  test-agent:
    token_hash: %q
`, strings.TrimPrefix(f.agentOrigin, "https://"), f.pki.leafCertFn, f.pki.leafKeyFn,
		strings.TrimPrefix(f.uiOrigin, "https://"), f.pki.leafCertFn, f.pki.leafKeyFn, f.uiOrigin,
		f.agentOrigin, sshPort, knownHosts,
		sshAddr, gwHost.privPEM, gwCA.privPEM,
		ghToken, ghAPI, upGit.owner.privPEM, upGit.addr, upGit.host.pubAuth,
		issuer, group.String(), access, config.HashClientToken(enrolled.Token)) + enrolled.YAML(ca)
	if _, err := config.ParseStrict([]byte(plain)); err != nil {
		t.Fatalf("ParseStrict: %v", err)
	}
	cfgPath := filepath.Join(root, "gateway.yaml")
	enrolled.WritePrivateFile(t, cfgPath, encryptSOPSConfig(t, []byte(plain), []string{recipient}, nil))
	proc := startGatewayProcess(t, gatewayBin, f, cfgPath, []string{recipient}, keyPath)
	f.wait(t)
	waitForSSHListener(t, sshAddr)

	ui := pki.httpClient(t, "localhost")
	ui.Jar, _ = cookiejar.New(nil)
	submitForm(t, ui, f.uiOrigin, loadForm(t, ui, f.uiOrigin+"/", "/login"), http.StatusOK)

	env := append(runTestEnv(home, f), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0",
		"GIT_AUTHOR_NAME=Fixture Owner", "GIT_AUTHOR_EMAIL=owner@example.com",
		"GIT_COMMITTER_NAME=Fixture Owner", "GIT_COMMITTER_EMAIL=owner@example.com")
	g := &repoGateway{f: f, ui: ui, gwBin: gwBin, work: work, env: env, upGit: upGit, gwLogs: proc.logs.String}
	if got := runSSHBoxCommand(t, work, append(slices.Clone(env), "GW_CLIENT_TOKEN="+enrolled.Token), nil, gwBin, "init", "--name", "gitter"); got.code != 0 || got.err != "" {
		t.Fatalf("gw init: %+v", got)
	}
	return g
}

// gw runs gw in the workspace (or in dir, when given) and returns what it
// printed.
func (g *repoGateway) gw(t *testing.T, args ...string) commandResult {
	t.Helper()
	return runSSHBoxCommand(t, g.work, g.env, nil, g.gwBin, args...)
}

func (g *repoGateway) gwIn(t *testing.T, dir string, args ...string) commandResult {
	t.Helper()
	return runSSHBoxCommand(t, dir, g.env, nil, g.gwBin, args...)
}

// approve has the operator approve the pending request that gw add printed.
func (g *repoGateway) approve(t *testing.T, add commandResult) {
	t.Helper()
	if add.code != 10 || add.err != "" {
		t.Fatalf("gw add: %+v", add)
	}
	link := extractCLIField(t, add.out, "approval_url: ")
	id := strings.TrimPrefix(link, g.f.uiOrigin+"/approve/")
	form := loadForm(t, g.ui, link, "/approve/"+id+"/continue")
	if body := submitForm(t, g.ui, g.f.uiOrigin, form, http.StatusOK); !strings.Contains(body, "Access Approved") {
		t.Fatal("approval page did not confirm approval")
	}
	if got := g.gw(t, "wait"); got.code != 0 || !strings.Contains(got.out, "status: approved") {
		t.Fatalf("gw wait: %+v", got)
	}
}

// nativeGitHubMissingRepo runs plain git against an SSH "server" that
// answers as GitHub does for a repository it does not show the key: it
// prints "ERROR: Repository not found." and closes. gw git must print
// exactly what git prints then.
func nativeGitHubMissingRepo(t *testing.T, g *repoGateway, dir string, args ...string) commandResult {
	t.Helper()
	ssh := filepath.Join(t.TempDir(), "github-ssh")
	enrolled.WritePrivateFile(t, ssh, []byte("#!/bin/sh\nprintf 'ERROR: Repository not found.\\n' >&2\nexit 1\n"))
	if err := os.Chmod(ssh, 0o700); err != nil {
		t.Fatal(err)
	}
	return runSSHBoxCommand(t, dir, append(slices.Clone(g.env), "GIT_SSH_COMMAND="+ssh), nil, "git", args...)
}

// TestIntegrationGWGitMissingRepository: a repository GitHub does not show
// the gateway's credential (the fake answers 404) is refused by gw add as
// repo_not_found, and under standing access gw git clone, fetch and push
// print what git prints for GitHub's own answer, and gw gh names it.
func TestIntegrationGWGitMissingRepository(t *testing.T) {
	const (
		owner   = "acme"
		missing = owner + "/ghost"
	)
	g := startRepoGateway(t, owner, "widgets", "none",
		"github:read "+owner+"/*", "github:contents:write "+owner+"/*@agent/{agent}/*")

	add := g.gw(t, "add", "github:read="+missing)
	if add.code != 1 || !strings.Contains(add.err, "(repo_not_found): GitHub repository "+missing+" was not found, or the gateway's GitHub credential cannot access it.") {
		t.Fatalf("gw add of a missing repository: %+v", add)
	}

	clone := g.gw(t, "git", "clone", "https://github.com/"+missing)
	requireCommandResult(t, clone, nativeGitHubMissingRepo(t, g, t.TempDir(), "clone", "git@github.com:"+missing+".git"))
	requireCommandResult(t, clone, commandResult{code: 128, err: "Cloning into 'ghost'...\nERROR: Repository not found.\n" +
		"fatal: Could not read from remote repository.\n\nPlease make sure you have the correct access rights\nand the repository exists.\n"})

	if got := g.gw(t, "git", "clone", "-q", "https://github.com/"+owner+"/widgets"); got.code != 0 {
		t.Fatalf("gw git clone of the known repository: %+v", got)
	}
	dir := filepath.Join(g.work, "widgets")
	remote := "git@github.com:" + missing + ".git"
	fetch := g.gwIn(t, dir, "git", "fetch", remote)
	requireCommandResult(t, fetch, nativeGitHubMissingRepo(t, g, dir, "fetch", remote))
	push := g.gwIn(t, dir, "git", "push", remote, "HEAD:refs/heads/agent/gitter/x")
	requireCommandResult(t, push, nativeGitHubMissingRepo(t, g, dir, "push", remote, "HEAD:refs/heads/agent/gitter/x"))
	if fetch.code != 128 || push.code != 128 {
		t.Fatalf("fetch %+v, push %+v: want exit 128", fetch, push)
	}

	view := g.gw(t, "gh", "issue", "view", "1", "-R", missing)
	requireCommandResult(t, view, commandResult{code: 1,
		err: "gw gh: gateway error (404 repo_not_found): GitHub repository not found, or the gateway's GitHub credential cannot access it; check OWNER/REPO\n"})
	if logs := g.gwLogs(); !strings.Contains(logs, `"reason":"repo_not_found"`) || !strings.Contains(logs, `"msg":"github_repo_check_failed"`) {
		t.Fatalf("gateway log lacks the repo_not_found cause:\n%s", logs)
	}
}

// TestIntegrationGWGitMixedCaseRepository follows the owner's report: a
// repository with capitals in its owner and name, granted under GitHub's
// spelling, then cloned, fetched and pushed through gw git. GitHub matches
// names case-insensitively and answers with its own spelling; the gateway
// lowercases grant targets, and refused every such repository as an identity
// mismatch.
func TestIntegrationGWGitMixedCaseRepository(t *testing.T) {
	const (
		owner = "Urmasluhar"
		repo  = "Lattice-proofs-over-Z"
		slug  = owner + "/" + repo
	)
	for _, tc := range []struct {
		name, access string
	}{
		{"approved grant", `["idp:ops"]`},
		{"standing access", "none"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := startRepoGateway(t, owner, repo, tc.access,
				"github:read "+slug, "github:contents:write "+slug+"@agent/{agent}/*")
			add := g.gw(t, "add", "github:read="+slug, "github:contents:write="+slug+"@agent/gitter/*")
			if tc.access == "none" {
				if add.code != 0 || add.err != "" {
					t.Fatalf("gw add of standing pairs: %+v", add)
				}
			} else {
				g.approve(t, add)
			}
			clone := g.gw(t, "git", "clone", "https://github.com/"+slug)
			requireCommandResult(t, clone, commandResult{err: "Cloning into '" + repo + "'...\n"})
			dir := filepath.Join(g.work, repo)
			if got := g.gwIn(t, dir, "git", "fetch", "origin"); got.code != 0 {
				t.Fatalf("gw git fetch: %+v", got)
			}
			// Any spelling names the same repository, as on GitHub.
			if got := g.gwIn(t, dir, "git", "ls-remote", "git@github.com:"+strings.ToLower(slug)+".git", "refs/heads/main"); got.code != 0 || got.out != g.upGit.mainOID+"\trefs/heads/main\n" {
				t.Fatalf("gw git ls-remote in lowercase: %+v", got)
			}
			if err := os.WriteFile(filepath.Join(dir, "note.txt"), []byte("note\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			for _, args := range [][]string{{"add", "note.txt"}, {"commit", "-q", "-m", "Add a note"}} {
				if got := runSSHBoxCommand(t, dir, g.env, nil, "git", args...); got.code != 0 {
					t.Fatalf("git %v: %+v", args, got)
				}
			}
			if got := g.gwIn(t, dir, "git", "push", "-q", "origin", "HEAD:refs/heads/agent/gitter/note"); got.code != 0 {
				t.Fatalf("gw git push: %+v", got)
			}
			want := strings.TrimSpace(runSSHBoxCommand(t, dir, g.env, nil, "git", "rev-parse", "HEAD").out)
			if got := strings.TrimSpace(mustIntegrationGit(t, g.upGit.bare, nil, "rev-parse", "refs/heads/agent/gitter/note")); got != want {
				t.Fatalf("GitHub has agent/gitter/note at %s, want %s", got, want)
			}
		})
	}
}
