//go:build e2e

package e2e_test

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

// repoGateway is a real Baxter process in front of a fake GitHub that
// knows one repository and an enrolled gw workspace.
type repoGateway struct {
	f      lifecycle
	ui     *http.Client
	gwBin  string
	work   string
	name   string
	env    []string
	upGit  *integrationUpstreamGit
	gwLogs func() string
	// rotateCA rotates Baxter's client CA to a new key, with the same
	// subject name (the default) or, with newName, a new one, and reloads
	// it, as an operator does; existing enrollments stop being accepted.
	rotateCA func(t *testing.T, newName bool)
}

// startRepoGateway starts a Baxter instance whose fake GitHub serves owner/repo,
// spelled as given: like GitHub, both the API and git match the name in any
// case and answer with this spelling. rules are the credential group's
// entries and access its approvers ("none" for approval-free).
func startRepoGateway(t *testing.T, owner, repo, access string, rules ...string) *repoGateway {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Fatalf("git for the bx git tests: %v", err)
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
	configYAML := func(ca *config.AgentIdentityConfig) string {
		return fmt.Sprintf(`# baxter-bootstrap
instance: git-repo-e2e
# baxter-bootstrap
listen: {addr: %q, cert: %q, key: %q}
# baxter-bootstrap
status-page: {addr: %q, cert: %q, key: %q, base-url: %q}
agent:
  https-origin: %q
  ssh-host: 127.0.0.1
  ssh-port: %d
  known-hosts-path: %q
lifetimes: {idle: 1h}
ssh:
  addr: %q
  host-key: %q
  ca-key: %q
github:
  token: %q
  api-base-url: %q
  ssh-key: %q
  ssh-upstream-addr: %q
  host-keys: [%q]
  identity: {name: Fixture Owner, email: owner@example.com}
# baxter-bootstrap
idp:
  issuer: %q
  client-id: gateway-enrollment
  groups-claim: groups
  groups-scope: groups
  username-claim: preferred_username
  username-claim-unique: true
credential-groups:
  git:
%saccess:
  "gateway:sessions": ["idp:ops"]
  "gateway:revoke": ["idp:ops"]
  git: %s
clients:
  test-agent:
    token-hash: %q
`, strings.TrimPrefix(f.agentOrigin, "https://"), f.pki.leafCertFn, f.pki.leafKeyFn,
			strings.TrimPrefix(f.uiOrigin, "https://"), f.pki.leafCertFn, f.pki.leafKeyFn, f.uiOrigin,
			f.agentOrigin, sshPort, knownHosts,
			sshAddr, gwHost.privPEM, gwCA.privPEM,
			ghToken, ghAPI, upGit.owner.privPEM, upGit.addr, upGit.host.pubAuth,
			issuer, group.String(), access, config.HashClientToken(enrolled.Token)) + enrolled.YAML(ca)
	}
	cfgPath := filepath.Join(root, "baxter.yaml")
	writeConfig := func(t *testing.T, ca *config.AgentIdentityConfig) {
		t.Helper()
		plain := configYAML(ca)
		if _, err := config.ParseStrict([]byte(plain)); err != nil {
			t.Fatalf("ParseStrict: %v", err)
		}
		enrolled.WritePrivateFile(t, cfgPath, encryptSOPSConfig(t, []byte(plain), []string{recipient}, nil))
	}
	writeConfig(t, ca)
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
	g.rotateCA = func(t *testing.T, newName bool) {
		t.Helper()
		rotated, err := agentCAWithNewKey(t, ca)
		if err != nil {
			t.Fatal(err)
		}
		if newName {
			renamed, err := agentpki.GenerateCA("Rotated Client CA", time.Now().AddDate(-1, 0, 0), 5*365*24*time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			rotated.CACert, rotated.CAKey = string(renamed.CertPEM), string(renamed.KeyPEM)
			if err := rotated.Validate(); err != nil {
				t.Fatal(err)
			}
		}
		writeConfig(t, rotated)
		if err := proc.signal(syscall.SIGHUP); err != nil {
			t.Fatal(err)
		}
		bootstrap := pki.httpClient(t, "localhost")
		waitForCheck(t, f, bootstrap, enrolled.Token, rotated.SPKIDigest())
		ca = rotated
	}
	init := runSSHBoxCommand(t, work, append(slices.Clone(env), "BX_CLIENT_TOKEN="+enrolled.Token), nil, gwBin, "init")
	if init.code != 0 || init.err != "" {
		t.Fatalf("bx init: %+v", init)
	}
	g.name = extractCLIField(t, init.out, "name: ")
	return g
}

// bx runs gw in the workspace (or in dir, when given) and returns what it
// printed.
func (g *repoGateway) gw(t *testing.T, args ...string) commandResult {
	t.Helper()
	return runSSHBoxCommand(t, g.work, g.env, nil, g.gwBin, args...)
}

func (g *repoGateway) gwIn(t *testing.T, dir string, args ...string) commandResult {
	t.Helper()
	return runSSHBoxCommand(t, dir, g.env, nil, g.gwBin, args...)
}

// approve has the operator approve the pending request that bx add printed.
func (g *repoGateway) approve(t *testing.T, add commandResult) {
	t.Helper()
	if add.code != 10 || add.err != "" {
		t.Fatalf("bx add: %+v", add)
	}
	link := extractCLIField(t, add.out, "approval_url: ")
	id := strings.TrimPrefix(link, g.f.uiOrigin+"/approve/")
	form := loadForm(t, g.ui, link, "/approve/"+id+"/continue")
	if body := submitForm(t, g.ui, g.f.uiOrigin, form, http.StatusOK); !strings.Contains(body, "Access Approved") {
		t.Fatal("approval page did not confirm approval")
	}
	if got := g.gw(t, "wait"); got.code != 0 || !strings.Contains(got.out, "status: approved") {
		t.Fatalf("bx wait: %+v", got)
	}
}

// nativeGitHubMissingRepo runs plain git against an SSH "server" that
// answers as GitHub does for a repository it does not show the key: it
// prints "ERROR: Repository not found." and closes. bx git must print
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
// Baxter's credential (the fake answers 404) is refused by bx add as
// repo_not_found, and under standing access bx git clone, fetch and push
// print what git prints for GitHub's own answer, and bx gh names it.
func TestIntegrationGWGitMissingRepository(t *testing.T) {
	const (
		owner   = "acme"
		missing = owner + "/ghost"
	)
	g := startRepoGateway(t, owner, "widgets", "none",
		"github:contents:read "+owner+"/*", "github:issues:read "+owner+"/*", "github:contents:write "+owner+"/*@agent/{agent}/*")

	add := g.gw(t, "add", "github:contents:read="+missing)
	if add.code != 1 || !strings.Contains(add.err, "(repo_not_found): GitHub repository "+missing+" was not found, or Baxter's GitHub credential cannot access it.") {
		t.Fatalf("bx add of a missing repository: %+v", add)
	}

	clone := g.gw(t, "git", "clone", "https://github.com/"+missing)
	requireCommandResult(t, clone, nativeGitHubMissingRepo(t, g, t.TempDir(), "clone", "git@github.com:"+missing+".git"))
	requireCommandResult(t, clone, commandResult{code: 128, err: "Cloning into 'ghost'...\nERROR: Repository not found.\n" +
		"fatal: Could not read from remote repository.\n\nPlease make sure you have the correct access rights\nand the repository exists.\n"})

	if got := g.gw(t, "git", "clone", "-q", "https://github.com/"+owner+"/widgets"); got.code != 0 {
		t.Fatalf("bx git clone of the known repository: %+v", got)
	}
	dir := filepath.Join(g.work, "widgets")
	remote := "git@github.com:" + missing + ".git"
	fetch := g.gwIn(t, dir, "git", "fetch", remote)
	requireCommandResult(t, fetch, nativeGitHubMissingRepo(t, g, dir, "fetch", remote))
	push := g.gwIn(t, dir, "git", "push", remote, "HEAD:refs/heads/agent/"+g.name+"/x")
	requireCommandResult(t, push, nativeGitHubMissingRepo(t, g, dir, "push", remote, "HEAD:refs/heads/agent/"+g.name+"/x"))
	if fetch.code != 128 || push.code != 128 {
		t.Fatalf("fetch %+v, push %+v: want exit 128", fetch, push)
	}

	if logs := g.gwLogs(); !strings.Contains(logs, `"reason":"repo_not_found"`) || !strings.Contains(logs, `"msg":"github_repo_check_failed"`) {
		t.Fatalf("Baxter log lacks the repo_not_found cause:\n%s", logs)
	}
}

// TestIntegrationGWGitImmediateCloseFails: an upstream that closes the
// connection as soon as the command ends, instead of waiting for the
// client to disconnect as OpenSSH and GitHub do, cannot answer the
// keepalive that confirms its exit status (design.md, "Git exit status"),
// so Baxter reports the clone as failed (255) rather than trusting
// an end of output it cannot tell from a lost connection.
func TestIntegrationGWGitImmediateCloseFails(t *testing.T) {
	const owner = "acme"
	g := startRepoGateway(t, owner, "widgets", "none", "github:contents:read "+owner+"/*")
	if got := g.gw(t, "git", "clone", "-q", "https://github.com/"+owner+"/widgets", "first"); got.code != 0 {
		t.Fatalf("bx git clone from an upstream that waits for the client: %+v", got)
	}
	g.upGit.closeAtOnce.Store(true)
	got := g.gw(t, "git", "clone", "-q", "https://github.com/"+owner+"/widgets", "second")
	if got.code == 0 || !strings.Contains(got.err, "fatal: remote transport reported error") {
		t.Fatalf("bx git clone from an upstream that closes at once: %+v, want git's transport error", got)
	}
	if logs := g.gwLogs(); !strings.Contains(logs, `"exit_status":255`) {
		t.Fatalf("Baxter log lacks the fetch's exit status 255:\n%s", logs)
	}
}

// TestIntegrationUpstreamCloseAtOnceNeverAnswers checks the fixture behind
// TestIntegrationGWGitImmediateCloseFails: in closeAtOnce mode the upstream
// never answers a keepalive sent after the exit status and EOF, as a server
// that has already closed cannot. An answer would be valid confirmation
// under rule 93 and made the clone test flaky.
func TestIntegrationUpstreamCloseAtOnceNeverAnswers(t *testing.T) {
	g := startIntegrationUpstreamGit(t, "acme", "widgets")
	g.closeAtOnce.Store(true)
	for i := range 100 {
		cl, err := ssh.Dial("tcp", g.addr, &ssh.ClientConfig{User: "git", Auth: []ssh.AuthMethod{ssh.PublicKeys(g.owner.signer)}, HostKeyCallback: ssh.FixedHostKey(g.host.signer.PublicKey())})
		if err != nil {
			t.Fatal(err)
		}
		ch, reqs, err := cl.OpenChannel("session", nil)
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := ch.SendRequest("exec", true, ssh.Marshal(struct{ Command string }{"git-upload-pack 'acme/widgets.git'"})); !ok || err != nil {
			t.Fatalf("exec: %v, %v", ok, err)
		}
		_, _ = io.WriteString(ch, "0000")
		_ = ch.CloseWrite()
		_, _ = io.Copy(io.Discard, ch)
		_, _ = io.Copy(io.Discard, ch.Stderr())
		if req := <-reqs; req == nil || req.Type != "exit-status" {
			t.Fatalf("session %d ended with %v, want an exit status", i, req)
		}
		if _, _, err := cl.SendRequest("keepalive@openssh.com", true, nil); err == nil {
			t.Fatalf("session %d: the closeAtOnce upstream answered a keepalive after its exit status and EOF", i)
		}
		_ = cl.Close()
	}
}

// TestIntegrationGWGitMixedCaseRepository follows the owner's report: a
// repository with capitals in its owner and name, granted under GitHub's
// spelling, then cloned, fetched and pushed through bx git. GitHub matches
// names case-insensitively and answers with its own spelling; Baxter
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
				"github:contents:read "+slug, "github:contents:write "+slug+"@agent/{agent}/*")
			add := g.gw(t, "add", "github:contents:read="+slug, "github:contents:write="+slug+"@agent/"+g.name+"/*")
			if tc.access == "none" {
				if add.code != 0 || add.err != "" {
					t.Fatalf("bx add of standing pairs: %+v", add)
				}
			} else {
				g.approve(t, add)
			}
			clone := g.gw(t, "git", "clone", "https://github.com/"+slug)
			requireCommandResult(t, clone, commandResult{err: "Cloning into '" + repo + "'...\n"})
			dir := filepath.Join(g.work, repo)
			if got := g.gwIn(t, dir, "git", "fetch", "origin"); got.code != 0 {
				t.Fatalf("bx git fetch: %+v", got)
			}
			// Any spelling names the same repository, as on GitHub.
			if got := g.gwIn(t, dir, "git", "ls-remote", "git@github.com:"+strings.ToLower(slug)+".git", "refs/heads/main"); got.code != 0 || got.out != g.upGit.mainOID+"\trefs/heads/main\n" {
				t.Fatalf("bx git ls-remote in lowercase: %+v", got)
			}
			if err := os.WriteFile(filepath.Join(dir, "note.txt"), []byte("note\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			for _, args := range [][]string{{"add", "note.txt"}, {"commit", "-q", "-m", "Add a note"}} {
				if got := runSSHBoxCommand(t, dir, g.env, nil, "git", args...); got.code != 0 {
					t.Fatalf("git %v: %+v", args, got)
				}
			}
			if got := g.gwIn(t, dir, "git", "push", "-q", "origin", "HEAD:refs/heads/agent/"+g.name+"/note"); got.code != 0 {
				t.Fatalf("bx git push: %+v", got)
			}
			want := strings.TrimSpace(runSSHBoxCommand(t, dir, g.env, nil, "git", "rev-parse", "HEAD").out)
			if got := strings.TrimSpace(mustIntegrationGit(t, g.upGit.bare, nil, "rev-parse", "refs/heads/agent/"+g.name+"/note")); got != want {
				t.Fatalf("GitHub has agent/%s/note at %s, want %s", g.name, got, want)
			}
			// A second clone starts on main and must fetch the new objects
			// and fast-forward its working tree through the same relay.
			reader := filepath.Join(g.work, "reader")
			if got := g.gw(t, "git", "clone", "--single-branch", "--branch", "main", "https://github.com/"+slug, reader); got.code != 0 {
				t.Fatalf("bx git clone main: %+v", got)
			}
			if got := g.gwIn(t, reader, "git", "pull", "--ff-only", "origin", "agent/"+g.name+"/note"); got.code != 0 {
				t.Fatalf("bx git pull: %+v", got)
			}
			if got := strings.TrimSpace(mustIntegrationGit(t, reader, nil, "rev-parse", "HEAD")); got != want {
				t.Fatalf("pulled HEAD = %s, want %s", got, want)
			}
			if b, err := os.ReadFile(filepath.Join(reader, "note.txt")); err != nil || string(b) != "note\n" {
				t.Fatalf("pulled note.txt = (%q, %v)", b, err)
			}
		})
	}
}

// TestIntegrationGWStaleEnrollment covers a workspace whose enrollment the
// Baxter or gw no longer accepts: after the operator rotates the client CA,
// and when the enrollment was written by another gw version. Every command
// says so and points to bx init, and bx init replaces the enrollment.
func TestIntegrationGWStaleEnrollment(t *testing.T) {
	for _, tc := range []struct {
		name  string
		stale func(t *testing.T, g *repoGateway)
		want  string
	}{
		{
			name:  "client CA rotated under the same name",
			stale: func(t *testing.T, g *repoGateway) { g.rotateCA(t, false) },
			want:  "Baxter no longer accepts this workspace's enrollment (tls: unknown certificate authority); run \"bx init\" to enroll again",
		},
		{
			// Baxter then no longer lists the enrollment's issuer
			// among the CAs it accepts.
			name:  "client CA rotated under a new name",
			stale: func(t *testing.T, g *repoGateway) { g.rotateCA(t, true) },
			want:  "Baxter no longer accepts this workspace's enrollment (tls: unknown certificate authority); run \"bx init\" to enroll again",
		},
		{
			name: "written by another gw version",
			stale: func(t *testing.T, g *repoGateway) {
				// gw v0.2 kept enrollment_expires_at in the record.
				state := filepath.Join(g.work, ".bx")
				current, err := os.ReadFile(filepath.Join(state, "current"))
				if err != nil {
					t.Fatal(err)
				}
				record := filepath.Join(state, "gens", strings.TrimSpace(string(current)), "record.json")
				raw, err := os.ReadFile(record)
				if err != nil {
					t.Fatal(err)
				}
				old := bytes.Replace(raw, []byte("{"), []byte(`{"enrollment_expires_at":"2027-01-01T00:00:00Z",`), 1)
				if err := os.WriteFile(record, old, 0o600); err != nil {
					t.Fatal(err)
				}
			},
			want: "this workspace's enrollment cannot be read (written by another bx version, or damaged); inspect it, or set BX_DIR to a fresh directory and run \"bx init\"",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := startRepoGateway(t, "acme", "widgets", "none", "github:contents:read acme/*")
			tc.stale(t, g)
			for _, cmd := range []string{"caps", "status", "docs"} {
				requireCommandResult(t, g.gw(t, cmd), commandResult{code: 1, err: "bx " + cmd + ": " + tc.want + "\n"})
			}
			if got := g.gw(t, "git", "ls-remote", "git@github.com:acme/widgets.git"); got.code == 0 || !strings.Contains(got.err, tc.want) {
				t.Fatalf("bx git over the stale enrollment: %+v", got)
			}
			init := runSSHBoxCommand(t, g.work, append(slices.Clone(g.env), "BX_CLIENT_TOKEN="+enrolled.Token), nil, g.gwBin, "init")
			if tc.name == "written by another gw version" {
				if init.code != 1 || init.out != "" || !strings.Contains(init.err, tc.want) {
					t.Fatalf("bx init over an unreadable workspace: %+v", init)
				}
				return
			}
			if init.code != 0 || !strings.HasPrefix(init.out, "status: replaced\n") ||
				!strings.Contains(init.err, "bx: Baxter no longer accepts "+g.name) {
				t.Fatalf("bx init over the stale enrollment: %+v", init)
			}
			newName := extractCLIField(t, init.out, "name: ")
			if newName == g.name {
				t.Fatal("replacement reused the original agent name")
			}
			if got := g.gw(t, "caps"); got.code != 0 || !strings.Contains(got.out, "name: "+newName+"\n") {
				t.Fatalf("bx caps after bx init: %+v", got)
			}
		})
	}
}

// TestIntegrationGWInitGuards: bx init checks before it enrolls. A
// workspace already enrolled with this Baxter is left as it is; an
// enrollment with another Baxter, or one in a parent directory's
// workspace, is replaced only with bx init --replace. The second case is
// how a bx init aimed at a test Baxter, run below a workspace without
// BX_DIR, overwrote that workspace's real enrollment.
func TestIntegrationGWInitGuards(t *testing.T) {
	prod := startRepoGateway(t, "acme", "widgets", "none", "github:contents:read acme/*")
	test := startRepoGateway(t, "acme", "widgets", "none", "github:contents:read acme/*")
	withToken := func(env []string) []string { return append(slices.Clone(env), "BX_CLIENT_TOKEN="+enrolled.Token) }
	gwState := filepath.Join(prod.work, ".bx")
	sub := filepath.Join(prod.work, "nested")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}

	again := runSSHBoxCommand(t, prod.work, withToken(prod.env), nil, prod.gwBin, "init")
	if again.code != 0 || again.err != "" || !strings.HasPrefix(again.out, "status: unchanged\nname: "+prod.name+"\n") {
		t.Fatalf("bx init in an enrolled workspace: %+v", again)
	}

	// The test Baxter's gw, run below the workspace without BX_DIR.
	refused := runSSHBoxCommand(t, sub, withToken(test.env), nil, test.gwBin, "init")
	requireCommandResult(t, refused, commandResult{code: 1, err: "bx init: " + gwState + " holds the enrollment " + prod.name + " for " + prod.f.agentOrigin +
		", not for " + test.f.agentOrigin + " (BX_ORIGIN); run \"bx init --replace\" to replace it, or set BX_DIR to a different directory to keep it\n"})
	if got := prod.gw(t, "caps"); got.code != 0 || !strings.Contains(got.out, "name: "+prod.name+"\n") {
		t.Fatalf("the real enrollment after the refused bx init: %+v", got)
	}

	// The real Baxter rotates its client CA: its own bx init, still run
	// from the subdirectory, does not replace the parent's enrollment.
	prod.rotateCA(t, false)
	parent := runSSHBoxCommand(t, sub, withToken(prod.env), nil, prod.gwBin, "init")
	if parent.code != 1 || parent.out != "" || !strings.Contains(parent.err, "parent directory "+gwState) ||
		!strings.Contains(parent.err, `run "bx init --replace"`) {
		t.Fatalf("bx init over a rejected parent enrollment: %+v", parent)
	}
	replaced := runSSHBoxCommand(t, sub, withToken(prod.env), nil, prod.gwBin, "init", "--replace")
	if replaced.code != 0 || !strings.HasPrefix(replaced.out, "status: replaced\n") ||
		extractCLIField(t, replaced.out, "name: ") == prod.name || !strings.Contains(replaced.out, "workspace: "+gwState+"\n") {
		t.Fatalf("bx init --replace from the subdirectory: %+v", replaced)
	}
}
