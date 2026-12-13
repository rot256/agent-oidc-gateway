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
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

// TestIntegrationGWGitGrantEnd runs gw git through the real gateway process
// and checks what an agent sees when its grant ends while a fetch is
// running: the gateway drops the connection, gw git prints OpenSSH's
// "Connection to github.com closed by remote host." and git fails as it does
// when GitHub drops the connection (exit 128), never a fetch that just ends.
func TestIntegrationGWGitGrantEnd(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Fatalf("git for the gw git tests: %v", err)
	}
	const (
		owner   = "acme"
		repo    = "widgets"
		slug    = owner + "/" + repo
		ghToken = "ghp_git_grant_end_fixture"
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

	plain := fmt.Sprintf(`# gateway-bootstrap
instance: git-grant-end-e2e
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
    - "github:contents:read %s"
access:
  "gateway:sessions": ["idp:ops"]
  "gateway:revoke": ["idp:ops"]
  git: ["idp:ops"]
clients:
  test-agent:
    token_hash: %q
`, strings.TrimPrefix(f.agentOrigin, "https://"), f.pki.leafCertFn, f.pki.leafKeyFn,
		strings.TrimPrefix(f.uiOrigin, "https://"), f.pki.leafCertFn, f.pki.leafKeyFn, f.uiOrigin,
		f.agentOrigin, sshPort, knownHosts,
		sshAddr, gwHost.privPEM, gwCA.privPEM,
		ghToken, ghAPI, upGit.owner.privPEM, upGit.addr, upGit.host.pubAuth,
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

	env := append(runTestEnv(home, f), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0")
	// The helpers take the calling (sub)test's t, so a failure fails
	// that test.
	gw := func(t *testing.T, args ...string) commandResult {
		t.Helper()
		return runSSHBoxCommand(t, work, env, nil, gwBin, args...)
	}
	if got := runSSHBoxCommand(t, work, append(slices.Clone(env), "GW_CLIENT_TOKEN="+enrolled.Token), nil, gwBin, "init", "--name", "gitter"); got.code != 0 || got.err != "" {
		t.Fatalf("gw init: %+v", got)
	}
	grant := func(t *testing.T) {
		t.Helper()
		add := gw(t, "add", "github:contents:read="+slug)
		if add.code != 10 || add.err != "" {
			t.Fatalf("gw add: %+v", add)
		}
		link := extractCLIField(t, add.out, "approval_url: ")
		id := strings.TrimPrefix(link, f.uiOrigin+"/approve/")
		form := loadForm(t, ui, link, "/approve/"+id+"/continue")
		if body := submitForm(t, ui, f.uiOrigin, form, http.StatusOK); !strings.Contains(body, "Access Approved") {
			t.Fatal("approval page did not confirm approval")
		}
		if got := gw(t, "wait"); got.code != 0 || !strings.Contains(got.out, "status: approved") {
			t.Fatalf("gw wait: %+v", got)
		}
	}
	remote := "git@github.com:" + slug + ".git"
	grant(t)
	if got := gw(t, "git", "ls-remote", remote, "refs/heads/main"); got.code != 0 || got.out != upGit.mainOID+"\trefs/heads/main\n" {
		t.Fatalf("gw git ls-remote with the grant: %+v", got)
	}
	if got := gw(t, "rm", "--all"); got.code != 0 {
		t.Fatalf("gw rm --all: %+v", got)
	}

	// git's own report of a connection that closed before the server said
	// anything.
	const gitFatal = "fatal: Could not read from remote repository.\n\n" +
		"Please make sure you have the correct access rights\nand the repository exists.\n"
	// GitHub has accepted the fetch (hold), or is still accepting it
	// (holdExec: the gateway's exec request unanswered), when the grant
	// ends; either way the agent sees the connection dropped.
	midFetch := func(t *testing.T, hold *atomic.Bool, end func(*testing.T)) {
		t.Helper()
		hold.Store(true)
		defer hold.Store(false)
		// gw git runs git, which runs gw's SSH helper: run them as a process
		// group, so a stuck run can be killed whole, and bound the wait for
		// the output pipes, which a leftover descendant could hold open.
		cmd := exec.Command(gwBin, "git", "ls-remote", remote)
		var stdout, stderr syncBuffer
		cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = work, env, &stdout, &stderr
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.WaitDelay = 5 * time.Second
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			_ = cmd.Wait()
			close(done)
		}()
		// stop kills the whole group, even when gw (the leader) has
		// exited: a descendant may still be running and holding the
		// output pipes, which WaitDelay lets Wait give up on.
		stop := func() {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Error("gw git ls-remote still running 10s after SIGKILL")
			}
		}
		// Whatever ends the test (a failure in end included), the run
		// does not outlive it.
		t.Cleanup(stop)
		select {
		case <-upGit.held:
		case <-done:
			t.Fatalf("gw git ls-remote ended before GitHub was reached: %q", stderr.String())
		case <-time.After(20 * time.Second):
			stop()
			t.Fatalf("gw git ls-remote did not reach GitHub: %q", stderr.String())
		}
		end(t)
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			stop()
			t.Fatalf("gw git ls-remote survived the grant ending: %q", stderr.String())
		}
		got := commandResult{out: stdout.String(), err: stderr.String(), code: cmd.ProcessState.ExitCode()}
		requireCommandResult(t, got, commandResult{err: "Connection to github.com closed by remote host.\r\n" + gitFatal, code: 128})
		after := gw(t, "git", "ls-remote", remote)
		if after.code == 0 || !strings.Contains(after.err, "run: gw add 'github:contents:read="+slug+"'") {
			t.Fatalf("gw git ls-remote after the grant ended: %+v", after)
		}
	}

	for _, phase := range []struct {
		name string
		hold *atomic.Bool
	}{
		{"during a fetch", &upGit.hold},
		{"while GitHub starts the fetch", &upGit.holdExec},
	} {
		t.Run("human revokes the grant "+phase.name, func(t *testing.T) {
			grant(t)
			midFetch(t, phase.hold, func(t *testing.T) {
				submitForm(t, ui, f.uiOrigin, loadForm(t, ui, f.uiOrigin+"/", "/revoke/grant"), http.StatusOK)
			})
		})
		t.Run("agent removes the grant "+phase.name, func(t *testing.T) {
			grant(t)
			midFetch(t, phase.hold, func(t *testing.T) {
				if got := gw(t, "rm", "--all"); got.code != 0 {
					t.Fatalf("gw rm --all: %+v", got)
				}
			})
		})
	}
}
