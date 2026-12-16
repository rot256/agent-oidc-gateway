//go:build e2e

package e2e_test

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/sshtest"
)

// sshBoxRun is a bx ssh or native ssh process started in the background,
// with its stdout read line by line and its stderr collected.
type sshBoxRun struct {
	cmd    *exec.Cmd
	lines  chan string
	stderr *syncBuffer
	done   chan struct{}
	code   int
}

func startSSHBoxRun(t *testing.T, dir string, env []string, name string, args ...string) *sshBoxRun {
	t.Helper()
	return startSSHBoxRunStdin(t, dir, env, nil, name, args...)
}

// startSSHBoxRunStdin is startSSHBoxRun with stdin read from stdin.
func startSSHBoxRunStdin(t *testing.T, dir string, env []string, stdin io.Reader, name string, args ...string) *sshBoxRun {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir, cmd.Env, cmd.Stdin = dir, env, stdin
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	r := &sshBoxRun{cmd: cmd, lines: make(chan string, 1024), stderr: &syncBuffer{}, done: make(chan struct{})}
	cmd.Stderr = r.stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		defer close(r.done)
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			select {
			case r.lines <- sc.Text():
			default:
			}
		}
		_ = cmd.Wait()
		r.code = cmd.ProcessState.ExitCode()
	}()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-r.done
	})
	return r
}

// ready waits for the first stdout line, which the remote loop prints once
// it runs.
func (r *sshBoxRun) ready(t *testing.T) {
	t.Helper()
	select {
	case line := <-r.lines:
		if line != "ready" {
			t.Fatalf("first line %q, want ready (stderr %q)", line, r.stderr.String())
		}
	case <-r.done:
		t.Fatalf("exited with %d before the remote command ran: %q", r.code, r.stderr.String())
	case <-time.After(20 * time.Second):
		t.Fatalf("remote command did not start: %q", r.stderr.String())
	}
}

func (r *sshBoxRun) wait(t *testing.T, within time.Duration) commandResult {
	t.Helper()
	select {
	case <-r.done:
	case <-time.After(within):
		t.Fatalf("still running after %s: %q", within, r.stderr.String())
	}
	return commandResult{err: r.stderr.String(), code: r.code}
}

// TestIntegrationGWSSHBox drives the compiled gw binary as an agent would
// (bx init, bx add ssh:<box>:<account>:exec, approval, bx wait, then
// bx ssh <account>@<box> <command>) through the real Baxter process
// to a real OpenSSH server: the box CI starts as a container
// (SSHGW_E2E_HOST), or a local sshd elsewhere. The box is a real sshd, so
// native OpenSSH logged in directly as the same account is the oracle for
// everything the remote side decides: output, exit status and signals,
// stdin, argument joining, and what happens to remote processes when the
// client goes away.
func TestIntegrationGWSSHBox(t *testing.T) {
	box := sshtest.TargetBox(t)
	nativeSSH, err := exec.LookPath("ssh")
	if err != nil {
		t.Fatalf("native ssh client for the oracle: %v", err)
	}
	boxHost, boxPort, err := net.SplitHostPort(box.Addr)
	if err != nil {
		t.Fatal(err)
	}
	acct := box.User

	root := t.TempDir()
	work := filepath.Join(root, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	pki := newE2EPKI(t, t.TempDir())
	f := newLifecycle(t, pki)
	sshPort := f.sshPort(t)
	sshAddr := fmt.Sprintf("127.0.0.1:%d", sshPort)
	issuer := integrationIssuer(t, pki)
	gwBin := buildRunGW(t, root)
	gatewayBin := buildGatewayBinary(t)

	gwHost := makeSSHKeyPair(t)
	gwCA := makeSSHKeyPair(t)
	staleBoxKey := makeSSHKeyPair(t)
	knownHosts := filepath.Join(root, "known_hosts")
	enrolled.WritePrivateFile(t, knownHosts, []byte(fmt.Sprintf("[127.0.0.1]:%d %s\n", sshPort, gwHost.pubAuth)))
	wrongKnownHosts := filepath.Join(root, "wrong_known_hosts")
	enrolled.WritePrivateFile(t, wrongKnownHosts, []byte(fmt.Sprintf("[127.0.0.1]:%d %s\n", sshPort, staleBoxKey.pubAuth)))

	ca := enrolled.Namespace(t, time.Now())
	ca.MaxIdentityAge = config.Duration(30 * 24 * time.Hour)
	identity := agekey.NewX25519(t)
	keyPath := filepath.Join(root, "identity.age")
	enrolled.WritePrivateFile(t, keyPath, []byte(identity.String()+"\n"))
	recipient := identity.Recipient().String()

	// box is the real server. spare is the same server under another name,
	// never granted; moved pins a host key the server does not have, as
	// after the box's host key changed; down has nothing listening, and the
	// box has no account stranger.
	plain := fmt.Sprintf(`# baxter-bootstrap
instance: ssh-box-e2e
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
github:
  token: ghp_ssh_box_fixture
  api-base-url: %[23]q
  ssh-key: %[21]q
  ssh-upstream-addr: "127.0.0.1:1"
  identity: {name: Fixture Owner, email: owner@example.com}
ssh:
  addr: %[11]q
  host-key: %[12]q
  ca-key: %[13]q
boxes:
  box:
    host: %[14]q
    host-key: %[15]q
    accounts:
      %[16]q: {key: %[17]q}
      other: {key: %[17]q}
      stranger: {key: %[22]q}
  spare:
    host: %[14]q
    host-key: %[15]q
    accounts:
      %[16]q: {key: %[17]q}
  moved:
    host: %[14]q
    host-key: %[18]q
    accounts:
      %[16]q: {key: %[17]q}
  down:
    host: 127.0.0.1:1
    host-key: %[15]q
    accounts:
      %[16]q: {key: %[17]q}
# baxter-bootstrap
idp:
  issuer: %[19]q
  client-id: gateway-enrollment
  groups-claim: groups
  groups-scope: groups
  username-claim: preferred_username
  username-claim-unique: true
credential-groups:
  boxes:
    - "ssh:box:%[16]s:exec"
    - "ssh:box:other:exec"
    - "ssh:spare:%[16]s:exec"
    - "ssh:moved:%[16]s:exec"
    - "ssh:down:%[16]s:exec"
    - "ssh:box:stranger:exec"
access:
  "gateway:sessions": ["idp:ops"]
  "gateway:revoke": ["idp:ops"]
  boxes: ["idp:ops"]
clients:
  test-agent:
    token-hash: %[20]q
`, strings.TrimPrefix(f.agentOrigin, "https://"), f.pki.leafCertFn, f.pki.leafKeyFn,
		strings.TrimPrefix(f.uiOrigin, "https://"), f.pki.leafCertFn, f.pki.leafKeyFn, f.uiOrigin,
		f.agentOrigin, sshPort, knownHosts,
		sshAddr, gwHost.privPEM, gwCA.privPEM,
		box.Addr, box.HostKey, acct, box.PrivateKey, staleBoxKey.pubAuth,
		issuer, config.HashClientToken(enrolled.Token), makeSSHKeyPair(t).privPEM, makeSSHKeyPair(t).privPEM, f.githubOrigin) + enrolled.YAML(ca)
	if _, err := config.ParseStrict([]byte(plain)); err != nil {
		t.Fatalf("ParseStrict: %v", err)
	}
	cfgPath := filepath.Join(root, "baxter.yaml")
	enrolled.WritePrivateFile(t, cfgPath, encryptSOPSConfig(t, []byte(plain), []string{recipient}, nil))
	gateway := startGatewayProcess(t, gatewayBin, f, cfgPath, []string{recipient}, keyPath)
	f.wait(t)
	waitForSSHListener(t, sshAddr)

	ui := pki.httpClient(t, "localhost")
	ui.Jar, _ = cookiejar.New(nil)
	submitForm(t, ui, f.uiOrigin, loadForm(t, ui, f.uiOrigin+"/", "/login"), http.StatusOK)

	env := runTestEnv(root, f)
	gw := func(stdin []byte, args ...string) commandResult {
		t.Helper()
		return runSSHBoxCommand(t, work, env, stdin, gwBin, args...)
	}
	gwSSH := func(stdin []byte, args ...string) commandResult {
		t.Helper()
		return gw(stdin, append([]string{"ssh"}, args...)...)
	}
	// approve approves the request bx add printed; it takes the calling
	// (sub)test's t, so a failure fails that test.
	approve := func(t *testing.T, add commandResult) {
		t.Helper()
		if add.code != 10 || add.err != "" {
			t.Fatalf("bx add: %+v", add)
		}
		link := extractCLIField(t, add.out, "approval_url: ")
		id := strings.TrimPrefix(link, f.uiOrigin+"/approve/")
		form := loadForm(t, ui, link, "/approve/"+id+"/continue")
		if body := submitForm(t, ui, f.uiOrigin, form, http.StatusOK); !strings.Contains(body, "Access Approved") {
			t.Fatal("approval page did not confirm approval")
		}
		if got := runSSHBoxCommand(t, work, env, nil, gwBin, "wait"); got.code != 0 || got.err != "" || !strings.Contains(got.out, "status: approved") {
			t.Fatalf("bx wait: %+v", got)
		}
	}
	// freshGrant removes every grant, then adds and approves the box exec
	// grant (with bx add's extra args), so a subtest does not depend on
	// what earlier subtests left.
	freshGrant := func(t *testing.T, args ...string) {
		t.Helper()
		if got := runSSHBoxCommand(t, work, env, nil, gwBin, "rm", "--all"); got.code != 0 {
			t.Fatalf("bx rm --all: %+v", got)
		}
		approve(t, runSSHBoxCommand(t, work, env, nil, gwBin, append(append([]string{"add"}, args...), "ssh:box:"+acct+":exec")...))
	}

	// The oracle: native OpenSSH logged in directly to the box as acct.
	// dropRelay forwards to the box and can close the connection on the
	// box's side; native ssh through it shows how OpenSSH reports a server
	// that closed the connection.
	dropRelay := startHalfCloseRelay(t, box.Addr)
	_, relayPort, err := net.SplitHostPort(dropRelay.addr)
	if err != nil {
		t.Fatal(err)
	}
	boxKnownHosts := filepath.Join(root, "box_known_hosts")
	enrolled.WritePrivateFile(t, boxKnownHosts, []byte(fmt.Sprintf("[%s]:%s %s\n[127.0.0.1]:%s %s\n", boxHost, boxPort, box.HostKey, relayPort, box.HostKey)))
	nativeHome := filepath.Join(root, "native-home")
	if err := os.Mkdir(nativeHome, 0o700); err != nil {
		t.Fatal(err)
	}
	nativeEnv := []string{"PATH=/usr/bin:/bin", "LC_ALL=C", "HOME=" + nativeHome}
	nativePrefix := []string{
		"-F", "none", "-T",
		"-o", "BatchMode=yes",
		"-o", "IdentitiesOnly=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile=" + boxKnownHosts,
		"-i", box.PrivateKeyFile,
	}
	native := func(stdin []byte, args ...string) commandResult {
		t.Helper()
		return runSSHBoxCommand(t, work, nativeEnv, stdin, nativeSSH, append(slices.Clone(nativePrefix), args...)...)
	}
	nativeArgs := func(remote ...string) []string {
		return append([]string{"-p", boxPort, acct + "@" + boxHost}, remote...)
	}
	gwDest := "box+" + acct + "@127.0.0.1"
	certsIssued := func() int { return strings.Count(gateway.logs.String(), "ssh_certificate_issued") }

	if got := runSSHBoxCommand(t, work, append(slices.Clone(env), "BX_CLIENT_TOKEN="+enrolled.Token), nil, gwBin, "init"); got.code != 0 || got.err != "" {
		t.Fatalf("bx init: %+v", got)
	}

	missing := func(perm, target string) string {
		return "Baxter: access denied: missing " + perm + " " + target + "; run: bx add '" + perm + "=" + target + "'\n"
	}
	boxPerm := "ssh:box:" + acct + ":exec"

	// rsync runs its remote shell as `<rsh> [-l <user>] <host> rsync --server
	// ...`, so a transfer to <acct>@box exercises `bx ssh -l <acct> box ...`.
	rsyncBin, err := exec.LookPath("rsync")
	if err != nil {
		t.Fatalf("rsync for the file transfer tests: %v", err)
	}
	remoteBase := fmt.Sprintf("/tmp/gw-ssh-e2e-%d-%d", os.Getpid(), time.Now().UnixNano())
	t.Cleanup(func() {
		cmd := exec.Command(nativeSSH, append(slices.Clone(nativePrefix), nativeArgs("rm -rf "+remoteBase)...)...)
		cmd.Env = nativeEnv
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("remove %s on the box: %v: %s", remoteBase, err, out)
		}
	})
	gwRsh := gwBin + " ssh"
	nativeRsh := strings.Join(append(append([]string{nativeSSH}, nativePrefix...), "-p", boxPort), " ")
	rsync := func(rsh string, args ...string) commandResult {
		t.Helper()
		e := env
		if rsh == nativeRsh {
			e = nativeEnv
		}
		return runSSHBoxCommand(t, work, e, nil, rsyncBin, append([]string{"-e", rsh}, args...)...)
	}
	gwRemote := func(path string) string { return "box+" + acct + "@127.0.0.1:" + path }
	nativeRemote := func(path string) string { return acct + "@" + boxHost + ":" + path }

	t.Run("no grant names the bx add to run", func(t *testing.T) {
		got := gwSSH(nil, gwDest, "true")
		requireCommandResult(t, got, commandResult{err: missing(boxPerm, "box"), code: 1})
	})

	t.Run("rsync without a grant names the bx add to run", func(t *testing.T) {
		got := rsync(gwRsh, "-a", work+"/", gwRemote(remoteBase+"/nogrant/"))
		// bx ssh exits 1 with Baxter's message; rsync then reports its
		// protocol stream error (12).
		if got.code != 12 || got.out != "" || !strings.HasPrefix(got.err, missing(boxPerm, "box")+"rsync: connection unexpectedly closed") {
			t.Fatalf("rsync without grant: %+v", got)
		}
	})

	approve(t, runSSHBoxCommand(t, work, env, nil, gwBin, "add", "ssh:box:"+acct+":exec", "ssh:moved:"+acct+":exec", "ssh:down:"+acct+":exec", "ssh:box:stranger:exec"))

	t.Run("remote output and status match native ssh", func(t *testing.T) {
		binary := make([]byte, 256*1024)
		for i := range binary {
			binary[i] = byte(i)
		}
		random := make([]byte, 1<<20)
		if _, err := rand.Read(random); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name   string
			stdin  []byte
			remote []string
		}{
			{name: "stdout, stderr and status 0", remote: []string{"printf 'out\\n'; printf 'err\\n' >&2"}},
			{name: "status 3", remote: []string{"printf partial; exit 3"}},
			{name: "status 255", remote: []string{"exit 255"}},
			{name: "status of a nested shell", remote: []string{"sh -c 'exit 44'"}},
			{name: "killed by TERM", remote: []string{"printf before; kill -TERM $$"}},
			{name: "killed by KILL", remote: []string{"kill -KILL $$"}},
			{name: "account and directory", remote: []string{"id -un; pwd"}},
			{name: "arguments joined by spaces", remote: []string{"printf", "'[%s]\\n'", "a  b", "'c  d'", `"$((1+2))"`, "'*'"}},
			{name: "unbalanced quote reaches the remote shell", remote: []string{"echo", "it's"}},
			{name: "empty and dash arguments", remote: []string{"printf", "'<%s>'", "''", "--", "-n"}},
			{name: "binary stdin", stdin: binary, remote: []string{"cat"}},
			{name: "random stdin", stdin: random, remote: []string{"cat; printf end >&2"}},
			{name: "output after stdin EOF", stdin: []byte("x\x00y"), remote: []string{"cat >/dev/null; echo done"}},
			{name: "no stdin read", stdin: random, remote: []string{"echo ignored"}},
			{name: "large stdout and stderr", remote: []string{"yes 0123456789abcdef | head -c 8388608; yes err | head -c 2097152 >&2"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				want := native(tc.stdin, nativeArgs(tc.remote...)...)
				got := gwSSH(tc.stdin, append([]string{gwDest}, tc.remote...)...)
				requireSameSSHResult(t, got, want)
			})
		}
	})

	t.Run("options and URI forms match native ssh", func(t *testing.T) {
		gwPort := strconv.Itoa(sshPort)
		for _, tc := range []struct {
			name            string
			gwArgs, natArgs []string
		}{
			{"-p", []string{"-p", gwPort, gwDest, "id -un"}, []string{"-p", boxPort, acct + "@" + boxHost, "id -un"}},
			{"box name", []string{acct + "@box", "id -un"}, []string{"-p", boxPort, acct + "@" + boxHost, "id -un"}},
			{"-4 -T -p joined", []string{"-4Tp" + gwPort, gwDest, "echo", "four"}, []string{"-4Tp" + boxPort, acct + "@" + boxHost, "echo", "four"}},
			{"options after destination", []string{gwDest, "-4", "-p", gwPort, "echo", "late"}, []string{acct + "@" + boxHost, "-4", "-p", boxPort, "echo", "late"}},
			{"ssh URI with port", []string{"ssh://box%2B" + acct + "@127.0.0.1:" + gwPort, "echo", "uri"}, []string{"ssh://" + acct + "@" + boxHost + ":" + boxPort, "echo", "uri"}},
			{"double dash", []string{"--", gwDest, "printf", "'%s\\n'", "-p", "1"}, []string{"-p", boxPort, "--", acct + "@" + boxHost, "printf", "'%s\\n'", "-p", "1"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				requireCommandResult(t, gwSSH(nil, tc.gwArgs...), native(nil, tc.natArgs...))
			})
		}
	})

	t.Run("rsync matches rsync over native ssh", func(t *testing.T) {
		gwRemote := func(path string) string { return acct + "@box:" + path }
		src := filepath.Join(root, "rsync-src")
		writeRsyncTree(t, src)
		pullGW, pullNative := filepath.Join(root, "pull-gw"), filepath.Join(root, "pull-native")
		// Each step runs over gw and over native ssh into the box's own
		// directory for each; rsync's itemized output and status must match
		// (see sameRsyncResult).
		// The two runs use their own directories; rsync names them in
		// "created directory" lines and errors.
		same := strings.NewReplacer(remoteBase+"/gw", "DIR", remoteBase+"/native", "DIR",
			pullGW, "PULL", pullNative, "PULL", filepath.Join(root, "missing-gw"), "MISSING", filepath.Join(root, "missing-native"), "MISSING")
		both := func(t *testing.T, step string, gwArgs, nativeArgs []string) commandResult {
			t.Helper()
			got := rsync(gwRsh, gwArgs...)
			want := rsync(nativeRsh, nativeArgs...)
			got.out, got.err = same.Replace(got.out), same.Replace(got.err)
			want.out, want.err = same.Replace(want.out), same.Replace(want.err)
			if !sameRsyncResult(got, want) {
				t.Fatalf("%s: rsync over bx ssh %+v, over native ssh %+v", step, got, want)
			}
			return got
		}
		push := func(t *testing.T, step string, extra ...string) {
			t.Helper()
			_ = both(t, step,
				append(append([]string{"-ai", "--delete"}, extra...), src+"/", gwRemote(remoteBase+"/gw/")),
				append(append([]string{"-ai", "--delete"}, extra...), src+"/", nativeRemote(remoteBase+"/native/")))
		}
		pull := func(t *testing.T, step string, extra ...string) {
			t.Helper()
			_ = both(t, step,
				append(append([]string{"-ai", "--delete"}, extra...), gwRemote(remoteBase+"/gw/"), pullGW+"/"),
				append(append([]string{"-ai", "--delete"}, extra...), nativeRemote(remoteBase+"/native/"), pullNative+"/"))
			requireSameTree(t, src, pullGW)
			requireSameTree(t, src, pullNative)
		}
		if got := native(nil, nativeArgs("mkdir -p "+remoteBase)...); got.code != 0 {
			t.Fatalf("mkdir on box: %+v", got)
		}

		push(t, "initial push")
		pull(t, "initial pull")
		push(t, "unchanged push")

		// Deletes, a changed file and a new name with spaces.
		if err := os.Remove(filepath.Join(src, "sub dir", "gone.txt")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(src, "name with spaces.txt"), []byte("changed\n"), 0o640); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(src, "sub dir", "new  file"), []byte("new\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		push(t, "push with deletes")
		pull(t, "pull with deletes")

		// With the box name, -p refers to the upstream port.
		if err := os.WriteFile(filepath.Join(src, "port.txt"), []byte("port\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		got := rsync(gwBin+" ssh -p "+boxPort, "-ai", "--delete", src+"/", gwRemote(remoteBase+"/gw/"))
		want := rsync(nativeRsh, "-ai", "--delete", src+"/", nativeRemote(remoteBase+"/native/"))
		if !sameRsyncResult(got, want) || !strings.Contains(got.out, "<f+++++++++ port.txt\n") {
			t.Fatalf("push with -p: over bx ssh %+v, over native ssh %+v", got, want)
		}

		// Resume a large file cut short on the box. Truncate it in place:
		// replacing it would change the directory's mtime, which rsync then
		// reports or not depending on timing.
		cut := "dd if=/dev/null of=big.bin bs=1 seek=3000000 2>/dev/null"
		for _, dir := range []string{"gw", "native"} {
			if got := native(nil, nativeArgs("cd "+remoteBase+"/"+dir+" && "+cut)...); got.code != 0 {
				t.Fatalf("truncate on box: %+v", got)
			}
		}
		push(t, "resumed push", "--append-verify")
		pull(t, "pull after resume")

		// Failures are rsync's own, passed through unchanged.
		if got := both(t, "missing remote path",
			[]string{"-a", gwRemote(remoteBase + "/missing/"), filepath.Join(root, "missing-gw")},
			[]string{"-a", nativeRemote(remoteBase + "/missing/"), filepath.Join(root, "missing-native")}); got.code == 0 || got.err == "" {
			t.Fatalf("missing remote path: rsync succeeded: %+v", got)
		}
		// A remote receiver that fails exits at once, and rsync prints as
		// much of its report as arrived first: all of it, its first line
		// or nothing, over native ssh as over bx ssh.
		got = rsync(gwRsh, "-a", src+"/", gwRemote("/proc/gw-e2e/"))
		want = rsync(nativeRsh, "-a", src+"/", nativeRemote("/proc/gw-e2e/"))
		mkdirFailed := "rsync: [Receiver] mkdir \"/proc/gw-e2e\" failed: No such file or directory (2)\n"
		if got.code != 11 || !sameRsyncFailure(got, want, mkdirFailed) {
			t.Fatalf("unwritable remote path: rsync over bx ssh %+v, over native ssh %+v", got, want)
		}
	})

	t.Run("scp is refused", func(t *testing.T) {
		// The global install links ssh to gw, which is how scp reaches gw.
		linkDir := filepath.Join(root, "scp-bin")
		if err := os.Mkdir(linkDir, 0o700); err != nil {
			t.Fatal(err)
		}
		sshLink := filepath.Join(linkDir, "ssh")
		if err := os.Symlink(gwBin, sshLink); err != nil {
			t.Fatal(err)
		}
		scpBin, err := exec.LookPath("scp")
		if err != nil {
			t.Fatalf("scp: %v", err)
		}
		file := filepath.Join(root, "scp-file")
		if err := os.WriteFile(file, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		scp := func(args ...string) commandResult {
			t.Helper()
			return runSSHBoxCommand(t, work, env, nil, scpBin, args...)
		}
		subsystem := "bx ssh: " + gwclient.ErrSSHSubsystemRefused.Error() + "\n"
		for _, tc := range []struct {
			name string
			args []string
			want commandResult
		}{
			{"SFTP upload", []string{"-S", sshLink, file, gwRemote(remoteBase + "/scp")}, commandResult{err: subsystem + scpBin + ": Connection closed\r\n", code: 255}},
			{"SFTP download", []string{"-S", sshLink, gwRemote("/etc/hostname"), file + ".back"}, commandResult{err: subsystem + scpBin + ": Connection closed\r\n", code: 255}},
			{"scp protocol", []string{"-O", "-S", sshLink, file, gwRemote(remoteBase + "/scp")}, commandResult{err: "bx ssh: unsupported Baxter flag -x\nlost connection\n", code: 1}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				requireCommandResult(t, scp(tc.args...), tc.want)
			})
		}
		// scp runs -S as one program name, so "bx ssh" is not found; scp
		// then ends one of two ways, depending on which it notices first.
		t.Run("remote shell given with arguments", func(t *testing.T) {
			got := scp("-S", "bx ssh", file, gwRemote(remoteBase+"/scp"))
			notFound := "bx ssh: No such file or directory\n"
			if got != (commandResult{err: notFound + scpBin + ": Connection closed\r\n", code: 255}) &&
				got != (commandResult{err: notFound + "lost connection\n", code: 1}) {
				t.Fatalf("scp -S 'bx ssh': %+v", got)
			}
		})
		// Plain scp runs the system ssh by its absolute path, so gw's ssh
		// link first on PATH does not bring it to gw.
		t.Run("plain scp does not run gw", func(t *testing.T) {
			before := certsIssued()
			linkFirst := append(slices.Clone(env), "PATH="+linkDir+":/usr/bin:/bin")
			got := runSSHBoxCommand(t, work, linkFirst, nil, scpBin, "-o", "BatchMode=yes", file, gwRemote(remoteBase+"/scp"))
			if got.code == 0 || strings.Contains(got.err, "bx ssh") || certsIssued() != before {
				t.Fatalf("plain scp: %+v, %d SSH certificates minted; want a failure without gw", got, certsIssued()-before)
			}
		})
		if got := native(nil, nativeArgs("test ! -e "+remoteBase+"/scp")...); got.code != 0 {
			t.Fatalf("scp wrote to the box: %+v", got)
		}
	})

	t.Run("refusals", func(t *testing.T) {
		before := certsIssued()
		for _, tc := range []struct {
			name string
			args []string
			want string
		}{
			{"PTY", []string{"-t", gwDest, "true"}, "bx ssh: unsupported Baxter flag -t\n"},
			{"forced PTY", []string{"-tt", gwDest, "true"}, "bx ssh: unsupported Baxter flag -t\n"},
			{"local forwarding", []string{"-L", "8080:localhost:80", gwDest, "true"}, "bx ssh: unsupported Baxter flag -L\n"},
			{"remote forwarding", []string{"-R", "8080:localhost:80", gwDest, "true"}, "bx ssh: unsupported Baxter flag -R\n"},
			{"dynamic forwarding", []string{"-D", "1080", gwDest, "true"}, "bx ssh: unsupported Baxter flag -D\n"},
			{"shell", []string{gwDest}, "bx ssh: a remote command is required for SSH through Baxter (interactive shells are not supported)\n"},
			{"other port", []string{"-p", "1", gwDest, "true"}, fmt.Sprintf("bx ssh: requested port 1 does not match Baxter SSH port %d\n", sshPort)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				requireCommandResult(t, gwSSH(nil, tc.args...), commandResult{err: tc.want, code: 255})
			})
		}
		if after := certsIssued(); after != before {
			t.Fatalf("refused invocations minted %d SSH certificates", after-before)
		}

		t.Run("ungranted account", func(t *testing.T) {
			got := gwSSH(nil, "box+other@127.0.0.1", "true")
			requireCommandResult(t, got, commandResult{err: missing("ssh:box:other:exec", "box"), code: 1})
		})
		t.Run("ungranted box", func(t *testing.T) {
			got := gwSSH(nil, "spare+"+acct+"@127.0.0.1", "true")
			requireCommandResult(t, got, commandResult{err: missing("ssh:spare:"+acct+":exec", "spare"), code: 1})
		})
		t.Run("unconfigured box", func(t *testing.T) {
			got := gwSSH(nil, "nowhere+"+acct+"@127.0.0.1", "true")
			want := "nowhere+" + acct + "@127.0.0.1: Permission denied (publickey).\r\n" +
				"bx ssh: check the destination and account (<box>+<account>@<host>; run \"bx caps --full\" to list boxes)\n"
			requireCommandResult(t, got, commandResult{err: want, code: 255})
		})
		// Baxter cannot reach or log in to the box: the command does
		// not run, stderr names the reason and a log id, and the exit
		// status is 255, as ssh's own connection errors. Baxter log
		// line with that id keeps the underlying error.
		upstreamFailure := func(t *testing.T, got commandResult, want, stage string) {
			t.Helper()
			m := regexp.MustCompile(`^(.*) \(log ([0-9a-f]{8})\)\n$`).FindStringSubmatch(got.err)
			if got.code != 255 || got.out != "" || m == nil || m[1] != want {
				t.Fatalf("got %+v, want stderr %q (log <id>) and exit 255", got, want)
			}
			// os/exec copies Baxter's logs asynchronously. Wait for
			// the complete line that matches the log ID seen by the agent.
			logID := `"log_id":"` + m[2] + `"`
			deadline := time.Now().Add(5 * time.Second)
			var line string
			for {
				for l := range strings.SplitSeq(gateway.logs.String(), "\n") {
					if strings.Contains(l, logID) && strings.HasSuffix(l, "}") {
						line = l
						break
					}
				}
				if line != "" || !time.Now().Before(deadline) {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if !strings.Contains(line, `"msg":"ssh_upstream_failed"`) || !strings.Contains(line, `"stage":"`+stage+`"`) || !strings.Contains(line, `"error":"`) {
				t.Fatalf("Baxter log line for log id %s: %q", m[2], line)
			}
		}
		t.Run("changed box host key", func(t *testing.T) {
			got := gwSSH(nil, "moved+"+acct+"@127.0.0.1", "touch moved-ran")
			upstreamFailure(t, got, "Baxter: could not connect to box moved: its host key does not match Baxter's configuration", "hostkey_mismatch")
		})
		t.Run("box down", func(t *testing.T) {
			got := gwSSH(nil, "down+"+acct+"@127.0.0.1", "true")
			upstreamFailure(t, got, "Baxter: could not connect to box down: the box is unreachable", "dial")
		})
		t.Run("box refuses the login", func(t *testing.T) {
			got := gwSSH(nil, "box+stranger@127.0.0.1", "true")
			upstreamFailure(t, got, "Baxter: could not connect to box box: the box refused the login as stranger", "auth")
		})
		t.Run("rsync to a box cannot reach", func(t *testing.T) {
			// rsync shows Baxter's line where, over native ssh to a
			// host that is down, it shows ssh's; the rest is rsync's own
			// report of its remote shell exiting 255, either way.
			got := rsync(gwRsh, "-a", work+"/", "down+"+acct+"@127.0.0.1:"+remoteBase+"/down/")
			want := runSSHBoxCommand(t, work, nativeEnv, nil, rsyncBin, "-e",
				strings.Join(append(append([]string{nativeSSH}, nativePrefix...), "-p", "1"), " "),
				"-a", work+"/", acct+"@127.0.0.1:"+remoteBase+"/down/")
			first, rest, _ := strings.Cut(got.err, "\n")
			nativeFirst, nativeRest, _ := strings.Cut(want.err, "\n")
			if got.out != "" || want.out != "" || !rsyncShellFailedReport(rest, got.code) || !rsyncShellFailedReport(nativeRest, want.code) ||
				nativeFirst != "ssh: connect to host 127.0.0.1 port 1: Connection refused\r" ||
				!regexp.MustCompile(`^Baxter: could not connect to box down: the box is unreachable \(log [0-9a-f]{8}\)$`).MatchString(first) {
				t.Fatalf("rsync to a box that is down: %+v\nover native ssh: %+v", got, want)
			}
		})
		t.Run("Baxter host key not pinned", func(t *testing.T) {
			got := runSSHBoxCommand(t, work, append(slices.Clone(env), "BX_KNOWN_HOSTS_FILE="+wrongKnownHosts), nil, gwBin, "ssh", gwDest, "true")
			requireCommandResult(t, got, commandResult{err: "bx ssh: SSH host key mismatch against known_hosts\n", code: 255})
		})
	})
	if got := gw(nil, "rm", "ssh:moved:"+acct+":exec", "ssh:down:"+acct+":exec", "ssh:box:stranger:exec"); got.code != 0 {
		t.Fatalf("bx rm moved, down and stranger: %+v", got)
	}

	// loop runs on the box until its output pipe breaks, recording its PID.
	newLoop := func(t *testing.T) (remote, pidFile string) {
		pidFile = fmt.Sprintf("/tmp/gw-ssh-e2e-%d-%d.pid", os.Getpid(), time.Now().UnixNano())
		t.Cleanup(func() {
			cmd := exec.Command(nativeSSH, append(slices.Clone(nativePrefix), nativeArgs("rm -f "+pidFile)...)...)
			cmd.Env = nativeEnv
			_ = cmd.Run()
		})
		return remoteLoop(pidFile), pidFile
	}
	requireRemoteGone := func(t *testing.T, pidFile string) {
		t.Helper()
		onBox := func(remote string) commandResult { return native(nil, nativeArgs(remote)...) }
		if err := remoteGone(onBox, pidFile, 20); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("local SIGTERM matches native ssh and ends the remote command", func(t *testing.T) {
		run := func(name string, args ...string) (commandResult, string) {
			remote, pidFile := newLoop(t)
			var r *sshBoxRun
			if name == gwBin {
				r = startSSHBoxRun(t, work, env, gwBin, append(append([]string{"ssh"}, args...), remote)...)
			} else {
				r = startSSHBoxRun(t, work, nativeEnv, nativeSSH, append(append(slices.Clone(nativePrefix), args...), remote)...)
			}
			r.ready(t)
			if err := r.cmd.Process.Signal(syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
			return r.wait(t, 10*time.Second), pidFile
		}
		want, nativePID := run(nativeSSH, "-p", boxPort, acct+"@"+boxHost)
		got, gwPID := run(gwBin, gwDest)
		requireCommandResult(t, got, want)
		requireRemoteGone(t, nativePID)
		requireRemoteGone(t, gwPID)
	})

	live := func(t *testing.T) (*sshBoxRun, string) {
		t.Helper()
		remote, pidFile := newLoop(t)
		r := startSSHBoxRun(t, work, env, gwBin, "ssh", acct+"@box", remote)
		r.ready(t)
		return r, pidFile
	}
	// When the server closes the connection, OpenSSH says so and exits 255.
	// The relay closes it cleanly (end of file, never a reset), so this is
	// OpenSSH's wording for exactly the event Baxter causes.
	nativeLoop, _ := newLoop(t)
	nativeRun := startSSHBoxRun(t, work, nativeEnv, nativeSSH, append(slices.Clone(nativePrefix), "-p", relayPort, acct+"@127.0.0.1", nativeLoop)...)
	nativeRun.ready(t)
	dropRelay.drop()
	if dropped, want := nativeRun.wait(t, 10*time.Second), (commandResult{err: "Connection to 127.0.0.1 closed by remote host.\r\n", code: 255}); dropped != want {
		t.Fatalf("native ssh on a dropped connection: %+v, want %+v", dropped, want)
	}
	requireClosed := func(t *testing.T, r *sshBoxRun, pidFile string, within time.Duration) {
		t.Helper()
		got := r.wait(t, within)
		requireCommandResult(t, got, commandResult{err: "Connection to box closed by remote host.\r\n", code: 255})
		requireRemoteGone(t, pidFile)
		requireCommandResult(t, gwSSH(nil, gwDest, "true"), commandResult{err: missing(boxPerm, "box"), code: 1})
	}

	// The same while the client keeps uploading: Baxter must still
	// end the connection as a server closing it does (end of file), not
	// with a reset from closing a socket with unread data. Native ssh
	// uploading through dropRelay's twin shows OpenSSH's report.
	uploadRelay := startHalfCloseRelay(t, box.Addr)
	_, uploadRelayPort, err := net.SplitHostPort(uploadRelay.addr)
	if err != nil {
		t.Fatal(err)
	}
	enrolled.WritePrivateFile(t, boxKnownHosts, []byte(fmt.Sprintf("[%s]:%s %s\n[127.0.0.1]:%s %s\n[127.0.0.1]:%s %s\n", boxHost, boxPort, box.HostKey, relayPort, box.HostKey, uploadRelayPort, box.HostKey)))
	uploadFile := func() string {
		return fmt.Sprintf("/tmp/gw-ssh-e2e-%d-%d.pid", os.Getpid(), time.Now().UnixNano())
	}
	nativeUploadPID := uploadFile()
	t.Cleanup(func() {
		cmd := exec.Command(nativeSSH, append(slices.Clone(nativePrefix), nativeArgs("rm -f "+nativeUploadPID)...)...)
		cmd.Env = nativeEnv
		_ = cmd.Run()
	})
	nativeUpload := startSSHBoxRunStdin(t, work, nativeEnv, zeros{}, nativeSSH, append(slices.Clone(nativePrefix), "-p", uploadRelayPort, acct+"@127.0.0.1", remoteUpload(nativeUploadPID))...)
	nativeUpload.ready(t)
	uploadRelay.drop()
	if dropped, want := nativeUpload.wait(t, 10*time.Second), (commandResult{err: "Connection to 127.0.0.1 closed by remote host.\r\n", code: 255}); dropped != want {
		t.Fatalf("native ssh uploading on a dropped connection: %+v, want %+v", dropped, want)
	}

	t.Run("human revokes the grant during a session", func(t *testing.T) {
		r, pidFile := live(t)
		revoke := loadForm(t, ui, f.uiOrigin+"/", "/revoke/grant")
		submitForm(t, ui, f.uiOrigin, revoke, http.StatusOK)
		requireClosed(t, r, pidFile, 10*time.Second)
	})

	t.Run("human revokes the grant during an upload", func(t *testing.T) {
		freshGrant(t)
		pidFile := uploadFile()
		t.Cleanup(func() {
			cmd := exec.Command(nativeSSH, append(slices.Clone(nativePrefix), nativeArgs("rm -f "+pidFile)...)...)
			cmd.Env = nativeEnv
			_ = cmd.Run()
		})
		r := startSSHBoxRunStdin(t, work, env, zeros{}, gwBin, "ssh", acct+"@box", remoteUpload(pidFile))
		r.ready(t)
		revoke := loadForm(t, ui, f.uiOrigin+"/", "/revoke/grant")
		submitForm(t, ui, f.uiOrigin, revoke, http.StatusOK)
		requireClosed(t, r, pidFile, 10*time.Second)
	})

	t.Run("agent removes the grant during a session", func(t *testing.T) {
		freshGrant(t)
		r, pidFile := live(t)
		if got := gw(nil, "rm", "--all"); got.code != 0 {
			t.Fatalf("bx rm --all: %+v", got)
		}
		requireClosed(t, r, pidFile, 10*time.Second)
	})

	t.Run("grant expires during a session", func(t *testing.T) {
		const lifetime = 8 * time.Second
		freshGrant(t, "--lifetime", lifetime.String(), "--refresh=false")
		approved := time.Now()
		r, pidFile := live(t)
		requireClosed(t, r, pidFile, lifetime+20*time.Second)
		if ended := time.Since(approved); ended < lifetime-time.Second {
			t.Fatalf("session closed %s after approval, before the %s lifetime ended", ended, lifetime)
		}
	})
}

// writeRsyncTree writes a tree with binary data, names with spaces, an empty
// file, an executable, a symlink and a 12 MB file.
func writeRsyncTree(t *testing.T, dir string) {
	t.Helper()
	big := make([]byte, 12<<20)
	if _, err := rand.Read(big); err != nil {
		t.Fatal(err)
	}
	binary := make([]byte, 64<<10)
	for i := range binary {
		binary[i] = byte(i * 7)
	}
	for name, file := range map[string]struct {
		data []byte
		mode os.FileMode
	}{
		"big.bin":              {big, 0o600},
		"binary.dat":           {binary, 0o644},
		"name with spaces.txt": {[]byte("spaces\n"), 0o640},
		"empty":                {nil, 0o600},
		"run.sh":               {[]byte("#!/bin/sh\necho run\n"), 0o755},
		"sub dir/gone.txt":     {[]byte("to be deleted\n"), 0o600},
		"sub dir/deep/x":       {[]byte("deep\n"), 0o600},
	} {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, file.data, file.mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, file.mode); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("name with spaces.txt", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
}

// requireSameTree compares names, types, permissions, symlink targets and
// file contents of two trees.
func requireSameTree(t *testing.T, want, got string) {
	t.Helper()
	list := func(root string) []string {
		var out []string
		err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, path)
			info, err := d.Info()
			if err != nil {
				return err
			}
			entry := fmt.Sprintf("%s %v", rel, info.Mode())
			switch {
			case info.Mode()&os.ModeSymlink != 0:
				target, err := os.Readlink(path)
				if err != nil {
					return err
				}
				entry += " -> " + target
			case info.Mode().IsRegular():
				data, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				entry += fmt.Sprintf(" %x", sha256.Sum256(data))
			}
			out = append(out, entry)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if w, g := list(want), list(got); !slices.Equal(w, g) {
		t.Fatalf("tree %s differs from %s:\n got  %q\n want %q", got, want, g, w)
	}
}

// requireSameSSHResult is requireCommandResult for output that may be
// megabytes long: it names the first differing byte instead of printing
// both outputs whole.
func requireSameSSHResult(t *testing.T, got, want commandResult) {
	t.Helper()
	const show = 512
	if len(got.out) <= show && len(want.out) <= show && len(got.err) <= show && len(want.err) <= show {
		requireCommandResult(t, got, want)
		return
	}
	firstDiff := func(a, b string) int {
		for i := range min(len(a), len(b)) {
			if a[i] != b[i] {
				return i
			}
		}
		return min(len(a), len(b))
	}
	if got.code != want.code || got.out != want.out || got.err != want.err {
		t.Fatalf("gw code %d, %d stdout bytes, %d stderr bytes; native code %d, %d stdout bytes, %d stderr bytes; first difference at stdout byte %d, stderr byte %d",
			got.code, len(got.out), len(got.err), want.code, len(want.out), len(want.err),
			firstDiff(got.out, want.out), firstDiff(got.err, want.err))
	}
}

func runSSHBoxCommand(t *testing.T, dir string, env []string, stdin []byte, name string, args ...string) commandResult {
	t.Helper()
	var out, stderr bytes.Buffer
	cmd := exec.CommandContext(t.Context(), name, args...)
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, env, &out, &stderr
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	err := cmd.Run()
	var exitErr *exec.ExitError
	if err != nil && !errors.As(err, &exitErr) {
		t.Fatalf("run %s: %v", name, err)
	}
	if cmd.ProcessState.ExitCode() < 0 {
		t.Fatalf("%s %v did not exit: %v (stderr %q)", name, args, err, stderr.String())
	}
	return commandResult{out.String(), stderr.String(), cmd.ProcessState.ExitCode()}
}

// remoteLoop is a remote command that records its PID in pidFile, prints
// ready, and then prints until its output pipe breaks. It prints nothing if
// it cannot record its PID.
func remoteLoop(pidFile string) string {
	return "echo $$ >" + pidFile + " && echo ready && while :; do echo tick; sleep 0.1; done"
}

// remoteUpload is a remote command that reads its stdin until it ends,
// recording its PID like remoteLoop.
func remoteUpload(pidFile string) string {
	return "echo $$ >" + pidFile + " && echo ready && exec cat >/dev/null"
}

// zeros is an endless upload.
type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// remoteGone checks that the process whose PID a remote loop recorded in
// pidFile has ended, or ends within waitSeconds. run runs a shell command
// on the box.
func remoteGone(run func(remote string) commandResult, pidFile string, waitSeconds int) error {
	pid, err := parseRemotePID(run("cat " + pidFile))
	if err != nil {
		return err
	}
	wait := fmt.Sprintf("timeout %d sh -c 'while kill -0 %d 2>/dev/null; do sleep 0.1; done'", waitSeconds, pid)
	if got := run(wait); got != (commandResult{}) {
		return fmt.Errorf("remote command %d still runs after the client went away: %+v", pid, got)
	}
	return nil
}

// parseRemotePID returns the PID read from a box with cat, failing unless
// cat succeeded silently and printed one positive decimal number.
func parseRemotePID(got commandResult) (int, error) {
	if got.code != 0 || got.err != "" {
		return 0, fmt.Errorf("read the remote PID file: %+v", got)
	}
	digits, ok := strings.CutSuffix(got.out, "\n")
	pid, err := strconv.Atoi(digits)
	if !ok || err != nil || pid <= 0 || strconv.Itoa(pid) != digits {
		return 0, fmt.Errorf("remote PID file holds %q, want a PID", got.out)
	}
	return pid, nil
}

func TestParseRemotePID(t *testing.T) {
	if pid, err := parseRemotePID(commandResult{out: "4242\n"}); err != nil || pid != 4242 {
		t.Fatalf("parseRemotePID(4242) = %d, %v", pid, err)
	}
	for _, got := range []commandResult{
		{err: "cat: /tmp/x.pid: No such file or directory\n", code: 1},
		{out: "4242\n", err: "warning\n"},
		{out: "4242\n", code: 255},
		{},
		{out: "\n"},
		{out: "4242"},
		{out: "42 42\n"},
		{out: "+42\n"},
		{out: "0\n"},
		{out: "-1\n"},
		{out: "4242\n4243\n"},
	} {
		if pid, err := parseRemotePID(got); err == nil {
			t.Errorf("parseRemotePID(%+v) = %d, want an error", got, pid)
		}
	}
}

// TestRemoteLoopNeedsPIDFile runs the remote loop with a PID file it cannot
// write: it must not report ready, so a test never waits on an unknown PID.
func TestRemoteLoopNeedsPIDFile(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "missing", "loop.pid")
	out, err := exec.Command("sh", "-c", remoteLoop(pidFile)).Output()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || len(out) != 0 {
		t.Fatalf("remote loop without a PID file: out=%q err=%v, want a failure and no output", out, err)
	}
}

// TestRemoteGone runs the whole remote-gone check against local processes,
// with sh standing in for the box.
func TestRemoteGone(t *testing.T) {
	local := func(remote string) commandResult {
		cmd := exec.Command("sh", "-c", remote)
		var out, errOut bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errOut
		code := 0
		if err := cmd.Run(); err != nil {
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) {
				t.Fatal(err)
			}
			code = exitErr.ExitCode()
		}
		return commandResult{out: out.String(), err: errOut.String(), code: code}
	}
	dir := t.TempDir()
	writePID := func(name, content string) string {
		f := filepath.Join(dir, name)
		if err := os.WriteFile(f, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return f
	}

	ended := exec.Command("true")
	if err := ended.Run(); err != nil {
		t.Fatal(err)
	}
	if err := remoteGone(local, writePID("ended.pid", strconv.Itoa(ended.Process.Pid)+"\n"), 2); err != nil {
		t.Errorf("ended process: %v", err)
	}

	running := exec.Command("sleep", "30")
	if err := running.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = running.Process.Kill()
		_ = running.Wait()
	})
	if err := remoteGone(local, writePID("running.pid", strconv.Itoa(running.Process.Pid)+"\n"), 1); err == nil {
		t.Error("running process: reported gone")
	}

	for name, pidFile := range map[string]string{
		"missing PID file": filepath.Join(dir, "missing.pid"),
		"empty PID file":   writePID("empty.pid", ""),
		"not a PID":        writePID("garbage.pid", "ready\n"),
	} {
		if err := remoteGone(local, pidFile, 1); err == nil {
			t.Errorf("%s: reported gone", name)
		}
	}
}

// sameRsyncResult reports whether two rsync runs had the same outcome:
// exit status and stderr exactly, and the same itemized records on stdout in
// any order. rsync's generator and receiver report changes as they go, so
// identical runs can print the records in different orders (a deletion
// before or after an update).
func sameRsyncResult(a, b commandResult) bool {
	lines := func(s string) []string {
		l := strings.SplitAfter(s, "\n")
		slices.Sort(l)
		return l
	}
	return a.code == b.code && a.err == b.err && slices.Equal(lines(a.out), lines(b.out))
}

// rsyncReceiverErrorEnd is the last line of the report rsync prints when
// its remote receiver fails on file I/O; the line number and version vary
// with the rsync build.
var rsyncReceiverErrorEnd = regexp.MustCompile(`^rsync error: error in file IO \(code 11\) at main\.c\(\d+\) \[Receiver=[0-9][0-9A-Za-z.]*\]\n$`)

// rsyncReceiverReport returns the stderr lines of rsync whose remote
// receiver failed with firstLine, and whether stderr is that report or as
// much of it as arrived: the whole report, its first line, or nothing.
// Anything else, a gw or Baxter line in particular, is not such a report.
func rsyncReceiverReport(stderr, firstLine string) ([]string, bool) {
	lines := strings.SplitAfter(stderr, "\n")
	if lines[len(lines)-1] != "" {
		return nil, false // a cut-short line is not part of rsync's report
	}
	lines = lines[:len(lines)-1]
	switch len(lines) {
	case 0:
		return lines, true
	case 1:
		return lines, lines[0] == firstLine
	case 2:
		return lines, lines[0] == firstLine && rsyncReceiverErrorEnd.MatchString(lines[1])
	}
	return nil, false
}

// rsyncShellFailedEnd is rsync's report when its remote shell exits 255
// before the transfer starts. rsync races the shell's exit, over native ssh
// as over bx ssh: it finds the connection closed when it reads (ending with
// the shell's status 255 or, if it has not yet seen the shell exit, a
// protocol stream error 12), or its own first write fails on the closed pipe
// (safe_write, Broken pipe, status 255).
var rsyncShellFailedEnd = regexp.MustCompile(`^(?:rsync: connection unexpectedly closed \(0 bytes received so far\) \[sender\]\n` +
	`rsync error: (?:unexplained error \(code (255)\)|error in rsync protocol data stream \(code (12)\)) at io\.c\(\d+\) \[sender=[0-9.]+\]\n` +
	`|rsync: \[sender\] safe_write failed to write \d+ bytes to socket: Broken pipe \(32\)\n` +
	`rsync error: unexplained error \(code (255)\) at io\.c\(\d+\) \[sender=[0-9.]+\]\n)$`)

// rsyncShellFailedReport reports whether stderr and code are rsync's report
// of its remote shell exiting 255 before the transfer started.
func rsyncShellFailedReport(stderr string, code int) bool {
	m := rsyncShellFailedEnd.FindStringSubmatch(stderr)
	return m != nil && m[1]+m[2]+m[3] == strconv.Itoa(code)
}

func TestRsyncShellFailedReport(t *testing.T) {
	const closed = "rsync: connection unexpectedly closed (0 bytes received so far) [sender]\n"
	const shell = "rsync error: unexplained error (code 255) at io.c(285) [sender=3.5.0]\n"
	const stream = "rsync error: error in rsync protocol data stream (code 12) at io.c(285) [sender=3.5.0]\n"
	const brokenPipe = "rsync: [sender] safe_write failed to write 4 bytes to socket: Broken pipe (32)\n"
	for _, tc := range []struct {
		stderr string
		code   int
		want   bool
	}{
		{closed + shell, 255, true},
		{closed + stream, 12, true},
		{closed + shell, 12, false},
		{closed + stream, 255, false},
		{shell, 255, false},
		{closed, 255, false},
		{closed + shell + "Baxter: more\n", 255, false},
		{closed + "rsync error: error in file IO (code 11) at main.c(808) [sender=3.5.0]\n", 11, false},
		{brokenPipe + "rsync error: unexplained error (code 255) at io.c(387) [sender=3.5.0]\n", 255, true},
		{brokenPipe + "rsync error: unexplained error (code 255) at io.c(387) [sender=3.5.0]\n", 12, false},
		{brokenPipe, 255, false},
		{closed + brokenPipe + "rsync error: unexplained error (code 255) at io.c(387) [sender=3.5.0]\n", 255, false},
	} {
		if got := rsyncShellFailedReport(tc.stderr, tc.code); got != tc.want {
			t.Errorf("rsyncShellFailedReport(%q, %d) = %v, want %v", tc.stderr, tc.code, got, tc.want)
		}
	}
}

// sameRsyncFailure reports whether two rsync runs whose remote receiver
// failed with firstLine had the same outcome. The receiver exits at once,
// and the client prints as much of its report as arrived first, over native
// ssh as over bx ssh: exit status and stdout records must be the same, and
// each stderr must be such a report, one a line prefix of the other.
func sameRsyncFailure(a, b commandResult, firstLine string) bool {
	if !sameRsyncResult(commandResult{out: a.out, code: a.code}, commandResult{out: b.out, code: b.code}) {
		return false
	}
	la, okA := rsyncReceiverReport(a.err, firstLine)
	lb, okB := rsyncReceiverReport(b.err, firstLine)
	if !okA || !okB {
		return false
	}
	if len(la) > len(lb) {
		la, lb = lb, la
	}
	return slices.Equal(la, lb[:len(la)])
}

func TestSameRsyncFailure(t *testing.T) {
	const first = "rsync: [Receiver] mkdir \"/x\" failed: No such file or directory (2)\n"
	const end = "rsync error: error in file IO (code 11) at main.c(808) [Receiver=3.5.0]\n"
	full := commandResult{err: first + end, code: 11}
	for name, other := range map[string]commandResult{
		"the whole report": full,
		"its first line":   {err: first, code: 11},
		"no report":        {code: 11},
	} {
		if !sameRsyncFailure(full, other, first) || !sameRsyncFailure(other, full, first) {
			t.Errorf("%s: reported different", name)
		}
	}
	empty := commandResult{code: 11}
	for name, pair := range map[string][2]commandResult{
		"another status":                {full, {err: full.err, code: 12}},
		"another message":               {full, {err: "rsync: [Receiver] mkdir \"/y\" failed: No such file or directory (2)\n", code: 11}},
		"more records":                  {full, {err: full.err, out: ">f+++++++++ a\n", code: 11}},
		"a Baxter line after a report":  {full, {err: full.err + "Baxter: access denied\n", code: 11}},
		"a gw line after the first":     {full, {err: first + "bx ssh: connection closed by remote host\n", code: 11}},
		"a gw line before the report":   {full, {err: "bx ssh: warning\n" + full.err, code: 11}},
		"a gw line where none arrived":  {empty, {err: "bx ssh: could not reach Baxter\n", code: 11}},
		"an unrelated line":             {empty, {err: "Connection to 127.0.0.1 closed by remote host.\r\n", code: 11}},
		"an rsync line of another kind": {empty, {err: "rsync: connection unexpectedly closed (0 bytes received so far) [sender]\n", code: 11}},
		"two different report ends":     {full, {err: first + "rsync error: error in file IO (code 11) at main.c(809) [Receiver=3.5.0]\n", code: 11}},
		"a cut-short line":              {empty, {err: strings.TrimSuffix(first, "\n"), code: 11}},
	} {
		if sameRsyncFailure(pair[0], pair[1], first) || sameRsyncFailure(pair[1], pair[0], first) {
			t.Errorf("%s: reported the same", name)
		}
	}
}

func TestSameRsyncResult(t *testing.T) {
	base := commandResult{out: "*deleting   sub dir/gone.txt\n>f.st...... name with spaces.txt\n.d..t...... sub dir/\n"}
	reordered := commandResult{out: ">f.st...... name with spaces.txt\n*deleting   sub dir/gone.txt\n.d..t...... sub dir/\n"}
	if !sameRsyncResult(base, reordered) {
		t.Error("the same records in another order differ")
	}
	for name, other := range map[string]commandResult{
		"a record missing":    {out: ">f.st...... name with spaces.txt\n.d..t...... sub dir/\n"},
		"a record repeated":   {out: base.out + ".d..t...... sub dir/\n"},
		"a different record":  {out: "*deleting   sub dir/gone.txt\n>f..t...... name with spaces.txt\n.d..t...... sub dir/\n"},
		"a different status":  {out: reordered.out, code: 23},
		"a different stderr":  {out: reordered.out, err: "rsync: warning\n"},
		"unterminated record": {out: strings.TrimSuffix(reordered.out, "\n")},
	} {
		if sameRsyncResult(base, other) {
			t.Errorf("%s: reported the same", name)
		}
	}
}

// halfCloseRelay forwards one TCP connection to a target. drop ends the
// connection toward the client as a server closing it would: it sends end
// of file and stops forwarding the target's data, but keeps reading what the
// client sends, so the client never sees a reset.
type halfCloseRelay struct {
	addr    string
	dropped chan struct{}
	once    sync.Once
	wg      sync.WaitGroup
	// stuck is set once stopped has reported goroutines still running.
	stuck atomic.Bool

	mu    sync.Mutex
	conns []net.Conn
}

func (r *halfCloseRelay) drop() { r.once.Do(func() { close(r.dropped) }) }

func (r *halfCloseRelay) track(c net.Conn) {
	r.mu.Lock()
	r.conns = append(r.conns, c)
	r.mu.Unlock()
}

// stopped reports whether every relay goroutine has ended within d. A relay
// goroutine that never ends must fail the test, not hang it.
func (r *halfCloseRelay) stopped(d time.Duration) bool {
	done := make(chan struct{})
	go func() {
		r.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return true
	case <-time.After(d):
		r.stuck.Store(true)
		return false
	}
}

func startHalfCloseRelay(t *testing.T, target string) *halfCloseRelay {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &halfCloseRelay{addr: ln.Addr().String(), dropped: make(chan struct{})}
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		client, err := ln.Accept()
		_ = ln.Close()
		if err != nil {
			return
		}
		defer client.Close()
		r.track(client)
		up, err := net.Dial("tcp", target)
		if err != nil {
			return
		}
		defer up.Close()
		r.track(up)
		// Target to client, until dropped or the client cannot be written.
		toClient := make(chan []byte)
		writerDone := make(chan struct{})
		r.wg.Add(2)
		go func() {
			defer r.wg.Done()
			defer close(toClient)
			buf := make([]byte, 32<<10)
			for {
				n, err := up.Read(buf)
				if n > 0 {
					select {
					case toClient <- slices.Clone(buf[:n]):
					case <-writerDone:
						return
					}
				}
				if err != nil {
					return
				}
			}
		}()
		go func() {
			defer r.wg.Done()
			defer close(writerDone)
			for {
				select {
				case <-r.dropped:
					_ = client.(*net.TCPConn).CloseWrite()
					return
				case b, ok := <-toClient:
					if !ok {
						_ = client.(*net.TCPConn).CloseWrite()
						return
					}
					if _, err := client.Write(b); err != nil {
						return
					}
				}
			}
		}()
		// Client to target, until the client is done.
		_, _ = io.Copy(up, client)
	}()
	t.Cleanup(func() {
		r.drop()
		_ = ln.Close()
		r.mu.Lock()
		for _, c := range r.conns {
			_ = c.Close()
		}
		r.mu.Unlock()
		// A test that already found the relay stuck has failed; waiting
		// again would only delay that.
		if !r.stuck.Load() && !r.stopped(10*time.Second) {
			t.Error("half-close relay goroutines still running 10s after the test")
		}
	})
	return r
}

// TestHalfCloseRelayEndsCleanly checks the relay's drop: the client reads
// what came before, then end of file, and its later writes never cause a
// reset, which would change what OpenSSH prints.
func TestHalfCloseRelayEndsCleanly(t *testing.T) {
	target, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		c, err := target.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.WriteString(c, "hello\n")
		_, _ = io.Copy(io.Discard, c)
	}()
	r := startHalfCloseRelay(t, target.Addr().String())
	c, err := net.Dial("tcp4", r.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	got := make([]byte, 6)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "hello\n" {
		t.Fatalf("read %q, %v", got, err)
	}
	r.drop()
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("read after drop: %v, want io.EOF", err)
	}
	for range 50 {
		if _, err := c.Write([]byte("after drop\n")); err != nil {
			t.Fatalf("write after drop: %v", err)
		}
		time.Sleep(time.Millisecond)
	}
}

// TestHalfCloseRelayStopsWhenClientFails fills the client's connection
// while the target keeps sending, then resets the client: the relay's write
// to the client fails, and every relay goroutine must end, including the
// one holding the target's next data.
func TestHalfCloseRelayStopsWhenClientFails(t *testing.T) {
	target, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	var sent atomic.Int64
	targetDone := make(chan struct{})
	go func() {
		defer close(targetDone)
		c, err := target.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		go func() { _, _ = io.Copy(io.Discard, c) }()
		chunk := bytes.Repeat([]byte("x"), 32<<10)
		for {
			n, err := c.Write(chunk)
			sent.Add(int64(n))
			if err != nil {
				return
			}
		}
	}()
	r := startHalfCloseRelay(t, target.Addr().String())
	c, err := net.Dial("tcp4", r.addr)
	if err != nil {
		t.Fatal(err)
	}
	// The client reads nothing: wait until the target can send no more,
	// so the relay is blocked writing to the client with more data queued.
	for last, still := int64(-1), 0; still < 5; {
		time.Sleep(20 * time.Millisecond)
		if n := sent.Load(); n == last {
			still++
		} else {
			last, still = n, 0
		}
	}
	// Close with a reset, so the relay's write to the client fails.
	_ = c.(*net.TCPConn).SetLinger(0)
	_ = c.Close()

	if !r.stopped(10 * time.Second) {
		t.Fatal("relay goroutines still running after the client failed")
	}
	// The target may never have been reached (the relay's dial failed):
	// stop its Accept, and bound the wait for it.
	_ = target.Close()
	select {
	case <-targetDone:
	case <-time.After(10 * time.Second):
		t.Fatal("target still running 10s after the relay stopped")
	}
}
