//go:build e2e && linux

package e2e_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/zksecurity/baxter/internal/aws"
	"github.com/zksecurity/baxter/internal/config"
	secretpkg "github.com/zksecurity/baxter/internal/secret"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
	stsfake "github.com/zksecurity/baxter/internal/testfixture/sts"
	"golang.org/x/sys/unix"
)

// fakeAWS stands in for the AWS CLI on PATH. Kinds that take a pid file
// write it only once aws, and every process it started, reacts to signals
// as it will for the rest of its run. The shell writes the file with one
// echo, a builtin (readers wait for its final newline). The kinds tests
// interrupt with SIGINT once the file appears (wait, and ssm's plugin) exec
// their last command after the echo instead of waiting for it as a child:
// bash defers a SIGINT that arrives while it waits for a child and drops it
// when the child exits normally. tree and igntstp do wait for a child after
// the echo; their tests send other signals (tree's end the shell, igntstp's
// SIGTSTP is ignored).
const fakeAWS = `#!/bin/sh
case "$1" in
  where) echo "$0 self=$$ parent=$PPID" ;;
  name) echo "$0" ;;
  sigign) grep SigIgn /proc/self/status ;;
  term) kill -TERM $$ ;;
  quit) kill -QUIT $$ ;;
  segv) kill -SEGV $$ ;;
  dumpable) self=$(awk '/^PPid/ {print $2}' /proc/self/status); parent=$(awk '/^PPid/ {print $2}' /proc/$self/status)
    echo "$(id -u) $(stat -c %u /proc/$self/status) $(stat -c %u /proc/$parent/status)" ;;
  wait) echo $$ > "$2"; exec sleep 30 ;;
  tree) sleep 120 & echo "$$ $!" > "$2"; wait ;;
  ssm) trap "" INT
    env --default-signal=INT sh -c 'echo "$1 $$" > "$2"; exec sleep 120' sh "$$" "$2" &
    wait; echo "ssm ended"; exit 5 ;;
  igntstp) trap "" TSTP; echo $$ > "$2"; sleep 1; exit 7 ;;
  *) exit "$1" ;;
esac
`

type supervisedAWS struct {
	gw   string
	work string
	base []string
}

// Enrolled commands keep bx alive for key rotation even when the caller
// supplies the source IP. Run the exec baseline outside the enrollment.
func (s *supervisedAWS) dir(supervised bool) string {
	if supervised {
		return s.work
	}
	return filepath.Dir(s.work)
}

func (s *supervisedAWS) env(supervised bool, path string) []string {
	env := slices.Clone(s.base)
	env = append(env, "PATH="+path+":/usr/bin:/bin")
	if supervised {
		env = append(env, "BX_AWS_TARGET=bound")
	}
	return env
}

func (s *supervisedAWS) command(supervised bool, path string, args ...string) *exec.Cmd {
	cmd := exec.Command(s.gw, args...)
	cmd.Dir, cmd.Env = s.dir(supervised), s.env(supervised, path)
	return cmd
}

func mode(supervised bool) string {
	if supervised {
		return "supervised"
	}
	return "exec"
}

func waitStatus(cmd *exec.Cmd) syscall.WaitStatus {
	return cmd.ProcessState.Sys().(syscall.WaitStatus)
}

// waitForPID waits for the fake aws to write its pid to file.
func waitForPID(t *testing.T, file string) int {
	t.Helper()
	return waitForPIDs(t, file)[0]
}

// waitForPIDs waits for the fake aws to write its pid, and those of the
// processes it started, to file.
func waitForPIDs(t *testing.T, file string) []int {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if raw, err := os.ReadFile(file); err == nil && strings.HasSuffix(string(raw), "\n") {
			var pids []int
			for field := range strings.FieldsSeq(string(raw)) {
				pid, err := strconv.Atoi(field)
				if err != nil {
					t.Fatal(err)
				}
				pids = append(pids, pid)
			}
			return pids
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("aws did not start")
	return nil
}

// groupOutcome is how a bx aws command ended after a signal to its process
// group.
type groupOutcome struct {
	status   string
	stdout   string
	hungPipe bool
	survivor bool
}

// signalGroup runs bx aws kind as the leader of a new session and process
// group, with stdout a pipe, waits for aws to start, sends sig to the group
// and reports how gw ended, whether its stdout stayed open after it ended,
// and whether any process aws started outlived it.
func (s *supervisedAWS) signalGroup(t *testing.T, supervised bool, path, kind, pidFile string, sig syscall.Signal) groupOutcome {
	t.Helper()
	stdout, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdout.Close()
	cmd := s.command(supervised, path, "aws", kind, pidFile)
	cmd.Stdout = w
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	err = cmd.Start()
	w.Close()
	if err != nil {
		t.Fatal(err)
	}
	pids := waitForPIDs(t, pidFile)
	if err := syscall.Kill(-cmd.Process.Pid, sig); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		for _, pid := range pids {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
		<-done
		t.Fatalf("%s aws %s, %v to gw's group: gw did not end", mode(supervised), kind, sig)
	}
	var out groupOutcome
	_ = stdout.SetReadDeadline(time.Now().Add(2 * time.Second))
	raw, err := io.ReadAll(stdout)
	out.stdout, out.hungPipe = string(raw), errors.Is(err, os.ErrDeadlineExceeded)
	if ws := waitStatus(cmd); ws.Signaled() {
		out.status = "signal " + ws.Signal().String()
	} else {
		out.status = "exit " + strconv.Itoa(ws.ExitStatus())
	}
	deadline := time.Now().Add(2 * time.Second)
	for _, pid := range pids {
		for !processGone(pid) && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if !processGone(pid) {
			out.survivor = true
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}
	return out
}

// The fake aws's ssm kind writes its pid file only once its plugin takes
// SIGINT, so a SIGINT sent to the group as soon as the file appears ends
// the plugin, and aws with it, however late the plugin gets to run, under
// any POSIX sh. An env on PATH that takes a second before running the real
// one holds the plugin in the state it starts in: SIGINT ignored, as aws
// ignores it. An mv on PATH that lingers after renaming, with SIGINT
// ignored, holds a shell that waits for it, as bash does for a real mv the
// signal reaches after its rename: bash then drops the SIGINT.
func TestFakeAWSPluginTakesInterruptOnceReady(t *testing.T) {
	realEnv, err := exec.LookPath("env")
	if err != nil {
		t.Fatal(err)
	}
	realMv, err := exec.LookPath("mv")
	if err != nil {
		t.Fatal(err)
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Fatal(err)
	}
	shells := map[string]string{"sh": "/bin/sh", "bash": bash}
	if dash, err := exec.LookPath("dash"); err == nil {
		shells["dash"] = dash
	}
	for name, shell := range shells {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			slow := filepath.Join(dir, "slow")
			if err := os.Mkdir(slow, 0o700); err != nil {
				t.Fatal(err)
			}
			for file, script := range map[string]string{
				filepath.Join(dir, "aws"):  fakeAWS,
				filepath.Join(slow, "env"): "#!/bin/sh\nsleep 1\nexec " + realEnv + ` "$@"` + "\n",
				filepath.Join(slow, "mv"):  "#!/bin/sh\ntrap '' INT\n" + realMv + ` "$@"` + "\nsleep 2\n",
			} {
				if err := os.WriteFile(file, []byte(script), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			// The plugin's sh is the shell under test too.
			if err := os.Symlink(shell, filepath.Join(slow, "sh")); err != nil {
				t.Fatal(err)
			}
			pidFile := filepath.Join(dir, "pid")
			var stdout bytes.Buffer
			cmd := exec.Command(shell, filepath.Join(dir, "aws"), "ssm", pidFile)
			cmd.Env = []string{"PATH=" + slow + ":/usr/bin:/bin"}
			cmd.Stdout = &stdout
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			// However the test ends, nothing of the fake outlives it.
			t.Cleanup(func() {
				_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
				<-done
			})
			pids := waitForPIDs(t, pidFile)
			if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGINT); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-done:
				done <- err
			case <-time.After(10 * time.Second):
				t.Fatal("SIGINT to the group as the pid file appeared did not end the plugin")
			}
			if ws := waitStatus(cmd); !ws.Exited() || ws.ExitStatus() != 5 || stdout.String() != "ssm ended\n" {
				t.Fatalf("aws ssm: %v, stdout %q", ws, stdout.String())
			}
			if len(pids) != 2 || pids[0] != cmd.Process.Pid {
				t.Fatalf("pid file %v, want aws (%d) and its plugin", pids, cmd.Process.Pid)
			}
		})
	}
}

func waitDone(t *testing.T, cmd *exec.Cmd, what string) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		<-done
		t.Fatalf("%s: gw did not end", what)
	}
}

// A process that has exited stays gone to processGone while its zombie is
// reaped, however the reaping falls between the reads processGone makes:
// an init that reaps orphans (the runner's) can reap one at any moment.
func TestProcessGoneWhileReaped(t *testing.T) {
	for range 200 {
		cmd := exec.Command("sleep", "120")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		pid := cmd.Process.Pid
		if err := cmd.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		// Wait for the zombie, leaving it to be reaped below.
		var info unix.Siginfo
		if err := unix.Waitid(unix.P_PID, pid, &info, unix.WEXITED|unix.WNOWAIT, nil); err != nil {
			t.Fatal(err)
		}
		reaped := make(chan struct{})
		go func() {
			_ = cmd.Wait()
			close(reaped)
		}()
		for looking := true; looking; {
			select {
			case <-reaped:
				looking = false
			default:
			}
			if !processGone(pid) {
				<-reaped
				t.Fatalf("pid %d looked alive while its zombie was reaped", pid)
			}
		}
	}
}

// processGone reports whether pid has exited: it no longer exists, or it is
// a zombie its new parent has not reaped yet. It takes one look, at
// /proc/pid/stat: a zombie can be reaped between two looks, and the stat
// file of a reaped process is missing (ENOENT) or, if it was opened just
// before, unreadable (ESRCH).
func processGone(pid int) bool {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
		return true
	}
	if err != nil {
		return false
	}
	fields := strings.Fields(string(raw[bytes.LastIndexByte(raw, ')')+1:]))
	return len(fields) > 0 && (fields[0] == "Z" || fields[0] == "X")
}

// When standing AWS access bound the selection's credentials to an address
// gw reported, bx aws and bx run aws run aws as a child so they can report
// a new address after AWS refuses the old one. The child must behave as if
// gw had exec'd it: the same program, exit status, terminating signal,
// signal dispositions and reactions to signals sent to gw.
func TestIntegrationSupervisedAWSMatchesExec(t *testing.T) {
	root := t.TempDir()
	gw := buildRunGW(t, root)
	work := filepath.Join(root, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	sts := stsfake.NewServer(t, time.Now, func(*http.Request, stsfake.Call) bool { return true })
	f := newConfiguredBearerFixture(t, 3*time.Second, func(cfg *config.Config) {
		cfg.CredentialGroups["aws"] = []string{"aws:assume bound"}
		cfg.Access["aws"] = &config.AccessEntry{None: true}
		cfg.AWS = aws.Config{
			Region: "us-east-1", STSEndpointURL: sts.URL,
			AccessKeyID: "gateway-issuer", SecretAccessKey: secretpkg.New("gateway-issuer-secret"),
			Templates: map[string]aws.Template{"bound": {
				RoleARN:       "arn:aws:iam::123456789012:role/fixture",
				SourceIPs:     []string{"93.184.216.0/24"},
				SessionPolicy: `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","sts:GetScopedCredentials"],"Resource":"*"}]}`,
			}},
		}
	})
	short := filepath.Join(root, "a")
	long := filepath.Join(root, "a-much-longer-directory-name")
	broken := filepath.Join(root, "b")
	for dir, script := range map[string]string{short: fakeAWS, long: fakeAWS, broken: "#!" + filepath.Join(root, "missing") + "\n"} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "aws"), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	base := runTestEnv(root, f.gateway)
	base = slices.DeleteFunc(base, func(kv string) bool { return strings.HasPrefix(kv, "PATH=") })
	// A recheck's public IP lookup fails at once instead of leaving the
	// machine; Baxter is reached directly.
	base = append(base, "HTTPS_PROXY=http://127.0.0.1:1", "NO_PROXY=127.0.0.1,localhost")
	s := &supervisedAWS{gw: gw, work: work, base: base}
	run := func(env []string, args ...string) commandResult {
		t.Helper()
		return runCommand(t, work, env, gw, args...)
	}
	if got := run(append(s.env(false, short), "BX_CLIENT_TOKEN="+enrolled.Token), "init"); got.code != 0 {
		t.Fatalf("bx init: %+v", got)
	}
	// Report an address through the credential helper, as the AWS CLI
	// would run it; gw records it for the selection.
	helper := []string{"run", "/bin/sh", "-c", `exec /bin/sh -c "$(sed -n 's/^credential_process = //p' "$AWS_CONFIG_FILE")"`}
	const explicitIP = "BX_AWS_SOURCE_IP=93.184.216.34"
	if got := run(append(s.env(true, short), explicitIP), helper...); got.code != 0 || !strings.Contains(got.out, `"AccessKeyId"`) {
		t.Fatalf("credential helper: %+v", got)
	}

	// The program: in place, aws has gw's pid; supervised, gw is its parent.
	for _, args := range [][]string{{"aws", "where"}, {"run", "aws", "where"}} {
		for _, tc := range []struct {
			name       string
			supervised bool
			ip         bool
		}{{"exec", false, false}, {"recheck", true, false}, {"rotation only", true, true}} {
			cmd := s.command(tc.supervised, short+":"+long, args...)
			if tc.ip {
				cmd.Env = append(cmd.Env, explicitIP)
			}
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("%s %v: %v", tc.name, args, err)
			}
			pid := strconv.Itoa(cmd.Process.Pid)
			want := filepath.Join(short, "aws") + " self=" + pid
			if tc.supervised {
				want = filepath.Join(short, "aws") + " self="
			}
			if !strings.HasPrefix(string(out), want) || tc.supervised != strings.HasSuffix(strings.TrimSpace(string(out)), "parent="+pid) {
				t.Fatalf("%s %v ran %q, want the first aws on PATH (gw pid %s)", tc.name, args, out, pid)
			}
		}
	}

	// Exit statuses, and exec's choice among PATH candidates when the first
	// cannot run: bx run moves on to the next, bx aws runs only the first.
	for _, tc := range []struct {
		path string
		args []string
	}{
		{short, []string{"aws", "0"}},
		{short, []string{"aws", "3"}},
		{short, []string{"aws", "254"}},
		{short, []string{"run", "aws", "254"}},
		{short, []string{"run", "aws", "255"}},
		{broken + ":" + long, []string{"aws", "name"}},
		{broken + ":" + long, []string{"run", "aws", "name"}},
	} {
		want := runCommand(t, s.dir(false), s.env(false, tc.path), gw, tc.args...)
		start := time.Now()
		got := run(s.env(true, tc.path), tc.args...)
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("supervised %v took %v", tc.args, elapsed)
		}
		requireCommandResult(t, got, want)
	}

	// The child ending by a signal ends gw by the same signal, without a
	// Go trace, every time.
	for _, supervised := range []bool{false, true} {
		for _, tc := range []struct {
			arg string
			sig syscall.Signal
		}{{"term", syscall.SIGTERM}, {"quit", syscall.SIGQUIT}, {"segv", syscall.SIGSEGV}} {
			for range 5 {
				var stderr bytes.Buffer
				cmd := s.command(supervised, short, "aws", tc.arg)
				cmd.Stderr = &stderr
				_ = cmd.Run()
				if ws := waitStatus(cmd); !ws.Signaled() || ws.Signal() != tc.sig || stderr.Len() != 0 {
					t.Fatalf("%s aws %s: status %v (signaled %t), stderr %q", mode(supervised), tc.arg, ws.Signal(), ws.Signaled(), stderr.String())
				}
			}
		}
	}

	// Where core dumps are enabled, aws dying by a signal that dumps core
	// dumps aws's core, as in place, but never gw's: gw's memory holds the
	// client private key.
	keys, err := filepath.Glob(filepath.Join(work, ".bx", "gens", "*", "key.pem"))
	if err != nil || len(keys) == 0 {
		t.Fatalf("client key: %v %v", keys, err)
	}
	pem, err := os.ReadFile(keys[0])
	if err != nil {
		t.Fatal(err)
	}
	keyLine := bytes.Split(pem, []byte("\n"))[1]
	coreDir := filepath.Join(root, "cores")
	if err := os.Mkdir(coreDir, 0o700); err != nil {
		t.Fatal(err)
	}
	const raiseCoreLimit = `ulimit -c "$(ulimit -H -c)" && exec "$0" "$@"`
	cmd := exec.Command("/bin/sh", "-c", raiseCoreLimit, gw, "aws", "segv")
	cmd.Dir, cmd.Env = coreDir, append(s.env(true, short), "BX_DIR="+filepath.Join(work, ".bx"))
	_ = cmd.Run()
	if ws := waitStatus(cmd); !ws.Signaled() || ws.Signal() != syscall.SIGSEGV || ws.CoreDump() {
		t.Fatalf("supervised aws segv: status %v (signaled %t, core dumped %t)", ws.Signal(), ws.Signaled(), ws.CoreDump())
	}
	// aws dumped its core, where core dumps can be enabled and the kernel
	// writes them to the working directory.
	var coreLimit unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &coreLimit); err != nil {
		t.Fatal(err)
	}
	if pattern, err := os.ReadFile("/proc/sys/kernel/core_pattern"); err == nil && coreLimit.Max != 0 && !bytes.ContainsAny(pattern, "|/") {
		if cores, err := os.ReadDir(coreDir); err != nil || len(cores) == 0 {
			t.Fatalf("supervised aws segv dumped no core (%v)", err)
		}
	}
	// gw crashing while aws runs (GOTRACEBACK=crash dumps core on a fatal
	// signal) dumps no core either.
	pidFile := filepath.Join(root, "pid-crash")
	cmd = exec.Command("/bin/sh", "-c", raiseCoreLimit, gw, "aws", "wait", pidFile)
	cmd.Dir, cmd.Env = coreDir, append(s.env(true, short), "BX_DIR="+filepath.Join(work, ".bx"), "GOTRACEBACK=crash")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waitForPID(t, pidFile)
	_ = cmd.Process.Signal(syscall.SIGSEGV)
	// The Go runtime takes about ten seconds to crash while a thread waits
	// for a child.
	crashed := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(crashed)
	}()
	select {
	case <-crashed:
	case <-time.After(60 * time.Second):
		_ = cmd.Process.Kill()
		<-crashed
		t.Fatal("gw did not crash")
	}
	if ws := waitStatus(cmd); !ws.Signaled() || ws.CoreDump() {
		t.Fatalf("gw crash: status %v (signaled %t, core dumped %t)", ws.Signal(), ws.Signaled(), ws.CoreDump())
	}
	cores, err := os.ReadDir(coreDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, core := range cores {
		raw, err := os.ReadFile(filepath.Join(coreDir, core.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, keyLine) {
			t.Fatalf("core file %s holds the client key", core.Name())
		}
	}
	// /proc/<pid>/status of a process that is not dumpable belongs to root
	// (or the overflow uid in a user namespace that does not map it): aws
	// is dumpable, as in place, and gw is not.
	out, err := s.command(true, short, "aws", "dumpable").Output()
	if err != nil {
		t.Fatal(err)
	}
	if ids := strings.Fields(string(out)); len(ids) != 3 || ids[1] != ids[0] || ids[2] == ids[0] {
		t.Fatalf("supervised: uid, aws's /proc owner, gw's /proc owner = %q; want aws dumpable, gw not", out)
	}

	// A signal sent to gw's pid alone, without a controlling terminal,
	// reaches aws once and ends gw as it ends aws. (gw absorbs SIGINT: it
	// cannot tell one sent to its pid from one sent to its group, which
	// aws gets from the kernel, and the AWS CLI catches it.)
	for _, supervised := range []bool{false, true} {
		for _, sig := range []syscall.Signal{
			syscall.SIGTERM, syscall.SIGQUIT, syscall.SIGHUP, syscall.SIGABRT,
			syscall.SIGALRM, syscall.SIGXCPU, syscall.SIGXFSZ,
		} {
			pidFile := filepath.Join(root, fmt.Sprintf("pid-%s-%d", mode(supervised), sig))
			var stderr bytes.Buffer
			cmd := s.command(supervised, short, "aws", "wait", pidFile)
			if sig == syscall.SIGHUP {
				// Non-interactive harnesses (nohup, CI shells) may launch the test
				// with SIGHUP ignored, which exec and gw inherit by design
				// (verified by the nohup case below). Reset HUP to SIG_DFL in the
				// child under test so this death case does not depend on the
				// parent shell's signal mask.
				cmd = exec.Command("env", "--default-signal=HUP", gw, "aws", "wait", pidFile)
				cmd.Dir, cmd.Env = s.dir(supervised), s.env(supervised, short)
			}
			cmd.Stderr = &stderr
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			child := waitForPID(t, pidFile)
			if err := cmd.Process.Signal(sig); err != nil {
				t.Fatal(err)
			}
			waitDone(t, cmd, fmt.Sprintf("%s %v", mode(supervised), sig))
			if ws := waitStatus(cmd); !ws.Signaled() || ws.Signal() != sig || stderr.Len() != 0 {
				t.Fatalf("%s %v to gw: status %v (signaled %t), stderr %q", mode(supervised), sig, ws.Signal(), ws.Signaled(), stderr.String())
			}
			if !processGone(child) {
				_ = syscall.Kill(child, syscall.SIGKILL)
				t.Fatalf("%s %v to gw: aws still runs", mode(supervised), sig)
			}
		}
	}

	// A signal to gw's process group, without a controlling terminal (how
	// agent harnesses stop a command), reaches aws and every process aws
	// started, once, exactly as it does when aws runs in place: none
	// survives holding gw's stdout open, and gw ends as it would in place.
	for _, tc := range []struct {
		kind string
		sig  syscall.Signal
	}{
		{"tree", syscall.SIGTERM},
		{"tree", syscall.SIGKILL},
		{"tree", syscall.SIGABRT},
		// aws ignores SIGINT while a session plugin it started takes it.
		{"ssm", syscall.SIGINT},
	} {
		var outcomes [2]groupOutcome
		for i, supervised := range []bool{false, true} {
			pidFile := filepath.Join(root, fmt.Sprintf("pid-group-%s-%s-%d", mode(supervised), tc.kind, tc.sig))
			outcomes[i] = s.signalGroup(t, supervised, short, tc.kind, pidFile, tc.sig)
		}
		if outcomes[0].hungPipe || outcomes[0].survivor {
			t.Fatalf("aws %s, %v to the group, in place: %+v", tc.kind, tc.sig, outcomes[0])
		}
		if outcomes[1] != outcomes[0] {
			t.Fatalf("aws %s, %v to gw's group: supervised %+v, in place %+v", tc.kind, tc.sig, outcomes[1], outcomes[0])
		}
	}

	// SIGTSTP to gw's group stops gw as it stops aws in place, and SIGCONT
	// resumes it. (The group is not orphaned: the test is its parent, in
	// the same session; the kernel does not stop an orphaned group.)
	for _, supervised := range []bool{false, true} {
		pidFile := filepath.Join(root, "pid-group-tstp-"+mode(supervised))
		cmd := s.command(supervised, short, "aws", "wait", pidFile)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		waitForPID(t, pidFile)
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTSTP)
		stopped := make(chan bool, 1)
		go func() {
			var info unix.Siginfo
			err := unix.Waitid(unix.P_PID, cmd.Process.Pid, &info, unix.WSTOPPED|unix.WEXITED|unix.WNOWAIT, nil)
			stopped <- err == nil && info.Code == 5 // CLD_STOPPED
		}()
		select {
		case ok := <-stopped:
			if !ok {
				t.Fatalf("%s: SIGTSTP to the group ended gw instead of stopping it", mode(supervised))
			}
		case <-time.After(5 * time.Second):
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			t.Fatalf("%s: SIGTSTP to the group did not stop gw", mode(supervised))
		}
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGCONT)
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		waitDone(t, cmd, "group SIGTSTP "+mode(supervised))
		if ws := waitStatus(cmd); !ws.Signaled() || ws.Signal() != syscall.SIGTERM {
			t.Fatalf("%s: after SIGCONT, SIGTERM to the group: %v", mode(supervised), ws)
		}
	}

	// SIGTSTP sent to gw's pid alone, when aws ignores it, stops neither:
	// aws runs on and gw ends with it.
	for _, supervised := range []bool{false, true} {
		pidFile := filepath.Join(root, "pid-igntstp-"+mode(supervised))
		cmd := s.command(supervised, short, "aws", "igntstp", pidFile)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		waitForPID(t, pidFile)
		_ = cmd.Process.Signal(syscall.SIGTSTP)
		waitDone(t, cmd, "ignored SIGTSTP "+mode(supervised))
		if ws := waitStatus(cmd); !ws.Exited() || ws.ExitStatus() != 7 {
			t.Fatalf("%s: SIGTSTP aws ignores: %v", mode(supervised), ws)
		}
	}

	// SIGQUIT (^\) while gw rechecks the address after aws failed cancels
	// the recheck: gw ends with aws's status, without a Go trace. The
	// lookup goes through a proxy that never answers.
	proxy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	lookups := make(chan net.Conn, 1)
	go func() {
		for {
			conn, err := proxy.Accept()
			if err != nil {
				return
			}
			lookups <- conn
		}
	}()
	var stderr bytes.Buffer
	cmd = s.command(true, short, "aws", "254")
	cmd.Env = append(cmd.Env, "HTTPS_PROXY=http://"+proxy.Addr().String())
	cmd.Stderr = &stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	select {
	case conn := <-lookups:
		defer conn.Close()
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("gw did not look up the address after aws exited 254")
	}
	_ = cmd.Process.Signal(syscall.SIGQUIT)
	waitDone(t, cmd, "SIGQUIT during the recheck")
	if ws := waitStatus(cmd); !ws.Exited() || ws.ExitStatus() != 254 || stderr.Len() != 0 {
		t.Fatalf("SIGQUIT during the recheck: %v, stderr %q", ws, stderr.String())
	}

	// nohup: SIGHUP ignored when gw starts stays ignored for aws, and a
	// SIGHUP to gw changes nothing.
	var sigIgn []string
	for _, supervised := range []bool{false, true} {
		cmd := exec.Command("/bin/sh", "-c", `trap "" HUP; exec "$0" aws sigign`, gw)
		cmd.Dir, cmd.Env = s.dir(supervised), s.env(supervised, short)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s sigign: %v", mode(supervised), err)
		}
		sigIgn = append(sigIgn, string(out))

		pidFile := filepath.Join(root, "pid-nohup-"+mode(supervised))
		cmd = exec.Command("/bin/sh", "-c", `trap "" HUP; exec "$0" aws wait "$1"`, gw, pidFile)
		cmd.Dir, cmd.Env = s.dir(supervised), s.env(supervised, short)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		waitForPID(t, pidFile)
		_ = cmd.Process.Signal(syscall.SIGHUP)
		time.Sleep(300 * time.Millisecond)
		_ = cmd.Process.Signal(syscall.SIGTERM)
		waitDone(t, cmd, "nohup "+mode(supervised))
		if ws := waitStatus(cmd); !ws.Signaled() || ws.Signal() != syscall.SIGTERM {
			t.Fatalf("%s: ignored SIGHUP ended gw: %v", mode(supervised), ws)
		}
	}
	if sigIgn[0] != sigIgn[1] || !strings.HasPrefix(sigIgn[0], "SigIgn:") {
		t.Fatalf("ignored signals differ: exec %q, supervised %q", sigIgn[0], sigIgn[1])
	}

	// Killing gw kills aws, as killing the exec'd process would.
	pidFile = filepath.Join(root, "pid-kill")
	cmd = s.command(true, short, "aws", "wait", pidFile)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	child := waitForPID(t, pidFile)
	if child == cmd.Process.Pid {
		t.Fatal("aws was not supervised")
	}
	_ = cmd.Process.Kill()
	waitDone(t, cmd, "SIGKILL")
	deadline := time.Now().Add(5 * time.Second)
	for !processGone(child) {
		if time.Now().After(deadline) {
			_ = syscall.Kill(child, syscall.SIGKILL)
			t.Fatal("aws outlived a killed gw")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// On a terminal, aws gets ^C and ^\ from the terminal itself, once, and
	// gw ends as aws ends, without a Go trace.
	for _, supervised := range []bool{false, true} {
		for _, tc := range []struct {
			key byte
			sig syscall.Signal
		}{{0x03, syscall.SIGINT}, {0x1c, syscall.SIGQUIT}} {
			pidFile := filepath.Join(root, fmt.Sprintf("pid-tty-%s-%d", mode(supervised), tc.sig))
			ws, stderr := runOnTerminal(t, s.command(supervised, short, "aws", "wait", pidFile), pidFile, tc.key)
			if !ws.Signaled() || ws.Signal() != tc.sig || stderr != "" {
				t.Fatalf("%s %v from the terminal: status %v (signaled %t), stderr %q", mode(supervised), tc.sig, ws.Signal(), ws.Signaled(), stderr)
			}
		}
	}
}

// runOnTerminal runs cmd as the foreground job of a new terminal, waits for
// aws to start, types key and returns how cmd ended and its stderr.
func runOnTerminal(t *testing.T, cmd *exec.Cmd, pidFile string, key byte) (syscall.WaitStatus, string) {
	t.Helper()
	fd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	master := os.NewFile(uintptr(fd), "ptmx")
	defer master.Close()
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer slave.Close()
	var stderr bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, &stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = bytes.NewBuffer(nil).ReadFrom(master) }()
	waitForPID(t, pidFile)
	if _, err := master.Write([]byte{key}); err != nil {
		t.Fatal(err)
	}
	waitDone(t, cmd, "terminal")
	return waitStatus(cmd), stderr.String()
}
