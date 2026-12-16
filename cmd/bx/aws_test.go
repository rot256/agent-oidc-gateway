package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/wsguard"
)

func testExePath(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	return exe
}

func testTrueBin(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("true")
	if err != nil {
		t.Fatalf("look up true binary: %v", err)
	}
	return p
}

func parseSignalName(name string) (syscall.Signal, bool) {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "HUP", "SIGHUP":
		return syscall.SIGHUP, true
	case "INT", "SIGINT":
		return syscall.SIGINT, true
	case "QUIT", "SIGQUIT":
		return syscall.SIGQUIT, true
	case "TERM", "SIGTERM":
		return syscall.SIGTERM, true
	case "PIPE", "SIGPIPE":
		return syscall.SIGPIPE, true
	case "USR1", "SIGUSR1":
		return syscall.SIGUSR1, true
	case "USR2", "SIGUSR2":
		return syscall.SIGUSR2, true
	case "TSTP", "SIGTSTP":
		return syscall.SIGTSTP, true
	case "CONT", "SIGCONT":
		return syscall.SIGCONT, true
	default:
		return 0, false
	}
}

func runSignalExecHelper(args []string) {
	var ignoreSigs, defaultSigs []os.Signal
	idx := 0
	for idx < len(args) {
		arg := args[idx]
		if arg == "--" {
			idx++
			break
		}
		if raw, ok := strings.CutPrefix(arg, "--ignore="); ok {
			for name := range strings.SplitSeq(raw, ",") {
				sig, ok := parseSignalName(name)
				if !ok {
					fmt.Fprintf(os.Stderr, "signal-exec: unknown signal %q\n", name)
					os.Exit(125)
				}
				ignoreSigs = append(ignoreSigs, sig)
			}
			idx++
			continue
		}
		if raw, ok := strings.CutPrefix(arg, "--default="); ok {
			for name := range strings.SplitSeq(raw, ",") {
				sig, ok := parseSignalName(name)
				if !ok {
					fmt.Fprintf(os.Stderr, "signal-exec: unknown signal %q\n", name)
					os.Exit(125)
				}
				defaultSigs = append(defaultSigs, sig)
			}
			idx++
			continue
		}
		break
	}
	if idx >= len(args) {
		fmt.Fprintln(os.Stderr, "signal-exec: missing command")
		os.Exit(125)
	}
	cmdArgs := args[idx:]
	if len(defaultSigs) > 0 {
		// Install caught Go signal handlers so execve(2) resets every listed
		// signal to SIG_DFL even when inherited as SIG_IGN.
		ch := make(chan os.Signal, len(defaultSigs))
		signal.Notify(ch, defaultSigs...)
	}
	if len(ignoreSigs) > 0 {
		// Set SIG_IGN at the kernel level, which execve(2) preserves.
		signal.Ignore(ignoreSigs...)
	}
	target := cmdArgs[0]
	if !strings.ContainsRune(target, '/') {
		resolved, err := exec.LookPath(target)
		if err != nil {
			fmt.Fprintf(os.Stderr, "signal-exec: %v\n", err)
			os.Exit(127)
		}
		target = resolved
	}
	if err := syscall.Exec(target, cmdArgs, os.Environ()); err != nil {
		fmt.Fprintf(os.Stderr, "signal-exec: exec %s: %v\n", target, err)
		os.Exit(126)
	}
}

func TestMain(m *testing.M) {
	if len(os.Args) >= 2 {
		switch os.Args[1] {
		case "--gw-test-signal-exec":
			runSignalExecHelper(os.Args[2:])
		}
	}
	if os.Getenv("GW_TEST_RUN_EXEC") == "1" {
		recordRunChild()
	}
	if raw := os.Getenv("GW_TEST_EXEC_KILL_SIGNAL"); raw != "" {
		sigNum, err := strconv.Atoi(raw)
		if err != nil || sigNum <= 0 {
			os.Exit(91)
		}
		execKillSignal(syscall.Signal(sigNum))
	}
	if os.Getenv("GW_TEST_SSH_EXEC") == "1" {
		fmt.Fprintf(os.Stdout, "%d\x00", os.Getpid())
		for _, arg := range os.Args {
			fmt.Fprintf(os.Stdout, "%s\x00", arg)
		}
		if os.Getenv("BX_CLIENT_TOKEN") != "" || os.Getenv("BX_CLIENT_TOKEN_FILE") != "" || os.Getenv("GATEWAY_MCP_TOKEN") != "" {
			os.Exit(89)
		}
		_, _ = io.Copy(os.Stdout, os.Stdin)
		_, _ = io.WriteString(os.Stderr, "native ssh stderr")
		os.Exit(37)
	}
	awsRecorder := os.Getenv("GW_TEST_AWS_EXEC") == "1"
	hcloudRecorder := os.Getenv("GW_TEST_HCLOUD_EXEC") == "1"
	if awsRecorder || hcloudRecorder {
		fmt.Fprintf(os.Stdout, "%d\x00", os.Getpid())
		for _, arg := range os.Args {
			fmt.Fprintf(os.Stdout, "%s\x00", arg)
		}
		if os.Getenv("BX_CLIENT_TOKEN") != "" || os.Getenv("BX_CLIENT_TOKEN_FILE") != "" || os.Getenv("GATEWAY_MCP_TOKEN") != "" {
			os.Exit(89)
		}
		if awsRecorder && (os.Getenv("AWS_BEARER_TOKEN_BEDROCK") != "" || os.Getenv("AWS_API_KEY_FUTURE") != "" ||
			os.Getenv("AWS_PROFILE") != "" || os.Getenv("AWS_DEFAULT_PROFILE") != "" ||
			os.Getenv("AWS_SSO_CACHE_DIR") != "" || os.Getenv("AWS_LOGIN_CACHE_DIRECTORY") != "") {
			os.Exit(89)
		}
		if hcloudRecorder && (os.Getenv("HOME") != gwclient.IsolatedOfflineHome() || os.Getenv("XDG_CONFIG_HOME") != gwclient.IsolatedOfflineHome() ||
			os.Getenv("HCLOUD_CONFIG") != "/dev/null" || os.Getenv("HCLOUD_CONTEXT") != "" || os.Getenv("HCLOUD_TOKEN") != "" ||
			os.Getenv("HCLOUD_ENDPOINT") != "" || os.Getenv("HETZNER_ENDPOINT") != "" || os.Getenv("HETZNER_FUTURE_TOKEN") != "" ||
			os.Getenv("HCLOUD_HTTP_TIMEOUT") != "" || os.Getenv("SSL_CERT_FILE") != "ambient.pem" ||
			os.Getenv("SSL_CERT_DIR") != "ambient-dir") {
			os.Exit(89)
		}
		_, _ = io.Copy(os.Stdout, os.Stdin)
		_, _ = io.WriteString(os.Stderr, "native stderr")
		os.Exit(42)
	}
	code := wsguard.Run(m)
	if cachedFixtureGW.dir != "" {
		_ = os.RemoveAll(cachedFixtureGW.dir)
	}
	if cachedOutdatedFixtureGW.dir != "" {
		_ = os.RemoveAll(cachedOutdatedFixtureGW.dir)
	}
	os.Exit(code)
}

func TestAWSExecFidelity(t *testing.T) {
	root := t.TempDir()
	gw := buildAWSFixtureGW(t, root)
	bin := filepath.Join(root, "relative bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	recorder, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(recorder, filepath.Join(bin, "aws")); err != nil {
		t.Fatal(err)
	}
	env := append(awsFixtureEnv(root, "relative bin:/usr/bin:/bin"), "GW_TEST_AWS_EXEC=1",
		"BX_CLIENT_TOKEN=not-for-child", "BX_CLIENT_TOKEN_FILE=not-for-child", "GATEWAY_MCP_TOKEN=not-for-child",
		"BX_DIR=/no-such-workspace", "AWS_BEARER_TOKEN_BEDROCK=not-for-child", "AWS_API_KEY_FUTURE=not-for-child",
		"AWS_PROFILE=ambient", "AWS_DEFAULT_PROFILE=ambient",
		"AWS_SSO_CACHE_DIR=ambient", "AWS_LOGIN_CACHE_DIRECTORY=ambient")
	args := []string{"--version", "doctor", "release", "", "two words", "a'b", "\t", "--", "--wait"}
	input := "binary\x00input\xff"
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, gw, append([]string{"aws"}, args...)...)
	var stdout, stderr bytes.Buffer
	cmd.Dir, cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Stderr = root, env, strings.NewReader(input), &stdout, &stderr
	err = cmd.Run()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 42 || exit.Sys().(syscall.WaitStatus).Signaled() {
		t.Fatalf("native exit status was not preserved: %v", err)
	}
	pid, got, _ := strings.Cut(stdout.String(), "\x00")
	child, err := strconv.Atoi(pid)
	if err != nil || child <= 0 || child == cmd.Process.Pid {
		t.Fatal("expected a supervised AWS CLI child")
	}
	want := "aws\x00" + strings.Join(args, "\x00") + "\x00" + input
	if got != want || stderr.String() != "native stderr" {
		t.Fatalf("stdout = %q, want %q; stderr = %q", &stdout, want, &stderr)
	}
	// gw's checked-output policy must not carry over to the native AWS
	// process when it execs.
	for _, c := range []struct {
		path string
		args []string
	}{
		{filepath.Join(bin, "aws"), args},
		{gw, append([]string{"aws"}, args...)},
	} {
		status, stderr := runAWSClosedStdout(t, c.path, root, env, c.args)
		if status.Signal() != syscall.SIGPIPE || stderr != "" {
			t.Fatalf("native closed stdout: status=%v stderr=%q", status, stderr)
		}
	}

	for _, c := range []struct {
		path string
		code int
	}{
		{root, 127},
		{bin, 126},
	} {
		if c.code == 126 {
			blocked := filepath.Join(bin, "aws")
			if err := os.Remove(blocked); err != nil {
				t.Fatal(err)
			}
			writeAWSFixture(t, blocked, "non-executable")
		}
		if got := runAWSFixture(t, gw, root, awsFixtureEnv(root, c.path), []string{"aws", "sts", "get-caller-identity"}, ""); got.code != c.code {
			t.Fatalf("PATH error: %+v, want %d", got, c.code)
		}
	}
}

func runAWSClosedStdout(t *testing.T, path, dir string, env, args []string) (syscall.WaitStatus, string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Close()
	defer w.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	var stderr bytes.Buffer
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, env, w, &stderr
	var exit *exec.ExitError
	if err := cmd.Run(); !errors.As(err, &exit) || ctx.Err() != nil {
		t.Fatalf("%s with closed stdout: %v (stderr=%q)", path, err, &stderr)
	}
	return exit.Sys().(syscall.WaitStatus), stderr.String()
}

type awsCLIResult struct {
	code   int
	stdout string
	stderr string
}

func runAWSFixture(t *testing.T, path, dir string, env, args []string, stdin string) awsCLIResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Dir, cmd.Env, cmd.Stdin = dir, env, strings.NewReader(stdin)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	var code int
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		code = exit.ExitCode()
	} else if err != nil {
		t.Fatalf("run %s %v: %v", path, args, err)
	}
	if ctx.Err() != nil {
		t.Fatalf("run %s %v: %v", path, args, ctx.Err())
	}
	return awsCLIResult{code, out.String(), errOut.String()}
}

func writeAWSFixture(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

type fixtureGWBinary struct {
	once sync.Once
	dir  string
	path string
	err  error
}

var cachedFixtureGW, cachedOutdatedFixtureGW fixtureGWBinary

func buildAWSFixtureGW(t *testing.T, root string) string {
	t.Helper()
	return cachedFixtureGW.linkTo(t, filepath.Join(root, "bx"))
}

func buildOutdatedFixtureGW(t *testing.T, path string) string {
	t.Helper()
	return cachedOutdatedFixtureGW.linkTo(t, path, "-ldflags",
		"-X github.com/rot256/agent-oidc-gateway/internal/buildinfo.releaseVersion=v0.1.0")
}

func (bin *fixtureGWBinary) linkTo(t *testing.T, dst string, buildFlags ...string) string {
	t.Helper()
	bin.once.Do(func() {
		dir, err := os.MkdirTemp("", "gw-fixture-bin-")
		if err != nil {
			bin.err = err
			return
		}
		bin.dir = dir
		path := filepath.Join(dir, "bx")
		args := append([]string{"build", "-o", path}, buildFlags...)
		cmd := exec.Command("go", append(args, ".")...)
		if out, err := cmd.CombinedOutput(); err != nil {
			bin.err = fmt.Errorf("build gw: %w\n%s", err, out)
			return
		}
		bin.path = path
	})
	if bin.err != nil {
		t.Fatal(bin.err)
	}
	// Give each fixture its own executable path without opening an executable
	// for writing while another test may be forking a subprocess.
	if err := os.Link(bin.path, dst); err != nil {
		t.Fatalf("link cached gw binary: %v", err)
	}
	return dst
}

// withGWDir returns env with BX_DIR naming dir/.bx. bx init otherwise
// reuses any .bx above the test's directory, a workspace of the caller's.
func withGWDir(env []string, dir string) []string {
	return append(slices.Clone(env), gwclient.EnvDir+"="+filepath.Join(dir, ".bx"))
}

// stateDirGetenv returns getenv with BX_DIR naming dir/.bx, for an
// in-process bx init: it otherwise reuses any .bx above the test's
// directory, a workspace of the caller's.
func stateDirGetenv(dir string, getenv gwclient.GetenvFunc) gwclient.GetenvFunc {
	state := filepath.Join(dir, ".bx")
	return func(k string) string {
		if k == gwclient.EnvDir {
			return state
		}
		return getenv(k)
	}
}

func appendTestExecEnv(env []string) []string {
	if coverDir := os.Getenv("GOCOVERDIR"); coverDir != "" {
		env = append(env, "GOCOVERDIR="+coverDir)
	}
	return env
}

func awsFixtureEnv(home, path string) []string {
	return appendTestExecEnv([]string{
		"PATH=" + path, "HOME=" + home, "XDG_CONFIG_HOME=" + home, "LC_ALL=C", "TZ=UTC",
		"COLUMNS=80", "TERM=dumb", "PAGER=cat", "AWS_PAGER=", "AWS_CLI_AUTO_PROMPT=off",
		"AWS_EC2_METADATA_DISABLED=true", "AWS_MAX_ATTEMPTS=1",
	})
}

func TestAWSOfflineHelp(t *testing.T) {
	env := func(string) string { return "" }
	for _, verb := range []string{"aws"} {
		var stdout, stderr bytes.Buffer
		if code := run(t.Context(), []string{"help", verb}, t.TempDir(), env, &stdout, &stderr, time.Now); code != exitOK ||
			!strings.Contains(stdout.String(), "Usage: bx "+verb) || stderr.Len() != 0 {
			t.Fatalf("help %s: exit=%d, stdout=%q, stderr=%q", verb, code, &stdout, &stderr)
		}
	}
	for _, removed := range [][]string{{"aws-ip"}, {"help", "aws-ip"}, {"env"}, {"env", "aws"}, {"help", "env"}} {
		var stdout, stderr bytes.Buffer
		if code := run(t.Context(), removed, t.TempDir(), env, &stdout, &stderr, time.Now); code != exitUsage || stdout.Len() != 0 || stderr.Len() == 0 {
			t.Fatalf("removed command %v: exit=%d, stdout=%q, stderr=%q", removed, code, &stdout, &stderr)
		}
	}
	var stdout bytes.Buffer
	if code := run(t.Context(), []string{"--help"}, t.TempDir(), env, &stdout, io.Discard, time.Now); code != exitOK {
		t.Fatalf("--help: exit=%d", code)
	}
	for _, entry := range []string{"add ", "wait ", "clear ", "status ", "rm ", "caps ", "docs ", "run "} {
		if !strings.Contains(stdout.String(), "  "+entry) {
			t.Errorf("--help is missing %q", entry)
		}
	}
	for _, forbidden := range []string{"aws-ip", "  env "} {
		if strings.Contains(stdout.String(), forbidden) {
			t.Errorf("--help still mentions removed command %q:\n%s", forbidden, stdout.String())
		}
	}
}
