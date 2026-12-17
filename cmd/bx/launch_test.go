package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/sshtest"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/wsguard"
)

func recordRunChild() {
	for _, arg := range os.Args {
		fmt.Fprintf(os.Stdout, "%s\x00", arg)
	}
	for _, name := range []string{"BX_CLIENT_TOKEN", "BX_CLIENT_TOKEN_FILE", "GATEWAY_MCP_TOKEN", "RUN_LITERAL"} {
		fmt.Fprintf(os.Stdout, "%s\x00", os.Getenv(name))
	}
	_, _ = io.Copy(os.Stdout, os.Stdin)
	fmt.Fprint(os.Stderr, "native stderr")
	code, _ := strconv.Atoi(os.Getenv("GW_TEST_RUN_STATUS"))
	os.Exit(code)
}

func TestRunExecFailurePrintsFixedMessages(t *testing.T) {
	var stderr bytes.Buffer
	if code := runExecFailure(&stderr, 126); code != 126 || stderr.String() != "bx run: could not execute program\n" {
		t.Fatalf("code=%d stderr=%q", code, stderr.String())
	}
	stderr.Reset()
	if code := runExecFailure(&stderr, 127); code != 127 || stderr.String() != "bx run: program not found\n" {
		t.Fatalf("code=%d stderr=%q", code, stderr.String())
	}
}

func TestRunGitHubNativeWrapDepth(t *testing.T) {
	root := t.TempDir()
	gw := buildAWSFixtureGW(t, root)
	for _, tool := range []string{"gh", "git"} {
		t.Run(tool, func(t *testing.T) {
			if err := os.WriteFile(filepath.Join(root, tool), []byte("#!/bin/sh\nprintf '%s\\n' \"$BX_WRAP_DEPTH\"\n"), 0700); err != nil {
				t.Fatal(err)
			}
			env := awsFixtureEnv(root, root+":/usr/bin:/bin")
			atLimit := append(slices.Clone(env), envWrapDepth+"="+strconv.Itoa(maxWrapDepth))
			got := runAWSFixture(t, gw, root, atLimit, []string{"run", tool}, "")
			if exitCode(got.code) != exitError || got.stdout != "" || !strings.Contains(got.stderr, "wrapper nesting limit exceeded") {
				t.Fatalf("at limit: %+v", got)
			}
			belowLimit := append(slices.Clone(env), envWrapDepth+"="+strconv.Itoa(maxWrapDepth-1))
			got = runAWSFixture(t, gw, root, belowLimit, []string{"run", tool}, "")
			if got.code != 0 || got.stdout != strconv.Itoa(maxWrapDepth)+"\n" || got.stderr != "" {
				t.Fatalf("below limit: %+v", got)
			}
		})
	}
}

func TestRunProcess(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	gw := buildAWSFixtureGW(t, root)
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"release", "--help"} {
		if err := os.Symlink(executable, filepath.Join(root, name)); err != nil {
			t.Fatal(err)
		}
	}
	baseEnv := awsFixtureEnv(root, ":/usr/bin:/bin")
	// No workspace: the search stops at the test's directory.
	baseEnv = append(baseEnv, "BX_ORIGIN=invalid", "BX_SERVER_CERT=/no-pin", gwclient.EnvCeilingDirs+"="+wsguard.Ceiling(t, root))
	recorderEnv := append(slices.Clone(baseEnv), "GW_TEST_RUN_EXEC=1", "GORACE=atexit_sleep_ms=0", "RUN_LITERAL=literal bxref:token/unused")
	hostile := []string{"BX_CLIENT_TOKEN=hidden", "BX_CLIENT_TOKEN_FILE=hidden", "GATEWAY_MCP_TOKEN=hidden"}
	input := "binary\x00input\xff\n"
	args := []string{"doctor", "release", "sign", "", "two words", "a'b", "\t", "--", "--help", "--reason", "--wait", "bxref:token/unchanged"}

	for _, program := range []string{"release", "--help", "./release", filepath.Join(root, "release")} {
		t.Run(program, func(t *testing.T) {
			for _, code := range []int{0, 42, 126, 127, 130, 143, 255} {
				directEnv := append(slices.Clone(recorderEnv), "GW_TEST_RUN_STATUS="+strconv.Itoa(code))
				wrappedEnv := append(slices.Clone(directEnv), hostile...)
				direct := exec.CommandContext(t.Context(), filepath.Join(root, filepath.Base(program)), args...)
				direct.Args[0] = program
				wrapped := exec.CommandContext(t.Context(), gw, append([]string{"run", program}, args...)...)
				wantOut, wantErr, wantStatus := runProcessResult(t, direct, root, directEnv, input)
				gotOut, gotErr, gotStatus := runProcessResult(t, wrapped, root, wrappedEnv, input)
				if gotOut != wantOut || gotErr != wantErr || gotStatus != wantStatus || gotStatus.ExitStatus() != code {
					t.Fatalf("exit %d: wrapped (%q, %q, %v), direct (%q, %q, %v)", code, gotOut, gotErr, gotStatus, wantOut, wantErr, wantStatus)
				}
			}
		})
	}

	t.Run("PATH and parse errors precede setup", func(t *testing.T) {
		blocked := filepath.Join(root, "blocked")
		writeAWSFixture(t, blocked, "")
		env := append(slices.Clone(baseEnv), "BROKEN=bxref:malformed")
		for _, tc := range []struct {
			args []string
			code int
		}{
			{[]string{"run"}, 2},
			{[]string{"run", ""}, 2},
			{[]string{"run", "./missing"}, 127},
			{[]string{"run", "missing"}, 127},
			{[]string{"run", blocked}, 126},
			{[]string{"run", "blocked"}, 126},
			{[]string{"run", "sh", "-c", "echo started"}, 2},
		} {
			r := runAWSFixture(t, gw, root, env, tc.args, "")
			if r.code != tc.code || r.stdout != "" || strings.Contains(r.stderr, "bxref:") {
				t.Fatalf("command %v: got %+v, want exit %d", tc.args, r, tc.code)
			}
		}
	})

	t.Run("PATH retries a missing interpreter", func(t *testing.T) {
		first, second := filepath.Join(root, "first"), filepath.Join(root, "second")
		for _, dir := range []string{first, second} {
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		for dir, script := range map[string]string{
			first: "#!/missing-interpreter\n", second: "#!/bin/sh\nexit 42\n",
		} {
			if err := os.WriteFile(filepath.Join(dir, "run-probe"), []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		env := append(slices.Clone(baseEnv), "PATH="+first+":"+second)
		want := runAWSFixture(t, "/usr/bin/env", root, env, []string{"run-probe"}, "")
		got := runAWSFixture(t, gw, root, env, []string{"run", "run-probe"}, "")
		if got != want || got.code != 42 {
			t.Fatalf("PATH retry: wrapped %+v, direct %+v", got, want)
		}
		if err := os.Mkdir(filepath.Join(first, "directory-only"), 0o700); err != nil {
			t.Fatal(err)
		}
		want = runAWSFixture(t, "/usr/bin/env", root, env, []string{"directory-only"}, "")
		got = runAWSFixture(t, gw, root, env, []string{"run", "directory-only"}, "")
		if got.code != want.code || got.code != 126 {
			t.Fatalf("PATH directory: wrapped %+v, direct %+v", got, want)
		}
	})

	t.Run("inherits ignored signals", func(t *testing.T) {
		// These are the inherited ignored signals Go 1.27 preserves
		// before main. Default dispositions are covered separately.
		for _, sig := range []string{"INT", "HUP"} {
			flags := []string{"--gw-test-signal-exec", "--ignore=" + sig, "--"}
			args := []string{"/bin/sh", "-c", `kill -s "$1" "$$"; exit 42`, "sh", sig}
			want := runAWSFixture(t, executable, root, baseEnv, append(slices.Clone(flags), args...), "")
			got := runAWSFixture(t, executable, root, baseEnv, append(append(slices.Clone(flags), gw, "run"), args...), "")
			if got != want || got.code != 42 {
				t.Fatalf("ignored %s: wrapped %+v, direct %+v", sig, got, want)
			}
		}
		// Verify our portable --default=INT helper overrides an inherited SIG_IGN
		// and terminates specifically by SIGINT (not an unrelated helper error).
		resetCtx, resetCancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer resetCancel()
		resetCmd := exec.CommandContext(resetCtx, executable,
			"--gw-test-signal-exec", "--ignore=INT", "--",
			executable, "--gw-test-signal-exec", "--default=INT", "--",
			"/bin/sh", "-c", `kill -s INT "$$"; exit 42`,
		)
		resetCmd.Dir, resetCmd.Env = root, baseEnv
		var resetOut, resetErr bytes.Buffer
		resetCmd.Stdout, resetCmd.Stderr = &resetOut, &resetErr
		_ = resetCmd.Run()
		if resetCtx.Err() != nil || resetCmd.ProcessState == nil {
			t.Fatalf("signal-exec --default=INT did not finish cleanly: ctx=%v stdout=%q stderr=%q",
				resetCtx.Err(), resetOut.String(), resetErr.String())
		}
		resetWS := resetCmd.ProcessState.Sys().(syscall.WaitStatus)
		if !resetWS.Signaled() || resetWS.Signal() != syscall.SIGINT {
			t.Fatalf("signal-exec --default=INT wait status = %v (signaled=%v sig=%v exit=%d), want SIGINT; stdout=%q stderr=%q",
				resetWS, resetWS.Signaled(), resetWS.Signal(), resetWS.ExitStatus(), resetOut.String(), resetErr.String())
		}
	})

	t.Run("pipe", func(t *testing.T) {
		yes, err := exec.LookPath("yes")
		if err != nil {
			t.Fatalf("look up yes binary: %v", err)
		}
		native, nativeErr := runAWSClosedStdout(t, executable, root, baseEnv, []string{"--gw-test-signal-exec", "--default=PIPE", "--", yes})
		wrapped, wrappedErr := runAWSClosedStdout(t, executable, root, baseEnv, []string{"--gw-test-signal-exec", "--default=PIPE", "--", gw, "run", yes})
		if native.Signal() != syscall.SIGPIPE || wrapped != native || wrappedErr != nativeErr {
			t.Fatalf("SIGPIPE mismatch: %v %q, direct %v %q", wrapped, wrappedErr, native, nativeErr)
		}
	})

	t.Run("PID and group signals", func(t *testing.T) {
		for _, signal := range []syscall.Signal{syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGUSR1, syscall.SIGUSR2} {
			t.Run(signal.String(), func(t *testing.T) {
				want := runSignaledProcess(t, root, baseEnv, "/bin/sh", nil, signal, false)
				got := runSignaledProcess(t, root, baseEnv, gw, []string{"run", "/bin/sh"}, signal, false)
				if want.Signal() != signal || got != want {
					t.Fatalf("wait status = %v, direct = %v", got, want)
				}
			})
		}
		want := runSignaledProcess(t, root, baseEnv, "/bin/sh", nil, syscall.SIGTERM, true)
		got := runSignaledProcess(t, root, baseEnv, gw, []string{"run", "/bin/sh"}, syscall.SIGTERM, true)
		if got != want || got.ExitStatus() != 37 {
			t.Fatalf("group TERM status = %v, direct = %v", got, want)
		}
	})

	t.Run("shell startup and stdin", func(t *testing.T) {
		rc := filepath.Join(root, "bash env")
		writeAWSFixture(t, rc, "printf 'startup\\n'\n")
		env := append(slices.Clone(baseEnv), "BASH_ENV="+rc)
		for _, shell := range []string{"/bin/sh", "/bin/bash"} {
			for _, tc := range []struct {
				args  []string
				input string
			}{
				{[]string{"-c", `printf '%s\000' "$0" "$@"; printf 'err' >&2`, "label", "two words", "--wait"}, ""},
				{[]string{"-s", "--", "from stdin"}, `printf '%s\000' "$@"` + "\n"},
				{[]string{"-lc", `printf '%s\000' "$0" "$@"`, "login", "one"}, ""},
			} {
				want := runAWSFixture(t, shell, root, env, tc.args, tc.input)
				got := runAWSFixture(t, gw, root, env, append([]string{"run", shell}, tc.args...), tc.input)
				if got != want {
					t.Fatalf("%s %v: wrapped %+v, direct %+v", shell, tc.args, got, want)
				}
			}
		}
	})

	t.Run("resume by pid", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, testExePath(t), "--gw-test-signal-exec", "--default=TSTP,CONT", "--",
			gw, "run", "/bin/bash", "-c", `
count=0
trap '(( ++count == 2 )) && exit 0; echo resumed' CONT
echo ready
while :; do :; done`)
		cmd.Dir, cmd.Env = root, baseEnv
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if cmd.ProcessState == nil {
				cancel()
				_ = cmd.Wait()
			}
		}()
		reader := bufio.NewReader(stdout)
		// Target bx alone twice. A stale event from the first resume
		// must not suppress the second one.
		for _, want := range []string{"ready\n", "resumed\n"} {
			if line, err := reader.ReadString('\n'); err != nil || line != want {
				t.Fatalf("child said %q, want %q: %v", line, want, err)
			}
			if err := cmd.Process.Signal(syscall.SIGTSTP); err != nil {
				t.Fatal(err)
			}
			var ws syscall.WaitStatus
			for {
				_, err = syscall.Wait4(cmd.Process.Pid, &ws, syscall.WUNTRACED, nil)
				if !errors.Is(err, syscall.EINTR) {
					break
				}
			}
			if _, stopped := waitStatusStopped(ws, syscall.SIGCONT); err != nil || !stopped {
				t.Fatalf("bx did not stop with the child: %v, %v", ws, err)
			}
			if err := cmd.Process.Signal(syscall.SIGCONT); err != nil {
				t.Fatal(err)
			}
		}
		if err := cmd.Wait(); err != nil {
			t.Fatalf("child did not resume twice: %v", err)
		}
	})

	t.Run("terminal stop and resume", func(t *testing.T) {
		want := runTerminalJob(t, root, baseEnv, []string{"/bin/bash"})
		got := runTerminalJob(t, root, baseEnv, []string{gw, "run", "/bin/bash"})
		// bx follows a stopped child with SIGSTOP so the supervisor cannot
		// swallow the job-control stop. Both processes must resume and exit alike.
		events := func(sig syscall.Signal) []string {
			return []string{fmt.Sprintf("stopped:%d", 128+int(sig)), "resumed", "interrupted", "done:37"}
		}
		if !slices.Equal(got, events(syscall.SIGSTOP)) || !slices.Equal(want, events(syscall.SIGTSTP)) {
			t.Fatalf("job-control events = %v, direct = %v", got, want)
		}
	})

	t.Run("controlling terminal", func(t *testing.T) {
		for _, mixed := range []bool{false, true} {
			want := runTerminalInterrupt(t, root, baseEnv, "/bin/bash", nil, mixed)
			got := runTerminalInterrupt(t, root, baseEnv, gw, []string{"run", "/bin/bash"}, mixed)
			if want.Signal() != syscall.SIGINT || got != want {
				t.Fatalf("Ctrl-C status = %v, direct = %v (mixed fds %v)", got, want, mixed)
			}
		}
	})
}

func runProcessResult(t *testing.T, cmd *exec.Cmd, root string, env []string, input string) (string, string, syscall.WaitStatus) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	cmd.Dir, cmd.Env = root, env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader(input), &stdout, &stderr
	err := cmd.Run()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	return stdout.String(), stderr.String(), cmd.ProcessState.Sys().(syscall.WaitStatus)
}

func runSignaledProcess(t *testing.T, root string, env []string, program string, prefix []string, signal syscall.Signal, group bool) syscall.WaitStatus {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	script := `printf 'ready\n'; while :; do :; done`
	if group {
		script = `trap 'exit 37' TERM; sleep 60 & printf 'ready\n'; wait`
	}
	args := append([]string{"--gw-test-signal-exec", "--default=HUP,INT,QUIT,TERM,PIPE,USR1,USR2", "--", program}, prefix...)
	cmd := exec.CommandContext(ctx, testExePath(t), append(args, "-c", script)...)
	cmd.Dir, cmd.Env = root, env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }()
	if line, err := bufio.NewReader(stdout).ReadString('\n'); line != "ready\n" || err != nil {
		_ = cmd.Wait()
		t.Fatalf("child readiness = %q, %v", line, err)
	}
	pid := cmd.Process.Pid
	if group {
		pid = -pid
	}
	if err := syscall.Kill(pid, signal); err != nil {
		t.Error(err)
	}
	_ = cmd.Wait()
	if ctx.Err() != nil {
		t.Fatal("child did not handle signal")
	}
	return cmd.ProcessState.Sys().(syscall.WaitStatus)
}

func runTerminalInterrupt(t *testing.T, root string, env []string, program string, prefix []string, mixed bool) syscall.WaitStatus {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	master, slave, err := sshtest.OpenPTY()
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	defer slave.Close()
	args := append([]string{"--gw-test-signal-exec", "--default=INT", "--", program}, prefix...)
	cmd := exec.CommandContext(ctx, testExePath(t), append(args, "-c", `printf 'ready\n'; read -r line`)...)
	cmd.Dir, cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Stderr = root, env, slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	var output io.Reader = master
	if mixed {
		cmd.Stdout = nil
		output, err = cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		cmd.Stderr = io.Discard
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = slave.Close()
	line, err := bufio.NewReader(output).ReadString('\n')
	if strings.TrimSpace(line) != "ready" || err != nil {
		_ = cmd.Wait()
		t.Fatalf("terminal readiness = %q, %v", line, err)
	}
	if _, err := master.Write([]byte{3}); err != nil {
		t.Error(err)
	}
	_ = cmd.Wait()
	if ctx.Err() != nil {
		t.Fatal("child did not exit after Ctrl-C")
	}
	return cmd.ProcessState.Sys().(syscall.WaitStatus)
}

func runTerminalJob(t *testing.T, root string, env, program []string) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	master, slave, err := sshtest.OpenPTY()
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	defer slave.Close()
	stop := context.AfterFunc(ctx, func() { _ = master.Close() })
	defer stop()

	const driver = `
set -m
"$@"
printf 'stopped:%s\n' "$?"
fg >/dev/null
printf 'done:%s\n' "$?"
`
	const child = `
trap 'set -- $(ps -o pgid=,tpgid= -p $$)
      test "$1" = "$2" || exit 78
      printf "resumed\n"' CONT
trap 'printf "interrupted\n"; exit 37' INT
printf 'ready\n'
while :; do :; done
`
	args := append([]string{"--gw-test-signal-exec", "--default=INT", "--", "/bin/bash", "-c", driver, "driver"}, program...)
	cmd := exec.CommandContext(ctx, testExePath(t), append(args, "-c", child)...)
	cmd.Dir, cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Stderr = root, env, slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = slave.Close()

	var events, transcript []string
	scan := bufio.NewScanner(master)
	for scan.Scan() {
		line := strings.TrimSpace(scan.Text())
		transcript = append(transcript, scan.Text())
		switch {
		case line == "ready":
			if _, err := master.Write([]byte{26}); err != nil {
				t.Error(err)
			}
		case strings.Contains(line, "stopped:"):
			events = append(events, line[strings.Index(line, "stopped:"):])
		case strings.HasSuffix(line, "resumed"):
			events = append(events, "resumed")
			if _, err := master.Write([]byte{3}); err != nil {
				t.Error(err)
			}
		case strings.HasSuffix(line, "interrupted"):
			events = append(events, "interrupted")
		case strings.HasPrefix(line, "done:"):
			events = append(events, line)
		}
	}
	if err := cmd.Wait(); err != nil || ctx.Err() != nil {
		t.Fatalf("terminal job failed: %v, events %v, transcript %q", err, events, transcript)
	}
	return events
}
