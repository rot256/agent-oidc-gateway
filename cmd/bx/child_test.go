package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"golang.org/x/sys/unix"
)

// A supervised AWS command reports the child's exit status and terminating
// signal exactly as running it in place would.
func TestSuperviseChildPassesThroughStatus(t *testing.T) {
	script := filepath.Join(t.TempDir(), "tool")
	if err := os.WriteFile(script, []byte("#!/bin/sh\ncase \"$1\" in\n  kill) kill -TERM $$ ;;\n  *) exit \"$1\" ;;\nesac\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		arg  string
		code exitCode
		sig  syscall.Signal
	}{
		{"0", exitOK, 0},
		{"3", 3, 0},
		{"255", 255, 0},
		{"kill", exitForSignal(syscall.SIGTERM), syscall.SIGTERM},
	} {
		code, sig, started := superviseChild([]string{script}, exitNotFound, []string{"tool", tc.arg}, os.Environ())
		if !started || code != tc.code || sig != tc.sig {
			t.Fatalf("%s: code=%d sig=%v started=%t, want %d %v", tc.arg, code, sig, started, tc.code, tc.sig)
		}
	}
}

// The supervised child is the program exec would run: the first candidate
// that starts, past missing ones, with exec's status when none does.
func TestSuperviseChildChoosesAsExec(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")
	first := filepath.Join(dir, "first")
	second := filepath.Join(dir, "second")
	for i, path := range []string{first, second} {
		if err := os.WriteFile(path, []byte("#!/bin/sh\nexit "+string(rune('1'+i))+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	noInterpreter := filepath.Join(dir, "no-interpreter")
	if err := os.WriteFile(noInterpreter, []byte("#!"+missing+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if code, _, started := superviseChild([]string{missing, noInterpreter, first, second}, 127, []string{"tool"}, nil); !started || code != 1 {
		t.Fatalf("ran code=%d started=%t, want the first runnable candidate", code, started)
	}
	if code, _, started := superviseChild([]string{missing, noInterpreter}, 127, []string{"tool"}, nil); started || code != 127 {
		t.Fatalf("no runnable candidate: code=%d started=%t, want 127", code, started)
	}
	unreadable := filepath.Join(dir, "unreadable")
	if err := os.WriteFile(unreadable, []byte("#!/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, started := superviseChild([]string{unreadable, missing}, 127, []string{"tool"}, nil); started || code != 126 {
		t.Fatalf("non-executable candidate: code=%d started=%t, want 126", code, started)
	}
}

// After supervised aws fails, gw looks up the public IP only when AWS
// plausibly refused a request (the AWS CLI's 254 and 255, and 1 for a failed
// S3 transfer) and gw itself was not interrupted.
func TestSuperviseAWSRechecksOnlyAWSRefusals(t *testing.T) {
	script := filepath.Join(t.TempDir(), "aws")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexit \"$1\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	var lookups int
	opts := gwclient.SessionOptions{
		Getenv: func(string) string { return "" },
		DetectSourceIP: func(context.Context, gwclient.GetenvFunc) (string, error) {
			lookups++
			return "", errors.New("no lookup in tests")
		},
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	for _, tc := range []struct {
		ctx    context.Context
		status string
		lookup bool
	}{
		{t.Context(), "0", false},
		{t.Context(), "1", true},
		{t.Context(), "2", false},
		{t.Context(), "130", false},
		{t.Context(), "252", false},
		{t.Context(), "253", false},
		{t.Context(), "254", true},
		{t.Context(), "255", true},
		{cancelled, "254", false},
		{cancelled, "1", false},
	} {
		lookups = 0
		code, started := superviseAWS(tc.ctx, []string{script}, exitNotFound, []string{"aws", tc.status}, os.Environ(), opts, "93.184.216.34")
		if !started || strconv.Itoa(int(code)) != tc.status || (lookups == 1) != tc.lookup {
			t.Fatalf("exit %s (cancelled %t): code=%d started=%t lookups=%d", tc.status, tc.ctx.Err() != nil, code, started, lookups)
		}
	}
}

// A SIGINT, SIGTERM or SIGQUIT that aws survives does not end gw, so it
// does not stop the recheck when aws later fails; one that arrives after
// aws ended cancels the recheck. ctx is cancelled by SIGINT and SIGTERM, as
// gw's main context is.
func TestSuperviseAWSRecheckAfterSurvivedSignal(t *testing.T) {
	script := filepath.Join(t.TempDir(), "aws")
	if err := os.WriteFile(script, []byte("#!/bin/sh\ntrap : INT TERM QUIT\nkill -\"$1\" $PPID\nsleep 0.2\nexit 254\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGQUIT} {
		ctx, stop := signal.NotifyContext(t.Context(), os.Interrupt, syscall.SIGTERM)
		var lookups int
		opts := gwclient.SessionOptions{
			Getenv: func(string) string { return "" },
			DetectSourceIP: func(context.Context, gwclient.GetenvFunc) (string, error) {
				lookups++
				return "", errors.New("no lookup in tests")
			},
		}
		code, started := superviseAWS(ctx, []string{script}, 127, []string{"aws", unix.SignalName(sig)[3:]}, os.Environ(), opts, "93.184.216.34")
		stop()
		if !started || code != 254 || lookups != 1 {
			t.Fatalf("%v aws survived: code=%d started=%t lookups=%d, want a recheck", sig, code, started, lookups)
		}
	}

	exit := filepath.Join(t.TempDir(), "aws")
	if err := os.WriteFile(exit, []byte("#!/bin/sh\nexit 254\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGQUIT} {
		ctx, stop := signal.NotifyContext(t.Context(), os.Interrupt, syscall.SIGTERM)
		var cancelled bool
		opts := gwclient.SessionOptions{
			Getenv: func(string) string { return "" },
			DetectSourceIP: func(ctx context.Context, _ gwclient.GetenvFunc) (string, error) {
				_ = syscall.Kill(os.Getpid(), sig)
				select {
				case <-ctx.Done():
					cancelled = true
				case <-time.After(5 * time.Second):
				}
				return "", ctx.Err()
			},
		}
		code, started := superviseAWS(ctx, []string{exit}, 127, []string{"aws"}, os.Environ(), opts, "93.184.216.34")
		stop()
		if !started || code != 254 || !cancelled {
			t.Fatalf("%v during the recheck: code=%d started=%t cancelled=%t", sig, code, started, cancelled)
		}
	}
}

// TestWaitChildSingleOwnerPreservesExitAndRelaysStop exercises the factored
// Darwin single-owner wait loop on Linux with real child processes:
//   - a child that ignores SIGTSTP and exits with status 17 must preserve 17
//     (no second reaping wait can steal its exit status);
//   - a child that stops on SIGTSTP must invoke onStop and, once resumed with
//     SIGCONT, still deliver its final exit status 23.
func TestWaitChildSingleOwnerPreservesExitAndRelaysStop(t *testing.T) {
	t.Run("ignores_SIGTSTP_and_exits_17", func(t *testing.T) {
		script := filepath.Join(t.TempDir(), "exit17")
		ready := filepath.Join(t.TempDir(), "ready")
		body := "#!/bin/sh\ntrap '' TSTP\nprintf ok > \"$1\"\nsleep 0.1\nexit 17\n"
		if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
		child, err := os.StartProcess(script, []string{script, ready}, &os.ProcAttr{
			Env:   os.Environ(),
			Files: []*os.File{os.Stdin, os.Stdout, os.Stderr},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer child.Release()

		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(ready); err == nil {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if err := child.Signal(syscall.SIGTSTP); err != nil {
			t.Fatalf("signal SIGTSTP: %v", err)
		}

		var stopCount atomic.Int32
		ws, err := waitChildSingleOwner(child.Pid, syscall.Wait4, func() {
			stopCount.Add(1)
		})
		if err != nil {
			t.Fatalf("waitChildSingleOwner: %v", err)
		}
		if !ws.Exited() || ws.ExitStatus() != 17 {
			t.Fatalf("wait status = (exited=%v, code=%d), want (true, 17)", ws.Exited(), ws.ExitStatus())
		}
		if stopCount.Load() != 0 {
			t.Fatalf("onStop called %d times for child that ignored SIGTSTP, want 0", stopCount.Load())
		}
	})

	t.Run("stops_on_SIGTSTP_then_exits_23", func(t *testing.T) {
		dir := t.TempDir()
		script := filepath.Join(dir, "stop_then_23")
		ready := filepath.Join(dir, "ready")
		resumed := filepath.Join(dir, "resumed")
		body := "#!/bin/sh\nprintf ok > \"$1\"\nwhile [ ! -f \"$2\" ]; do sleep 0.02; done\nexit 23\n"
		if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
		// Put child in its own non-orphaned process group so the kernel
		// delivers SIGTSTP even when the test runner has no controlling tty.
		child, err := os.StartProcess(script, []string{script, ready, resumed}, &os.ProcAttr{
			Env:   os.Environ(),
			Files: []*os.File{os.Stdin, os.Stdout, os.Stderr},
			Sys:   &syscall.SysProcAttr{Setpgid: true},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer child.Release()

		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(ready); err == nil {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if err := child.Signal(syscall.SIGTSTP); err != nil {
			t.Fatalf("signal SIGTSTP: %v", err)
		}

		var stopCount atomic.Int32
		ws, err := waitChildSingleOwner(child.Pid, syscall.Wait4, func() {
			stopCount.Add(1)
			_ = os.WriteFile(resumed, []byte("go"), 0o600)
			_ = child.Signal(syscall.SIGCONT)
		})
		if err != nil {
			t.Fatalf("waitChildSingleOwner: %v", err)
		}
		if stopCount.Load() < 1 {
			t.Fatalf("onStop called %d times, want >= 1", stopCount.Load())
		}
		if !ws.Exited() || ws.ExitStatus() != 23 {
			t.Fatalf("wait status = (exited=%v, code=%d), want (true, 23)", ws.Exited(), ws.ExitStatus())
		}
	})

	t.Run("stops_on_SIGSTOP_then_exits_23", func(t *testing.T) {
		dir := t.TempDir()
		script := filepath.Join(dir, "sigstop_then_23")
		ready := filepath.Join(dir, "ready")
		resumed := filepath.Join(dir, "resumed")
		body := "#!/bin/sh\nprintf ok > \"$1\"\nwhile [ ! -f \"$2\" ]; do sleep 0.02; done\nexit 23\n"
		if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
		child, err := os.StartProcess(script, []string{script, ready, resumed}, &os.ProcAttr{
			Env:   os.Environ(),
			Files: []*os.File{os.Stdin, os.Stdout, os.Stderr},
			Sys:   &syscall.SysProcAttr{Setpgid: true},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer child.Release()

		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(ready); err == nil {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if err := child.Signal(syscall.SIGSTOP); err != nil {
			t.Fatalf("signal SIGSTOP: %v", err)
		}

		var stopCount atomic.Int32
		ws, err := waitChildSingleOwner(child.Pid, syscall.Wait4, func() {
			stopCount.Add(1)
			_ = os.WriteFile(resumed, []byte("go"), 0o600)
			_ = child.Signal(syscall.SIGCONT)
		})
		if err != nil {
			t.Fatalf("waitChildSingleOwner: %v", err)
		}
		if stopCount.Load() < 1 {
			t.Fatalf("onStop called %d times, want >= 1", stopCount.Load())
		}
		if !ws.Exited() || ws.ExitStatus() != 23 {
			t.Fatalf("wait status = (exited=%v, code=%d), want (true, 23)", ws.Exited(), ws.ExitStatus())
		}
	})

	t.Run("darwin_status_encodings", func(t *testing.T) {
		// Darwin/XNU signal numbers: SIGSTOP=17 (0x11), SIGTSTP=18 (0x12), SIGCONT=19 (0x13).
		// Go's BSD WaitStatus.Stopped() erroneously excludes SIGSTOP (0x117f);
		// verify waitChildSingleOwnerWith decodes raw status and loops until Exited/Signaled.
		const (
			darwinSIGSTOP   = syscall.Signal(17)
			darwinSIGTSTP   = syscall.Signal(18)
			darwinSIGCONT   = syscall.Signal(19)
			wsDarwinSIGSTOP = syscall.WaitStatus(0x117f) // W_STOPCODE(17)
			wsDarwinSIGTSTP = syscall.WaitStatus(0x127f) // W_STOPCODE(18)
			wsDarwinWCONT   = syscall.WaitStatus(0x137f) // XNU WIFCONTINUED
			wsExit23        = syscall.WaitStatus(23 << 8)
			wsSigKill       = syscall.WaitStatus(9)
		)
		if sig, ok := waitStatusStopped(wsDarwinSIGSTOP, darwinSIGCONT); !ok || sig != darwinSIGSTOP {
			t.Fatalf("waitStatusStopped(0x117f, 19) = (%d, %v), want (%d, true)", sig, ok, darwinSIGSTOP)
		}
		if sig, ok := waitStatusStopped(wsDarwinSIGTSTP, darwinSIGCONT); !ok || sig != darwinSIGTSTP {
			t.Fatalf("waitStatusStopped(0x127f, 19) = (%d, %v), want (%d, true)", sig, ok, darwinSIGTSTP)
		}
		if sig, ok := waitStatusStopped(wsDarwinWCONT, darwinSIGCONT); ok {
			t.Fatalf("waitStatusStopped(0x137f, 19) = (%d, true), want false", sig)
		}

		for _, tc := range []struct {
			name       string
			statuses   []syscall.WaitStatus
			wantStops  int
			wantExited bool
			wantCode   int
			wantSig    syscall.Signal
		}{
			{"SIGSTOP_then_exit_23", []syscall.WaitStatus{wsDarwinSIGSTOP, wsExit23}, 1, true, 23, 0},
			{"SIGTSTP_then_exit_23", []syscall.WaitStatus{wsDarwinSIGTSTP, wsExit23}, 1, true, 23, 0},
			{"WCONTINUED_then_exit_23", []syscall.WaitStatus{wsDarwinWCONT, wsExit23}, 0, true, 23, 0},
			{"SIGSTOP_then_SIGKILL", []syscall.WaitStatus{wsDarwinSIGSTOP, wsSigKill}, 1, false, -1, syscall.Signal(9)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				idx := 0
				waitCalls := 0
				stops := 0
				fakeWait := func(pid int, ws *syscall.WaitStatus, options int, _ *syscall.Rusage) (int, error) {
					waitCalls++
					if options != syscall.WUNTRACED {
						t.Fatalf("wait4 options = %#x, want WUNTRACED (%#x)", options, syscall.WUNTRACED)
					}
					if idx >= len(tc.statuses) {
						t.Fatalf("unexpected extra wait4 call #%d", waitCalls)
					}
					*ws = tc.statuses[idx]
					idx++
					return pid, nil
				}
				ws, err := waitChildSingleOwnerWith(4242, fakeWait, darwinSIGCONT, func() { stops++ })
				if err != nil {
					t.Fatalf("waitChildSingleOwnerWith: %v", err)
				}
				if waitCalls != len(tc.statuses) {
					t.Fatalf("waitCalls = %d, want %d", waitCalls, len(tc.statuses))
				}
				if stops != tc.wantStops {
					t.Fatalf("stops = %d, want %d", stops, tc.wantStops)
				}
				if tc.wantExited {
					if !ws.Exited() || ws.ExitStatus() != tc.wantCode {
						t.Fatalf("ws = (exited=%v, code=%d), want (true, %d)", ws.Exited(), ws.ExitStatus(), tc.wantCode)
					}
				} else {
					if !ws.Signaled() || ws.Signal() != tc.wantSig {
						t.Fatalf("ws = (signaled=%v, sig=%d), want (true, %d)", ws.Signaled(), ws.Signal(), tc.wantSig)
					}
				}
			})
		}
	})
}

// linuxPipedCorePattern reports whether this Linux kernel pipes core dumps
// to a user-space helper (e.g. apport/systemd-coredump). On Linux, execve(2)
// resets PR_SET_DUMPABLE=1 and a piped core_pattern ignores RLIMIT_CORE=0 and
// still sets WCOREDUMP on the exec'd /bin/kill process, even though bx's
// address space was already wiped by execve and no core file is written.
// Production Linux supervision uses native_linux.go (PR_SET_DUMPABLE=0 without
// execve); execKillSignal is the darwin production path, where RLIMIT_CORE=0
// unconditionally prevents WCOREDUMP.
func linuxPipedCorePattern() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	pat, err := os.ReadFile("/proc/sys/kernel/core_pattern")
	return err == nil && bytes.HasPrefix(bytes.TrimSpace(pat), []byte("|"))
}

// TestExecKillSignalMatchesNativeTermination exercises the darwin signal-replay
// path (execKillSignal: RLIMIT_CORE=0 + exec /bin/kill) in real child processes
// for both normal fatal signals (SIGTERM, SIGHUP including inherited SIG_IGN)
// and Go runtime _SigThrow/_SigPanic signals (SIGQUIT, SIGABRT, SIGSEGV), plus
// non-fatal signal fallback.
func TestExecKillSignalMatchesNativeTermination(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	pipedCore := linuxPipedCorePattern()
	for _, sig := range []syscall.Signal{
		syscall.SIGTERM,
		syscall.SIGHUP,
		syscall.SIGQUIT,
		syscall.SIGABRT,
		syscall.SIGSEGV,
	} {
		t.Run(unix.SignalName(sig), func(t *testing.T) {
			work := t.TempDir()
			var stderr bytes.Buffer
			cmd := exec.Command(exe)
			cmd.Dir = work
			cmd.Env = append(os.Environ(), "GW_TEST_EXEC_KILL_SIGNAL="+strconv.Itoa(int(sig)))
			cmd.Stderr = &stderr
			_ = cmd.Run()
			if cmd.ProcessState == nil {
				t.Fatalf("signal %v: nil ProcessState", sig)
			}
			ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
			if !ok {
				t.Fatalf("signal %v: non-unix WaitStatus", sig)
			}
			if !ws.Signaled() || ws.Signal() != sig || (!pipedCore && ws.CoreDump()) {
				t.Fatalf("signal %v: signaled=%v gotSig=%v coreDump=%v (pipedCore=%v) exitCode=%d stderr=%q",
					sig, ws.Signaled(), ws.Signal(), ws.CoreDump(), pipedCore, ws.ExitStatus(), stderr.String())
			}
			if entries, err := os.ReadDir(work); err != nil || len(entries) != 0 {
				t.Fatalf("signal %v: unexpected files in work dir (core dump?): entries=%v err=%v", sig, entries, err)
			}
			if stderr.Len() != 0 {
				t.Fatalf("signal %v: unexpected stderr (Go stack trace?): %q", sig, stderr.String())
			}
		})
	}

	// Inherited SIG_IGN for SIGHUP must still replay SIGHUP as fatal.
	t.Run("SIGHUP_from_inherited_SIG_IGN", func(t *testing.T) {
		var stderr bytes.Buffer
		cmd := exec.Command("/bin/sh", "-c", `trap "" HUP; exec "$1"`, "sh", exe)
		cmd.Env = append(os.Environ(), "GW_TEST_EXEC_KILL_SIGNAL="+strconv.Itoa(int(syscall.SIGHUP)))
		cmd.Stderr = &stderr
		_ = cmd.Run()
		ws := cmd.ProcessState.Sys().(syscall.WaitStatus)
		if !ws.Signaled() || ws.Signal() != syscall.SIGHUP || stderr.Len() != 0 {
			t.Fatalf("SIGHUP from SIG_IGN: signaled=%v gotSig=%v exitCode=%d stderr=%q",
				ws.Signaled(), ws.Signal(), ws.ExitStatus(), stderr.String())
		}
	})

	// Non-fatal signals exit with 128+sig instead of returning 0 from /bin/kill.
	t.Run("non_fatal_SIGWINCH_exits_128_plus_sig", func(t *testing.T) {
		cmd := exec.Command(exe)
		cmd.Env = append(os.Environ(), "GW_TEST_EXEC_KILL_SIGNAL="+strconv.Itoa(int(syscall.SIGWINCH)))
		_ = cmd.Run()
		ws := cmd.ProcessState.Sys().(syscall.WaitStatus)
		if !ws.Exited() || ws.ExitStatus() != 128+int(syscall.SIGWINCH) {
			t.Fatalf("SIGWINCH: exited=%v code=%d, want (true, %d)", ws.Exited(), ws.ExitStatus(), 128+int(syscall.SIGWINCH))
		}
	})
}
