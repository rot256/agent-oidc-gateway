package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"golang.org/x/sys/unix"
)

func findExecutable(tool string, getenv gwclient.GetenvFunc) (string, exitCode) {
	paths, code := findExecutablePaths(tool, getenv)
	if len(paths) == 0 {
		return "", code
	}
	return paths[0], exitOK
}

// findNativeExecutable returns the first PATH candidate that is a regular
// executable file and does not resolve to bx itself. Candidates that aren't
// regular executable files are skipped; callers do not try to emulate shell
// ENOEXEC or bad-interpreter retries across later PATH entries beyond that.
func findNativeExecutable(tool string, getenv gwclient.GetenvFunc) (string, exitCode) {
	paths, code := findNativeExecutablePaths(tool, getenv)
	if len(paths) == 0 {
		return "", code
	}
	return paths[0], exitOK
}

func findExecutablePaths(tool string, getenv gwclient.GetenvFunc) ([]string, exitCode) {
	return findExecutablePathsWithOptions(tool, getenv, false)
}

func findNativeExecutablePaths(tool string, getenv gwclient.GetenvFunc) ([]string, exitCode) {
	return findExecutablePathsWithOptions(tool, getenv, true)
}

func findExecutablePathsWithOptions(tool string, getenv gwclient.GetenvFunc, skipSelf bool) ([]string, exitCode) {
	if getenv == nil {
		getenv = commandGetenv
	}
	if strings.ContainsRune(tool, '/') {
		if probe := executableStatus(tool); probe == executableOK {
			return []string{tool}, exitNotFound
		} else {
			return nil, probe.exitCode()
		}
	}
	pathEnv := getenv("PATH")
	var selfInfo os.FileInfo
	if skipSelf {
		selfInfo = gwclient.SelfExecutableInfo()
	}
	var paths []string
	status := exitNotFound
	for dir := range strings.SplitSeq(pathEnv, ":") {
		candidate := "./" + tool
		if dir != "" {
			candidate = dir + "/" + tool
		}
		switch executableStatus(candidate) {
		case executableOK:
			if skipSelf && gwclient.IsSameFileAs(candidate, selfInfo) {
				continue
			}
			paths = append(paths, candidate)
		case executableNotExecutable:
			status = exitNotExecutable
		}
	}
	return paths, status
}

func executableStatus(path string) executableProbe {
	st, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		return executableNotFound
	}
	if err != nil || !st.Mode().IsRegular() ||
		unix.Faccessat(unix.AT_FDCWD, path, unix.X_OK, unix.AT_EACCESS) != nil {
		return executableNotExecutable
	}
	return executableOK
}

func resolveNativeTool(tool string, getenv gwclient.GetenvFunc, stderr io.Writer) (string, exitCode) {
	path, code := findNativeExecutable(tool, getenv)
	switch code {
	case exitNotExecutable:
		fmt.Fprintf(stderr, "bx %s: %s is not executable\n", tool, tool)
	case exitNotFound:
		fmt.Fprintf(stderr, "bx %s: %s not found in PATH\n", tool, tool)
	}
	return path, code
}

const (
	envWrapDepth = "BX_WRAP_DEPTH"
	maxWrapDepth = 16
)

func parseNextWrapDepth(raw string) (int, error) {
	if raw == "" {
		return 1, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("invalid %s; unset %s or check PATH for duplicate bx binaries", envWrapDepth, envWrapDepth)
	}
	if n >= maxWrapDepth {
		return 0, fmt.Errorf("wrapper nesting limit exceeded (max %d); check PATH for duplicate bx binaries", maxWrapDepth)
	}
	return n + 1, nil
}

func checkWrapDepth(getenv gwclient.GetenvFunc) error {
	if getenv == nil {
		getenv = commandGetenv
	}
	_, err := parseNextWrapDepth(getenv(envWrapDepth))
	return err
}

func withIncrementedWrapDepth(environ []string) ([]string, error) {
	prefix := envWrapDepth + "="
	raw := ""
	for _, kv := range environ {
		if after, ok := strings.CutPrefix(kv, prefix); ok {
			raw = after
		}
	}
	next, err := parseNextWrapDepth(raw)
	if err != nil {
		return nil, err
	}
	replaced := false
	out := make([]string, 0, len(environ)+1)
	for _, kv := range environ {
		if strings.HasPrefix(kv, prefix) {
			if !replaced {
				out = append(out, prefix+strconv.Itoa(next))
				replaced = true
			}
			continue
		}
		out = append(out, kv)
	}
	if !replaced {
		out = append(out, prefix+strconv.Itoa(next))
	}
	return out, nil
}

func execNativeTool(path, tool string, args, environ []string, stderr io.Writer) exitCode {
	return runNativeWithRelay(path, tool, args, environ, stderr, nil, false)
}

func runNativeWithRelay(path, tool string, args, environ []string, stderr io.Writer, relay *gwclient.ToolRelay, keep bool) exitCode {
	nextEnv, err := withIncrementedWrapDepth(environ)
	if err != nil {
		fmt.Fprintf(stderr, "bx %s: %s\n", tool, err)
		return exitError
	}
	argv := append([]string{tool}, args...)
	if keep || relay.Active() {
		return runWithRelay([]string{path}, exitNotFound, argv, nextEnv, stderr, relay)
	}
	code := execProgram(path, argv, nextEnv)
	if code == exitNotFound {
		fmt.Fprintf(stderr, "bx %s: %s not found\n", tool, tool)
		return exitNotFound
	}
	fmt.Fprintf(stderr, "bx %s: could not execute %s\n", tool, tool)
	return exitNotExecutable
}

func execProgram(path string, argv, environ []string) exitCode {
	return execProgramPaths([]string{path}, exitNotFound, argv, environ)
}

// A missing interpreter or an access failure can leave a later PATH entry
// runnable. An exec format error is reported without invoking a shell.
func execProgramPaths(paths []string, status exitCode, argv, environ []string) exitCode {
	for _, sig := range inheritedIgnoredSignals {
		signal.Ignore(sig)
	}
	for _, path := range paths {
		switch err := syscall.Exec(path, argv, environ); {
		case errors.Is(err, os.ErrNotExist), errors.Is(err, syscall.ENOTDIR),
			errors.Is(err, syscall.ESTALE), errors.Is(err, syscall.ENODEV), errors.Is(err, syscall.ETIMEDOUT):
			continue
		case errors.Is(err, syscall.EACCES):
			status = exitNotExecutable
		default:
			return exitNotExecutable
		}
	}
	return status
}

// Go makes inherited SIG_IGN observable through os/signal for signals it
// preserves at startup. Snapshot those before bx registers any handlers.
var inheritedIgnoredSignals []os.Signal

func recordInheritedIgnoredSignals() {
	for sig := syscall.Signal(1); sig <= 64; sig++ {
		if sig != syscall.SIGKILL && sig != syscall.SIGSTOP && signal.Ignored(sig) {
			inheritedIgnoredSignals = append(inheritedIgnoredSignals, sig)
		}
	}
}

// superviseChild runs the first of paths that starts, trying them as
// execProgramPaths execs them, as a child with bx's standard streams. It
// returns the exit status as a shell reports it and the terminating signal,
// if any; when no candidate starts, started is false and code is the status
// exec would have reported.
//
// The child is meant to behave as if bx had exec'd it, so signals reach it
// as they would reach that process. The child stays in bx's process group,
// with or without a controlling terminal: a signal sent to the group (by the
// terminal, a shell's job control, or kill(-pgid) from whatever runs bx,
// SIGKILL included) reaches the child and every process it starts straight
// from the kernel, once, as it would after exec.
//
// bx receives such a signal too and cannot tell it from one sent to its pid
// alone, which only bx would get. It forwards to the child's pid SIGHUP,
// SIGQUIT, SIGTERM, SIGUSR1, SIGUSR2, SIGABRT, SIGALRM, SIGXCPU and SIGXFSZ
// (which end a process that does not catch them), SIGWINCH and SIGCONT, and
// SIGTSTP. For a group-wide signal the child therefore gets two deliveries:
// the kernel's and bx's copy, some 50 to 180 microseconds later. Most of the
// AWS CLI does not catch these signals, and the first delivery decides: it
// has ended or stopped the child, or, for SIGWINCH and SIGCONT, a second
// does nothing more. Two commands do catch some. aws logs start-live-tail
// sets a flag on SIGTERM, which a second delivery sets again. aws
// amplifygen3 local run turns SIGTERM and SIGHUP into an interrupt that
// stops its dev server; a second interrupt during that stop moves it on to
// killing the server, and when bx's copy lands at the wrong moment the stop
// waits out a timeout. Measured, about 1.5% of group SIGTERM or SIGHUP stops
// of such a dev server took 12 seconds instead of 0.3. Any other program
// that catches one of these signals runs its handler twice for a group-wide
// signal. bx absorbs SIGINT, which the AWS CLI catches to stop a command, or
// ignores while a session plugin it started takes it: a second SIGINT would
// interrupt its cleanup, so a SIGINT sent to bx's pid alone does not reach
// it. On SIGTSTP bx stops itself, as the exec'd process would be stopped,
// only once the child has stopped; a child that ignores SIGTSTP keeps bx
// running. SIGSTOP and SIGKILL cannot be caught: SIGSTOP sent to bx's pid
// alone stops only bx. On Linux, SIGKILL kills the child through Pdeathsig,
// as it would have killed the exec'd process; darwin has no kernel Pdeathsig
// equivalent, so a SIGKILL sent to bx's pid alone leaves the child running
// (a group-wide SIGKILL still terminates both because the child stays in bx's
// process group). A signal ignored when bx started stays ignored: bx neither
// handles nor forwards it, and the child inherits SIG_IGN.
//
// bx's memory holds the client private key, so supervision first makes bx
// undumpable on Linux (PR_SET_DUMPABLE=0): no signal or crash
// (GOTRACEBACK=crash included) dumps bx's core, while the child, once it has
// exec'd its program, is dumpable again. macOS has no per-process
// PR_SET_DUMPABLE equivalent that resets across exec; bx zeroes RLIMIT_CORE
// and replaces itself via execve before replaying a terminating signal.
func superviseChild(paths []string, status exitCode, argv, environ []string, extraFiles ...*os.File) (code exitCode, sig syscall.Signal, started bool) {
	return superviseWithSignals(paths, status, argv, environ, false, extraFiles...)
}

// A command that previously ran via exec should see interrupts sent to bx itself.
func superviseWithSignals(paths []string, status exitCode, argv, environ []string, forwardInterrupt bool, extraFiles ...*os.File) (code exitCode, sig syscall.Signal, started bool) {
	forward := slices.DeleteFunc([]os.Signal{
		syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGTERM, syscall.SIGUSR1,
		syscall.SIGUSR2, syscall.SIGABRT, syscall.SIGALRM, syscall.SIGXCPU,
		syscall.SIGXFSZ, syscall.SIGWINCH, syscall.SIGCONT, syscall.SIGTSTP,
	}, isInheritedIgnored)
	absorb := slices.DeleteFunc([]os.Signal{syscall.SIGINT}, isInheritedIgnored)
	if forwardInterrupt {
		forward = append(forward, absorb...)
		absorb = nil
	}
	signals := make(chan os.Signal, 16)
	signal.Notify(signals, append(slices.Clone(forward), absorb...)...)
	defer signal.Stop(signals)
	for _, ignored := range inheritedIgnoredSignals {
		signal.Ignore(ignored)
	}

	_ = gwclient.DisableCoreDumps()

	// Pdeathsig follows the thread that started the child.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	attr := &os.ProcAttr{
		Env:   environ,
		Files: append([]*os.File{os.Stdin, os.Stdout, os.Stderr}, extraFiles...),
		Sys:   childSysProcAttr(),
	}
	var child *os.Process
	for _, path := range paths {
		p, err := os.StartProcess(path, argv, attr)
		if err == nil {
			child = p
			break
		}
		switch {
		case errors.Is(err, os.ErrNotExist), errors.Is(err, syscall.ENOTDIR),
			errors.Is(err, syscall.ESTALE), errors.Is(err, syscall.ENODEV), errors.Is(err, syscall.ETIMEDOUT):
			continue
		case errors.Is(err, syscall.EACCES):
			status = exitNotExecutable
			continue
		}
		return exitNotExecutable, 0, false
	}
	if child == nil {
		return status, 0, false
	}

	done := make(chan struct{})
	forwarded := make(chan struct{})
	go func() {
		defer close(forwarded)
		for {
			select {
			case got := <-signals:
				if !slices.Contains(forward, got) {
					continue
				}
				_ = child.Signal(got)
				if got == syscall.SIGTSTP {
					onChildTSTP(child.Pid)
				}
			case <-done:
				return
			}
		}
	}()
	ws, releaseChild, err := waitSupervisedChild(child)
	close(done)
	<-forwarded
	if releaseChild {
		_ = child.Release()
	}
	if err != nil {
		return exitError, 0, true
	}
	if ws.Signaled() {
		return exitForSignal(ws.Signal()), ws.Signal(), true
	}
	return exitCode(ws.ExitStatus()), 0, true
}

// waitStatusStopped reports whether ws represents a stopped child (WIFSTOPPED)
// and returns its stopping signal.
//
// We decode the raw POSIX/BSD wait status directly instead of calling
// ws.Stopped() because Go's BSD syscall.WaitStatus.Stopped() excludes
// SIGSTOP (17) rather than SIGCONT (19), misclassifying a SIGSTOP'd child on
// darwin (0x117f) as non-stopped. Linux WIFCONTINUED (0xffff, stop byte 0xff)
// and BSD/XNU WIFCONTINUED ((SIGCONT<<8)|0x7f, 0x137f on darwin) are not
// treated as stop events.
func waitStatusStopped(ws syscall.WaitStatus, sigCont syscall.Signal) (syscall.Signal, bool) {
	if ws&0x7f != 0x7f {
		return 0, false
	}
	sig := syscall.Signal((ws >> 8) & 0xff)
	if sig == 0 || sig == 0xff || sig == sigCont {
		return 0, false
	}
	return sig, true
}

// waitChildSingleOwner waits for pid as the sole owner of its wait status,
// relaying WIFSTOPPED events to onStop and continuing until the child exits
// or terminates by signal. Because no second waiter ever calls wait4 on pid,
// a stop observer can never steal the child's exit status.
func waitChildSingleOwner(
	pid int,
	wait4 func(int, *syscall.WaitStatus, int, *syscall.Rusage) (int, error),
	onStop func(),
) (syscall.WaitStatus, error) {
	return waitChildSingleOwnerWith(pid, wait4, syscall.SIGCONT, onStop)
}

func waitChildSingleOwnerWith(
	pid int,
	wait4 func(int, *syscall.WaitStatus, int, *syscall.Rusage) (int, error),
	sigCont syscall.Signal,
	onStop func(),
) (syscall.WaitStatus, error) {
	for {
		var ws syscall.WaitStatus
		_, err := wait4(pid, &ws, syscall.WUNTRACED, nil)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return 0, err
		}
		if ws.Exited() || ws.Signaled() {
			return ws, nil
		}
		if _, stopped := waitStatusStopped(ws, sigCont); stopped && onStop != nil {
			onStop()
		}
	}
}

func isInheritedIgnored(sig os.Signal) bool {
	return slices.Contains(inheritedIgnoredSignals, sig)
}

func isNonFatalSignal(sig syscall.Signal) bool {
	switch sig {
	case syscall.SIGCHLD, syscall.SIGURG, syscall.SIGWINCH, syscall.SIGCONT:
		return true
	}
	return isPlatformNonFatalSignal(sig)
}

// execKillSignal terminates the current process with sig by zeroing
// RLIMIT_CORE and replacing the process image with /bin/kill (or /usr/bin/kill).
// Because execve(2) wipes bx's address space (including client private keys)
// and resets every caught signal handler—including Go runtime _SigThrow and
// _SigPanic handlers for SIGQUIT, SIGSEGV, SIGABRT, SIGBUS, SIGFPE, SIGILL,
// SIGTRAP, and SIGSYS—to SIG_DFL, kill delivers sig synchronously to the same
// PID without Go stack traces, core dumps, or a kill-vs-os.Exit race.
func execKillSignal(sig syscall.Signal) {
	_ = unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{})
	if sig == syscall.SIGKILL {
		_ = unix.Kill(os.Getpid(), syscall.SIGKILL)
		os.Exit(int(exitForSignal(sig)))
	}
	if isNonFatalSignal(sig) {
		os.Exit(int(exitForSignal(sig)))
	}
	// Ensure sig is caught rather than SIG_IGN so execve resets it to SIG_DFL.
	notify := make(chan os.Signal, 1)
	signal.Notify(notify, sig)
	argv := []string{"kill", "-" + strconv.Itoa(int(sig)), strconv.Itoa(os.Getpid())}
	for _, bin := range []string{"/bin/kill", "/usr/bin/kill"} {
		_ = syscall.Exec(bin, argv, nil)
	}
	// Fallback if neither kill binary is available.
	signal.Reset(sig)
	_ = unix.Kill(os.Getpid(), sig)
	time.Sleep(250 * time.Millisecond)
	os.Exit(int(exitForSignal(sig)))
}
