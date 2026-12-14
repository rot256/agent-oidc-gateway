package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"golang.org/x/sys/unix"
)

func findExecutable(tool string, getenv gwclient.GetenvFunc) (string, int) {
	paths, code := findExecutablePaths(tool, getenv)
	if len(paths) == 0 {
		return "", code
	}
	return paths[0], exitOK
}

// findNativeExecutable returns the first PATH candidate that is a regular
// executable file and does not resolve to gw itself. Candidates that aren't
// regular executable files are skipped; callers do not try to emulate shell
// ENOEXEC or bad-interpreter retries across later PATH entries beyond that.
func findNativeExecutable(tool string, getenv gwclient.GetenvFunc) (string, int) {
	paths, code := findNativeExecutablePaths(tool, getenv)
	if len(paths) == 0 {
		return "", code
	}
	return paths[0], exitOK
}

func findExecutablePaths(tool string, getenv gwclient.GetenvFunc) ([]string, int) {
	return findExecutablePathsWithOptions(tool, getenv, "", false)
}

func findNativeExecutablePaths(tool string, getenv gwclient.GetenvFunc) ([]string, int) {
	return findExecutablePathsWithOptions(tool, getenv, "", true)
}

func findExecutablePathsWithOptions(tool string, getenv gwclient.GetenvFunc, cwd string, skipSelf bool) ([]string, int) {
	if getenv == nil {
		getenv = commandGetenv
	}
	if strings.ContainsRune(tool, '/') {
		if code := executableStatus(tool); code == exitOK {
			return []string{tool}, 127
		} else {
			return nil, code
		}
	}
	pathEnv := getenv("PATH")
	var selfInfo os.FileInfo
	if skipSelf {
		selfInfo = gwclient.SelfExecutableInfo()
	}
	var paths []string
	status := 127
	for dir := range strings.SplitSeq(pathEnv, ":") {
		candidate := "./" + tool
		if dir != "" {
			candidate = dir + "/" + tool
		}
		if cwd != "" && !filepath.IsAbs(candidate) {
			candidate = filepath.Join(cwd, candidate)
		}
		switch executableStatus(candidate) {
		case exitOK:
			if skipSelf && gwclient.IsSameFileAs(candidate, selfInfo) {
				continue
			}
			paths = append(paths, candidate)
		case 126:
			status = 126
		}
	}
	return paths, status
}

func executableStatus(path string) int {
	st, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		return 127
	}
	if err != nil || !st.Mode().IsRegular() ||
		unix.Faccessat(unix.AT_FDCWD, path, unix.X_OK, unix.AT_EACCESS) != nil {
		return 126
	}
	return exitOK
}

func resolveNativeTool(tool string, getenv gwclient.GetenvFunc, stderr io.Writer) (string, int) {
	path, code := findNativeExecutable(tool, getenv)
	switch code {
	case 126:
		fmt.Fprintf(stderr, "gw %s: %s is not executable\n", tool, tool)
	case 127:
		fmt.Fprintf(stderr, "gw %s: %s not found in PATH\n", tool, tool)
	}
	return path, code
}

const (
	envWrapDepth = "GW_WRAP_DEPTH"
	maxWrapDepth = 16
)

func parseNextWrapDepth(raw string) (int, error) {
	if raw == "" {
		return 1, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("invalid %s; unset %s or check PATH for duplicate gw binaries", envWrapDepth, envWrapDepth)
	}
	if n >= maxWrapDepth {
		return 0, fmt.Errorf("wrapper nesting limit exceeded (max %d); check PATH for duplicate gw binaries", maxWrapDepth)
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

func execNativeTool(path, tool string, args, environ []string, stderr io.Writer) int {
	nextEnv, err := withIncrementedWrapDepth(environ)
	if err != nil {
		fmt.Fprintf(stderr, "gw %s: %s\n", tool, err)
		return exitError
	}
	code := execProgram(path, append([]string{tool}, args...), nextEnv)
	if code == 127 {
		fmt.Fprintf(stderr, "gw %s: %s not found\n", tool, tool)
		return 127
	}
	fmt.Fprintf(stderr, "gw %s: could not execute %s\n", tool, tool)
	return 126
}

func execProgram(path string, argv, environ []string) int {
	return execProgramPaths([]string{path}, 127, argv, environ)
}

// A missing interpreter or an access failure can leave a later PATH entry
// runnable. An exec format error is reported without invoking a shell.
func execProgramPaths(paths []string, status int, argv, environ []string) int {
	for _, sig := range inheritedIgnoredSignals {
		signal.Ignore(sig)
	}
	for _, path := range paths {
		switch err := syscall.Exec(path, argv, environ); {
		case errors.Is(err, os.ErrNotExist), errors.Is(err, syscall.ENOTDIR),
			errors.Is(err, syscall.ESTALE), errors.Is(err, syscall.ENODEV), errors.Is(err, syscall.ETIMEDOUT):
			continue
		case errors.Is(err, syscall.EACCES):
			status = 126
		default:
			return 126
		}
	}
	return status
}

// Go makes inherited SIG_IGN observable through os/signal for signals it
// preserves at startup. Snapshot those before gw registers any handlers.
var inheritedIgnoredSignals []os.Signal

func recordInheritedIgnoredSignals() {
	for sig := syscall.Signal(1); sig <= 64; sig++ {
		if sig != syscall.SIGKILL && sig != syscall.SIGSTOP && signal.Ignored(sig) {
			inheritedIgnoredSignals = append(inheritedIgnoredSignals, sig)
		}
	}
}

// superviseChild runs the first of paths that starts, trying them as
// execProgramPaths execs them, as a child with gw's standard streams. It
// returns the exit status as a shell reports it and the terminating signal,
// if any; when no candidate starts, started is false and code is the status
// exec would have reported.
//
// The child is meant to behave as if gw had exec'd it, so signals reach it
// as they would reach that process. The child stays in gw's process group,
// with or without a controlling terminal: a signal sent to the group (by the
// terminal, a shell's job control, or kill(-pgid) from whatever runs gw,
// SIGKILL included) reaches the child and every process it starts straight
// from the kernel, once, as it would after exec.
//
// gw receives such a signal too and cannot tell it from one sent to its pid
// alone, which only gw would get. It forwards to the child's pid SIGHUP,
// SIGQUIT, SIGTERM, SIGUSR1, SIGUSR2, SIGABRT, SIGALRM, SIGXCPU and SIGXFSZ
// (which end a process that does not catch them), SIGWINCH and SIGCONT, and
// SIGTSTP. For a group-wide signal the child therefore gets two deliveries:
// the kernel's and gw's copy, some 50 to 180 microseconds later. Most of the
// AWS CLI does not catch these signals, and the first delivery decides: it
// has ended or stopped the child, or, for SIGWINCH and SIGCONT, a second
// does nothing more. Two commands do catch some. aws logs start-live-tail
// sets a flag on SIGTERM, which a second delivery sets again. aws
// amplifygen3 local run turns SIGTERM and SIGHUP into an interrupt that
// stops its dev server; a second interrupt during that stop moves it on to
// killing the server, and when gw's copy lands at the wrong moment the stop
// waits out a timeout. Measured, about 1.5% of group SIGTERM or SIGHUP stops
// of such a dev server took 12 seconds instead of 0.3. Any other program
// that catches one of these signals runs its handler twice for a group-wide
// signal. gw absorbs SIGINT, which the AWS CLI catches to stop a command, or
// ignores while a session plugin it started takes it: a second SIGINT would
// interrupt its cleanup, so a SIGINT sent to gw's pid alone does not reach
// it. On SIGTSTP gw stops itself, as the exec'd process would be stopped,
// only once the child has stopped; a child that ignores SIGTSTP keeps gw
// running. SIGSTOP and SIGKILL cannot be caught: SIGSTOP sent to gw's pid
// alone stops only gw, and SIGKILL kills the child through Pdeathsig, as it
// would have killed the exec'd process. A signal ignored when gw started
// stays ignored: gw neither handles nor forwards it, and the child inherits
// SIG_IGN.
//
// gw's memory holds the client private key, so supervision first makes gw
// undumpable: no signal or crash (GOTRACEBACK=crash included) dumps gw's
// core. The child, once it has exec'd its program, is dumpable again and
// dumps its own core as it would in place.
func superviseChild(paths []string, status int, argv, environ []string) (code int, sig syscall.Signal, started bool) {
	forward := slices.DeleteFunc([]os.Signal{
		syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGTERM, syscall.SIGUSR1,
		syscall.SIGUSR2, syscall.SIGABRT, syscall.SIGALRM, syscall.SIGXCPU,
		syscall.SIGXFSZ, syscall.SIGWINCH, syscall.SIGCONT, syscall.SIGTSTP,
	}, isInheritedIgnored)
	absorb := slices.DeleteFunc([]os.Signal{syscall.SIGINT}, isInheritedIgnored)
	signals := make(chan os.Signal, 16)
	signal.Notify(signals, append(slices.Clone(forward), absorb...)...)
	defer signal.Stop(signals)
	for _, ignored := range inheritedIgnoredSignals {
		signal.Ignore(ignored)
	}

	_ = unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)

	// Pdeathsig follows the thread that started the child.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	attr := &os.ProcAttr{
		Env:   environ,
		Files: []*os.File{os.Stdin, os.Stdout, os.Stderr},
		Sys:   &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL},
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
			status = 126
			continue
		}
		return 126, 0, false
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
					go stopWithChild(child.Pid)
				}
			case <-done:
				return
			}
		}
	}()
	state, err := child.Wait()
	close(done)
	<-forwarded
	if err != nil {
		return 1, 0, true
	}
	if ws, ok := state.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal()), ws.Signal(), true
	}
	return state.ExitCode(), 0, true
}

func isInheritedIgnored(sig os.Signal) bool {
	return slices.Contains(inheritedIgnoredSignals, sig)
}

// cldStopped is the siginfo code of a child stopped by a signal.
const cldStopped = 5

// stopWithChild stops gw once the child pid has stopped, as the exec'd
// process would be stopped. If the child ends instead, or has been reaped,
// gw keeps running.
func stopWithChild(pid int) {
	var info unix.Siginfo
	for {
		err := unix.Waitid(unix.P_PID, pid, &info, unix.WSTOPPED|unix.WEXITED|unix.WNOWAIT, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err == nil && info.Code == cldStopped {
			_ = syscall.Kill(os.Getpid(), syscall.SIGSTOP)
		}
		return
	}
}

// dieBySignal ends gw with sig, as the child it ran ended. Go's own handler
// for signals such as SIGQUIT or SIGSEGV prints a trace and exits 2, so the
// kernel's default action is restored for sig before gw sends it to the
// calling thread with sig unblocked: the default action of a fatal signal
// then ends gw before the call returns. A signal whose default action does
// not end a process cannot have ended the child either; should one get
// here, gw exits with the shell's status for it.
//
// The default action of SIGQUIT, SIGSEGV, SIGABRT and others dumps core.
// gw's memory holds the client private key, so gw first makes itself
// undumpable: the child dumped its own core if it was going to, and gw
// writes none.
func dieBySignal(sig syscall.Signal) {
	runtime.LockOSThread()
	_ = unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{})
	_ = unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
	// The kernel's struct sigaction with SIG_DFL (0), no flags and an empty
	// mask is all zeros; the buffer exceeds it on every architecture. The
	// last argument is the kernel's sigset size, 8 bytes (64 signals) on
	// every Linux architecture except MIPS, which gw is not built for.
	var dfl [8]uint64
	_, _, _ = unix.RawSyscall6(unix.SYS_RT_SIGACTION, uintptr(sig), uintptr(unsafe.Pointer(&dfl)), 0, 8, 0, 0)
	// Sigset_t words are 64 bits on 64-bit architectures and 32 bits on
	// 32-bit ones; place sig's bit by the word size actually in use.
	var set unix.Sigset_t
	bits := uint(unsafe.Sizeof(set.Val[0])) * 8
	set.Val[(uint(sig)-1)/bits] |= 1 << ((uint(sig) - 1) % bits)
	_ = unix.PthreadSigmask(unix.SIG_UNBLOCK, &set, nil)
	_ = unix.Tgkill(unix.Getpid(), unix.Gettid(), sig)
	os.Exit(128 + int(sig))
}
