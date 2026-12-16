//go:build linux

package main

import (
	"errors"
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

func childSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
}

func isPlatformNonFatalSignal(syscall.Signal) bool {
	return false
}

const (
	cldStopped   = 5
	cldContinued = 6
)

func onChildTSTP(pid int) {
	go stopWithChild(pid)
}

func waitSupervisedChild(child *os.Process) (syscall.WaitStatus, bool, error) {
	state, err := child.Wait()
	if err != nil {
		return 0, false, err
	}
	ws, _ := state.Sys().(syscall.WaitStatus)
	return ws, false, nil
}

// stopWithChild stops bx once the child pid has stopped, as the exec'd
// process would be stopped. If the child ends instead, or has been reaped,
// bx keeps running.
func stopWithChild(pid int) {
	if childEvent(pid, unix.WSTOPPED|unix.WEXITED|unix.WNOWAIT) == cldStopped {
		_ = syscall.Kill(os.Getpid(), syscall.SIGSTOP)
	}
}

// A shell's fg resumes the entire process group. Consume only the child's
// continue notification so we don't run its CONT handler twice. A SIGCONT
// sent to bx alone leaves the child stopped and still needs forwarding.
func childAlreadyResumed(pid int) bool {
	return childEvent(pid, unix.WCONTINUED|unix.WNOHANG) == cldContinued
}

func childEvent(pid, options int) int32 {
	var info unix.Siginfo
	for {
		err := unix.Waitid(unix.P_PID, pid, &info, options, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return 0
		}
		return info.Code
	}
}

// dieBySignal ends bx with sig, as the child it ran ended. Go's own handler
// for signals such as SIGQUIT or SIGSEGV prints a trace and exits 2, so the
// kernel's default action is restored for sig before bx sends it to the
// calling thread with sig unblocked: the default action of a fatal signal
// then ends bx before the call returns. A signal whose default action does
// not end a process cannot have ended the child either; should one get
// here, bx exits with the shell's status for it.
//
// The default action of SIGQUIT, SIGSEGV, SIGABRT and others dumps core.
// bx's memory holds the client private key, so bx first makes itself
// undumpable: the child dumped its own core if it was going to, and bx
// writes none.
func dieBySignal(sig syscall.Signal) {
	runtime.LockOSThread()
	_ = unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{})
	_ = unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
	// The kernel's struct sigaction with SIG_DFL (0), no flags and an empty
	// mask is all zeros; the buffer exceeds it on every architecture. The
	// last argument is the kernel's sigset size, 8 bytes (64 signals) on
	// every Linux architecture except MIPS, which bx is not built for.
	var dfl [8]uint64
	_, _, _ = unix.RawSyscall6(unix.SYS_RT_SIGACTION, uintptr(sig), uintptr(unsafe.Pointer(&dfl)), 0, 8, 0, 0)
	// Sigset_t words are 64 bits on 64-bit architectures and 32 bits on
	// 32-bit ones; place sig's bit by the word size actually in use.
	var set unix.Sigset_t
	bits := uint(unsafe.Sizeof(set.Val[0])) * 8
	set.Val[(uint(sig)-1)/bits] |= 1 << ((uint(sig) - 1) % bits)
	_ = unix.PthreadSigmask(unix.SIG_UNBLOCK, &set, nil)
	_ = unix.Tgkill(unix.Getpid(), unix.Gettid(), sig)
	os.Exit(int(exitForSignal(sig)))
}
