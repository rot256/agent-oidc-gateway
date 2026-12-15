//go:build !linux

package main

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	ioctlReadTermios  = unix.TIOCGETA
	ioctlWriteTermios = unix.TIOCSETA
)

// childSysProcAttr returns nil on darwin because XNU has no kernel parent-death
// signal (Linux PR_SET_PDEATHSIG). A group-wide SIGKILL still reaches the child
// directly because it remains in bx's process group, but a SIGKILL sent only to
// bx's PID leaves the child running until it exits on its own.
func childSysProcAttr() *syscall.SysProcAttr {
	return nil
}

func isPlatformNonFatalSignal(sig syscall.Signal) bool {
	return sig == unix.SIGINFO
}

// onChildTSTP is a no-op on darwin because waitSupervisedChild is the sole
// waiter calling Wait4(WUNTRACED) and relays every child stop event to bx
// without a second waiter that could steal the child's exit status.
func onChildTSTP(int) {}

// waitSupervisedChild owns all wait4 calls on child.Pid so WIFSTOPPED events
// stop bx (matching native job control) and SIGCONT resumes both bx and child
// without racing a separate stop observer for the final exit status.
func waitSupervisedChild(child *os.Process) (syscall.WaitStatus, bool, error) {
	ws, err := waitChildSingleOwner(child.Pid, syscall.Wait4, func() {
		_ = syscall.Kill(os.Getpid(), syscall.SIGSTOP)
	})
	return ws, true, err
}

// dieBySignal replays sig via execKillSignal (RLIMIT_CORE=0 + exec /bin/kill)
// so Go's _SigThrow/_SigPanic handlers (SIGQUIT, SIGSEGV, SIGABRT, etc.) are
// reset to SIG_DFL by execve(2), bx's memory holding the client private key is
// discarded before the signal fires, and the parent observes WIFSIGNALED with
// WTERMSIG == sig and no core dump or Go stack trace.
func dieBySignal(sig syscall.Signal) {
	execKillSignal(sig)
}
