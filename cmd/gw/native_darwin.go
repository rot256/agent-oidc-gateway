//go:build !linux

package main

import (
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	ioctlReadTermios  = unix.TIOCGETA
	ioctlWriteTermios = unix.TIOCSETA
)

func childSysProcAttr() *syscall.SysProcAttr {
	return nil
}

func onChildTSTP(int) {}

func waitSupervisedChild(child *os.Process) (syscall.WaitStatus, bool, error) {
	ws, err := waitChildSingleOwner(child.Pid, syscall.Wait4, func() {
		_ = syscall.Kill(os.Getpid(), syscall.SIGSTOP)
	})
	return ws, true, err
}

func dieBySignal(sig syscall.Signal) {
	_ = unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{})
	signal.Reset(sig)
	_ = unix.Kill(os.Getpid(), sig)
	os.Exit(128 + int(sig))
}
