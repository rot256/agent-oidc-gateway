//go:build linux

package main

import (
	"os"
	"syscall"
)

func shrinkTestPipeBuffer(f *os.File) {
	_, _, _ = syscall.Syscall(syscall.SYS_FCNTL, f.Fd(), syscall.F_SETPIPE_SZ, 4096)
}
