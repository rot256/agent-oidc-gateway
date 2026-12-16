//go:build linux

package gwclient

import (
	"os"

	"golang.org/x/sys/unix"
)

// platformExecLimits returns Linux's aggregate and per-string execve(2)
// limits: one quarter of the soft stack limit clamped to [128 KiB, 6 MiB]
// overall, and 32 pages per individual argument or environment entry.
func platformExecLimits() (total uint64, maxStr int) {
	var stack unix.Rlimit
	var cur uint64
	if unix.Getrlimit(unix.RLIMIT_STACK, &stack) == nil {
		cur = stack.Cur
	}
	return linuxExecLimits(cur, os.Getpagesize())
}
