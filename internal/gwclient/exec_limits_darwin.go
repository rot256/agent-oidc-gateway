//go:build darwin

package gwclient

import "golang.org/x/sys/unix"

// platformExecLimits returns macOS's aggregate and per-string execve(2)
// limits derived from sysctl kern.argmax (equivalent to sysconf(_SC_ARG_MAX)),
// reserving headroom for XNU's apple[] strings. Falling back to 256 KiB when
// sysctl is unavailable keeps sizing conservative.
func platformExecLimits() (total uint64, maxStr int) {
	argMax, err := unix.SysctlUint32("kern.argmax")
	if err != nil {
		argMax = 0
	}
	return darwinExecLimits(argMax)
}
