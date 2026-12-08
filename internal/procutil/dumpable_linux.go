//go:build linux

package procutil

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// DisableCoreDumps marks the current process non-dumpable on Linux so core
// dumps cannot persist plaintext secrets or private keys to disk. execve
// resets dumpable for launched child processes without altering RLIMIT_CORE.
func DisableCoreDumps() error {
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("disable core dumps: %w", err)
	}
	return nil
}

// CoreDumpsDisabled reports whether the current process has PR_GET_DUMPABLE == 0.
func CoreDumpsDisabled() (bool, error) {
	v, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil {
		return false, err
	}
	return v == 0, nil
}
