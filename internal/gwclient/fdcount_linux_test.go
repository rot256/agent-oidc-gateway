//go:build linux

package gwclient

import (
	"os"
	"path/filepath"
)

// countOpenFDsForPath counts open file descriptors in this process pointing at
// targetPath (used to deterministically verify a waiter opened .bx/lock).
func countOpenFDsForPath(targetPath string) int {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return 0
	}
	count := 0
	for _, e := range entries {
		link, err := os.Readlink(filepath.Join("/proc/self/fd", e.Name()))
		if err == nil && link == targetPath {
			count++
		}
	}
	return count
}
