//go:build darwin

package gwclient

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// countOpenFDsForPath counts open file descriptors in this process pointing at
// targetPath on macOS using lsof (resolving symlinks such as /var -> /private/var).
func countOpenFDsForPath(targetPath string) int {
	want := targetPath
	if resolved, err := filepath.EvalSymlinks(targetPath); err == nil {
		want = resolved
	}
	out, err := exec.Command("/usr/sbin/lsof", "-a", "-p", strconv.Itoa(os.Getpid()), "-Fn").Output()
	if err != nil {
		return 0
	}
	count := 0
	for _, line := range strings.Split(string(out), "\n") {
		if path, ok := strings.CutPrefix(line, "n"); ok {
			if path == want || path == targetPath {
				count++
			}
		}
	}
	return count
}
