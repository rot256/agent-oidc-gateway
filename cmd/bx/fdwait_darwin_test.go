//go:build darwin

package main

import (
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func waitForOpenTargetFD(t *testing.T, pid int, wantTarget string, timeout time.Duration) {
	t.Helper()
	resolvedWant := wantTarget
	if r, err := filepath.EvalSymlinks(wantTarget); err == nil {
		resolvedWant = r
	}
	pidStr := strconv.Itoa(pid)
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()

	for {
		out, err := exec.Command("/usr/sbin/lsof", "-a", "-p", pidStr, "-Fn").Output()
		if err == nil {
			for _, line := range strings.Split(string(out), "\n") {
				if path, ok := strings.CutPrefix(line, "n"); ok {
					if path == resolvedWant || path == wantTarget {
						return
					}
				}
			}
		}
		select {
		case <-ticker.C:
		case <-deadline.C:
			t.Fatalf("timed out waiting for pid %d to open %s", pid, wantTarget)
		}
	}
}
