//go:build linux

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func waitForOpenTargetFD(t *testing.T, pid int, wantTarget string, timeout time.Duration) {
	t.Helper()
	fdDir := fmt.Sprintf("/proc/%d/fd", pid)
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()

	for {
		entries, err := os.ReadDir(fdDir)
		if err == nil {
			for _, e := range entries {
				link, lErr := os.Readlink(filepath.Join(fdDir, e.Name()))
				if lErr == nil && link == wantTarget {
					return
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
