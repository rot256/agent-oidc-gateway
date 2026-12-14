package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestPeekGHBodyReadsTheFile pins that a body file is judged by its content,
// as gh reads it, not by its reported size: files under /proc report size 0
// but are not empty.
func TestPeekGHBodyReadsTheFile(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.md")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		file string
		want ghBodyPeek
	}{
		{empty, ghBodyEmpty},
		{"/proc/version", ghBodyNonEmpty},
		{filepath.Join(dir, "missing.md"), ghBodyUnknown},
		{dir, ghBodyUnknown},
	} {
		if got := peekGHBody(&ghCommandFlags{bodyFile: tc.file}, cliOptions{}); got != tc.want {
			t.Errorf("peekGHBody(%s) = %d, want %d", tc.file, got, tc.want)
		}
	}
}
