package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// TestPeekGHBodyReadsTheFile pins that a body file is judged by its content,
// as gh reads it, not by its reported size: on Linux, files under /proc report
// size 0 but are not empty.
func TestPeekGHBodyReadsTheFile(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.md")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	nonEmpty := filepath.Join(dir, "body.md")
	if err := os.WriteFile(nonEmpty, []byte("body\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		file string
		want ghBodyPeek
	}{
		{empty, ghBodyEmpty},
		{nonEmpty, ghBodyNonEmpty},
		{filepath.Join(dir, "missing.md"), ghBodyUnknown},
		{dir, ghBodyUnknown},
	}
	if runtime.GOOS == "linux" {
		cases = append(cases, struct {
			file string
			want ghBodyPeek
		}{"/proc/version", ghBodyNonEmpty})
	}
	for _, tc := range cases {
		if got := peekGHBody(&ghCommandFlags{bodyFile: tc.file}, cliOptions{}); got != tc.want {
			t.Errorf("peekGHBody(%s) = %d, want %d", tc.file, got, tc.want)
		}
	}
}
