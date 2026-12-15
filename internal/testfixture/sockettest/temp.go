// Package sockettest keeps Unix socket paths within the platform limit in tests.
package sockettest

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// shortTempDir leaves room for the handler and bridge socket filenames.
func shortTempDir() (string, func(), error) {
	tmp, err := filepath.Abs(os.TempDir())
	if err != nil {
		return "", nil, err
	}
	if len(tmp) <= 60 {
		return tmp, nil, nil
	}

	dir, err := os.MkdirTemp("/tmp", "gw-sock-")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	short := filepath.Join(dir, "t")
	if err := os.Symlink(tmp, short); err != nil {
		cleanup()
		return "", nil, err
	}
	return short, cleanup, nil
}

// Run sets up a short TMPDIR before a socket-using test package starts.
func Run(m *testing.M) int {
	short, cleanup, err := shortTempDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if cleanup == nil {
		return m.Run()
	}
	defer cleanup()
	if err := os.Setenv("TMPDIR", short); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return m.Run()
}

// Use returns a temporary base directory for sockets without changing TMPDIR.
func Use(t *testing.T) string {
	t.Helper()
	short, cleanup, err := shortTempDir()
	if err != nil {
		t.Fatal(err)
	}
	if cleanup != nil {
		t.Cleanup(cleanup)
	}
	return short
}
