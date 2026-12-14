// Package wsguard catches tests that touch the gw state of whoever runs them.
//
// Tests that run gw against a test gateway must use a temporary GW_DIR or
// working directory. One that forgets can find the caller's own .gw by the
// upward search, or inherit the caller's GW_DIR, and replace a real
// enrollment. Run records which enrollment each of those state directories
// holds before the tests and fails the run when any of them changed.
package wsguard

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Run runs m and returns its exit code, or 1 when the tests changed the gw
// state the caller's environment points at (see Candidates).
func Run(m *testing.M) int {
	dirs := Candidates(os.Getenv("GW_DIR"), workingDir(), os.TempDir())
	before := Snapshot(dirs)
	code := m.Run()
	if changed := Changed(before, Snapshot(dirs)); len(changed) > 0 {
		report(os.Stderr, changed)
		if code == 0 {
			code = 1
		}
	}
	return code
}

// Candidates lists the state directories gw would use for the caller: gwDir
// when set, and .gw in every directory from each start directory up to the
// filesystem root.
func Candidates(gwDir string, starts ...string) []string {
	var dirs []string
	if gwDir != "" {
		dirs = append(dirs, filepath.Clean(gwDir))
	}
	for _, start := range starts {
		if start == "" {
			continue
		}
		for dir := filepath.Clean(start); ; dir = filepath.Dir(dir) {
			dirs = append(dirs, filepath.Join(dir, ".gw"))
			if filepath.Dir(dir) == dir {
				break
			}
		}
	}
	slices.Sort(dirs)
	return slices.Compact(dirs)
}

// Snapshot records, for each directory, which enrollment it holds: its
// current generation ID, or whether it is missing. Certificate renewal keeps
// the generation, so a gw process renewing the caller's identity meanwhile
// does not count as a change; enrolling or replacing an identity does.
func Snapshot(dirs []string) map[string]string {
	out := make(map[string]string, len(dirs))
	for _, dir := range dirs {
		out[dir] = state(dir)
	}
	return out
}

func state(dir string) string {
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return "missing"
	} else if err != nil {
		return "unreadable"
	}
	current, err := os.ReadFile(filepath.Join(dir, "current"))
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "present, not enrolled"
	case err != nil:
		return "present, unreadable"
	default:
		return "generation " + strings.TrimSpace(string(current))
	}
}

// Change is one state directory whose enrollment changed.
type Change struct {
	Dir, Before, After string
}

// Changed lists the directories whose state differs between two snapshots.
func Changed(before, after map[string]string) []Change {
	var out []Change
	for dir, b := range before {
		if a := after[dir]; a != b {
			out = append(out, Change{Dir: dir, Before: b, After: a})
		}
	}
	slices.SortFunc(out, func(x, y Change) int { return strings.Compare(x.Dir, y.Dir) })
	return out
}

func report(w io.Writer, changed []Change) {
	fmt.Fprintln(w, "FAIL: tests changed gw state outside their temporary directories; run gw against test gateways only with a temporary GW_DIR or working directory:")
	for _, c := range changed {
		fmt.Fprintf(w, "  %s: %s -> %s\n", c.Dir, c.Before, c.After)
	}
}

func workingDir() string {
	dir, err := os.Getwd()
	if err != nil {
		return ""
	}
	return dir
}

// Ceiling returns a GW_CEILING_DIRECTORIES value that stops gw's upward
// search for a workspace just above dir, a test's own directory. The
// variable is colon-separated, as GIT_CEILING_DIRECTORIES is, so it cannot
// name a directory whose path contains a colon: the test fails then rather
// than let the search go above its directory.
func Ceiling(t testing.TB, dir string) string {
	t.Helper()
	ceiling := filepath.Dir(filepath.Clean(dir))
	if strings.Contains(ceiling, ":") {
		t.Fatalf("GW_CEILING_DIRECTORIES cannot name %q: the list is colon-separated; run the tests with a TMPDIR whose path has no colon", ceiling)
	}
	return ceiling
}
