// Package wsguard keeps tests away from the gw state and Git repositories of
// whoever runs them.
//
// Tests that run gw against a test gateway must use a temporary GW_DIR or
// working directory. One that forgets can find the caller's own .gw by the
// upward search, or inherit the caller's GW_DIR, and replace a real
// enrollment. Tests that run git can likewise inherit GIT_DIR and friends,
// or discover a repository above their directory, and write to it.
//
// Run isolates a test package by construction, and reports only what it can
// attribute to the tests:
//
//   - It removes the caller's gw client and Git environment (GIT_*), so no
//     test or child process inherits them, and sets GIT_CEILING_DIRECTORIES
//     so git's repository discovery stays inside the tests' temporary
//     directories and the package directory.
//   - It points TMPDIR at a fresh private directory holding an empty
//     private .gw. A gw search that escapes a test's temporary directory
//     stops there instead of at a workspace of the caller's, and anything
//     written there fails the run.
//   - It records the enrollment of each .gw the caller's environment points
//     at (GW_DIR, and above the working directory and TMPDIR) and fails the
//     run when one changed: a gw search from the package directory would
//     reach those.
//
// It does not watch the caller's Git repositories: the caller's editor or
// another process may change them at any time, so a change is no evidence
// against the tests, and the environment above keeps git away from them.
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

// clientEnv lists the gw client variables a test must not inherit from its
// caller (see internal/gwclient/env.go).
var clientEnv = []string{
	"GW_DIR", "GW_ORIGIN", "GW_SERVER_CERT", "GW_CEILING_DIRECTORIES",
	"GW_CLIENT_TOKEN", "GW_CLIENT_TOKEN_FILE", "GW_PROXY_CA_FILE",
	"GW_SSH_HOST", "GW_KNOWN_HOSTS_FILE", "GW_ALLOW_MISSING",
}

// Run runs m isolated from the caller (see the package documentation) and
// returns its exit code, or 1 when the tests changed the caller's gw state
// or wrote gw state outside their temporary directories.
func Run(m *testing.M) int { return RunFunc(m.Run) }

// RunFunc is Run for a package whose TestMain wraps m.Run in another
// runner: run is called once, isolated, and returns the exit code.
func RunFunc(run func() int) int {
	dirs := Candidates(os.Getenv("GW_DIR"), workingDir(), os.TempDir())
	root, err := Isolate()
	if err != nil {
		fmt.Fprintln(os.Stderr, "wsguard:", err)
		return 1
	}
	defer os.RemoveAll(root)
	before := Snapshot(dirs)
	code := run()
	failed := false
	if changed := Changed(before, Snapshot(dirs)); len(changed) > 0 {
		report(os.Stderr, changed)
		failed = true
	}
	if escaped := Escaped(root); len(escaped) > 0 {
		fmt.Fprintf(os.Stderr, "FAIL: tests searched above their temporary directories and wrote gw state in %s: %s; give the test its own GW_DIR, or a search ceiling inside its temporary directory\n",
			filepath.Join(root, ".gw"), strings.Join(escaped, ", "))
		failed = true
	}
	if failed && code == 0 {
		code = 1
	}
	return code
}

// Isolate sets up the process environment for the tests: StripEnv, then
// Contain, then GIT_CEILING_DIRECTORIES from GitCeilings. It returns the
// contained root, which the caller removes.
func Isolate() (string, error) {
	StripEnv()
	root, err := Contain()
	if err != nil {
		return "", err
	}
	if err := os.Setenv("GIT_CEILING_DIRECTORIES", GitCeilings(root, workingDir())); err != nil {
		_ = os.RemoveAll(root)
		return "", err
	}
	return root, nil
}

// GitCeilings is the GIT_CEILING_DIRECTORIES value that keeps git's
// repository discovery inside root (the tests' temporary directories) and,
// from the package directory pkgDir, out of the checkout above it. git does
// not search a ceiling or above it. A directory whose path contains a colon
// cannot be listed and is left out.
func GitCeilings(root, pkgDir string) string {
	ceilings := []string{root}
	if pkgDir != "" {
		if parent := filepath.Dir(pkgDir); !strings.Contains(parent, ":") {
			ceilings = append(ceilings, parent)
		}
	}
	return strings.Join(ceilings, ":")
}

// StripEnv removes the gw client variables and every GIT_* variable from the
// process environment, so neither the tests nor the processes they start
// inherit the caller's gw state or Git repository.
func StripEnv() {
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(name, "GIT_") || slices.Contains(clientEnv, name) {
			_ = os.Unsetenv(name)
		}
	}
}

// Contain creates a private temporary root holding an empty private .gw and
// points TMPDIR at it, so every t.TempDir lies below that .gw. It returns
// the root. A TMPDIR whose path contains a colon cannot be named in
// GW_CEILING_DIRECTORIES, which is colon-separated (as GIT_CEILING_DIRECTORIES
// is), so the root is made in /tmp then.
func Contain() (string, error) {
	parent := os.TempDir()
	if strings.Contains(parent, ":") {
		parent = "/tmp"
	}
	root, err := os.MkdirTemp(parent, "gw-test-")
	if err != nil {
		return "", err
	}
	if err := os.Chmod(root, 0o700); err != nil {
		return "", err
	}
	if err := os.Mkdir(filepath.Join(root, ".gw"), 0o700); err != nil {
		return "", err
	}
	if err := os.Setenv("TMPDIR", root); err != nil {
		return "", err
	}
	return root, nil
}

// Escaped lists what tests wrote in the empty .gw that Contain put above
// their temporary directories.
func Escaped(root string) []string {
	entries, err := os.ReadDir(filepath.Join(root, ".gw"))
	if err != nil {
		return []string{"(" + err.Error() + ")"}
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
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
	// The top-level entries show a workspace created in an empty .gw
	// (format, gens, lock) before any enrollment.
	var names []string
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			names = append(names, e.Name())
		}
	}
	listing := "[" + strings.Join(names, " ") + "]"
	current, err := os.ReadFile(filepath.Join(dir, "current"))
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "present " + listing + ", not enrolled"
	case err != nil:
		return "present " + listing + ", unreadable"
	default:
		return "present " + listing + ", generation " + strings.TrimSpace(string(current))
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
