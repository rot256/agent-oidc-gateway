// Package wsguard keeps tests away from the gw state and Git repositories of
// whoever runs them.
//
// Tests that run gw against a test gateway must use a temporary GW_DIR or
// working directory. One that forgets can find the caller's own .gw by the
// upward search, or inherit the caller's GW_DIR, and replace a real
// enrollment. Tests that run git can likewise inherit GIT_DIR and friends
// and write to the caller's repository.
//
// Run isolates a test package from both by construction and fails the run
// when anything leaked anyway:
//
//   - It removes the caller's gw client and Git environment (GIT_*), so no
//     test or child process inherits them.
//   - It points TMPDIR at a fresh private directory holding an empty
//     private .gw. A test whose upward search escapes its temporary
//     directory stops there instead of at a workspace of the caller's, and
//     anything written there fails the run.
//   - It records the gw state directories and Git repositories the caller's
//     environment points at before the tests and fails the run when any of
//     them changed.
package wsguard

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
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
// or Git repositories, or wrote outside their temporary directories.
func Run(m *testing.M) int { return RunFunc(m.Run) }

// RunFunc is Run for a package whose TestMain wraps m.Run in another
// runner: run is called once, isolated, and returns the exit code.
func RunFunc(run func() int) int {
	dirs := Candidates(os.Getenv("GW_DIR"), workingDir(), os.TempDir())
	repos := CallerRepos(os.Getenv("GIT_DIR"), workingDir())
	StripEnv()
	root, err := Contain()
	if err != nil {
		fmt.Fprintln(os.Stderr, "wsguard:", err)
		return 1
	}
	before, reposBefore := Snapshot(dirs), SnapshotRepos(repos)
	code := run()
	failed := false
	if changed := Changed(before, Snapshot(dirs)); len(changed) > 0 {
		report(os.Stderr, changed)
		failed = true
	}
	if changed := ChangedRepos(reposBefore, SnapshotRepos(repos)); len(changed) > 0 {
		reportRepos(os.Stderr, changed)
		failed = true
	}
	if escaped := Escaped(root); len(escaped) > 0 {
		fmt.Fprintf(os.Stderr, "FAIL: tests searched above their temporary directories and wrote gw state in %s: %s; give the test its own GW_DIR, or a search ceiling inside its temporary directory\n",
			filepath.Join(root, ".gw"), strings.Join(escaped, ", "))
		failed = true
	}
	_ = os.RemoveAll(root)
	if failed && code == 0 {
		code = 1
	}
	return code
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

// CallerRepos lists the Git directories the caller's environment points at:
// gitDir (GIT_DIR, relative to cwd when relative) and the repository that
// contains cwd, with the common directory of a linked worktree.
func CallerRepos(gitDir, cwd string) []string {
	var dirs []string
	add := func(dir string) {
		dir = filepath.Clean(dir)
		dirs = append(dirs, dir)
		if raw, err := os.ReadFile(filepath.Join(dir, "commondir")); err == nil {
			common := strings.TrimSpace(string(raw))
			if !filepath.IsAbs(common) {
				common = filepath.Join(dir, common)
			}
			dirs = append(dirs, filepath.Clean(common))
		}
	}
	if gitDir != "" {
		if !filepath.IsAbs(gitDir) && cwd != "" {
			gitDir = filepath.Join(cwd, gitDir)
		}
		add(gitDir)
	}
	for dir := cwd; dir != ""; {
		dotGit := filepath.Join(dir, ".git")
		if info, err := os.Stat(dotGit); err == nil {
			if info.IsDir() {
				add(dotGit)
			} else if raw, err := os.ReadFile(dotGit); err == nil {
				if target, ok := strings.CutPrefix(strings.TrimSpace(string(raw)), "gitdir: "); ok {
					if !filepath.IsAbs(target) {
						target = filepath.Join(dir, target)
					}
					add(target)
				}
			}
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	slices.Sort(dirs)
	return slices.Compact(dirs)
}

// SnapshotRepos records each Git directory's configuration, HEAD and refs:
// what a stray git command run against it would change.
func SnapshotRepos(dirs []string) map[string]string {
	out := make(map[string]string)
	for _, dir := range dirs {
		for _, name := range []string{"HEAD", "config", "packed-refs"} {
			out[filepath.Join(dir, name)] = fileState(filepath.Join(dir, name))
		}
		refs := filepath.Join(dir, "refs")
		_ = filepath.WalkDir(refs, func(path string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				out[path] = fileState(path)
			}
			return nil
		})
	}
	return out
}

func fileState(path string) string {
	raw, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "missing"
	case err != nil:
		return "unreadable"
	default:
		return string(raw)
	}
}

// ChangedRepos lists the Git files whose state differs between two
// snapshots, including files that appeared.
func ChangedRepos(before, after map[string]string) []string {
	var out []string
	for path, a := range after {
		b, ok := before[path]
		if !ok {
			b = "missing"
		}
		if a != b {
			out = append(out, path)
		}
	}
	for path, b := range before {
		if _, ok := after[path]; !ok && b != "missing" {
			out = append(out, path)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func reportRepos(w io.Writer, changed []string) {
	fmt.Fprintln(w, "FAIL: tests changed the Git repository of whoever runs them; give every git command a repository and environment of its own:")
	for _, path := range changed {
		fmt.Fprintf(w, "  %s\n", path)
	}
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
