// Package wsguard keeps tests away from the gw state and Git repositories of
// whoever runs them.
//
// Tests that run gw against a test Bastion must use a temporary GW_DIR or
// working directory. One that forgets can find the caller's own .gw by the
// upward search, or inherit the caller's GW_DIR, and replace a real
// enrollment. Tests that run git can likewise inherit GIT_DIR and friends,
// or discover a repository above their directory, and write to it.
//
// Run isolates a test package by construction, and fails it only for what
// it can attribute to the tests:
//
//   - It removes the caller's gw client and Git environment (GIT_*), so no
//     test or child process inherits them, and sets GIT_CEILING_DIRECTORIES
//     and GW_CEILING_DIRECTORIES so git's and gw's upward searches stay
//     inside the tests' temporary directories and, from the package
//     directory, out of the checkout above it.
//   - It points TMPDIR at a fresh private directory holding an empty
//     private .gw. A gw search that escapes a test's temporary directory
//     stops there instead of at a workspace of the caller's, and anything
//     written there fails the run.
//
// It does not watch the caller's Git repositories or gw workspaces: the
// caller's editor, a gw init in another terminal or another agent may
// change them at any time, so a change there is no evidence against the
// tests, and the environment above keeps the tests away from them.
package wsguard

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// clientEnv lists the bx (and legacy gw) client variables a test must not
// inherit from its caller (see internal/gwclient/env.go and legacy.go).
var clientEnv = []string{
	"BX_DIR", "BX_ORIGIN", "BX_SERVER_CERT", "BX_CEILING_DIRECTORIES",
	"BX_CLIENT_TOKEN", "BX_CLIENT_TOKEN_FILE", "BX_PROXY_CA_FILE",
	"BX_SSH_HOST", "BX_KNOWN_HOSTS_FILE", "BX_ALLOW_MISSING",
	"BX_AWS_TARGET", "BX_AWS_SOURCE_IP", "BX_HCLOUD_PROJECT",
	"BX_CLOUDFLARE_GRANT", "BX_CA_FILE",
	"GW_DIR", "GW_ORIGIN", "GW_SERVER_CERT", "GW_CEILING_DIRECTORIES",
	"GW_CLIENT_TOKEN", "GW_CLIENT_TOKEN_FILE", "GW_PROXY_CA_FILE",
	"GW_SSH_HOST", "GW_KNOWN_HOSTS_FILE", "GW_ALLOW_MISSING",
	"GW_AWS_TARGET", "GW_AWS_SOURCE_IP", "GW_HCLOUD_PROJECT",
	"GW_CLOUDFLARE_GRANT", "GW_CA_FILE",
}

// Run runs m isolated from the caller (see the package documentation) and
// returns its exit code, or 1 when the tests wrote gw state above their
// temporary directories.
func Run(m *testing.M) int { return RunFunc(m.Run) }

// RunFunc is Run for a package whose TestMain wraps m.Run in another
// runner: run is called once, isolated, and returns the exit code.
func RunFunc(run func() int) int {
	root, err := Isolate()
	if err != nil {
		fmt.Fprintln(os.Stderr, "wsguard:", err)
		return 1
	}
	defer os.RemoveAll(root)
	code := run()
	escaped := Escaped(root)
	if len(escaped) > 0 {
		fmt.Fprintf(os.Stderr, "FAIL: tests searched above their temporary directories and wrote bx state in %s: %s; give the test its own BX_DIR, or a search ceiling inside its temporary directory\n",
			filepath.Join(root, ".bx"), strings.Join(escaped, ", "))
	}
	if len(escaped) > 0 && code == 0 {
		code = 1
	}
	return code
}

// Isolate sets up the process environment for the tests: StripEnv, then
// Contain, then GIT_CEILING_DIRECTORIES from GitCeilings and
// GW_CEILING_DIRECTORIES from GWCeilings. It returns the contained root,
// which the caller removes.
func Isolate() (string, error) {
	StripEnv()
	pkgDir, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("package directory: %w", err)
	}
	if _, err := packageCeiling(pkgDir); err != nil {
		return "", err
	}
	root, err := Contain()
	if err != nil {
		return "", err
	}
	gitCeilings, err := GitCeilings(root, pkgDir)
	if err == nil {
		err = os.Setenv("GIT_CEILING_DIRECTORIES", gitCeilings)
	}
	var gwCeilings string
	if err == nil {
		gwCeilings, err = GWCeilings(root, pkgDir)
	}
	if err == nil {
		err = os.Setenv("BX_CEILING_DIRECTORIES", gwCeilings)
	}
	if err == nil {
		err = os.Setenv("GW_CEILING_DIRECTORIES", gwCeilings)
	}
	if err != nil {
		_ = os.RemoveAll(root)
		return "", err
	}
	return root, nil
}

// ErrUnlistableCeiling is Isolate's error when the package directory's
// parent cannot be a search ceiling: GIT_CEILING_DIRECTORIES and
// GW_CEILING_DIRECTORIES are colon-separated, so a path containing a colon
// cannot be listed. Isolation fails rather than run the tests with a
// search that could reach the caller's checkout or workspace.
var ErrUnlistableCeiling = errors.New("the package directory's parent contains a colon and cannot be a search ceiling; run the tests from a checkout whose path has no colon")

// packageCeiling is the parent of pkgDir, the ceiling that keeps searches
// from the package directory out of the checkout above it.
func packageCeiling(pkgDir string) (string, error) {
	parent := filepath.Dir(pkgDir)
	if strings.Contains(parent, ":") {
		return "", fmt.Errorf("%w: %s", ErrUnlistableCeiling, parent)
	}
	return parent, nil
}

// GitCeilings is the GIT_CEILING_DIRECTORIES value that keeps git's
// repository discovery inside root (the tests' temporary directories) and,
// from the package directory pkgDir, out of the checkout above it. git does
// not search a ceiling or above it. It fails with ErrUnlistableCeiling when
// pkgDir's parent cannot be listed.
func GitCeilings(root, pkgDir string) (string, error) {
	parent, err := packageCeiling(pkgDir)
	if err != nil {
		return "", err
	}
	return root + ":" + parent, nil
}

// GWCeilings is the GW_CEILING_DIRECTORIES value for gw runs that inherit
// the process environment. gw does not search a ceiling or above it, so a
// search from the tests' temporary directories still reaches the contained
// .gw in root, and one from the package directory pkgDir checks only that
// directory. It fails with ErrUnlistableCeiling when pkgDir's parent cannot
// be listed.
func GWCeilings(root, pkgDir string) (string, error) {
	parent, err := packageCeiling(pkgDir)
	if err != nil {
		return "", err
	}
	return filepath.Dir(root) + ":" + parent, nil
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
	if err := os.Mkdir(filepath.Join(root, ".bx"), 0o700); err != nil {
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

// Escaped lists what tests wrote in the empty .bx or .gw that Contain put
// above their temporary directories.
func Escaped(root string) []string {
	var names []string
	for _, dirName := range []string{".bx", ".gw"} {
		entries, err := os.ReadDir(filepath.Join(root, dirName))
		if err != nil {
			names = append(names, dirName+":("+err.Error()+")")
			continue
		}
		for _, e := range entries {
			names = append(names, e.Name())
		}
	}
	return names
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
