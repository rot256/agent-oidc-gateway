package wsguard

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

// StripEnv removes the caller's Git and bx client environment and keeps
// everything else.
func TestStripEnvRemovesGitAndClientEnv(t *testing.T) {
	for _, kv := range []string{"GIT_DIR=/caller/.git", "GIT_WORK_TREE=/caller", "GIT_INDEX_FILE=/caller/index",
		"GIT_CONFIG_GLOBAL=/caller/gitconfig", "GIT_CONFIG_COUNT=1", "GIT_CEILING_DIRECTORIES=/caller",
		"BX_DIR=/caller/.bx", "BX_KNOWN_HOSTS_FILE=/caller/known_hosts", "GW_SSH_ORACLE=/oracle/ssh"} {
		name, value, _ := strings.Cut(kv, "=")
		t.Setenv(name, value)
	}
	StripEnv()
	for _, name := range []string{"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_COUNT",
		"GIT_CEILING_DIRECTORIES", "BX_DIR", "BX_KNOWN_HOSTS_FILE"} {
		if v, ok := os.LookupEnv(name); ok {
			t.Errorf("%s=%q survived", name, v)
		}
	}
	if os.Getenv("GW_SSH_ORACLE") != "/oracle/ssh" {
		t.Error("test configuration GW_SSH_ORACLE was removed")
	}
}

// Contain puts every temporary directory below an empty private .bx, and
// Escaped reports what a test wrote there. The root is removed again, also
// when a TMPDIR with a colon put it in /tmp.
func TestContainCatchesEscapedWrites(t *testing.T) {
	for _, colon := range []bool{false, true} {
		var root string
		t.Run(fmt.Sprintf("colon=%v", colon), func(t *testing.T) {
			tmp := t.TempDir()
			if colon {
				tmp = filepath.Join(tmp, "m:")
				if err := os.Mkdir(tmp, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("TMPDIR", tmp)
			var err error
			if root, err = Contain(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(root) })
			if os.TempDir() != root {
				t.Fatalf("TMPDIR = %q, want %q", os.TempDir(), root)
			}
			if info, err := os.Stat(filepath.Join(root, ".bx")); err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
				t.Fatalf("contained .bx = %v, %v", info, err)
			}
			if escaped := Escaped(root); len(escaped) != 0 {
				t.Fatalf("fresh root reports %v", escaped)
			}
			if err := os.WriteFile(filepath.Join(root, ".bx", "format"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if escaped := Escaped(root); !slices.Equal(escaped, []string{"format"}) {
				t.Fatalf("Escaped = %v", escaped)
			}
		})
		if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("colon=%v: contained root %s left behind: %v", colon, root, err)
		}
	}
}

// A TMPDIR with a colon in its path cannot be a search ceiling: the
// contained root moves to /tmp so the tests' ceilings can name it.
func TestContainAvoidsColonTMPDIR(t *testing.T) {
	colon := filepath.Join(t.TempDir(), "m:")
	if err := os.Mkdir(colon, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", colon)
	root, err := Contain()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	if strings.Contains(root, ":") || filepath.Dir(root) != "/tmp" {
		t.Fatalf("contained root = %q, want one in /tmp without a colon", root)
	}
}

// fatalRecorder records the message of a Fatalf call and ends the
// goroutine, as testing.T does.
type fatalRecorder struct {
	testing.TB
	msg string
}

func (r *fatalRecorder) Helper() {}

func (r *fatalRecorder) Fatalf(format string, args ...any) {
	r.msg = fmt.Sprintf(format, args...)
	runtime.Goexit()
}

// Ceiling stops the search just above a test's directory, and fails the
// test for a directory it cannot name in the colon-separated list.
func TestCeiling(t *testing.T) {
	if got := Ceiling(t, "/tmp/gw-test-1/TestX/001/work"); got != "/tmp/gw-test-1/TestX/001" {
		t.Fatalf("Ceiling = %q", got)
	}
	rec := &fatalRecorder{TB: t}
	done := make(chan struct{})
	go func() {
		defer close(done)
		Ceiling(rec, "/tmp/m:/caller/t/work")
		rec.msg = "returned"
	}()
	<-done
	if !strings.Contains(rec.msg, "colon-separated") {
		t.Fatalf("Ceiling with a colon in the path: %q, want a failure", rec.msg)
	}
}

// gitIn runs git in dir with env, returning its combined output and error.
func gitIn(dir string, env []string, args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// The guard's environment keeps git inside the test area: a caller's
// repository above TMPDIR, in an ordinary, gitfile or reftable layout and
// also when the caller's GIT_DIR names it, cannot be discovered or written
// from a test's directory. The caller's refs and configuration are compared
// as git reports them.
func TestGitStaysInsideTestArea(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	base := []string{"PATH=" + os.Getenv("PATH"), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@example.com", "GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@example.com"}
	for _, layout := range []string{"ordinary", "gitfile", "reftable"} {
		t.Run(layout, func(t *testing.T) {
			caller := t.TempDir()
			args := []string{"init", "-q"}
			switch layout {
			case "gitfile":
				args = append(args, "--separate-git-dir", filepath.Join(t.TempDir(), "caller.git"))
			case "reftable":
				args = append(args, "--ref-format=reftable")
			}
			if out, err := gitIn(caller, base, append(args, ".")...); err != nil {
				if layout == "reftable" {
					t.Skipf("git without reftable: %s", out)
				}
				t.Fatalf("git init: %v\n%s", err, out)
			}
			for _, a := range [][]string{{"remote", "add", "origin", "https://github.com/caller/repo.git"}, {"commit", "-q", "--allow-empty", "-m", "c"}} {
				if out, err := gitIn(caller, base, a...); err != nil {
					t.Fatalf("git %v: %v\n%s", a, err, out)
				}
			}
			state := func() string {
				refs, _ := gitIn(caller, base, "for-each-ref")
				cfg, _ := gitIn(caller, base, "config", "--local", "--list")
				return refs + cfg
			}
			before := state()

			// The caller runs the tests with TMPDIR inside its repository
			// and GIT_DIR naming it.
			tmp := filepath.Join(caller, "tmp")
			if err := os.Mkdir(tmp, 0o700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("TMPDIR", tmp)
			t.Setenv("GIT_DIR", filepath.Join(caller, ".git"))
			t.Setenv("GIT_CEILING_DIRECTORIES", "")
			root, err := Isolate()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(root) })
			work := filepath.Join(root, "TestX", "001")
			if err := os.MkdirAll(work, 0o700); err != nil {
				t.Fatal(err)
			}
			env := append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
			for _, write := range [][]string{{"tag", "stray"}, {"config", "remote.stray.url", "https://example.com/stray"}, {"branch", "stray"}} {
				if out, err := gitIn(work, env, write...); err == nil {
					t.Errorf("git %v from a test directory reached a repository:\n%s", write, out)
				}
			}
			if after := state(); after != before {
				t.Fatalf("caller repository changed:\nbefore:\n%s\nafter:\n%s", before, after)
			}
		})
	}
}

// Another process working in the caller's repository during the run (an
// editor fetching, another agent tagging) does not fail it: the guard does
// not attribute changes there to the tests.
func TestRunIgnoresCallerRepositoryActivity(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	env := []string{"PATH=" + os.Getenv("PATH"), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@example.com", "GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@example.com"}
	caller := t.TempDir()
	for _, a := range [][]string{{"init", "-q", "."}, {"commit", "-q", "--allow-empty", "-m", "c"}} {
		if out, err := gitIn(caller, env, a...); err != nil {
			t.Fatalf("git %v: %v\n%s", a, err, out)
		}
	}
	t.Setenv("TMPDIR", t.TempDir())
	t.Setenv("GIT_CEILING_DIRECTORIES", "")
	t.Setenv("GIT_DIR", filepath.Join(caller, ".git"))
	code := RunFunc(func() int {
		if out, err := gitIn(caller, env, "tag", "made-elsewhere"); err != nil {
			t.Errorf("git tag: %v\n%s", err, out)
		}
		return 0
	})
	if code != 0 {
		t.Fatalf("RunFunc = %d after another process tagged the caller's repository, want 0", code)
	}
}

// writeWorkspace stands in for another process's bx init or re-enrollment
// in dir.
func writeWorkspace(t *testing.T, dir, generation string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "gens", generation), 0o700); err != nil {
		t.Error(err)
		return
	}
	for name, content := range map[string]string{"format": "1\n", "lock": "", "current": generation + "\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Error(err)
		}
	}
}

// Another process enrolling or re-enrolling the caller's workspaces during
// the run (gw init in another terminal) does not fail it: after isolation
// the tests cannot reach the caller's BX_DIR or a .bx above TMPDIR. A
// write to the contained .bx still fails the run.
func TestRunAttributesOnlyContainedWrites(t *testing.T) {
	caller := t.TempDir()
	callerDir := filepath.Join(caller, "state")
	for _, d := range []string{callerDir, filepath.Join(caller, ".bx"), filepath.Join(caller, "tmp")} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"TMPDIR", "BX_DIR", "GIT_CEILING_DIRECTORIES", "BX_CEILING_DIRECTORIES"} {
		t.Setenv(name, "")
	}
	t.Setenv("TMPDIR", filepath.Join(caller, "tmp"))
	t.Setenv("BX_DIR", callerDir)
	if code := RunFunc(func() int {
		writeWorkspace(t, callerDir, "gen-elsewhere")
		writeWorkspace(t, filepath.Join(caller, ".bx"), "gen-elsewhere")
		return 0
	}); code != 0 {
		t.Fatalf("RunFunc = %d after another process enrolled the caller's workspaces, want 0", code)
	}
	t.Setenv("TMPDIR", filepath.Join(caller, "tmp"))
	if code := RunFunc(func() int {
		writeWorkspace(t, filepath.Join(os.TempDir(), ".bx"), "gen-test")
		return 0
	}); code != 1 {
		t.Fatalf("RunFunc = %d after a test wrote the contained .bx, want 1", code)
	}
}

// Isolate bounds gw's search for a workspace from the package directory: a
// bx run there with the process environment does not reach a .bx of the
// caller's above the checkout.
func TestIsolateBoundsGWSearchFromPackageDir(t *testing.T) {
	caller := t.TempDir()
	pkg := filepath.Join(caller, "checkout", "pkg")
	if err := os.MkdirAll(pkg, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(caller, ".bx"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"TMPDIR", "BX_DIR", "GIT_CEILING_DIRECTORIES", "BX_CEILING_DIRECTORIES"} {
		t.Setenv(name, "")
	}
	t.Setenv("TMPDIR", t.TempDir())
	t.Chdir(pkg)
	root, err := Isolate()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	ws, err := gwclient.ResolveForInit(t.Context(), "", os.Getenv)
	if err != nil {
		t.Fatalf("ResolveForInit: %v", err)
	}
	defer ws.Close()
	if ws.Path != filepath.Join(pkg, ".bx") {
		t.Fatalf("bx init from the package directory used %s, want %s", ws.Path, filepath.Join(pkg, ".bx"))
	}
	if entries, err := os.ReadDir(filepath.Join(caller, ".bx")); err != nil || len(entries) != 0 {
		t.Fatalf("caller's .bx = %v, %v, want it untouched", entries, err)
	}
}

// A checkout whose path contains a colon cannot be a search ceiling (the
// lists are colon-separated): Isolate, and so RunFunc, fail instead of
// running the tests with no ceiling above the package directory, where a
// bx run would reach the caller's .bx above the checkout.
func TestIsolateFailsForUnlistableCheckout(t *testing.T) {
	caller := t.TempDir()
	pkg := filepath.Join(caller, "checkout:copy", "pkg")
	if err := os.MkdirAll(pkg, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"TMPDIR", "BX_DIR", "GIT_CEILING_DIRECTORIES", "BX_CEILING_DIRECTORIES"} {
		t.Setenv(name, "")
	}
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	t.Chdir(pkg)
	root, err := Isolate()
	if !errors.Is(err, ErrUnlistableCeiling) {
		if root != "" {
			_ = os.RemoveAll(root)
		}
		t.Fatalf("Isolate from %s = %q, %v; want ErrUnlistableCeiling", pkg, root, err)
	}
	if entries, err := os.ReadDir(tmp); err != nil || len(entries) != 0 {
		t.Fatalf("Isolate left %v (%v) in TMPDIR after failing", entries, err)
	}
	ran := false
	if code := RunFunc(func() int { ran = true; return 0 }); code != 1 || ran {
		t.Fatalf("RunFunc from an unlistable checkout = %d (tests ran: %v), want 1 without running them", code, ran)
	}
}
