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
)

func TestCandidatesCoverGWDirAndEveryParent(t *testing.T) {
	got := Candidates("/srv/state", "/home/u/work/repo", "/tmp/x")
	for _, want := range []string{"/srv/state", "/home/u/work/repo/.gw", "/home/u/work/.gw", "/home/u/.gw", "/home/.gw", "/.gw", "/tmp/x/.gw", "/tmp/.gw"} {
		if !slices.Contains(got, want) {
			t.Errorf("Candidates missing %s: %v", want, got)
		}
	}
}

func TestChangedSeesEnrollmentsButNotRenewals(t *testing.T) {
	root := t.TempDir()
	created := filepath.Join(root, "created", ".gw")
	enrolled := filepath.Join(root, "enrolled", ".gw")
	if err := os.MkdirAll(enrolled, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(dir, name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(enrolled, "current", "gen-a\n")
	if err := os.MkdirAll(filepath.Join(enrolled, "gens", "gen-a"), 0o700); err != nil {
		t.Fatal(err)
	}
	dirs := []string{created, enrolled}
	before := Snapshot(dirs)

	// A renewal rewrites files inside the generation, not current.
	write(filepath.Join(enrolled, "gens", "gen-a"), "record.json", "renewed")
	if changed := Changed(before, Snapshot(dirs)); len(changed) != 0 {
		t.Fatalf("renewal counted as a change: %v", changed)
	}

	// A leaked gw init creates a workspace and replaces an enrollment.
	if err := os.MkdirAll(created, 0o700); err != nil {
		t.Fatal(err)
	}
	write(enrolled, "current", "gen-b\n")
	changed := Changed(before, Snapshot(dirs))
	if len(changed) != 2 || changed[0].Dir != created || changed[0].Before != "missing" ||
		changed[1].Dir != enrolled || !strings.HasSuffix(changed[1].After, "generation gen-b") {
		t.Fatalf("Changed = %+v", changed)
	}
}

// A workspace created in the caller's empty .gw, without an enrollment
// yet, is a change too.
func TestChangedSeesWorkspaceFilesWithoutEnrollment(t *testing.T) {
	dir := filepath.Join(t.TempDir(), ".gw")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	before := Snapshot([]string{dir})
	for _, name := range []string{"format", "lock"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if changed := Changed(before, Snapshot([]string{dir})); len(changed) != 1 {
		t.Fatalf("workspace files in an empty .gw not seen: %v", changed)
	}
}

// StripEnv removes the caller's Git and gw client environment and keeps
// everything else.
func TestStripEnvRemovesGitAndClientEnv(t *testing.T) {
	for _, kv := range []string{"GIT_DIR=/caller/.git", "GIT_WORK_TREE=/caller", "GIT_INDEX_FILE=/caller/index",
		"GIT_CONFIG_GLOBAL=/caller/gitconfig", "GIT_CONFIG_COUNT=1", "GIT_CEILING_DIRECTORIES=/caller",
		"GW_DIR=/caller/.gw", "GW_KNOWN_HOSTS_FILE=/caller/known_hosts", "GW_SSH_ORACLE=/oracle/ssh"} {
		name, value, _ := strings.Cut(kv, "=")
		t.Setenv(name, value)
	}
	StripEnv()
	for _, name := range []string{"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_COUNT",
		"GIT_CEILING_DIRECTORIES", "GW_DIR", "GW_KNOWN_HOSTS_FILE"} {
		if v, ok := os.LookupEnv(name); ok {
			t.Errorf("%s=%q survived", name, v)
		}
	}
	if os.Getenv("GW_SSH_ORACLE") != "/oracle/ssh" {
		t.Error("test configuration GW_SSH_ORACLE was removed")
	}
}

// Contain puts every temporary directory below an empty private .gw, and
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
			if info, err := os.Stat(filepath.Join(root, ".gw")); err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
				t.Fatalf("contained .gw = %v, %v", info, err)
			}
			if escaped := Escaped(root); len(escaped) != 0 {
				t.Fatalf("fresh root reports %v", escaped)
			}
			if err := os.WriteFile(filepath.Join(root, ".gw", "format"), nil, 0o600); err != nil {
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

// The caller's repository, named by GIT_DIR or containing the working
// directory, is watched: a stray git config or ref write is a change.
func TestRepoChangesAreSeen(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	repo := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + repo, "GIT_CONFIG_NOSYSTEM=1"}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("init", "-q")
	git("-c", "user.name=a", "-c", "user.email=a@example.com", "commit", "-q", "--allow-empty", "-m", "x")
	sub := filepath.Join(repo, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ gitDir, cwd string }{{filepath.Join(repo, ".git"), ""}, {"", sub}} {
		repos := CallerRepos(tc.gitDir, tc.cwd)
		if !slices.Contains(repos, filepath.Join(repo, ".git")) {
			t.Fatalf("CallerRepos(%q, %q) = %v", tc.gitDir, tc.cwd, repos)
		}
		before := SnapshotRepos(repos)
		git("config", "remote.stray.url", "https://example.com/"+filepath.Base(tc.cwd))
		git("branch", "stray-"+filepath.Base(tc.cwd+"x"))
		if changed := ChangedRepos(before, SnapshotRepos(repos)); len(changed) < 2 {
			t.Fatalf("config and ref writes not seen: %v", changed)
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
