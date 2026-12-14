package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// gitRepo makes a repository with a v0.3.1 tag on its first commit and
// changes into it.
func gitRepo(t *testing.T) func(args ...string) string {
	t.Helper()
	dir := t.TempDir()
	t.Chdir(dir)
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null",
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %q: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "-q", "-b", "main")
	writeFile(t, "README.md", "x\n")
	git("add", ".")
	git("commit", "-q", "-m", "init")
	git("tag", "-a", "-m", "v0.3.1", "v0.3.1")
	return git
}

func writeFile(t *testing.T, name, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func runCmd(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestCheckPullRequest(t *testing.T) {
	git := gitRepo(t)
	base := git("rev-parse", "HEAD")

	git("checkout", "-q", "-b", "feature")
	writeFile(t, "main.go", "package main\n")
	git("add", ".")
	git("commit", "-q", "-m", "feature")
	if code, out, errOut := runCmd("check", base); code != 0 || out != "" || errOut != "" {
		t.Fatalf("non-release PR: exit %d, stdout %q, stderr %q", code, out, errOut)
	}

	writeFile(t, "release-notes/v0.4.0.md", "# v0.4.0\n\n- Signed releases.\n")
	git("add", ".")
	git("commit", "-q", "-m", "release")
	if code, out, errOut := runCmd("check", base); code != 0 || out != "release v0.4.0\n" || errOut != "" {
		t.Fatalf("release PR: exit %d, stdout %q, stderr %q", code, out, errOut)
	}

	writeFile(t, "release-notes/v0.5.0.md", "more\n")
	git("add", ".")
	git("commit", "-q", "-m", "second release")
	if code, _, errOut := runCmd("check", base); code != 1 || !strings.Contains(errOut, "more than one release") {
		t.Fatalf("two releases: exit %d, stderr %q", code, errOut)
	}
}

func TestCheckPullRequestRejectsOldVersion(t *testing.T) {
	git := gitRepo(t)
	base := git("rev-parse", "HEAD")
	writeFile(t, "release-notes/v0.3.1.md", "again\n")
	git("add", ".")
	git("commit", "-q", "-m", "re-release")
	if code, _, errOut := runCmd("check", base); code != 1 || !strings.Contains(errOut, "not higher than the latest release (v0.3.1)") {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
}

func TestCurrent(t *testing.T) {
	git := gitRepo(t)
	if code, out, _ := runCmd("current"); code != 0 || out != "" {
		t.Fatalf("no notes: exit %d, stdout %q", code, out)
	}
	writeFile(t, "release-notes/v0.4.0.md", "notes\n")
	git("add", ".")
	git("commit", "-q", "-m", "release")
	if code, out, errOut := runCmd("current"); code != 0 || out != "v0.4.0 untagged\n" {
		t.Fatalf("untagged: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	git("tag", "-a", "-m", "v0.4.0", "v0.4.0")
	if code, out, errOut := runCmd("current"); code != 0 || out != "v0.4.0 tagged\n" {
		t.Fatalf("tagged: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"check"}, {"current", "x"}, {"notes"}, {"publish"}} {
		if code, out, errOut := runCmd(args...); code != 2 || out != "" || !strings.HasPrefix(errOut, "usage: ") {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", args, code, out, errOut)
		}
	}
}
