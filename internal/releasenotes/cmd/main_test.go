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

func TestUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"check"}, {"push"}, {"notes"}, {"publish"}} {
		if code, out, errOut := runCmd(args...); code != 2 || out != "" || !strings.HasPrefix(errOut, "usage: ") {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", args, code, out, errOut)
		}
	}
}

func TestPendingReleaseSetsVersionFloor(t *testing.T) {
	for _, tc := range []struct {
		name, first, second string
		wantCode            int
	}{
		{"descending", "v0.5.0", "v0.4.0", 1},
		{"ascending", "v0.4.0", "v0.5.0", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			git := gitRepo(t)
			writeFile(t, "release-notes/"+tc.first+".md", "first release\n")
			git("add", "release-notes")
			git("commit", "-qm", "first release")
			base := git("rev-parse", "HEAD")
			writeFile(t, "release-notes/"+tc.second+".md", "second release\n")
			git("add", "release-notes")
			git("commit", "-qm", "second release")

			for _, command := range []string{"check", "push"} {
				code, out, errOut := runCmd(command, base)
				if code != tc.wantCode ||
					(code == 0 && !strings.Contains(out, tc.second)) ||
					(code == 1 && !strings.Contains(errOut, "not higher than the latest release ("+tc.first+")")) {
					t.Errorf("%s with %s still pending: exit %d, stdout %q, stderr %q", command, tc.first, code, out, errOut)
				}
			}
		})
	}
}

func TestCheckPullRequestValidatesTagAndAssetName(t *testing.T) {
	const longestTag = 255 - len("agent-oidc-gateway_.sigstore.json")
	for _, tc := range []struct {
		name, tag string
		wantErr   string
	}{
		{"invalid Git ref", "v0.7.0-rc.lock", "invalid Git tag"},
		{"longest usable tag", "v0.7.0-" + strings.Repeat("a", longestTag-len("v0.7.0-")), ""},
		{"Sigstore bundle exceeds limit", "v0.7.0-" + strings.Repeat("a", longestTag+1-len("v0.7.0-")), "asset filename exceeds 255 bytes"},
		{"gateway binary exceeds limit", "v0.7.0-" + strings.Repeat("a", 225), "asset filename exceeds 255 bytes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			git := gitRepo(t)
			base := git("rev-parse", "HEAD")
			writeFile(t, "release-notes/"+tc.tag+".md", "notes\n")
			git("add", "release-notes")
			git("commit", "-qm", "release")
			code, out, errOut := runCmd("check", base)
			if tc.wantErr == "" {
				if code != 0 || out != "release "+tc.tag+"\n" {
					t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
				}
			} else if code != 1 || !strings.Contains(errOut, tc.wantErr) {
				t.Fatalf("exit %d, stdout %q, stderr %q, want %q", code, out, errOut, tc.wantErr)
			}
		})
	}
}

func TestPendingReleaseNotesCannotBeRemoved(t *testing.T) {
	const pending = "release-notes/v0.5.0.md"
	for _, tc := range []struct {
		name, replacement string
		tagged            bool
	}{
		{"delete pending", "", false},
		{"rename pending version", "release-notes/v0.4.0.md", false},
		{"move pending notes out", "old-notes.md", false},
		{"delete tagged", "", true},
		{"move tagged notes out", "old-notes.md", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			git := gitRepo(t)
			before := git("rev-parse", "HEAD")
			writeFile(t, pending, "original notes\n")
			git("add", pending)
			git("commit", "-qm", "add release notes")
			release := git("rev-parse", "HEAD")
			if tc.tagged {
				git("tag", "v0.5.0")
			}
			if tc.replacement == "" {
				git("rm", pending)
			} else {
				git("mv", pending, tc.replacement)
			}
			git("commit", "-qm", "remove release notes")
			for _, command := range []string{"check", "push"} {
				code, out, errOut := runCmd(command, release)
				if tc.tagged && (code != 0 || out != "") {
					t.Errorf("%s of tagged removal: exit %d, stdout %q, stderr %q", command, code, out, errOut)
				}
				if !tc.tagged && (code != 1 || !strings.Contains(errOut, "pending release notes") ||
					!strings.Contains(errOut, "v0.5.0") || !strings.Contains(errOut, "owner")) {
					t.Errorf("%s of pending removal: exit %d, stdout %q, stderr %q", command, code, out, errOut)
				}
			}

			// A later tag must not change the original push's version floor.
			git("tag", "v0.6.0")
			git("checkout", "-q", "--detach", release)
			if code, out, errOut := runCmd("push", before); code != 0 || out != "v0.5.0\n" {
				t.Errorf("retry of original push: exit %d, stdout %q, stderr %q", code, out, errOut)
			}
		})
	}
}
