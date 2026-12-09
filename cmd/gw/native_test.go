package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFindNativeExecutableRelativePATHRules(t *testing.T) {
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	linkDir := filepath.Join(dir, "links")
	realDir := filepath.Join(dir, "real")
	for _, d := range []string{linkDir, realDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(selfExe, filepath.Join(linkDir, "git")); err != nil {
		t.Fatal(err)
	}
	realGit := filepath.Join(realDir, "git")
	if err := os.WriteFile(realGit, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	t.Chdir(dir)
	envWith := func(path string) func(string) string {
		return func(k string) string {
			if k == "PATH" {
				return path
			}
			return ""
		}
	}

	// Relative non-self entry resolves to relative path.
	if got, code := findNativeExecutable("git", envWith("real:"+realDir)); code != exitOK || got != "real/git" {
		t.Fatalf("findNativeExecutable(relative non-self) = (%q, %d), want (real/git, 0)", got, code)
	}

	// Relative self symlink is skipped and continues to later absolute binary.
	if got, code := findNativeExecutable("git", envWith("links:"+realDir)); code != exitOK || got != realGit {
		t.Fatalf("findNativeExecutable(relative self then abs) = (%q, %d), want (%q, 0)", got, code, realGit)
	}

	// Empty PATH segment resolves cwd as "./<tool>", skipping self links.
	cwdGit := filepath.Join(dir, "git")
	if err := os.Symlink(selfExe, cwdGit); err != nil {
		t.Fatal(err)
	}
	if got, code := findNativeExecutable("git", envWith(":"+realDir)); code != exitOK || got != realGit {
		t.Fatalf("findNativeExecutable(empty seg self then abs) = (%q, %d), want (%q, 0)", got, code, realGit)
	}
	if err := os.Remove(cwdGit); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cwdGit, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got, code := findNativeExecutable("git", envWith(":"+realDir)); code != exitOK || got != "./git" {
		t.Fatalf("findNativeExecutable(empty seg real) = (%q, %d), want (./git, 0)", got, code)
	}

	// Explicitly empty PATH searches cwd as "./<tool>" (matching /bin/sh),
	// skipping self links and returning 127 when absent.
	if got, code := findNativeExecutable("git", envWith("")); code != exitOK || got != "./git" {
		t.Fatalf("findNativeExecutable(empty PATH, real ./git) = (%q, %d), want (./git, 0)", got, code)
	}
	if err := os.Remove(cwdGit); err != nil {
		t.Fatal(err)
	}
	if got, code := findNativeExecutable("git", envWith("")); code != 127 || got != "" {
		t.Fatalf("findNativeExecutable(empty PATH, missing ./git) = (%q, %d), want (\"\", 127)", got, code)
	}
	if err := os.Symlink(selfExe, cwdGit); err != nil {
		t.Fatal(err)
	}
	if got, code := findNativeExecutable("git", envWith("")); code != 127 || got != "" {
		t.Fatalf("findNativeExecutable(empty PATH, self ./git) = (%q, %d), want (\"\", 127)", got, code)
	}
}

func TestEmptyPATHRunsCwdWhileUnsetPATHUsesDefault(t *testing.T) {
	root := t.TempDir()
	gwBin := buildAWSFixtureGW(t, root)

	work := filepath.Join(root, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	cwdGit := filepath.Join(work, "git")
	if err := os.WriteFile(cwdGit, []byte("#!/bin/sh\necho CWD_GIT_RAN\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	// PATH="" runs ./git, matching /bin/sh.
	code, out, errOut := runSubprocess(t, work, []string{"PATH="}, nil, gwBin, "git", "--version")
	if code != 0 || strings.TrimSpace(string(out)) != "CWD_GIT_RAN" {
		t.Fatalf("gw git with PATH=\"\" = (code=%d, out=%q, err=%q), want (0, CWD_GIT_RAN)", code, out, errOut)
	}

	// PATH unset uses the default /bin:/usr/bin and does NOT run ./git.
	code, out, errOut = runSubprocess(t, work, []string{"LC_ALL=C"}, nil, gwBin, "git", "--version")
	if strings.Contains(string(out), "CWD_GIT_RAN") {
		t.Fatalf("gw git with unset PATH unexpectedly ran ./git (code=%d, out=%q, err=%q)", code, out, errOut)
	}
	if _, err := os.Stat("/usr/bin/git"); err == nil {
		if code != 0 || !strings.Contains(string(out), "git version") {
			t.Fatalf("gw git with unset PATH = (code=%d, out=%q, err=%q), want system git version", code, out, errOut)
		}
	}

	// PATH="" without ./git exits 127.
	if err := os.Remove(cwdGit); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = runSubprocess(t, work, []string{"PATH="}, nil, gwBin, "git", "--version")
	if code != 127 {
		t.Fatalf("gw git with PATH=\"\" and no ./git = (code=%d, out=%q, err=%q), want 127", code, out, errOut)
	}
}
