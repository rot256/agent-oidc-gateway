package main

import (
	"os"
	"path/filepath"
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

	// Empty PATH does not resolve ./git.
	if got, code := findNativeExecutable("git", envWith("")); code != 127 || got != "" {
		t.Fatalf("findNativeExecutable(empty PATH) = (%q, %d), want (\"\", 127)", got, code)
	}
}
