package gwclient

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func createValidTestWorkspace(t *testing.T, stateDir string) *Workspace {
	t.Helper()
	ws, err := ResolveForInit(context.Background(), "", makeMapGetenv(map[string]string{
		EnvDir: stateDir,
	}))
	if err != nil {
		t.Fatalf("ResolveForInit(%s): %v", stateDir, err)
	}
	return ws
}

func TestDiscoveryWalkUpAndCeilingsAndNoHomeFallback(t *testing.T) {
	base := t.TempDir()
	// Create a fake $HOME with a valid .gw to verify discovery NEVER falls back to HOME/XDG.
	fakeHome := filepath.Join(base, "home")
	if err := os.MkdirAll(fakeHome, 0o700); err != nil {
		t.Fatal(err)
	}
	homeWS := createValidTestWorkspace(t, filepath.Join(fakeHome, ".gw"))
	_ = homeWS.Close()

	// Create workspace at base/project/.gw and nested cwd at base/project/a/b.
	project := filepath.Join(base, "project")
	nested := filepath.Join(project, "a", "b")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	projGW := filepath.Join(project, ".gw")
	ws := createValidTestWorkspace(t, projGW)
	_ = ws.Close()

	// Normal upward discovery from nested finds project/.gw.
	found, err := DiscoverExisting(context.Background(), nested, makeMapGetenv(map[string]string{
		"HOME":            fakeHome,
		"XDG_CONFIG_HOME": fakeHome,
	}))
	if err != nil {
		t.Fatalf("DiscoverExisting from nested: %v", err)
	}
	if found.Path != projGW {
		t.Fatalf("got workspace %s, want %s", found.Path, projGW)
	}
	_ = found.Close()

	// GW_CEILING_DIRECTORIES stops upward walk before reaching project/.gw,
	// both when starting below project and when starting directly in project.
	for _, start := range []string{nested, project} {
		_, err = DiscoverExisting(context.Background(), start, makeMapGetenv(map[string]string{
			"HOME":            fakeHome,
			"XDG_CONFIG_HOME": fakeHome,
			EnvCeilingDirs:    project,
		}))
		if !errors.Is(err, ErrWorkspaceNotFound) {
			t.Fatalf("start=%s: expected ErrWorkspaceNotFound when blocked by ceiling, got %v", start, err)
		}
	}

	// Outside any .gw, never falls back to $HOME/.gw.
	emptyDir := filepath.Join(base, "empty")
	if err := os.MkdirAll(emptyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_, err = DiscoverExisting(context.Background(), emptyDir, makeMapGetenv(map[string]string{
		"HOME":            fakeHome,
		"XDG_CONFIG_HOME": fakeHome,
		EnvCeilingDirs:    base,
	}))
	if !errors.Is(err, ErrWorkspaceNotFound) {
		t.Fatalf("expected ErrWorkspaceNotFound (no HOME fallback), got %v", err)
	}

	// Relative ceiling entry fails closed.
	_, err = DiscoverExisting(context.Background(), nested, makeMapGetenv(map[string]string{
		EnvCeilingDirs: "relative/dir",
	}))
	if err == nil {
		t.Fatal("expected error for relative GW_CEILING_DIRECTORIES")
	}
}

func TestDiscoveryRefusesRejectedCandidateWithoutWalkingUp(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, badGW string)
	}{
		{
			name: "symlink",
			setup: func(t *testing.T, badGW string) {
				target := filepath.Join(filepath.Dir(badGW), "real-target")
				if err := os.Mkdir(target, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, badGW); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "wrong_mode",
			setup: func(t *testing.T, badGW string) {
				if err := os.Mkdir(badGW, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(badGW, 0o755); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "regular_file",
			setup: func(t *testing.T, badGW string) {
				if err := os.WriteFile(badGW, []byte("not a dir"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "unrecognized_nonempty_dir",
			setup: func(t *testing.T, badGW string) {
				if err := os.Mkdir(badGW, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(badGW, "important.txt"), []byte("keep me"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			// Valid parent .gw above the child directory.
			parentWS := createValidTestWorkspace(t, filepath.Join(root, ".gw"))
			_ = parentWS.Close()

			child := filepath.Join(root, "child")
			if err := os.Mkdir(child, 0o755); err != nil {
				t.Fatal(err)
			}
			badGW := filepath.Join(child, ".gw")
			tc.setup(t, badGW)

			// DiscoverExisting must refuse and NOT walk up to root/.gw.
			_, err := DiscoverExisting(context.Background(), child, makeMapGetenv(nil))
			if !errors.Is(err, ErrPathRejected) {
				t.Fatalf("DiscoverExisting: got %v, want ErrPathRejected", err)
			}

			// ResolveForInit must also refuse and NOT delete files in unrecognized dir.
			_, err = ResolveForInit(context.Background(), child, makeMapGetenv(nil))
			if !errors.Is(err, ErrPathRejected) {
				t.Fatalf("ResolveForInit: got %v, want ErrPathRejected", err)
			}
			if tc.name == "unrecognized_nonempty_dir" {
				data, rerr := os.ReadFile(filepath.Join(badGW, "important.txt"))
				if rerr != nil || string(data) != "keep me" {
					t.Fatalf("ResolveForInit modified unrecognized dir: %v %q", rerr, data)
				}
			}
		})
	}
}

func TestInterruptedFirstInitLockOnlyDirRecovers(t *testing.T) {
	base := t.TempDir()
	gwDir := filepath.Join(base, ".gw")
	if err := os.Mkdir(gwDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Simulate an interrupted initialization leaving only the private lock file.
	if err := os.WriteFile(filepath.Join(gwDir, lockFilename), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	ws, err := ResolveForInit(context.Background(), base, makeMapGetenv(nil))
	if err != nil {
		t.Fatalf("ResolveForInit should recover lock-only partial layout, got: %v", err)
	}
	defer ws.Close()

	// Format marker and .gitignore must now be present.
	if err := ws.verifyFormatMarker(); err != nil {
		t.Fatalf("recovered workspace missing valid format marker: %v", err)
	}
	gi, err := os.ReadFile(filepath.Join(gwDir, workspaceGitignore))
	if err != nil || string(gi) != workspaceIgnoreRules {
		t.Fatalf("recovered workspace .gitignore = (%q, %v), want %q", gi, err, workspaceIgnoreRules)
	}
}

func TestPreCreatedDirRecoversFromInterruptedInitTempFiles(t *testing.T) {
	base := t.TempDir()
	preCreated := filepath.Join(base, "precreated-gw")
	if err := os.Mkdir(preCreated, 0o700); err != nil {
		t.Fatal(err)
	}
	// Simulate an interrupted in-place init on a pre-created GW_DIR after syncing
	// .tmp.format.<16hex> and .tmp..gitignore.<16hex> before renaming them.
	if err := os.WriteFile(filepath.Join(preCreated, lockFilename), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(preCreated, workspaceGitignore), []byte(workspaceIgnoreRules), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(preCreated, gensDirName), 0o700); err != nil {
		t.Fatal(err)
	}
	tmpFmt := filepath.Join(preCreated, ".tmp.format.0123456789abcdef")
	tmpGI := filepath.Join(preCreated, ".tmp..gitignore.fedcba9876543210")
	if err := os.WriteFile(tmpFmt, []byte(formatMarker), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tmpGI, []byte(workspaceIgnoreRules), 0o600); err != nil {
		t.Fatal(err)
	}

	ws, err := ResolveForInit(context.Background(), "", makeMapGetenv(map[string]string{
		EnvDir: preCreated,
	}))
	if err != nil {
		t.Fatalf("ResolveForInit failed to recover pre-created dir with init temps: %v", err)
	}
	defer ws.Close()

	if err := ws.verifyFormatMarker(); err != nil {
		t.Fatalf("recovered pre-created workspace missing valid format marker: %v", err)
	}
	for _, p := range []string{tmpFmt, tmpGI} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("abandoned init temp %s was not cleaned up: %v", p, err)
		}
	}

	// Unrelated temp files without a recognized format marker must still be refused untouched.
	unrecognized := filepath.Join(base, "unrecognized-tmp")
	if err := os.Mkdir(unrecognized, 0o700); err != nil {
		t.Fatal(err)
	}
	otherFile := filepath.Join(unrecognized, ".tmp.other.0123456789abcdef")
	if err := os.WriteFile(otherFile, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveForInit(context.Background(), "", makeMapGetenv(map[string]string{
		EnvDir: unrecognized,
	})); !errors.Is(err, ErrPathRejected) {
		t.Fatalf("expected ErrPathRejected for unrecognized temp file, got %v", err)
	}
	if data, err := os.ReadFile(otherFile); err != nil || string(data) != "keep" {
		t.Fatalf("unrecognized file was modified: %q %v", data, err)
	}
}

func TestRejectedInitDoesNotOverwriteTrackedGitignore(t *testing.T) {
	base := t.TempDir()
	repo := filepath.Join(base, "repo")
	if out, err := exec.Command("git", "init", "-q", repo).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v: %s", err, out)
	}
	gwDir := filepath.Join(repo, ".gw")
	if err := os.Mkdir(gwDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gwDir, formatFilename), []byte(formatMarker), 0o600); err != nil {
		t.Fatal(err)
	}
	customGI := "# custom tracked gitignore\n"
	giPath := filepath.Join(gwDir, workspaceGitignore)
	if err := os.WriteFile(giPath, []byte(customGI), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("git", "-C", repo, "add", ".gw/.gitignore").CombinedOutput(); err != nil {
		t.Fatalf("git add .gw/.gitignore: %v: %s", err, out)
	}

	if _, err := ResolveForInit(context.Background(), repo, makeMapGetenv(nil)); !errors.Is(err, ErrPathRejected) {
		t.Fatalf("expected ErrPathRejected for tracked .gw/.gitignore, got %v", err)
	}
	got, err := os.ReadFile(giPath)
	if err != nil || string(got) != customGI {
		t.Fatalf("tracked .gw/.gitignore was overwritten: got %q (%v), want %q", got, err, customGI)
	}
	if _, err := os.Stat(filepath.Join(gwDir, lockFilename)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rejected init created lock file before refusal: %v", err)
	}
}

func TestGitNestedRepoChecksEnclosingIndexAndPreservesSubmodule(t *testing.T) {
	base := t.TempDir()
	outer := filepath.Join(base, "outer")
	if out, err := exec.Command("git", "init", "-q", outer).CombinedOutput(); err != nil {
		t.Fatalf("git init outer: %v: %s", err, out)
	}
	for _, kv := range [][2]string{{"user.email", "t@example.com"}, {"user.name", "t"}} {
		if out, err := exec.Command("git", "-C", outer, "config", kv[0], kv[1]).CombinedOutput(); err != nil {
			t.Fatalf("git config outer: %v: %s", err, out)
		}
	}

	// Case A: overlapping nested repo where outer tracks inner/.gw/tracked while
	// inner's own index has nothing tracked. Must fail closed.
	inner := filepath.Join(outer, "inner")
	innerGW := filepath.Join(inner, ".gw")
	if err := os.MkdirAll(innerGW, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(innerGW, "tracked"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("git", "-C", outer, "add", "inner/.gw/tracked").CombinedOutput(); err != nil {
		t.Fatalf("git add outer: %v: %s", err, out)
	}
	if out, err := exec.Command("git", "-C", outer, "commit", "-q", "-m", "outer").CombinedOutput(); err != nil {
		t.Fatalf("git commit outer: %v: %s", err, out)
	}
	if out, err := exec.Command("git", "init", "-q", inner).CombinedOutput(); err != nil {
		t.Fatalf("git init inner: %v: %s", err, out)
	}

	if err := checkGitState(context.Background(), innerGW, nil, false); !errors.Is(err, ErrPathRejected) {
		t.Fatalf("expected ErrPathRejected when enclosing repo tracks inner/.gw, got %v", err)
	}

	// Case B: legitimate submodule where outer tracks only the gitlink.
	subSrc := filepath.Join(base, "subsrc")
	if out, err := exec.Command("git", "init", "-q", subSrc).CombinedOutput(); err != nil {
		t.Fatalf("git init subsrc: %v: %s", err, out)
	}
	for _, kv := range [][2]string{{"user.email", "t@example.com"}, {"user.name", "t"}} {
		if out, err := exec.Command("git", "-C", subSrc, "config", kv[0], kv[1]).CombinedOutput(); err != nil {
			t.Fatalf("git config subsrc: %v: %s", err, out)
		}
	}
	if err := os.WriteFile(filepath.Join(subSrc, "file.txt"), []byte("hi\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("git", "-C", subSrc, "add", "file.txt").CombinedOutput(); err != nil {
		t.Fatalf("git add subsrc: %v: %s", err, out)
	}
	if out, err := exec.Command("git", "-C", subSrc, "commit", "-q", "-m", "sub").CombinedOutput(); err != nil {
		t.Fatalf("git commit subsrc: %v: %s", err, out)
	}
	if out, err := exec.Command("git", "-c", "protocol.file.allow=always", "-C", outer, "submodule", "-q", "add", subSrc, "submod").CombinedOutput(); err != nil {
		t.Fatalf("git submodule add: %v: %s", err, out)
	}

	submodDir := filepath.Join(outer, "submod")
	ws, err := ResolveForInit(context.Background(), submodDir, makeMapGetenv(nil))
	if err != nil {
		t.Fatalf("ResolveForInit in legitimate submodule failed: %v", err)
	}
	_ = ws.Close()
}

func TestWritableAncestorRejected(t *testing.T) {
	base := t.TempDir()
	groupWritable := filepath.Join(base, "gw-ancestor")
	if err := os.Mkdir(groupWritable, 0o775); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(groupWritable, 0o775); err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(groupWritable, "sub")
	if err := os.Mkdir(child, 0o700); err != nil {
		t.Fatal(err)
	}

	_, err := ResolveForInit(context.Background(), child, makeMapGetenv(nil))
	if !errors.Is(err, ErrPathRejected) {
		t.Fatalf("expected ErrPathRejected for group-writable ancestor, got %v", err)
	}
}

func TestGitTrackedRejectedAndDotGitignoreOverridesReincludeRules(t *testing.T) {
	base := t.TempDir()
	repo := filepath.Join(base, "repo")
	decoy := filepath.Join(base, "decoy")

	for _, r := range []string{repo, decoy} {
		cmd := exec.Command("git", "init", "-q", r)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git init %s: %v: %s", r, err, out)
		}
		for _, kv := range [][2]string{{"user.email", "test@example.com"}, {"user.name", "test"}} {
			c := exec.Command("git", "-C", r, "config", kv[0], kv[1])
			if out, err := c.CombinedOutput(); err != nil {
				t.Fatalf("git config: %v: %s", err, out)
			}
		}
	}

	// Hostile .gitignore and .git/info/exclude trying to re-include .gw and nested custom dirs.
	reincludeRules := "!.gw/\n!.gw/**\n!nested/gw-dir/\n!nested/gw-dir/**\n"
	if err := os.WriteFile(filepath.Join(repo, ".gitignore"), []byte(reincludeRules), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".git", "info", "exclude"), []byte(reincludeRules), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("git", "-C", repo, "add", ".gitignore").CombinedOutput(); err != nil {
		t.Fatalf("git add .gitignore: %v: %s", err, out)
	}
	if out, err := exec.Command("git", "-C", repo, "commit", "-q", "-m", "init").CombinedOutput(); err != nil {
		t.Fatalf("git commit: %v: %s", err, out)
	}

	linkedWT := filepath.Join(base, "linked-wt")
	if out, err := exec.Command("git", "-C", repo, "worktree", "add", "-q", "-b", "wt-branch", linkedWT).CombinedOutput(); err != nil {
		t.Fatalf("git worktree add: %v: %s", err, out)
	}

	// Track a file inside nested custom state path.
	trackedState := filepath.Join(repo, "sub", "custom-state")
	if err := os.MkdirAll(trackedState, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(trackedState, "secret"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("git", "-C", repo, "add", "sub/custom-state/secret").CombinedOutput(); err != nil {
		t.Fatalf("git add: %v: %s", err, out)
	}

	// Poison process GIT_* env to point to the clean decoy repo.
	t.Setenv("GIT_DIR", filepath.Join(decoy, ".git"))
	t.Setenv("GIT_WORK_TREE", decoy)
	t.Setenv("GIT_INDEX_FILE", filepath.Join(decoy, ".git", "index"))
	t.Setenv("GIT_COMMON_DIR", filepath.Join(decoy, ".git"))

	if err := checkGitState(context.Background(), trackedState, nil, false); !errors.Is(err, ErrPathRejected) {
		t.Fatalf("expected ErrPathRejected for git-tracked path under hostile GIT_* env, got %v", err)
	}

	// Verify default .gw in repo, nested custom GW_DIR in repo, and .gw in linked worktree:
	// each gets a private .gitignore containing "*" that overrides parent !.gw/ and !.gw/**
	// rules in BOTH .gitignore and .git/info/exclude, so `git add -A` stages NOTHING inside.
	for _, tc := range []struct {
		worktree string
		stateDir string
	}{
		{repo, filepath.Join(repo, ".gw")},
		{repo, filepath.Join(repo, "nested", "gw-dir")},
		{linkedWT, filepath.Join(linkedWT, ".gw")},
		{linkedWT, filepath.Join(linkedWT, "nested", "gw-dir")},
	} {
		if err := os.MkdirAll(filepath.Dir(tc.stateDir), 0o755); err != nil {
			t.Fatal(err)
		}
		ws := createValidTestWorkspace(t, tc.stateDir)
		// Drop a simulated private key inside gens/ to test `git add -A`.
		simGen := filepath.Join(tc.stateDir, "gens", "0123456789abcdef0123456789abcdef")
		if err := os.MkdirAll(simGen, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(simGen, "key.pem"), []byte("dummy-key"), 0o600); err != nil {
			t.Fatal(err)
		}
		_ = ws.Close()

		// Run clean git add -A in that worktree and confirm nothing under stateDir was staged.
		addCmd := exec.Command("git", "-C", tc.worktree, "add", "-A")
		addCmd.Env = minimalSanitizedGitEnv()
		if out, err := addCmd.CombinedOutput(); err != nil {
			t.Fatalf("git add -A in %s: %v: %s", tc.worktree, err, out)
		}
		diffCmd := exec.Command("git", "-C", tc.worktree, "diff", "--cached", "--name-only")
		diffCmd.Env = minimalSanitizedGitEnv()
		staged, err := diffCmd.Output()
		if err != nil {
			t.Fatalf("git diff --cached: %v", err)
		}
		rel, _ := filepath.Rel(tc.worktree, tc.stateDir)
		relSlash := filepath.ToSlash(rel)
		for _, line := range strings.Split(strings.TrimSpace(string(staged)), "\n") {
			if line == relSlash || strings.HasPrefix(line, relSlash+"/") {
				t.Fatalf("git add -A staged workspace file %q under %s", line, relSlash)
			}
		}
	}

	// Broken .git file inside a directory (making rev-parse fail with "not a git repository")
	// must still fail closed rather than treating it as outside Git.
	brokenRepo := filepath.Join(base, "broken")
	if err := os.MkdirAll(brokenRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(brokenRepo, ".git"), []byte("gitdir: /nonexistent/path\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkGitState(context.Background(), filepath.Join(brokenRepo, ".gw"), nil, false); !errors.Is(err, ErrPathRejected) {
		t.Fatalf("expected ErrPathRejected for broken .git metadata, got %v", err)
	}
}

func TestGitIgnoresProjectLocalPATHAndFailsClosedWhenTrustedGitAbsent(t *testing.T) {
	origPaths := defaultTrustedGitPaths
	t.Cleanup(func() { defaultTrustedGitPaths = origPaths })
	defaultTrustedGitPaths = nil

	base := t.TempDir()
	// Place a trojan "git" binary in an absolute directory on PATH (inside workspace).
	repo := filepath.Join(base, "repo")
	binDir := filepath.Join(repo, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(base, "trojan-ran")
	trojan := filepath.Join(binDir, "git")
	script := "#!/bin/sh\necho ran > " + marker + "\nexit 0\n"
	if err := os.WriteFile(trojan, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".git"), []byte("gitdir: /somewhere\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

	// Must fail closed inside repo and NEVER execute the PATH-supplied git.
	if err := checkGitState(context.Background(), filepath.Join(repo, ".gw"), nil, false); !errors.Is(err, ErrPathRejected) {
		t.Fatalf("expected ErrPathRejected when trusted git absent despite PATH git, got %v", err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("project-local git binary on PATH was executed")
	}

	// Outside any .git -> succeeds without trusted git.
	plain := filepath.Join(base, "plain", ".gw")
	if err := os.MkdirAll(filepath.Dir(plain), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := checkGitState(context.Background(), plain, nil, false); err != nil {
		t.Fatalf("expected success outside git when trusted git missing, got %v", err)
	}

	// Relative GW_GIT fails closed even outside a repo.
	if err := checkGitState(context.Background(), plain, makeMapGetenv(map[string]string{
		EnvGit: "relative/git",
	}), false); !errors.Is(err, ErrPathRejected) {
		t.Fatalf("expected ErrPathRejected for relative GW_GIT, got %v", err)
	}
}

func TestFIFOsRejectedWithoutHanging(t *testing.T) {
	base := t.TempDir()
	ws := createValidTestWorkspace(t, filepath.Join(base, ".gw"))
	genID := "0123456789abcdef0123456789abcdef"
	cfgDir := filepath.Join(ws.Path, "gens", genID, "cfg")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}

	if err := writeFileAtomicAt(ws.dirFD, currentFilename, []byte(genID+"\n")); err != nil {
		t.Fatal(err)
	}

	// 1. FIFO inside cfg/ must be rejected promptly during PutGeneratedConfig.
	cfgFIFO := filepath.Join(cfgDir, "evil.cfg")
	if err := syscall.Mkfifo(cfgFIFO, 0o600); err != nil {
		t.Fatalf("mkfifo cfg: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := ws.PutGeneratedConfig(genID, "aws-ini", []byte("[default]\n"))
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrPathRejected) {
			t.Fatalf("expected ErrPathRejected for FIFO in cfg/, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("PutGeneratedConfig hung on FIFO in cfg/")
	}
	_ = os.Remove(cfgFIFO)
	_ = ws.Close()

	// 2. FIFO in place of format marker must be rejected promptly during discovery.
	fifoWS := filepath.Join(base, "fifo-ws")
	if err := os.Mkdir(fifoWS, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(fifoWS, formatFilename), 0o600); err != nil {
		t.Fatalf("mkfifo format: %v", err)
	}
	done2 := make(chan error, 1)
	go func() {
		_, err := DiscoverExisting(context.Background(), "", makeMapGetenv(map[string]string{
			EnvDir: fifoWS,
		}))
		done2 <- err
	}()
	select {
	case err := <-done2:
		if !errors.Is(err, ErrPathRejected) {
			t.Fatalf("expected ErrPathRejected for FIFO format marker, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("DiscoverExisting hung on FIFO format marker")
	}
}

func TestContentAddressedConfigStore(t *testing.T) {
	base := t.TempDir()
	ws := createValidTestWorkspace(t, filepath.Join(base, ".gw"))
	defer ws.Close()

	gen1 := "0123456789abcdef0123456789abcdef"
	if err := os.MkdirAll(filepath.Join(ws.Path, "gens", gen1, "cfg"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomicAt(ws.dirFD, currentFilename, []byte(gen1+"\n")); err != nil {
		t.Fatal(err)
	}

	// Simulate an abandoned .tmp.* staging file left by a crashed process
	// (larger than our test byte limit). PutGeneratedConfig must clean it up
	// under the exclusive lock so it never poisons capacity or blocks writes.
	abandonedTmp := filepath.Join(ws.Path, "gens", gen1, "cfg", ".tmp.crashed9999")
	if err := os.WriteFile(abandonedTmp, bytes.Repeat([]byte("A"), 4096), 0o600); err != nil {
		t.Fatal(err)
	}

	contentA := []byte("[profile default]\nregion = us-east-1\n")
	path1, err := ws.PutGeneratedConfigWithLimits(gen1, "aws-ini", contentA, ConfigLimits{MaxFiles: 10, MaxBytes: 1024})
	if err != nil {
		t.Fatalf("PutGeneratedConfig with abandoned temp: %v", err)
	}
	if _, statErr := os.Stat(abandonedTmp); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("abandoned temp file was not cleaned up: %v", statErr)
	}

	info1, err := os.Lstat(path1)
	if err != nil {
		t.Fatalf("stat %s: %v", path1, err)
	}
	if info1.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 mode, got %04o", info1.Mode().Perm())
	}
	st1 := info1.Sys().(*syscall.Stat_t)
	if st1.Nlink != 1 {
		t.Fatalf("expected nlink=1, got %d", st1.Nlink)
	}

	// Reusing identical type + bytes returns the exact same path and inode.
	path2, err := ws.PutGeneratedConfig(gen1, "aws-ini", contentA)
	if err != nil {
		t.Fatalf("PutGeneratedConfig reuse: %v", err)
	}
	if path2 != path1 {
		t.Fatalf("expected identical path %s, got %s", path1, path2)
	}
	info2, err := os.Lstat(path2)
	if err != nil {
		t.Fatal(err)
	}
	st2 := info2.Sys().(*syscall.Stat_t)
	if st2.Ino != st1.Ino {
		t.Fatalf("expected inode reuse (%d == %d)", st2.Ino, st1.Ino)
	}

	// Same bytes with a different type produces a distinct filename.
	pathOtherType, err := ws.PutGeneratedConfig(gen1, "hcloud-toml", contentA)
	if err != nil {
		t.Fatalf("PutGeneratedConfig other type: %v", err)
	}
	if pathOtherType == path1 {
		t.Fatal("different config type collided with aws-ini path")
	}

	// Concurrent creation of identical content under race detector reuses safely.
	contentConc := []byte("[profile concurrent]\nregion = eu-central-1\n")
	var wg sync.WaitGroup
	paths := make([]string, 8)
	errs := make([]error, 8)
	for i := range paths {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			paths[idx], errs[idx] = ws.PutGeneratedConfig(gen1, "aws-ini", contentConc)
		}(i)
	}
	wg.Wait()
	for i, e := range errs {
		if e != nil {
			t.Fatalf("concurrent put %d failed: %v", i, e)
		}
		if paths[i] != paths[0] {
			t.Fatalf("concurrent put %d path mismatch: %s vs %s", i, paths[i], paths[0])
		}
	}

	// Ensure no leftover temp files exist.
	entries, err := os.ReadDir(filepath.Join(ws.Path, "gens", gen1, "cfg"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tmp.") {
			t.Fatalf("leftover temp file found: %s", e.Name())
		}
	}

	// Capacity refusal leaves existing files available for reuse.
	limits := ConfigLimits{MaxFiles: 3, MaxBytes: 1024}
	_, err = ws.PutGeneratedConfigWithLimits(gen1, "ca-bundle", []byte("-----BEGIN CERTIFICATE-----\n"), limits)
	if !errors.Is(err, ErrConfigCapacityExceeded) {
		t.Fatalf("expected ErrConfigCapacityExceeded, got %v", err)
	}
	gotBytes, err := os.ReadFile(path1)
	if err != nil || !bytes.Equal(gotBytes, contentA) {
		t.Fatalf("existing file disturbed after capacity refusal: %v", err)
	}
	reusedAtCap, err := ws.PutGeneratedConfigWithLimits(gen1, "aws-ini", contentA, limits)
	if err != nil || reusedAtCap != path1 {
		t.Fatalf("reuse at capacity failed: (%q, %v)", reusedAtCap, err)
	}

	// Tampered file bytes at a content-addressed path are detected and rejected.
	if err := os.WriteFile(path1, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ws.PutGeneratedConfig(gen1, "aws-ini", contentA); !errors.Is(err, ErrPathRejected) {
		t.Fatalf("expected ErrPathRejected for tampered config file, got %v", err)
	}

	// Hardlinked file (Nlink == 2) inside cfg/ is rejected.
	hardlinkTarget := filepath.Join(base, "extra-link")
	if err := os.Link(pathOtherType, hardlinkTarget); err != nil {
		t.Fatal(err)
	}
	if _, err := ws.PutGeneratedConfig(gen1, "hcloud-toml", contentA); !errors.Is(err, ErrPathRejected) {
		t.Fatalf("expected ErrPathRejected for hardlinked config file, got %v", err)
	}
	_ = os.Remove(hardlinkTarget)
}

func TestPruneRefusesOtherDevice(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "retired")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(target, keyFilename)
	if err := os.WriteFile(key, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	fd, st, err := openDirNoFollow(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)

	if err := removeGenerationEntryAt(fd, "retired", uint64(st.Dev)^1, true); !errors.Is(err, syscall.EXDEV) {
		t.Fatalf("prune with different device = %v, want EXDEV", err)
	}
	if _, err := os.Stat(key); err != nil {
		t.Fatalf("prune touched the other device: %v", err)
	}
}

func TestPruneRefusesNestedBindMount(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "source")
	target := filepath.Join(dir, "retired", "mount")
	for _, path := range []string{source, target} {
		if err := os.MkdirAll(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	key := filepath.Join(source, keyFilename)
	if err := os.WriteFile(key, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mount(source, target, "", unix.MS_BIND, ""); err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.ENOSYS) {
			t.Skipf("bind mount unavailable: %v", err)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := unix.Unmount(target, 0); err != nil {
			t.Errorf("unmount: %v", err)
		}
	})

	fd, st, err := openDirNoFollow(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	if err := removeGenerationEntryAt(fd, "retired", uint64(st.Dev), true); !errors.Is(err, syscall.EXDEV) {
		t.Fatalf("prune with same-device bind mount = %v, want EXDEV", err)
	}
	if _, err := os.Stat(key); err != nil {
		t.Fatalf("prune touched the bind mount source: %v", err)
	}
}
