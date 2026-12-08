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

	// Format marker must now be present, and no .gitignore is written.
	if err := ws.verifyFormatMarker(); err != nil {
		t.Fatalf("recovered workspace missing valid format marker: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(gwDir, ".gitignore")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("recovered workspace unexpectedly created .gitignore: err=%v", err)
	}
}

func TestPreCreatedDirRecoversFromInterruptedInitTempFiles(t *testing.T) {
	base := t.TempDir()
	preCreated := filepath.Join(base, "precreated-gw")
	if err := os.Mkdir(preCreated, 0o700); err != nil {
		t.Fatal(err)
	}
	// Simulate an interrupted in-place init on a pre-created GW_DIR after syncing
	// .tmp.format.<16hex> before renaming it, with a legacy .gitignore present.
	if err := os.WriteFile(filepath.Join(preCreated, lockFilename), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	legacyGI := "# custom legacy gitignore\n"
	legacyGIPath := filepath.Join(preCreated, ".gitignore")
	if err := os.WriteFile(legacyGIPath, []byte(legacyGI), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(preCreated, gensDirName), 0o700); err != nil {
		t.Fatal(err)
	}
	tmpFmt := filepath.Join(preCreated, ".tmp.format.0123456789abcdef")
	if err := os.WriteFile(tmpFmt, []byte(formatMarker), 0o600); err != nil {
		t.Fatal(err)
	}

	ws, err := ResolveForInit(context.Background(), "", makeMapGetenv(map[string]string{
		EnvDir: preCreated,
	}))
	if err != nil {
		t.Fatalf("ResolveForInit failed to recover pre-created dir with init temp and legacy .gitignore: %v", err)
	}
	defer ws.Close()

	if err := ws.verifyFormatMarker(); err != nil {
		t.Fatalf("recovered pre-created workspace missing valid format marker: %v", err)
	}
	if _, err := os.Stat(tmpFmt); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("abandoned init temp %s was not cleaned up: %v", tmpFmt, err)
	}
	// Existing .gitignore must be left untouched (contents and permissions preserved).
	gotGI, err := os.ReadFile(legacyGIPath)
	if err != nil || string(gotGI) != legacyGI {
		t.Fatalf("legacy .gitignore was altered: got (%q, %v), want %q", gotGI, err, legacyGI)
	}
	infoGI, err := os.Lstat(legacyGIPath)
	if err != nil || infoGI.Mode().Perm() != 0o644 {
		t.Fatalf("legacy .gitignore mode = (%04o, %v), want 0644", infoGI.Mode().Perm(), err)
	}

	// Re-opening and re-running ResolveForInit on the initialized workspace also
	// leaves the existing .gitignore untouched.
	wsAgain, err := ResolveForInit(context.Background(), "", makeMapGetenv(map[string]string{
		EnvDir: preCreated,
	}))
	if err != nil {
		t.Fatalf("second ResolveForInit with legacy .gitignore: %v", err)
	}
	_ = wsAgain.Close()
	wsDisc, err := DiscoverExisting(context.Background(), "", makeMapGetenv(map[string]string{
		EnvDir: preCreated,
	}))
	if err != nil {
		t.Fatalf("DiscoverExisting with legacy .gitignore: %v", err)
	}
	_ = wsDisc.Close()
	if gotGI, err := os.ReadFile(legacyGIPath); err != nil || string(gotGI) != legacyGI {
		t.Fatalf("legacy .gitignore changed after re-open: got (%q, %v), want %q", gotGI, err, legacyGI)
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

func runTestGit(t *testing.T, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Env = minimalSanitizedGitEnv()
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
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

func TestGWDirSemantics(t *testing.T) {
	base := t.TempDir()
	if err := os.Chmod(base, 0o700); err != nil {
		t.Fatal(err)
	}

	// Create a workspace with its own valid .gw inside cwd and another in base.
	baseWS := createValidTestWorkspace(t, filepath.Join(base, ".gw"))
	_ = baseWS.Close()
	projectDir := filepath.Join(base, "my-project")
	if err := os.MkdirAll(projectDir, 0o755); err != nil {
		t.Fatal(err)
	}
	projectWS := createValidTestWorkspace(t, filepath.Join(projectDir, ".gw"))
	_ = projectWS.Close()

	// 1. GW_DIR set to a non-existent path inside a safe parent:
	//    DiscoverExisting returns ErrWorkspaceNotFound (never walks upward or
	//    falls back to cwd/.gw); ResolveForInit creates it with mode 0700 and
	//    writes no .gitignore.
	privateParent := filepath.Join(base, "private-parent")
	if err := os.MkdirAll(privateParent, 0o700); err != nil {
		t.Fatal(err)
	}
	extDir := filepath.Join(privateParent, "agent-state")
	extEnv := makeMapGetenv(map[string]string{
		EnvDir:         extDir,
		EnvCeilingDirs: base, // must not interfere with explicit GW_DIR
	})

	if _, err := DiscoverExisting(context.Background(), projectDir, extEnv); !errors.Is(err, ErrWorkspaceNotFound) {
		t.Fatalf("DiscoverExisting with nonexistent GW_DIR: got %v, want ErrWorkspaceNotFound", err)
	}

	ws, err := ResolveForInit(context.Background(), projectDir, extEnv)
	if err != nil {
		t.Fatalf("ResolveForInit with GW_DIR: %v", err)
	}
	if ws.Path != extDir {
		t.Fatalf("ws.Path = %s, want %s", ws.Path, extDir)
	}
	_ = ws.Close()

	info, err := os.Lstat(extDir)
	if err != nil {
		t.Fatalf("stat created GW_DIR: %v", err)
	}
	if !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Fatalf("created GW_DIR mode = %v, want dir 0700", info.Mode())
	}
	if _, err := os.Lstat(filepath.Join(extDir, ".gitignore")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("GW_DIR unexpectedly created .gitignore: err=%v", err)
	}

	// DiscoverExisting from projectDir (which has its own .gw) opens extDir.
	found, err := DiscoverExisting(context.Background(), projectDir, extEnv)
	if err != nil {
		t.Fatalf("DiscoverExisting with GW_DIR: %v", err)
	}
	if found.Path != extDir {
		t.Fatalf("discovered %s, want %s", found.Path, extDir)
	}
	_ = found.Close()

	// 2. Pre-created empty 0700 GW_DIR initializes in place; 0755 is rejected.
	preEmpty := filepath.Join(privateParent, "pre-empty")
	if err := os.Mkdir(preEmpty, 0o700); err != nil {
		t.Fatal(err)
	}
	wsPre, err := ResolveForInit(context.Background(), projectDir, makeMapGetenv(map[string]string{
		EnvDir: preEmpty,
	}))
	if err != nil {
		t.Fatalf("ResolveForInit on pre-created empty 0700 GW_DIR: %v", err)
	}
	_ = wsPre.Close()

	preWide := filepath.Join(privateParent, "pre-wide")
	if err := os.Mkdir(preWide, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(preWide, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveForInit(context.Background(), projectDir, makeMapGetenv(map[string]string{
		EnvDir: preWide,
	})); !errors.Is(err, ErrPathRejected) {
		t.Fatalf("expected ErrPathRejected for mode 0755 GW_DIR, got %v", err)
	}

	// 3. Relative, non-clean, and root GW_DIR values are rejected.
	for _, bad := range []string{"relative/gw", "./gw", privateParent + "/a/../b", privateParent + "/", "/"} {
		badEnv := makeMapGetenv(map[string]string{EnvDir: bad})
		if _, err := DiscoverExisting(context.Background(), projectDir, badEnv); !errors.Is(err, ErrPathRejected) {
			t.Fatalf("DiscoverExisting(GW_DIR=%q): got %v, want ErrPathRejected", bad, err)
		}
		if _, err := ResolveForInit(context.Background(), projectDir, badEnv); !errors.Is(err, ErrPathRejected) {
			t.Fatalf("ResolveForInit(GW_DIR=%q): got %v, want ErrPathRejected", bad, err)
		}
	}

	// 4. Parent safety is still checked for GW_DIR (writable parent and symlink ancestor).
	writableParent := filepath.Join(base, "writable-parent")
	if err := os.Mkdir(writableParent, 0o775); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(writableParent, 0o775); err != nil {
		t.Fatal(err)
	}
	unsafeChild := filepath.Join(writableParent, "gw")
	if _, err := ResolveForInit(context.Background(), projectDir, makeMapGetenv(map[string]string{
		EnvDir: unsafeChild,
	})); !errors.Is(err, ErrPathRejected) {
		t.Fatalf("ResolveForInit under writable parent: got %v, want ErrPathRejected", err)
	}
	if _, err := os.Lstat(unsafeChild); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rejected GW_DIR init created %s: %v", unsafeChild, err)
	}

	symParent := filepath.Join(base, "sym-parent")
	if err := os.Symlink(privateParent, symParent); err != nil {
		t.Fatal(err)
	}
	symChild := filepath.Join(symParent, "gw")
	if _, err := ResolveForInit(context.Background(), projectDir, makeMapGetenv(map[string]string{
		EnvDir: symChild,
	})); !errors.Is(err, ErrPathRejected) {
		t.Fatalf("ResolveForInit under symlink parent: got %v, want ErrPathRejected", err)
	}
	if _, err := DiscoverExisting(context.Background(), projectDir, makeMapGetenv(map[string]string{
		EnvDir: filepath.Join(symParent, "agent-state"),
	})); !errors.Is(err, ErrPathRejected) {
		t.Fatalf("DiscoverExisting under symlink parent: got %v, want ErrPathRejected", err)
	}

	// 5. Full Init with GW_DIR: default slug comes from cwd basename, --name
	//    overrides it, duplicate init in same GW_DIR is rejected as active, and
	//    a second GW_DIR gets a distinct identity.
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)

	agentDir1 := filepath.Join(privateParent, "opaque-dir-1")
	res1, err := Init(context.Background(), InitOptions{
		Cwd: projectDir,
		Getenv: makeMapGetenv(map[string]string{
			EnvDir:         agentDir1,
			EnvOrigin:      gw.origin,
			EnvServerCert:  gw.pinFile,
			EnvClientToken: gw.token,
		}),
		Now: gw.Now,
	})
	if err != nil {
		t.Fatalf("Init with GW_DIR (default slug): %v", err)
	}
	if res1.WorkspacePath != agentDir1 {
		t.Fatalf("res1.WorkspacePath = %s, want %s", res1.WorkspacePath, agentDir1)
	}
	if !strings.HasPrefix(res1.Name, "my-project-") {
		t.Fatalf("res1.Name = %q, want prefix my-project- (from cwd basename)", res1.Name)
	}

	// Re-running Init with the same active GW_DIR refuses replacement.
	if _, err := Init(context.Background(), InitOptions{
		Cwd: projectDir,
		Getenv: makeMapGetenv(map[string]string{
			EnvDir:         agentDir1,
			EnvOrigin:      gw.origin,
			EnvServerCert:  gw.pinFile,
			EnvClientToken: gw.token,
		}),
		Now: gw.Now,
	}); !errors.Is(err, ErrActiveEnrollment) {
		t.Fatalf("second Init in active GW_DIR: got %v, want active enrollment error", err)
	}

	// Separate GW_DIR with explicit --name gets a separate identity.
	gw.Advance(time.Second)
	agentDir2 := filepath.Join(privateParent, "opaque-dir-2")
	res2, err := Init(context.Background(), InitOptions{
		Cwd:  projectDir,
		Slug: "custom-agent",
		Getenv: makeMapGetenv(map[string]string{
			EnvDir:         agentDir2,
			EnvOrigin:      gw.origin,
			EnvServerCert:  gw.pinFile,
			EnvClientToken: gw.token,
		}),
		Now: gw.Now,
	})
	if err != nil {
		t.Fatalf("Init with second GW_DIR and explicit slug: %v", err)
	}
	if !strings.HasPrefix(res2.Name, "custom-agent-") {
		t.Fatalf("res2.Name = %q, want prefix custom-agent-", res2.Name)
	}
	if res2.PrincipalID == res1.PrincipalID {
		t.Fatalf("distinct GW_DIR enrollments reused principal ID %s", res1.PrincipalID)
	}
}

func TestFindTrustedGitIgnoresPATHAndRejectsRelativeEnvGit(t *testing.T) {
	origPaths := defaultTrustedGitPaths
	t.Cleanup(func() { defaultTrustedGitPaths = origPaths })
	defaultTrustedGitPaths = nil

	base := t.TempDir()
	binDir := filepath.Join(base, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	trojan := filepath.Join(binDir, "git")
	if err := os.WriteFile(trojan, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

	if got, err := findTrustedGit(nil); !errors.Is(err, exec.ErrNotFound) {
		t.Fatalf("findTrustedGit with PATH-only git = (%q, %v), want ErrNotFound", got, err)
	}
	if got, err := findTrustedGit(makeMapGetenv(map[string]string{
		EnvGit: "relative/git",
	})); !errors.Is(err, ErrPathRejected) {
		t.Fatalf("findTrustedGit(relative GW_GIT) = (%q, %v), want ErrPathRejected", got, err)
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

func TestLegacyGitignoreMustBeRegularFile(t *testing.T) {
	for name, make := range map[string]func(path string) error{
		"symlink":   func(p string) error { return os.Symlink("/etc/passwd", p) },
		"directory": func(p string) error { return os.Mkdir(p, 0o700) },
		"fifo":      func(p string) error { return syscall.Mkfifo(p, 0o600) },
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, lockFilename), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := make(filepath.Join(dir, ".gitignore")); err != nil {
				t.Fatal(err)
			}
			ws, err := ResolveForInit(context.Background(), "", makeMapGetenv(map[string]string{EnvDir: dir}))
			if err == nil {
				ws.Close()
				t.Fatalf("partial layout with a %s .gitignore was accepted", name)
			}
		})
	}
}
