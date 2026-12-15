package gwclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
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
	// Create a fake $HOME with a valid .bx to verify discovery NEVER falls back to HOME/XDG.
	fakeHome := filepath.Join(base, "home")
	if err := os.MkdirAll(fakeHome, 0o700); err != nil {
		t.Fatal(err)
	}
	homeWS := createValidTestWorkspace(t, filepath.Join(fakeHome, ".bx"))
	_ = homeWS.Close()

	// Create workspace at base/project/.bx and nested cwd at base/project/a/b.
	project := filepath.Join(base, "project")
	nested := filepath.Join(project, "a", "b")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	projGW := filepath.Join(project, ".bx")
	ws := createValidTestWorkspace(t, projGW)
	_ = ws.Close()

	// Normal upward discovery from nested finds project/.bx.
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

	// BX_CEILING_DIRECTORIES stops upward walk before reaching project/.bx,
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

	// Outside any .bx, never falls back to $HOME/.bx.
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
		t.Fatal("expected error for relative BX_CEILING_DIRECTORIES")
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
			// Valid parent .bx above the child directory.
			parentWS := createValidTestWorkspace(t, filepath.Join(root, ".bx"))
			_ = parentWS.Close()

			child := filepath.Join(root, "child")
			if err := os.Mkdir(child, 0o755); err != nil {
				t.Fatal(err)
			}
			badGW := filepath.Join(child, ".bx")
			tc.setup(t, badGW)

			// DiscoverExisting must refuse and NOT walk up to root/.bx.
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

func TestPartialLockOnlyDirRefusedWithoutModification(t *testing.T) {
	base := t.TempDir()
	gwDir := filepath.Join(base, ".bx")
	if err := os.Mkdir(gwDir, 0o700); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(gwDir, lockFilename)
	if err := os.WriteFile(lockPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := ResolveForInit(context.Background(), base, makeMapGetenv(nil))
	if !errors.Is(err, ErrPathRejected) {
		t.Fatalf("ResolveForInit on lock-only partial dir = %v, want ErrPathRejected", err)
	}
	if msg := FormatClientError(err); !strings.Contains(msg, "remove the incomplete workspace") || !strings.Contains(msg, "empty directory") {
		t.Fatalf("FormatClientError = %q, want incomplete-workspace recovery advice", msg)
	}
	// Must not modify or delete existing files.
	entries, rerr := os.ReadDir(gwDir)
	if rerr != nil || len(entries) != 1 || entries[0].Name() != lockFilename {
		t.Fatalf("partial dir modified: entries=%v err=%v", entries, rerr)
	}
}

func TestPartialDirWithInitTempRefusedWithoutModification(t *testing.T) {
	base := t.TempDir()
	preCreated := filepath.Join(base, "precreated-gw")
	if err := os.Mkdir(preCreated, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(preCreated, lockFilename), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(preCreated, gensDirName), 0o700); err != nil {
		t.Fatal(err)
	}
	tmpFmt := filepath.Join(preCreated, ".tmp.format.0123456789abcdef")
	if err := os.WriteFile(tmpFmt, []byte(formatMarker), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := ResolveForInit(context.Background(), "", makeMapGetenv(map[string]string{
		EnvDir: preCreated,
	})); !errors.Is(err, ErrPathRejected) {
		t.Fatalf("ResolveForInit on partial dir with init temp = %v, want ErrPathRejected", err)
	}
	if _, err := os.Stat(tmpFmt); err != nil {
		t.Fatalf("refused partial dir should not be modified: %v", err)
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

	// The state directory is named, so the check is of this fixture's
	// ancestors and never of a workspace found above the test.
	_, err := ResolveForInit(context.Background(), child, makeMapGetenv(map[string]string{EnvDir: filepath.Join(child, ".bx")}))
	if !errors.Is(err, ErrPathRejected) {
		t.Fatalf("expected ErrPathRejected for group-writable ancestor, got %v", err)
	}
}

func TestGWDirSemantics(t *testing.T) {
	base := t.TempDir()
	if err := os.Chmod(base, 0o700); err != nil {
		t.Fatal(err)
	}

	// Create a workspace with its own valid .bx inside cwd and another in base.
	baseWS := createValidTestWorkspace(t, filepath.Join(base, ".bx"))
	_ = baseWS.Close()
	projectDir := filepath.Join(base, "my-project")
	if err := os.MkdirAll(projectDir, 0o755); err != nil {
		t.Fatal(err)
	}
	projectWS := createValidTestWorkspace(t, filepath.Join(projectDir, ".bx"))
	_ = projectWS.Close()

	// 1. BX_DIR set to a non-existent path inside a safe parent:
	//    DiscoverExisting returns ErrWorkspaceNotFound (never walks upward or
	//    falls back to cwd/.bx); ResolveForInit creates it with mode 0700 and
	//    writes no .gitignore.
	privateParent := filepath.Join(base, "private-parent")
	if err := os.MkdirAll(privateParent, 0o700); err != nil {
		t.Fatal(err)
	}
	extDir := filepath.Join(privateParent, "agent-state")
	extEnv := makeMapGetenv(map[string]string{
		EnvDir:         extDir,
		EnvCeilingDirs: base, // must not interfere with explicit BX_DIR
	})

	if _, err := DiscoverExisting(context.Background(), projectDir, extEnv); !errors.Is(err, ErrWorkspaceNotFound) {
		t.Fatalf("DiscoverExisting with nonexistent BX_DIR: got %v, want ErrWorkspaceNotFound", err)
	}

	ws, err := ResolveForInit(context.Background(), projectDir, extEnv)
	if err != nil {
		t.Fatalf("ResolveForInit with BX_DIR: %v", err)
	}
	if ws.Path != extDir {
		t.Fatalf("ws.Path = %s, want %s", ws.Path, extDir)
	}
	_ = ws.Close()

	info, err := os.Lstat(extDir)
	if err != nil {
		t.Fatalf("stat created BX_DIR: %v", err)
	}
	if !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Fatalf("created BX_DIR mode = %v, want dir 0700", info.Mode())
	}
	if _, err := os.Lstat(filepath.Join(extDir, ".gitignore")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("BX_DIR unexpectedly created .gitignore: err=%v", err)
	}

	// DiscoverExisting from projectDir (which has its own .bx) opens extDir.
	found, err := DiscoverExisting(context.Background(), projectDir, extEnv)
	if err != nil {
		t.Fatalf("DiscoverExisting with BX_DIR: %v", err)
	}
	if found.Path != extDir {
		t.Fatalf("discovered %s, want %s", found.Path, extDir)
	}
	_ = found.Close()

	// 2. Pre-created empty 0700 BX_DIR initializes in place; 0755 is rejected.
	preEmpty := filepath.Join(privateParent, "pre-empty")
	if err := os.Mkdir(preEmpty, 0o700); err != nil {
		t.Fatal(err)
	}
	wsPre, err := ResolveForInit(context.Background(), projectDir, makeMapGetenv(map[string]string{
		EnvDir: preEmpty,
	}))
	if err != nil {
		t.Fatalf("ResolveForInit on pre-created empty 0700 BX_DIR: %v", err)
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
		t.Fatalf("expected ErrPathRejected for mode 0755 BX_DIR, got %v", err)
	}

	// 3. Relative, non-clean, and root BX_DIR values are rejected.
	for _, bad := range []string{"relative/gw", "./gw", privateParent + "/a/../b", privateParent + "/", "/"} {
		badEnv := makeMapGetenv(map[string]string{EnvDir: bad})
		if _, err := DiscoverExisting(context.Background(), projectDir, badEnv); !errors.Is(err, ErrPathRejected) {
			t.Fatalf("DiscoverExisting(BX_DIR=%q): got %v, want ErrPathRejected", bad, err)
		}
		if _, err := ResolveForInit(context.Background(), projectDir, badEnv); !errors.Is(err, ErrPathRejected) {
			t.Fatalf("ResolveForInit(BX_DIR=%q): got %v, want ErrPathRejected", bad, err)
		}
	}

	// 4. Parent safety is still checked for BX_DIR (writable parent and symlink ancestor).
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
		t.Fatalf("rejected BX_DIR init created %s: %v", unsafeChild, err)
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

	// 5. Full Init with BX_DIR: duplicate init in the same BX_DIR keeps the
	//    active identity, and a second BX_DIR gets a distinct identity.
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
		t.Fatalf("Init with BX_DIR (default slug): %v", err)
	}
	if res1.WorkspacePath != agentDir1 {
		t.Fatalf("res1.WorkspacePath = %s, want %s", res1.WorkspacePath, agentDir1)
	}

	// Re-running Init with the same active BX_DIR refuses replacement.
	if res, err := Init(context.Background(), InitOptions{
		Cwd: projectDir,
		Getenv: makeMapGetenv(map[string]string{
			EnvDir:         agentDir1,
			EnvOrigin:      gw.origin,
			EnvServerCert:  gw.pinFile,
			EnvClientToken: gw.token,
		}),
		Now: gw.Now,
	}); err != nil || res.Outcome != InitKept {
		t.Fatalf("second Init in active BX_DIR: got %+v, %v; want the identity kept", res, err)
	}

	// A separate BX_DIR gets a separate identity with its own name.
	gw.Advance(time.Second)
	agentDir2 := filepath.Join(privateParent, "opaque-dir-2")
	res2, err := Init(context.Background(), InitOptions{
		Cwd: projectDir,
		Getenv: makeMapGetenv(map[string]string{
			EnvDir:         agentDir2,
			EnvOrigin:      gw.origin,
			EnvServerCert:  gw.pinFile,
			EnvClientToken: gw.token,
		}),
		Now: gw.Now,
	})
	if err != nil {
		t.Fatalf("Init with second BX_DIR: %v", err)
	}
	if res2.Name == res1.Name {
		t.Fatalf("distinct BX_DIR enrollments share the name %q", res1.Name)
	}
	if res2.PrincipalID == res1.PrincipalID {
		t.Fatalf("distinct BX_DIR enrollments reused principal ID %s", res1.PrincipalID)
	}
}

func TestFIFOsRejectedWithoutHanging(t *testing.T) {
	base := t.TempDir()
	ws := createValidTestWorkspace(t, filepath.Join(base, ".bx"))
	genID := "0123456789abcdef0123456789abcdef"
	cfgDir := filepath.Join(ws.Path, "gens", genID, "cfg")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}

	if err := writeFileAtomicAt(ws.dirFD, currentFilename, []byte(genID+"\n")); err != nil {
		t.Fatal(err)
	}

	// 1. A cfg/ directory (even containing a FIFO) is ignored by
	// workspace discovery and generation operations.
	cfgFIFO := filepath.Join(cfgDir, "evil.cfg")
	if err := syscall.Mkfifo(cfgFIFO, 0o600); err != nil {
		t.Fatalf("mkfifo cfg: %v", err)
	}
	if gotID, err := ws.CurrentGenerationID(); err != nil || gotID != genID {
		t.Fatalf("CurrentGenerationID with cfg FIFO: (%q, %v)", gotID, err)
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

func TestWriteGeneratedConfig(t *testing.T) {
	wsDir := filepath.Join(t.TempDir(), ".bx")
	w := createValidTestWorkspace(t, wsDir)
	defer w.Close()

	genID := strings.Repeat("a", 32)
	if err := os.Mkdir(filepath.Join(wsDir, gensDirName, genID), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, currentFilename), []byte(genID+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	genDir := filepath.Join(wsDir, gensDirName, genID)
	cfgDir := filepath.Join(genDir, cfgDirName)

	content1 := []byte("[default]\ncredential_process = /bin/true\n")
	path1, err := w.writeGeneratedConfig(t.Context(), genID, awsConfigFilename, content1)
	if err != nil {
		t.Fatalf("writeGeneratedConfig(aws-config): %v", err)
	}
	wantAWS := filepath.Join(cfgDir, awsConfigFilename)
	if path1 != wantAWS {
		t.Fatalf("aws-config path = %q, want %q", path1, wantAWS)
	}
	dirInfo, err := os.Lstat(cfgDir)
	if err != nil || dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("cfg dir mode = %v (err=%v), want 0700", dirInfo.Mode().Perm(), err)
	}
	fileInfo, err := os.Lstat(path1)
	if err != nil || fileInfo.Mode().Perm() != 0o400 {
		t.Fatalf("aws-config mode = %v (err=%v), want 0400", fileInfo.Mode().Perm(), err)
	}
	if got, err := os.ReadFile(path1); err != nil || !bytes.Equal(got, content1) {
		t.Fatalf("aws-config content = %q (err=%v), want %q", got, err, content1)
	}

	// Repeat write with unchanged content skips rewriting (inode stays identical).
	inoBefore := fileInfo.Sys().(*syscall.Stat_t).Ino
	if pathSame, err := w.writeGeneratedConfig(t.Context(), genID, awsConfigFilename, content1); err != nil || pathSame != wantAWS {
		t.Fatalf("repeat unchanged aws-config: path=%q err=%v", pathSame, err)
	}
	afterInfo, err := os.Lstat(wantAWS)
	if err != nil {
		t.Fatal(err)
	}
	if gotIno := afterInfo.Sys().(*syscall.Stat_t).Ino; gotIno != inoBefore {
		t.Fatalf("unchanged aws-config was rewritten: inode %d != %d", gotIno, inoBefore)
	}

	// Wrong file mode (including 0600) forces an atomic rewrite back to 0400 even if content matches.
	if err := os.Chmod(wantAWS, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := w.writeGeneratedConfig(t.Context(), genID, awsConfigFilename, content1); err != nil {
		t.Fatalf("rewrite aws-config with wrong mode: %v", err)
	}
	if fixedInfo, err := os.Lstat(wantAWS); err != nil || fixedInfo.Mode().Perm() != 0o400 {
		t.Fatalf("aws-config mode after repair = %v (err=%v), want 0400", fixedInfo.Mode().Perm(), err)
	}

	// Atomically overwriting a read-only 0400 file replaces content via temp file + rename and keeps 0400.
	content2 := []byte("[default]\ncredential_process = /bin/echo\n")
	path2, err := w.writeGeneratedConfig(t.Context(), genID, awsConfigFilename, content2)
	if err != nil || path2 != wantAWS {
		t.Fatalf("overwrite aws-config: path=%q err=%v", path2, err)
	}
	if info2, err := os.Lstat(path2); err != nil || info2.Mode().Perm() != 0o400 {
		t.Fatalf("overwritten aws-config mode = %v (err=%v), want 0400", info2.Mode().Perm(), err)
	}
	if got, err := os.ReadFile(path2); err != nil || !bytes.Equal(got, content2) {
		t.Fatalf("overwritten aws-config content = %q (err=%v), want %q", got, err, content2)
	}

	// Content-addressed CA bundles with different contents coexist without
	// overwriting each other or removing aws-config.
	bundle1 := []byte("ca-pem-one\n")
	bundle2 := []byte("ca-pem-two\n")
	name1, name2 := caBundleFilename(bundle1), caBundleFilename(bundle2)
	if name1 == name2 || !isCABundleFilename(name1) || !isCABundleFilename(name2) {
		t.Fatalf("unexpected CA bundle names: %q, %q", name1, name2)
	}
	caPath1, err := w.writeGeneratedConfig(t.Context(), genID, name1, bundle1)
	if err != nil || caPath1 != filepath.Join(cfgDir, name1) {
		t.Fatalf("writeGeneratedConfig(%s): path=%q err=%v", name1, caPath1, err)
	}
	caInfo1, err := os.Lstat(caPath1)
	if err != nil || caInfo1.Mode().Perm() != 0o600 {
		t.Fatalf("%s mode = %v (err=%v), want 0600", name1, caInfo1.Mode().Perm(), err)
	}
	caPath2, err := w.writeGeneratedConfig(t.Context(), genID, name2, bundle2)
	if err != nil || caPath2 != filepath.Join(cfgDir, name2) {
		t.Fatalf("writeGeneratedConfig(%s): path=%q err=%v", name2, caPath2, err)
	}
	if got, err := os.ReadFile(caPath1); err != nil || !bytes.Equal(got, bundle1) {
		t.Fatalf("first CA bundle altered after writing second: got=%q err=%v", got, err)
	}
	if got, err := os.ReadFile(caPath2); err != nil || !bytes.Equal(got, bundle2) {
		t.Fatalf("second CA bundle content = %q (err=%v), want %q", got, err, bundle2)
	}
	if _, err := os.Stat(wantAWS); err != nil {
		t.Fatalf("aws-config removed when writing CA bundle: %v", err)
	}
	// Repeat write of identical CA bundle skips rewrite.
	ca1Ino := caInfo1.Sys().(*syscall.Stat_t).Ino
	if _, err := w.writeGeneratedConfig(t.Context(), genID, name1, bundle1); err != nil {
		t.Fatalf("repeat unchanged CA bundle: %v", err)
	}
	if caInfo1After, err := os.Lstat(caPath1); err != nil || caInfo1After.Sys().(*syscall.Stat_t).Ino != ca1Ino {
		t.Fatalf("unchanged CA bundle was rewritten: err=%v", err)
	}
	// Invalid filenames are rejected.
	for _, bad := range []string{"ca-bundle-short.pem", "ca-bundle-" + strings.Repeat("G", 32) + ".pem", "../escape"} {
		if _, err := w.writeGeneratedConfig(t.Context(), genID, bad, bundle1); err == nil {
			t.Fatalf("writeGeneratedConfig(%q) unexpectedly succeeded", bad)
		}
	}

	// Retired generation is refused.
	if _, err := w.writeGeneratedConfig(t.Context(), strings.Repeat("b", 32), awsConfigFilename, content1); !errors.Is(err, ErrGenerationRetired) {
		t.Fatalf("retired generation err = %v, want ErrGenerationRetired", err)
	}

	// Respects context cancellation while workspace is locked.
	lock, err := w.LockExclusiveContext(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	if _, err := w.writeGeneratedConfig(ctx, genID, name1, bundle1); !errors.Is(err, context.DeadlineExceeded) {
		lock.Unlock()
		t.Fatalf("locked writeGeneratedConfig err = %v, want DeadlineExceeded", err)
	}

	// Retiring the generation removes its stale CA bundles when pruned.
	nextGen := strings.Repeat("b", 32)
	if err := os.WriteFile(filepath.Join(wsDir, currentFilename), []byte(nextGen+"\n"), 0o600); err != nil {
		lock.Unlock()
		t.Fatal(err)
	}
	if err := w.pruneGenerationsLocked(); err != nil {
		lock.Unlock()
		t.Fatalf("pruneGenerationsLocked: %v", err)
	}
	lock.Unlock()
	if _, err := os.Stat(genDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("retired generation directory with stale CA bundles still exists: err=%v", err)
	}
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

func TestPartialLayoutRejectsGitignore(t *testing.T) {
	for name, makeEntry := range map[string]func(path string) error{
		"regular":   func(p string) error { return os.WriteFile(p, []byte("*\n"), 0o600) },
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
			if err := makeEntry(filepath.Join(dir, ".gitignore")); err != nil {
				t.Fatal(err)
			}
			ws, err := ResolveForInit(context.Background(), "", makeMapGetenv(map[string]string{EnvDir: dir}))
			if !errors.Is(err, ErrPathRejected) {
				if ws != nil {
					ws.Close()
				}
				t.Fatalf("partial layout with a %s .gitignore: err = %v, want ErrPathRejected", name, err)
			}
		})
	}
}

func TestRecordOmitsAndRejectsEnrollmentExpiresAt(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)

	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".bx")
	res, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Getenv: gw.env(gwDir),
		Now:    gw.Now,
	})
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	recPath := filepath.Join(gwDir, gensDirName, res.Generation, recordFilename)
	raw, err := os.ReadFile(recPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "enrollment_expires_at") {
		t.Fatalf("newly written record.json must not contain enrollment_expires_at: %s", raw)
	}

	// Unknown fields such as enrollment_expires_at fail normal JSON decoding.
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatal(err)
	}
	obj["enrollment_expires_at"] = baseNow.Add(30 * 24 * time.Hour).Format(time.RFC3339Nano)
	badRaw, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(recPath, append(badRaw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	ws, err := DiscoverExisting(context.Background(), workDir, gw.envNoToken(gwDir))
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	if _, err := ws.LoadCurrentGeneration(); err == nil {
		t.Fatal("LoadCurrentGeneration accepted record.json with unknown enrollment_expires_at field")
	}
}

func TestStaleRecordTempCleanedOnNextRecordWrite(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	work := t.TempDir()
	res, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
	if err != nil {
		t.Fatal(err)
	}
	genDir := filepath.Join(work, ".bx", "gens", res.Generation)
	staleTmp := filepath.Join(genDir, ".tmp.record.json.0123456789abcdef")
	unrelated := filepath.Join(genDir, "keep-me")
	if err := os.WriteFile(staleTmp, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unrelated, []byte("user"), 0o600); err != nil {
		t.Fatal(err)
	}

	ws, err := openValidatedExistingWorkspace(filepath.Join(work, ".bx"))
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	lock, err := ws.LockExclusive()
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Unlock()
	loaded, err := ws.loadGenerationFilesLocked(res.Generation)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ws.updateGenerationRecordLocked(res.Generation, loaded.PrivateKey, loaded.Record); err != nil {
		t.Fatalf("updateGenerationRecordLocked: %v", err)
	}
	if _, err := os.Lstat(staleTmp); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale %s was not cleaned up: %v", staleTmp, err)
	}
	if raw, err := os.ReadFile(unrelated); err != nil || string(raw) != "user" {
		t.Fatalf("unrelated file was disturbed: %q, %v", raw, err)
	}
}

func TestOnlyBXWorkspaceAndSettings(t *testing.T) {
	work := t.TempDir()
	old := filepath.Join(work, ".gw")
	if err := os.Mkdir(old, 0700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(old, "format")
	if err := os.WriteFile(marker, []byte("gw-state-v1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"GW_DIR": old, "GW_ORIGIN": "https://old.example", EnvCeilingDirs: filepath.Dir(work)}
	getenv := func(k string) string { return env[k] }
	if _, err := DiscoverExisting(t.Context(), work, getenv); !errors.Is(err, ErrWorkspaceNotFound) {
		t.Fatalf("legacy discovery: %v", err)
	}
	if _, err := LoadOrigin(getenv); err == nil {
		t.Fatal("accepted GW_ORIGIN")
	}
	env[EnvDir] = old
	if _, err := DiscoverExisting(t.Context(), work, getenv); !errors.Is(err, ErrPathRejected) {
		t.Fatalf("legacy format: %v", err)
	}
	delete(env, EnvDir)
	ws, err := ResolveForInit(t.Context(), work, getenv)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	if ws.Path != filepath.Join(work, ".bx") {
		t.Fatalf("init chose %s", ws.Path)
	}
	if b, err := os.ReadFile(marker); err != nil || string(b) != "gw-state-v1\n" {
		t.Fatalf("old workspace changed: %q, %v", b, err)
	}
}

func TestOnlyBXReferencesAndSigningKey(t *testing.T) {
	if isGatewaySigningKey("gw:gateway") {
		t.Fatal("accepted gw signing key")
	}
	if _, err := ParseStoredReference("gwref:stored/" + strings.Repeat("a", 32)); err == nil {
		t.Fatal("accepted gwref stored reference")
	}
	refs, raw, err := parseRunReferences([]string{"EXAMPLE=gwref:raw/foo"})
	if err != nil || len(refs)+len(raw) != 0 {
		t.Fatalf("legacy reference parsed: %v %v %v", refs, raw, err)
	}
}
