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
	// .tmp.format.<16hex> before renaming it.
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

	ws, err := ResolveForInit(context.Background(), "", makeMapGetenv(map[string]string{
		EnvDir: preCreated,
	}))
	if err != nil {
		t.Fatalf("ResolveForInit failed to recover pre-created dir with init temp: %v", err)
	}
	defer ws.Close()

	if err := ws.verifyFormatMarker(); err != nil {
		t.Fatalf("recovered pre-created workspace missing valid format marker: %v", err)
	}
	if _, err := os.Stat(tmpFmt); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("abandoned init temp %s was not cleaned up: %v", tmpFmt, err)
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
	if res1.Name != "my-project" {
		t.Fatalf("res1.Name = %q, want my-project (from cwd basename)", res1.Name)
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
	if res2.Name != "custom-agent" {
		t.Fatalf("res2.Name = %q, want custom-agent", res2.Name)
	}
	if res2.PrincipalID == res1.PrincipalID {
		t.Fatalf("distinct GW_DIR enrollments reused principal ID %s", res1.PrincipalID)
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

	// 1. A legacy cfg/ directory (even containing a FIFO) is ignored by
	// workspace discovery and generation operations.
	cfgFIFO := filepath.Join(cfgDir, "evil.cfg")
	if err := syscall.Mkfifo(cfgFIFO, 0o600); err != nil {
		t.Fatalf("mkfifo cfg: %v", err)
	}
	if gotID, err := ws.CurrentGenerationID(); err != nil || gotID != genID {
		t.Fatalf("CurrentGenerationID with legacy cfg FIFO: (%q, %v)", gotID, err)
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
	wsDir := filepath.Join(t.TempDir(), ".gw")
	w := createValidTestWorkspace(t, wsDir)
	defer w.Close()

	genID := strings.Repeat("a", 32)
	if err := os.Mkdir(filepath.Join(wsDir, gensDirName, genID), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, currentFilename), []byte(genID+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Plant legacy accumulated cfg files (including an old 0400 file, legacy
	// hcloud-ca.pem, fixed-bearers.json, and a stray subdirectory) to verify
	// upgrade cleanup removes legacy files without error while preserving
	// legacy hcloud-ca.pem for long-running children of an older gw.
	genDir := filepath.Join(wsDir, gensDirName, genID)
	cfgDir := filepath.Join(genDir, cfgDirName)
	if err := os.Mkdir(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	legacyAWS := filepath.Join(cfgDir, "aws-config-deadbeef.cfg")
	legacyCA := filepath.Join(cfgDir, "hcloud-ca-cafebabe.cfg")
	legacySharedCA := filepath.Join(cfgDir, "hcloud-ca.pem")
	legacyTmp := filepath.Join(cfgDir, ".tmp.abandoned")
	legacyBearers := filepath.Join(genDir, legacyFixedBearersFilename)
	strayDir := filepath.Join(cfgDir, "stray-dir")
	if err := os.WriteFile(legacyAWS, []byte("old"), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacyCA, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacySharedCA, []byte("old-shared"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacyTmp, []byte("tmp"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacyBearers, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(strayDir, 0o700); err != nil {
		t.Fatal(err)
	}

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
	if err != nil || fileInfo.Mode().Perm() != 0o600 {
		t.Fatalf("aws-config mode = %v (err=%v), want 0600", fileInfo.Mode().Perm(), err)
	}
	if got, err := os.ReadFile(path1); err != nil || !bytes.Equal(got, content1) {
		t.Fatalf("aws-config content = %q (err=%v), want %q", got, err, content1)
	}
	for _, legacy := range []string{legacyAWS, legacyCA, legacyTmp, legacyBearers} {
		if _, err := os.Stat(legacy); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("legacy file %q was not removed: err=%v", legacy, err)
		}
	}
	if got, err := os.ReadFile(legacySharedCA); err != nil || string(got) != "old-shared" {
		t.Fatalf("legacy hcloud-ca.pem = %q (err=%v), want preserved %q", got, err, "old-shared")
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

	// Wrong file mode forces an atomic rewrite back to 0600 even if content matches.
	if err := os.Chmod(wantAWS, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := w.writeGeneratedConfig(t.Context(), genID, awsConfigFilename, content1); err != nil {
		t.Fatalf("rewrite aws-config with wrong mode: %v", err)
	}
	if fixedInfo, err := os.Lstat(wantAWS); err != nil || fixedInfo.Mode().Perm() != 0o600 {
		t.Fatalf("aws-config mode after repair = %v (err=%v), want 0600", fixedInfo.Mode().Perm(), err)
	}

	// Atomically overwriting when content changes replaces content at the same fixed path.
	content2 := []byte("[default]\ncredential_process = /bin/echo\n")
	path2, err := w.writeGeneratedConfig(t.Context(), genID, awsConfigFilename, content2)
	if err != nil || path2 != wantAWS {
		t.Fatalf("overwrite aws-config: path=%q err=%v", path2, err)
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
	// Legacy or malformed filenames are rejected.
	for _, bad := range []string{"hcloud-ca.pem", "ca-bundle-short.pem", "ca-bundle-" + strings.Repeat("G", 32) + ".pem", "../escape"} {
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

func TestRecordDropsAndIgnoresLegacyEnrollmentExpiresAt(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)

	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".gw")
	res, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Slug:   "upgrade-check",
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

	// Inject a legacy enrollment_expires_at field as written by older gw versions
	// and verify LoadCurrentGeneration ignores it cleanly.
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatal(err)
	}
	obj["enrollment_expires_at"] = baseNow.Add(30 * 24 * time.Hour).Format(time.RFC3339Nano)
	legacyRaw, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(recPath, append(legacyRaw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	ws, err := DiscoverExisting(context.Background(), workDir, gw.envNoToken(gwDir))
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	if _, err := ws.LoadCurrentGeneration(); err != nil {
		t.Fatalf("LoadCurrentGeneration rejected legacy record.json with enrollment_expires_at: %v", err)
	}
}
