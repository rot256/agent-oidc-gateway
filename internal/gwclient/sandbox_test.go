package gwclient

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestSearchOnlyAncestorAllowsInitDiscoveryAndPathOpen(t *testing.T) {
	// Root bypasses directory permission checks (CAP_DAC_OVERRIDE / CAP_DAC_READ_SEARCH),
	// so mode 0111 does not deny O_RDONLY when running as uid 0.
	if os.Geteuid() == 0 {
		t.Skip("skipping search-only ancestor permission test as root (root bypasses mode 0111)")
	}

	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)

	base := t.TempDir()
	if err := os.Chmod(base, 0o700); err != nil {
		t.Fatal(err)
	}
	hidden := filepath.Join(base, "hidden-home")
	work := filepath.Join(hidden, "work")
	nested := filepath.Join(work, "a", "b")
	sibling := filepath.Join(hidden, "other")
	linkTarget := filepath.Join(base, "link-target")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(sibling, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(linkTarget, 0o755); err != nil {
		t.Fatal(err)
	}
	symUnderHidden := filepath.Join(hidden, "sym-work")
	if err := os.Symlink(linkTarget, symUnderHidden); err != nil {
		t.Fatal(err)
	}

	// Put an executable directly inside a search-only directory
	// to verify openDirPathNoFollow validates executable parents with O_PATH
	// and PATH lookup still resolves executables inside search-only directories.
	hiddenBin := filepath.Join(hidden, "bin")
	if err := os.MkdirAll(hiddenBin, 0o755); err != nil {
		t.Fatal(err)
	}
	fakeGit := filepath.Join(hiddenBin, "git")
	if err := os.WriteFile(fakeGit, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.Chmod(hiddenBin, 0o111); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(hiddenBin, 0o700) })

	if err := os.Chmod(hidden, 0o111); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(hidden, 0o700) })

	// Confirm the test user really cannot list the hidden ancestor.
	if _, err := os.ReadDir(hidden); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("expected permission error listing mode 0111 dir %s, got %v", hidden, err)
	}

	// Full Init through the search-only ancestor.
	res, err := Init(context.Background(), InitOptions{
		Cwd:  work,
		Slug: "hidden-parent",
		Getenv: makeMapGetenv(map[string]string{
			EnvOrigin:      gw.origin,
			EnvServerCert:  gw.pinFile,
			EnvClientToken: gw.token,
			EnvCeilingDirs: base,
		}),
		Now: gw.Now,
	})
	if err != nil {
		t.Fatalf("Init under mode 0111 ancestor failed: %v", err)
	}
	wantWS := filepath.Join(work, DefaultStateDirName)
	if res.WorkspacePath != wantWS {
		t.Fatalf("WorkspacePath = %s, want %s", res.WorkspacePath, wantWS)
	}

	// Upward discovery from a nested subdir under the search-only ancestor.
	found, err := DiscoverExisting(context.Background(), nested, makeMapGetenv(map[string]string{
		EnvCeilingDirs: base,
	}))
	if err != nil {
		t.Fatalf("DiscoverExisting from nested dir under mode 0111 ancestor: %v", err)
	}
	if found.Path != wantWS {
		t.Fatalf("discovered %s, want %s", found.Path, wantWS)
	}
	// Verify the returned workspace fd still supports O_RDONLY operations (readdir, fsync).
	entries, err := listDirNamesAt(found.dirFD)
	if err != nil || len(entries) == 0 {
		t.Fatalf("listDirNamesAt on workspace fd failed: entries=%v err=%v", entries, err)
	}
	if err := syscall.Fsync(found.dirFD); err != nil {
		t.Fatalf("fsync on workspace fd failed: %v", err)
	}
	_ = found.Close()

	// Upward discovery from an unenrolled sibling must walk cleanly through
	// the mode 0111 parent and return ErrWorkspaceNotFound, not ErrPathRejected.
	if _, err := DiscoverExisting(context.Background(), sibling, makeMapGetenv(map[string]string{
		EnvCeilingDirs: base,
	})); !errors.Is(err, ErrWorkspaceNotFound) {
		t.Fatalf("DiscoverExisting from sibling under mode 0111 ancestor: got %v, want ErrWorkspaceNotFound", err)
	}

	// Discovery with empty cwd (exercising os.Getwd inside a search-only parent).
	t.Run("getwd_in_hidden_parent", func(t *testing.T) {
		t.Chdir(nested)
		ws, err := DiscoverExisting(context.Background(), "", makeMapGetenv(map[string]string{
			EnvCeilingDirs: base,
		}))
		if err != nil {
			t.Fatalf("DiscoverExisting with os.Getwd under mode 0111 ancestor: %v", err)
		}
		defer ws.Close()
		if ws.Path != wantWS {
			t.Fatalf("discovered %s, want %s", ws.Path, wantWS)
		}
	})

	// openDirPathNoFollow and PATH lookup inside a search-only parent directory must succeed.
	binFD, _, err := openDirPathNoFollow(hiddenBin)
	if err != nil {
		t.Fatalf("openDirPathNoFollow(%s) failed: %v", hiddenBin, err)
	}
	_ = syscall.Close(binFD)
	gotGit, err := lookPathExcludingSelf("git", makeMapGetenv(map[string]string{
		"PATH": hiddenBin,
	}))
	if err != nil || gotGit != fakeGit {
		t.Fatalf("lookPathExcludingSelf(git, PATH=%s) = (%q, %v), want (%q, nil)", hiddenBin, gotGit, err, fakeGit)
	}

	// Symlink component under the search-only ancestor must still be rejected
	// with a symlink diagnostic (O_PATH|O_DIRECTORY|O_NOFOLLOW returns ENOTDIR).
	if _, err := ResolveForInit(context.Background(), symUnderHidden, makeMapGetenv(map[string]string{
		EnvCeilingDirs: base,
	})); !errors.Is(err, ErrPathRejected) || !strings.Contains(err.Error(), "must not be a symlink") {
		t.Fatalf("expected symlink rejection under mode 0111 ancestor, got %v", err)
	}

	// Group- or world-writable search-only ancestor (0133) must still be rejected.
	writableHidden := filepath.Join(base, "writable-hidden")
	writableWork := filepath.Join(writableHidden, "work")
	if err := os.MkdirAll(writableWork, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(writableHidden, 0o133); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(writableHidden, 0o700) })
	if _, err := ResolveForInit(context.Background(), writableWork, makeMapGetenv(map[string]string{
		EnvCeilingDirs: base,
	})); !errors.Is(err, ErrPathRejected) {
		t.Fatalf("expected ErrPathRejected for mode 0133 ancestor, got %v", err)
	}
}

func TestStateDirWorksWithDotGitAndWithoutGit(t *testing.T) {
	base := t.TempDir()
	if err := os.Chmod(base, 0o700); err != nil {
		t.Fatal(err)
	}

	// Real git repository initialized before disabling git lookup.
	realRepo := filepath.Join(base, "real-repo")
	runTestGit(t, "init", "-q", realRepo)

	// Put a trojan git binary as the only git on PATH to prove state
	// discovery/init and PrepareGitExec never invoke git.
	trojanDir := filepath.Join(base, "trojan-bin")
	if err := os.MkdirAll(trojanDir, 0o755); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(base, "trojan-git-ran")
	if err := os.WriteFile(filepath.Join(trojanDir, "git"), []byte("#!/bin/sh\necho ran > "+marker+"\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", trojanDir)

	// 1. Real git repository works without git installed and does not write .gitignore.
	wsRepo, err := ResolveForInit(context.Background(), realRepo, makeMapGetenv(map[string]string{
		EnvCeilingDirs: base,
		"PATH":         trojanDir,
	}))
	if err != nil {
		t.Fatalf("ResolveForInit in real git repo without git: %v", err)
	}
	_ = wsRepo.Close()

	if _, err := os.Lstat(filepath.Join(realRepo, DefaultStateDirName, ".gitignore")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected no .gw/.gitignore to be created, got err=%v", err)
	}

	foundRepo, err := DiscoverExisting(context.Background(), realRepo, makeMapGetenv(map[string]string{
		EnvCeilingDirs: base,
		"PATH":         trojanDir,
	}))
	if err != nil {
		t.Fatalf("DiscoverExisting in real git repo without git: %v", err)
	}
	_ = foundRepo.Close()

	// 2. Non-repo with read-only empty placeholder .git directory (and ancestor .git) works.
	anc := filepath.Join(base, "anc")
	ancDotGit := filepath.Join(anc, ".git")
	wsWithPlaceholder := filepath.Join(anc, "nonrepo-placeholder")
	wsDotGit := filepath.Join(wsWithPlaceholder, ".git")
	for _, d := range []string{ancDotGit, wsDotGit} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, 0o555); err != nil {
			t.Fatal(err)
		}
		dirToRestore := d
		t.Cleanup(func() { _ = os.Chmod(dirToRestore, 0o755) })
	}

	wsPlaceholder, err := ResolveForInit(context.Background(), wsWithPlaceholder, makeMapGetenv(map[string]string{
		EnvCeilingDirs: base,
	}))
	if err != nil {
		t.Fatalf("ResolveForInit with empty read-only .git placeholder: %v", err)
	}
	_ = wsPlaceholder.Close()

	foundPlaceholder, err := DiscoverExisting(context.Background(), wsWithPlaceholder, makeMapGetenv(map[string]string{
		EnvCeilingDirs: base,
	}))
	if err != nil {
		t.Fatalf("DiscoverExisting with empty read-only .git placeholder: %v", err)
	}
	_ = foundPlaceholder.Close()

	// 3. Broken .git file and corrupt gitdir also do not block workspace state.
	brokenDir := filepath.Join(base, "broken-dotgit")
	if err := os.MkdirAll(brokenDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(brokenDir, ".git"), []byte("gitdir: /nonexistent\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	wsBroken, err := ResolveForInit(context.Background(), brokenDir, makeMapGetenv(map[string]string{
		EnvCeilingDirs: base,
	}))
	if err != nil {
		t.Fatalf("ResolveForInit with broken .git file: %v", err)
	}
	_ = wsBroken.Close()

	// 4. gw git preparation in a non-repo with placeholder .git and no .gw succeeds without invoking git.
	plainDir := filepath.Join(anc, "plain")
	if err := os.MkdirAll(plainDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := PrepareGitExec(context.Background(), []string{"status"}, GitExecOptions{
		Cwd: plainDir,
		Getenv: makeMapGetenv(map[string]string{
			EnvCeilingDirs: plainDir,
			"PATH":         trojanDir,
		}),
	}); err != nil {
		t.Fatalf("PrepareGitExec in non-repo with placeholder .git: %v", err)
	}

	if _, err := os.Stat(marker); err == nil {
		t.Fatal("state discovery/init executed git from PATH")
	}
}
