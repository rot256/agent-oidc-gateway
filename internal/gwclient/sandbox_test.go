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

func TestSearchOnlyAncestorAllowsInitDiscoveryAndTrustedGit(t *testing.T) {
	// Root bypasses directory permission checks (CAP_DAC_OVERRIDE / CAP_DAC_READ_SEARCH),
	// so mode 0111 does not deny O_RDONLY when running as uid 0.
	if os.Geteuid() == 0 {
		t.Skip("skipping search-only ancestor permission test as root (root bypasses mode 0111)")
	}

	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)

	base := t.TempDir()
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

	// Put a trusted git executable directly inside a search-only directory
	// to verify openDirPathNoFollow validates executable parents with O_PATH.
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

	// GW_GIT inside a search-only parent directory must pass validation.
	gotGit, err := findTrustedGit(makeMapGetenv(map[string]string{
		EnvGit: fakeGit,
	}))
	if err != nil || gotGit != fakeGit {
		t.Fatalf("findTrustedGit(%s) = (%q, %v), want (%q, nil)", fakeGit, gotGit, err, fakeGit)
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

func TestPlaceholderEmptyDotGitAllowedAndFailClosedCases(t *testing.T) {
	base := t.TempDir()

	// 1. Empty read-only .git directory in the workspace itself (with and without git).
	wsWithPlaceholder := filepath.Join(base, "nonrepo-placeholder")
	wsDotGit := filepath.Join(wsWithPlaceholder, ".git")
	if err := os.MkdirAll(wsDotGit, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(wsDotGit, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(wsDotGit, 0o755) })

	ws, err := ResolveForInit(context.Background(), wsWithPlaceholder, makeMapGetenv(map[string]string{
		EnvCeilingDirs: base,
	}))
	if err != nil {
		t.Fatalf("ResolveForInit with empty read-only .git placeholder: %v", err)
	}
	_ = ws.Close()

	found, err := DiscoverExisting(context.Background(), wsWithPlaceholder, makeMapGetenv(map[string]string{
		EnvCeilingDirs: base,
	}))
	if err != nil {
		t.Fatalf("DiscoverExisting with empty read-only .git placeholder: %v", err)
	}
	_ = found.Close()

	// Also passes when no trusted git binary is installed.
	t.Run("without_trusted_git", func(t *testing.T) {
		origPaths := defaultTrustedGitPaths
		t.Cleanup(func() { defaultTrustedGitPaths = origPaths })
		defaultTrustedGitPaths = nil

		if err := checkGitState(context.Background(), filepath.Join(wsWithPlaceholder, DefaultStateDirName), nil, false); err != nil {
			t.Fatalf("checkGitState without git for empty .git placeholder: %v", err)
		}
	})

	// 2. Empty read-only .git directory in an ancestor (like /tmp/.git).
	anc := filepath.Join(base, "anc")
	ancDotGit := filepath.Join(anc, ".git")
	ancNonRepo := filepath.Join(anc, "plain-work")
	if err := os.MkdirAll(ancDotGit, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ancDotGit, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(ancDotGit, 0o755) })
	if err := os.MkdirAll(ancNonRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	wsAnc, err := ResolveForInit(context.Background(), ancNonRepo, makeMapGetenv(map[string]string{
		EnvCeilingDirs: base,
	}))
	if err != nil {
		t.Fatalf("ResolveForInit under ancestor with empty .git: %v", err)
	}
	_ = wsAnc.Close()

	// Real git repository nested under an ancestor that has an empty .git placeholder.
	ancRepo := filepath.Join(anc, "real-repo")
	runTestGit(t, "init", "-q", ancRepo)
	wsRepo, err := ResolveForInit(context.Background(), ancRepo, makeMapGetenv(map[string]string{
		EnvCeilingDirs: base,
	}))
	if err != nil {
		t.Fatalf("ResolveForInit in real repo under ancestor with empty .git: %v", err)
	}
	_ = wsRepo.Close()

	// 3. gw git preflight in a non-repo with empty .git placeholder and no .gw
	// must pass through as plain git without error.
	if _, _, err := resolveTransientSigningConfig(context.Background(), GitExecOptions{
		Cwd: ancNonRepo,
		Getenv: makeMapGetenv(map[string]string{
			EnvCeilingDirs: ancNonRepo,
		}),
	}); err != nil {
		t.Fatalf("resolveTransientSigningConfig in non-repo with placeholder .git: %v", err)
	}

	// 4. Fail-closed cases.
	t.Run("non_empty_dot_git_dir", func(t *testing.T) {
		dir := filepath.Join(base, "nonempty-dotgit")
		if err := os.MkdirAll(filepath.Join(dir, ".git"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".git", "junk"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := checkGitState(context.Background(), filepath.Join(dir, DefaultStateDirName), nil, false); !errors.Is(err, ErrPathRejected) {
			t.Fatalf("expected ErrPathRejected for non-empty .git dir, got %v", err)
		}
		// Non-empty .git in an ancestor must also fail closed.
		nested := filepath.Join(dir, "sub")
		if err := os.MkdirAll(nested, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := checkGitState(context.Background(), filepath.Join(nested, DefaultStateDirName), nil, false); !errors.Is(err, ErrPathRejected) {
			t.Fatalf("expected ErrPathRejected for non-empty ancestor .git dir, got %v", err)
		}
	})

	t.Run("dot_git_file", func(t *testing.T) {
		dir := filepath.Join(base, "dotgit-file")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".git"), []byte("gitdir: /nonexistent\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := checkGitState(context.Background(), filepath.Join(dir, DefaultStateDirName), nil, false); !errors.Is(err, ErrPathRejected) {
			t.Fatalf("expected ErrPathRejected for .git file, got %v", err)
		}
	})

	t.Run("dot_git_symlink_to_empty_dir", func(t *testing.T) {
		emptyTarget := filepath.Join(base, "empty-target")
		if err := os.MkdirAll(emptyTarget, 0o755); err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(base, "dotgit-symlink")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(emptyTarget, filepath.Join(dir, ".git")); err != nil {
			t.Fatal(err)
		}
		if err := checkGitState(context.Background(), filepath.Join(dir, DefaultStateDirName), nil, false); !errors.Is(err, ErrPathRejected) {
			t.Fatalf("expected ErrPathRejected for .git symlink to empty dir, got %v", err)
		}
	})

	t.Run("unreadable_empty_dot_git_dir", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("skipping unreadable .git test as root (root bypasses directory permissions)")
		}
		dir := filepath.Join(base, "unreadable-dotgit")
		dotGit := filepath.Join(dir, ".git")
		if err := os.MkdirAll(dotGit, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dotGit, 0o111); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dotGit, 0o755) })
		if err := checkGitState(context.Background(), filepath.Join(dir, DefaultStateDirName), nil, false); !errors.Is(err, ErrPathRejected) {
			t.Fatalf("expected ErrPathRejected for unreadable empty .git dir, got %v", err)
		}
	})

	t.Run("statedir_is_or_inside_empty_dot_git", func(t *testing.T) {
		dir := filepath.Join(base, "inside-dotgit")
		dotGit := filepath.Join(dir, ".git")
		if err := os.MkdirAll(dotGit, 0o700); err != nil {
			t.Fatal(err)
		}
		// GW_DIR pointing to .git itself must be rejected.
		if _, err := ResolveForInit(context.Background(), "", makeMapGetenv(map[string]string{
			EnvDir: dotGit,
		})); !errors.Is(err, ErrPathRejected) {
			t.Fatalf("expected ErrPathRejected for GW_DIR=.git, got %v", err)
		}
		// GW_DIR inside an empty .git directory must be rejected before creating .gw.
		insideGW := filepath.Join(dotGit, DefaultStateDirName)
		if _, err := ResolveForInit(context.Background(), "", makeMapGetenv(map[string]string{
			EnvDir: insideGW,
		})); !errors.Is(err, ErrPathRejected) {
			t.Fatalf("expected ErrPathRejected for GW_DIR inside empty .git, got %v", err)
		}
		if _, err := os.Lstat(insideGW); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("rejected init created %s inside .git: %v", insideGW, err)
		}
	})

	t.Run("statedir_contains_empty_dot_git", func(t *testing.T) {
		dir := filepath.Join(base, "statedir-has-dotgit")
		stateDir := filepath.Join(dir, DefaultStateDirName)
		if err := os.MkdirAll(filepath.Join(stateDir, ".git"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := checkGitState(context.Background(), stateDir, nil, false); !errors.Is(err, ErrPathRejected) {
			t.Fatalf("expected ErrPathRejected when stateDir contains .git, got %v", err)
		}
	})
}
