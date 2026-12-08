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
	if err := os.Chmod(base, 0o700); err != nil {
		t.Fatal(err)
	}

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

	// 4. Partial/non-git .git directories skipped (matching git rev-parse).
	t.Run("partial_dot_git_dirs_skipped_matching_git", func(t *testing.T) {
		gitBin, err := findTrustedGit(nil)
		if err != nil {
			t.Fatalf("expected trusted git in test environment: %v", err)
		}
		cases := []struct {
			name  string
			setup func(t *testing.T, dotGit string)
		}{
			{
				name:  "empty",
				setup: func(t *testing.T, dotGit string) {},
			},
			{
				name: "junk_file",
				setup: func(t *testing.T, dotGit string) {
					if err := os.WriteFile(filepath.Join(dotGit, "junk"), []byte("x"), 0o644); err != nil {
						t.Fatal(err)
					}
				},
			},
			{
				name: "only_HEAD",
				setup: func(t *testing.T, dotGit string) {
					if err := os.WriteFile(filepath.Join(dotGit, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
						t.Fatal(err)
					}
				},
			},
			{
				name: "HEAD_and_objects",
				setup: func(t *testing.T, dotGit string) {
					if err := os.WriteFile(filepath.Join(dotGit, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(filepath.Join(dotGit, "objects"), 0o755); err != nil {
						t.Fatal(err)
					}
				},
			},
			{
				name: "HEAD_and_refs",
				setup: func(t *testing.T, dotGit string) {
					if err := os.WriteFile(filepath.Join(dotGit, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(filepath.Join(dotGit, "refs"), 0o755); err != nil {
						t.Fatal(err)
					}
				},
			},
			{
				name: "objects_and_refs_without_HEAD",
				setup: func(t *testing.T, dotGit string) {
					if err := os.Mkdir(filepath.Join(dotGit, "objects"), 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(filepath.Join(dotGit, "refs"), 0o755); err != nil {
						t.Fatal(err)
					}
				},
			},
			{
				name: "HEAD_is_dir",
				setup: func(t *testing.T, dotGit string) {
					for _, sub := range []string{"HEAD", "objects", "refs"} {
						if err := os.Mkdir(filepath.Join(dotGit, sub), 0o755); err != nil {
							t.Fatal(err)
						}
					}
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				dir := filepath.Join(base, "partial-"+tc.name)
				dotGit := filepath.Join(dir, ".git")
				if err := os.MkdirAll(dotGit, 0o755); err != nil {
					t.Fatal(err)
				}
				tc.setup(t, dotGit)

				// Verify real git rev-parse also ignores this directory.
				_, errOut, gitErr := runSanitizedGit(context.Background(), gitBin, dir, "rev-parse", "--is-inside-work-tree")
				if gitErr == nil || !strings.Contains(string(errOut), "not a git repository") {
					t.Fatalf("expected real git to ignore %s, got err=%v stderr=%q", tc.name, gitErr, string(errOut))
				}

				if err := checkGitState(context.Background(), filepath.Join(dir, DefaultStateDirName), nil, false); err != nil {
					t.Fatalf("checkGitState with git for %s: %v", tc.name, err)
				}
				// Also skipped when trusted git is absent.
				origPaths := defaultTrustedGitPaths
				defaultTrustedGitPaths = nil
				err := checkGitState(context.Background(), filepath.Join(dir, DefaultStateDirName), nil, false)
				defaultTrustedGitPaths = origPaths
				if err != nil {
					t.Fatalf("checkGitState without git for %s: %v", tc.name, err)
				}
			})
		}
	})

	// 5. Outer real repo above a placeholder .git directory is still checked.
	t.Run("outer_repo_above_placeholder_still_checked", func(t *testing.T) {
		outer := filepath.Join(base, "outer-repo")
		runTestGit(t, "init", "-q", outer)
		for _, kv := range [][2]string{{"user.email", "t@example.com"}, {"user.name", "t"}} {
			runTestGit(t, "-C", outer, "config", kv[0], kv[1])
		}

		sub := filepath.Join(outer, "sub")
		subPlaceholder := filepath.Join(sub, ".git")
		if err := os.MkdirAll(subPlaceholder, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(subPlaceholder, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		// Untracked state dir under sub (with .gitignore) is checked against outer.
		subGW := filepath.Join(sub, DefaultStateDirName)
		ws := createValidTestWorkspace(t, subGW)
		_ = ws.Close()
		if err := checkGitState(context.Background(), subGW, nil, true); err != nil {
			t.Fatalf("expected ignored stateDir under placeholder inside outer repo to pass: %v", err)
		}

		// When trusted git is unavailable, hasEnclosingDotGit skips sub/.git
		// and finds outer/.git, failing closed.
		origPaths := defaultTrustedGitPaths
		defaultTrustedGitPaths = nil
		errNoGit := checkGitState(context.Background(), subGW, nil, false)
		defaultTrustedGitPaths = origPaths
		if !errors.Is(errNoGit, ErrPathRejected) {
			t.Fatalf("expected ErrPathRejected without git when outer repo encloses placeholder, got %v", errNoGit)
		}

		// Track a file in outer under sub/tracked-gw and confirm checkGitState rejects it.
		trackedDir := filepath.Join(sub, "tracked-gw")
		if err := os.MkdirAll(trackedDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(trackedDir, "secret"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		runTestGit(t, "-C", outer, "add", "sub/tracked-gw/secret")
		runTestGit(t, "-C", outer, "commit", "-q", "-m", "track secret")
		if err := checkGitState(context.Background(), trackedDir, nil, false); !errors.Is(err, ErrPathRejected) {
			t.Fatalf("expected ErrPathRejected when outer repo tracks stateDir beneath placeholder .git, got %v", err)
		}

		// State dir inside the placeholder .git component itself must still be
		// rejected unconditionally even when an outer real repo encloses it.
		insidePlaceholder := filepath.Join(subPlaceholder, DefaultStateDirName)
		if err := checkGitState(context.Background(), insidePlaceholder, nil, false); !errors.Is(err, ErrPathRejected) {
			t.Fatalf("expected ErrPathRejected for stateDir inside placeholder .git under outer repo, got %v", err)
		}
		deepInsidePlaceholder := filepath.Join(subPlaceholder, "nested", DefaultStateDirName)
		if err := checkGitState(context.Background(), deepInsidePlaceholder, nil, false); !errors.Is(err, ErrPathRejected) {
			t.Fatalf("expected ErrPathRejected for nested stateDir inside placeholder .git under outer repo, got %v", err)
		}
	})

	// 6. Valid gitdir detection and fail-closed cases.
	t.Run("valid_gitdir_detected", func(t *testing.T) {
		dir := filepath.Join(base, "valid-gitdir")
		dotGit := filepath.Join(dir, ".git")
		for _, sub := range []string{"objects", "refs"} {
			if err := os.MkdirAll(filepath.Join(dotGit, sub), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(dotGit, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		// Without trusted git, valid gitdir must fail closed (both direct and ancestor).
		origPaths := defaultTrustedGitPaths
		t.Cleanup(func() { defaultTrustedGitPaths = origPaths })
		defaultTrustedGitPaths = nil

		if err := checkGitState(context.Background(), filepath.Join(dir, DefaultStateDirName), nil, false); !errors.Is(err, ErrPathRejected) {
			t.Fatalf("expected ErrPathRejected without git for valid gitdir, got %v", err)
		}
		nested := filepath.Join(dir, "sub")
		if err := os.MkdirAll(nested, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := checkGitState(context.Background(), filepath.Join(nested, DefaultStateDirName), nil, false); !errors.Is(err, ErrPathRejected) {
			t.Fatalf("expected ErrPathRejected without git for ancestor valid gitdir, got %v", err)
		}

		// Corrupted HEAD in a valid gitdir structure must also fail closed when git IS available.
		defaultTrustedGitPaths = origPaths
		if err := os.WriteFile(filepath.Join(dotGit, "HEAD"), []byte("corrupt\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := checkGitState(context.Background(), filepath.Join(dir, DefaultStateDirName), nil, false); !errors.Is(err, ErrPathRejected) {
			t.Fatalf("expected ErrPathRejected for corrupted HEAD with objects and refs, got %v", err)
		}
	})

	t.Run("ambiguous_layouts_fail_closed_without_git", func(t *testing.T) {
		// gw skips only .git directories Git certainly ignores. Git accepts
		// objects/refs entries that are merely accessible (such as an
		// executable file) and resolves commondir through symlinks, so these
		// count as git directories without trusted git.
		origPaths := defaultTrustedGitPaths
		defaultTrustedGitPaths = nil
		t.Cleanup(func() { defaultTrustedGitPaths = origPaths })
		for name, setup := range map[string]func(dotGit string) error{
			"objects_is_executable_file": func(dotGit string) error {
				if err := os.Mkdir(filepath.Join(dotGit, "refs"), 0o755); err != nil {
					return err
				}
				return os.WriteFile(filepath.Join(dotGit, "objects"), []byte("x"), 0o755)
			},
			"objects_is_plain_file": func(dotGit string) error {
				if err := os.Mkdir(filepath.Join(dotGit, "refs"), 0o755); err != nil {
					return err
				}
				return os.WriteFile(filepath.Join(dotGit, "objects"), []byte("x"), 0o644)
			},
			"commondir_through_symlink": func(dotGit string) error {
				// Decoy c/ is empty; Git would resolve sym/../c elsewhere.
				if err := os.Mkdir(filepath.Join(dotGit, "c"), 0o755); err != nil {
					return err
				}
				if err := os.Symlink("../far/deep", filepath.Join(dotGit, "sym")); err != nil {
					return err
				}
				return os.WriteFile(filepath.Join(dotGit, "commondir"), []byte("sym/../c\n"), 0o644)
			},
		} {
			dir := filepath.Join(base, "ambiguous-"+name)
			dotGit := filepath.Join(dir, ".git")
			if err := os.MkdirAll(dotGit, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dotGit, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := setup(dotGit); err != nil {
				t.Fatal(err)
			}
			if err := checkGitState(context.Background(), filepath.Join(dir, DefaultStateDirName), nil, false); !errors.Is(err, ErrPathRejected) {
				t.Fatalf("%s: expected ErrPathRejected without git, got %v", name, err)
			}
		}
	})

	t.Run("valid_commondir_gitdir_detected", func(t *testing.T) {
		gitBin, err := findTrustedGit(nil)
		if err != nil {
			t.Fatalf("expected trusted git in test environment: %v", err)
		}
		common := filepath.Join(base, "shared-common")
		for _, sub := range []string{"objects", "refs"} {
			if err := os.MkdirAll(filepath.Join(common, sub), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		dir := filepath.Join(base, "commondir-work")
		dotGit := filepath.Join(dir, ".git")
		if err := os.MkdirAll(dotGit, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dotGit, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dotGit, "commondir"), []byte("../../shared-common\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		// Confirm real git recognizes this linked-worktree layout.
		out, errOut, gitErr := runSanitizedGit(context.Background(), gitBin, dir, "rev-parse", "--is-inside-work-tree")
		if gitErr != nil || strings.TrimSpace(string(out)) != "true" {
			t.Fatalf("expected real git to recognize commondir layout, got out=%q errOut=%q err=%v", out, errOut, gitErr)
		}

		// Without trusted git, commondir gitdir must fail closed.
		origPaths := defaultTrustedGitPaths
		t.Cleanup(func() { defaultTrustedGitPaths = origPaths })
		defaultTrustedGitPaths = nil
		if err := checkGitState(context.Background(), filepath.Join(dir, DefaultStateDirName), nil, false); !errors.Is(err, ErrPathRejected) {
			t.Fatalf("expected ErrPathRejected without git for commondir gitdir, got %v", err)
		}

		// Broken commondir target must fail closed with git as well.
		defaultTrustedGitPaths = origPaths
		if err := os.WriteFile(filepath.Join(dotGit, "commondir"), []byte("/nonexistent/common\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := checkGitState(context.Background(), filepath.Join(dir, DefaultStateDirName), nil, false); !errors.Is(err, ErrPathRejected) {
			t.Fatalf("expected ErrPathRejected for broken commondir target, got %v", err)
		}
	})

	t.Run("dot_git_file", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			content string
		}{
			{"invalid_gitdir", "gitdir: /nonexistent\n"},
			{"empty_file", ""},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dir := filepath.Join(base, "dotgit-file-"+tc.name)
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, ".git"), []byte(tc.content), 0o644); err != nil {
					t.Fatal(err)
				}
				if err := checkGitState(context.Background(), filepath.Join(dir, DefaultStateDirName), nil, false); !errors.Is(err, ErrPathRejected) {
					t.Fatalf("expected ErrPathRejected for .git file (%s), got %v", tc.name, err)
				}
			})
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

	t.Run("dot_git_internal_symlinks_fail_closed", func(t *testing.T) {
		// Symlink HEAD fails closed even without objects/refs.
		dirHead := filepath.Join(base, "symlink-head")
		if err := os.MkdirAll(filepath.Join(dirHead, ".git"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("refs/heads/main", filepath.Join(dirHead, ".git", "HEAD")); err != nil {
			t.Fatal(err)
		}
		if err := checkGitState(context.Background(), filepath.Join(dirHead, DefaultStateDirName), nil, false); !errors.Is(err, ErrPathRejected) {
			t.Fatalf("expected ErrPathRejected for symlink .git/HEAD, got %v", err)
		}

		// Symlink objects fails closed when HEAD exists.
		dirObj := filepath.Join(base, "symlink-objects")
		realObj := filepath.Join(base, "real-objects")
		if err := os.MkdirAll(filepath.Join(dirObj, ".git"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(realObj, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dirObj, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realObj, filepath.Join(dirObj, ".git", "objects")); err != nil {
			t.Fatal(err)
		}
		if err := checkGitState(context.Background(), filepath.Join(dirObj, DefaultStateDirName), nil, false); !errors.Is(err, ErrPathRejected) {
			t.Fatalf("expected ErrPathRejected for symlink .git/objects, got %v", err)
		}
	})

	t.Run("unreadable_or_unsearchable_empty_dot_git_dir", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("skipping unreadable .git test as root (root bypasses directory permissions)")
		}
		for _, tc := range []struct {
			name string
			mode os.FileMode
		}{
			{"unreadable_0111", 0o111},
			{"unsearchable_0444", 0o444},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dir := filepath.Join(base, "perm-dotgit-"+tc.name)
				dotGit := filepath.Join(dir, ".git")
				if err := os.MkdirAll(dotGit, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(dotGit, tc.mode); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(dotGit, 0o755) })
				if err := checkGitState(context.Background(), filepath.Join(dir, DefaultStateDirName), nil, false); !errors.Is(err, ErrPathRejected) {
					t.Fatalf("expected ErrPathRejected for mode %04o empty .git dir, got %v", tc.mode, err)
				}
			})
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
