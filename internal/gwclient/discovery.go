package gwclient

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	// DefaultStateDirName is the workspace state directory name searched when
	// GW_DIR is unset.
	DefaultStateDirName = ".gw"
)

var (
	// ErrWorkspaceNotFound indicates no .gw workspace directory was found up to
	// the filesystem root or configured GW_CEILING_DIRECTORIES (or GW_DIR does
	// not exist yet).
	ErrWorkspaceNotFound = errors.New("workspace not found; run \"gw init\" to enroll")
)

// ParseCeilingDirs parses GW_CEILING_DIRECTORIES (colon-separated absolute
// directory paths). Empty segments are ignored; any non-absolute or malformed
// entry is rejected so ceilings fail closed.
func ParseCeilingDirs(raw string) (map[string]bool, error) {
	if raw == "" {
		return nil, nil
	}
	ceilings := make(map[string]bool)
	for _, entry := range strings.Split(raw, ":") {
		if entry == "" {
			continue
		}
		if !filepath.IsAbs(entry) || strings.ContainsAny(entry, "\x00\r\n") {
			return nil, fmt.Errorf("%s entries must be clean absolute paths", EnvCeilingDirs)
		}
		ceilings[filepath.Clean(entry)] = true
	}
	return ceilings, nil
}

func resolveWorkingDir(cwd string) (string, error) {
	if cwd == "" {
		var err error
		cwd, err = os.Getwd()
		if err != nil {
			return "", fmt.Errorf("determine working directory: %w", err)
		}
	}
	if err := validateCleanAbsPath(cwd); err != nil {
		return "", fmt.Errorf("invalid working directory: %w", err)
	}
	return cwd, nil
}

// walkForStateDir walks upward from startDir looking for DefaultStateDirName.
// Directories listed in ceilings are never searched (neither when starting
// directly in a ceiling directory nor when ascending into one). If any entry
// exists at <dir>/.gw (even a symlink, file, or bad directory), the walk stops
// immediately and returns it so callers never walk past a rejected candidate.
func walkForStateDir(startDir string, ceilings map[string]bool) (candidate string, found bool, err error) {
	dir := startDir
	for {
		if ceilings[dir] {
			return "", false, nil
		}
		cand := filepath.Join(dir, DefaultStateDirName)
		_, lerr := os.Lstat(cand)
		if lerr == nil {
			return cand, true, nil
		}
		if !errors.Is(lerr, os.ErrNotExist) {
			return "", false, rejectPath("inspect %s: %v", cand, lerr)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", false, nil
		}
		dir = parent
	}
}

// afterDiscoverCandidateHook is a package-internal test hook invoked after
// walkForStateDir locates a candidate .gw path and before opening it, allowing
// deterministic testing of candidate-disappearance races.
var afterDiscoverCandidateHook func(cand string)

// DiscoverExisting locates and strictly validates an existing gw workspace
// without ever falling back to $HOME or XDG directories.
//
// Resolution order:
//  1. Absolute GW_DIR if set.
//  2. Nearest .gw walking upward from cwd, never searching directories in
//     GW_CEILING_DIRECTORIES or above them.
//
// If a candidate exists and fails any security, format, or Git check,
// discovery fails immediately without continuing upward.
func DiscoverExisting(ctx context.Context, cwd string, getenv GetenvFunc) (*Workspace, error) {
	getenv = defaultGetenv(getenv)
	if envDir := getenv(EnvDir); envDir != "" {
		if err := validateCleanAbsPath(envDir); err != nil {
			return nil, fmt.Errorf("%s: %w", EnvDir, err)
		}
		return openValidatedExistingWorkspace(ctx, envDir, getenv)
	}

	ceilings, err := ParseCeilingDirs(getenv(EnvCeilingDirs))
	if err != nil {
		return nil, err
	}
	startDir, err := resolveWorkingDir(cwd)
	if err != nil {
		return nil, err
	}

	cand, found, err := walkForStateDir(startDir, ceilings)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, ErrWorkspaceNotFound
	}
	if afterDiscoverCandidateHook != nil {
		afterDiscoverCandidateHook(cand)
	}
	ws, err := openValidatedExistingWorkspace(ctx, cand, getenv)
	if err != nil {
		if errors.Is(err, ErrWorkspaceNotFound) {
			return nil, fmt.Errorf("discovered workspace %s disappeared before it could be opened; retry or run \"gw init\" to repair the workspace", cand)
		}
		return nil, err
	}
	return ws, nil
}

// ResolveForInit locates an existing gw workspace (using GW_DIR or upward .gw
// walk respecting GW_CEILING_DIRECTORIES) or atomically stages and publishes a
// new 0700 workspace at GW_DIR / <cwd>/.gw. It refuses rejected or unrecognized
// directories without deleting or modifying anything, and never walks past a
// rejected candidate.
func ResolveForInit(ctx context.Context, cwd string, getenv GetenvFunc) (*Workspace, error) {
	getenv = defaultGetenv(getenv)
	if envDir := getenv(EnvDir); envDir != "" {
		if err := validateCleanAbsPath(envDir); err != nil {
			return nil, fmt.Errorf("%s: %w", EnvDir, err)
		}
		return openOrInitWorkspace(ctx, envDir, getenv)
	}

	ceilings, err := ParseCeilingDirs(getenv(EnvCeilingDirs))
	if err != nil {
		return nil, err
	}
	startDir, err := resolveWorkingDir(cwd)
	if err != nil {
		return nil, err
	}

	cand, found, err := walkForStateDir(startDir, ceilings)
	if err != nil {
		return nil, err
	}
	if found {
		return openOrInitWorkspace(ctx, cand, getenv)
	}
	return openOrInitWorkspace(ctx, filepath.Join(startDir, DefaultStateDirName), getenv)
}

func openValidatedExistingWorkspace(ctx context.Context, stateDir string, getenv GetenvFunc) (*Workspace, error) {
	dirFD, _, err := openDirNoFollow(stateDir, true)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrWorkspaceNotFound
		}
		return nil, err
	}
	ws := &Workspace{
		Path:  stateDir,
		dirFD: dirFD,
	}
	if err := ws.verifyFormatMarker(); err != nil {
		_ = ws.Close()
		return nil, err
	}
	if err := checkGitState(ctx, stateDir, getenv, true); err != nil {
		_ = ws.Close()
		return nil, err
	}
	if err := ws.removeObsoleteSelections(); err != nil {
		_ = ws.Close()
		return nil, err
	}
	if err := ws.migrateBearerCaches(ctx); err != nil {
		_ = ws.Close()
		return nil, err
	}
	return ws, nil
}

func (w *Workspace) removeObsoleteSelections() error {
	removed := false
	for _, name := range []string{"aws-selection.json", "hcloud-project"} {
		var stat unix.Stat_t
		if err := unix.Fstatat(w.dirFD, name, &stat, unix.AT_SYMLINK_NOFOLLOW); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return fmt.Errorf("check for obsolete workspace selection: %w", err)
		}
		switch err := syscall.Unlinkat(w.dirFD, name); {
		case err == nil:
			removed = true
		case errors.Is(err, os.ErrNotExist):
		default:
			return fmt.Errorf("remove obsolete workspace selection: %w", err)
		}
	}
	if removed {
		return syscall.Fsync(w.dirFD)
	}
	return nil
}

func openOrInitWorkspace(ctx context.Context, stateDir string, getenv GetenvFunc) (*Workspace, error) {
	dirFD, _, err := openDirNoFollow(stateDir, true)
	if err == nil {
		return finishExistingOrPartialWorkspace(ctx, stateDir, dirFD, getenv)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	// State directory does not exist yet: validate ancestors and parent, run
	// pre-creation Git untracked check, stage the full initial layout in a
	// private sibling temp dir, and atomically publish it with RENAME_NOREPLACE.
	parentDir := filepath.Dir(stateDir)
	baseName := filepath.Base(stateDir)
	if err := validateSingleName(baseName); err != nil {
		return nil, err
	}
	parentFD, _, err := openDirNoFollow(parentDir, false)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(parentFD)

	if err := checkGitState(ctx, stateDir, getenv, false); err != nil {
		return nil, err
	}

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, fmt.Errorf("random staging suffix: %w", err)
	}
	stageName := ".gw.init." + hex.EncodeToString(rnd[:])
	stagePath := filepath.Join(parentDir, stageName)

	if err := stageInitialWorkspaceDir(parentFD, stageName); err != nil {
		_ = os.RemoveAll(stagePath)
		return nil, err
	}

	pubErr := renameNoReplaceAt(parentFD, stageName, parentFD, baseName)
	if pubErr != nil {
		_ = os.RemoveAll(stagePath)
		if errors.Is(pubErr, syscall.EEXIST) || errors.Is(pubErr, syscall.ENOTEMPTY) {
			// Another concurrent init published stateDir first; open and validate it.
			existingFD, _, openErr := openDirNoFollow(stateDir, true)
			if openErr != nil {
				return nil, openErr
			}
			return finishExistingOrPartialWorkspace(ctx, stateDir, existingFD, getenv)
		}
		return nil, fmt.Errorf("publish workspace directory %s: %w", stateDir, pubErr)
	}
	if err := syscall.Fsync(parentFD); err != nil {
		return nil, fmt.Errorf("fsync parent directory %s: %w", parentDir, err)
	}

	newFD, _, err := openDirNoFollow(stateDir, true)
	if err != nil {
		return nil, err
	}
	ws := &Workspace{
		Path:  stateDir,
		dirFD: newFD,
	}
	if err := checkGitState(ctx, stateDir, getenv, true); err != nil {
		_ = ws.Close()
		return nil, err
	}
	return ws, nil
}

func stageInitialWorkspaceDir(parentFD int, stageName string) error {
	if err := syscall.Mkdirat(parentFD, stageName, dirModePrivate); err != nil {
		return fmt.Errorf("create staging workspace directory: %w", err)
	}
	stageFD, err := openPrivateSubdir(parentFD, stageName)
	if err != nil {
		return err
	}
	defer syscall.Close(stageFD)

	if err := writeFileExclusiveAt(stageFD, lockFilename, nil); err != nil {
		return fmt.Errorf("create workspace lock: %w", err)
	}
	if err := writeFileExclusiveAt(stageFD, workspaceGitignore, []byte(workspaceIgnoreRules)); err != nil {
		return fmt.Errorf("create workspace .gitignore: %w", err)
	}
	gensFD, err := ensurePrivateSubdir(stageFD, gensDirName)
	if err != nil {
		return err
	}
	if err := syscall.Fsync(gensFD); err != nil {
		_ = syscall.Close(gensFD)
		return err
	}
	if err := syscall.Close(gensFD); err != nil {
		return err
	}
	if err := writeFileExclusiveAt(stageFD, formatFilename, []byte(formatMarker)); err != nil {
		return fmt.Errorf("create workspace format marker: %w", err)
	}
	return syscall.Fsync(stageFD)
}

// finishExistingOrPartialWorkspace handles an existing 0700 uid-owned directory:
//   - If it has our valid format marker: ensures lock, .gitignore, and gens/,
//     then verifies Git untracked + effective ignore.
//   - If it lacks a format marker: accepts ONLY a completely empty directory or
//     a strictly validated interrupted-init partial layout (containing only
//     valid private lock, gens, and/or .gitignore with "*\n"), completing
//     initialization under the lock. Any unrecognized file causes immediate
//     refusal without deleting or modifying anything.
func finishExistingOrPartialWorkspace(ctx context.Context, stateDir string, dirFD int, getenv GetenvFunc) (*Workspace, error) {
	ws := &Workspace{
		Path:  stateDir,
		dirFD: dirFD,
	}

	fmtErr := ws.verifyFormatMarker()
	if fmtErr == nil {
		// Run read-only Git tracked-index check BEFORE any lock creation or
		// layout repair so a rejected tracked .gitignore is never overwritten.
		if err := checkGitState(ctx, stateDir, getenv, false); err != nil {
			_ = ws.Close()
			return nil, err
		}
		if err := ws.ensureLayoutLockedOrExisting(ctx); err != nil {
			_ = ws.Close()
			return nil, err
		}
		if err := checkGitState(ctx, stateDir, getenv, true); err != nil {
			_ = ws.Close()
			return nil, err
		}
		if err := ws.migrateBearerCaches(ctx); err != nil {
			_ = ws.Close()
			return nil, err
		}
		return ws, nil
	}

	if err := ws.validateRecoverablePartialLayout(); err != nil {
		_ = ws.Close()
		return nil, rejectPath("%s is an unrecognized directory; refusing to modify it (choose a different %s)", stateDir, EnvDir)
	}
	if err := checkGitState(ctx, stateDir, getenv, false); err != nil {
		_ = ws.Close()
		return nil, err
	}
	if err := ws.initLayout(ctx); err != nil {
		_ = ws.Close()
		return nil, err
	}
	if err := checkGitState(ctx, stateDir, getenv, true); err != nil {
		_ = ws.Close()
		return nil, err
	}
	return ws, nil
}
