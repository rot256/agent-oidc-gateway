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
	// ErrWorkspaceDisappeared indicates a discovered .gw candidate vanished
	// before it could be opened.
	ErrWorkspaceDisappeared = errors.New("discovered workspace disappeared")
)

type workspaceDisappearedError struct {
	path string
}

func (e *workspaceDisappearedError) Error() string {
	return fmt.Sprintf("discovered workspace %s disappeared before it could be opened; retry or run \"gw init\" to repair the workspace", e.path)
}

func (e *workspaceDisappearedError) Unwrap() error            { return ErrWorkspaceDisappeared }
func (e *workspaceDisappearedError) hasRemediationHint() bool { return true }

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
			return nil, safeError(fmt.Sprintf("%s entries must be clean absolute paths", EnvCeilingDirs))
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
// If a candidate exists and fails any security or format check, discovery fails
// immediately without continuing upward.
func DiscoverExisting(ctx context.Context, cwd string, getenv GetenvFunc) (*Workspace, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	getenv = defaultGetenv(getenv)
	if envDir := getenv(EnvDir); envDir != "" {
		if err := validateCleanAbsPath(envDir); err != nil {
			return nil, safeWrap(fmt.Sprintf("%s must be a clean absolute path", EnvDir), err)
		}
		return openValidatedExistingWorkspace(envDir)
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
	ws, err := openValidatedExistingWorkspace(cand)
	if err != nil {
		if errors.Is(err, ErrWorkspaceNotFound) {
			return nil, &workspaceDisappearedError{path: cand}
		}
		return nil, err
	}
	ws.Inherited = filepath.Dir(cand) != startDir
	return ws, nil
}

// ResolveForInit locates an existing gw workspace (using GW_DIR or upward .gw
// walk respecting GW_CEILING_DIRECTORIES, marking one found in a parent
// directory as Inherited) or atomically stages and publishes a new 0700
// workspace at GW_DIR / <cwd>/.gw. A .gw in a parent directory is never
// modified: one with a valid layout is returned as is, and one with an empty
// or interrupted layout is passed over for <cwd>/.gw. It refuses rejected or
// unrecognized directories without deleting or modifying anything, and never
// walks past a rejected candidate.
func ResolveForInit(ctx context.Context, cwd string, getenv GetenvFunc) (*Workspace, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	getenv = defaultGetenv(getenv)
	if envDir := getenv(EnvDir); envDir != "" {
		if err := validateCleanAbsPath(envDir); err != nil {
			return nil, safeWrap(fmt.Sprintf("%s must be a clean absolute path", EnvDir), err)
		}
		return openOrInitWorkspace(ctx, envDir)
	}

	ceilings, err := ParseCeilingDirs(getenv(EnvCeilingDirs))
	if err != nil {
		return nil, err
	}
	startDir, err := resolveWorkingDir(cwd)
	if err != nil {
		return nil, err
	}
	if ceilings[startDir] {
		return nil, rejectPath("working directory %s is excluded by %s; set %s to enroll", startDir, EnvCeilingDirs, EnvDir)
	}

	cand, found, err := walkForStateDir(startDir, ceilings)
	if err != nil {
		return nil, err
	}
	own := filepath.Join(startDir, DefaultStateDirName)
	if !found || cand == own {
		return openOrInitWorkspace(ctx, own)
	}
	ws, err := openInheritedWorkspace(cand)
	if errors.Is(err, errNoInheritedWorkspace) {
		return openOrInitWorkspace(ctx, own)
	}
	return ws, err
}

// errNoInheritedWorkspace: the .gw found in a parent directory is gone, or
// holds only an empty or interrupted initial layout, so it has no enrollment.
var errNoInheritedWorkspace = errors.New("no workspace in the parent directory")

// openInheritedWorkspace opens a .gw found in a parent directory for gw init
// without creating, repairing or otherwise modifying anything in it. It
// returns errNoInheritedWorkspace when the directory cannot hold an
// enrollment, and refuses an unrecognized directory.
func openInheritedWorkspace(stateDir string) (*Workspace, error) {
	dirFD, _, err := openDirNoFollow(stateDir, true)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errNoInheritedWorkspace
	}
	if err != nil {
		return nil, err
	}
	ws := &Workspace{Path: stateDir, Inherited: true, dirFD: dirFD}
	fmtErr := ws.verifyFormatMarker()
	if fmtErr == nil {
		hasLock, lockErr := ws.hasLockEntry()
		if lockErr == nil && !hasLock && ws.validateProvablyEmptyFormattedLayout() == nil {
			_ = ws.Close()
			return nil, errNoInheritedWorkspace
		}
		return ws, nil
	}
	if errors.Is(fmtErr, errMissingFormatMarker) && ws.validateRecoverablePartialLayout() == nil {
		_ = ws.Close()
		return nil, errNoInheritedWorkspace
	}
	_ = ws.Close()
	if errors.Is(fmtErr, errMissingFormatMarker) {
		return nil, rejectPath("%s is an unrecognized directory; refusing to modify it (choose a different %s)", stateDir, EnvDir)
	}
	return nil, fmtErr
}

func openValidatedExistingWorkspace(stateDir string) (*Workspace, error) {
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
	fmtErr := ws.verifyFormatMarker()
	if fmtErr == nil {
		hasLock, lockErr := ws.hasLockEntry()
		if lockErr == nil && !hasLock && ws.validateProvablyEmptyFormattedLayout() == nil {
			_ = ws.Close()
			return nil, ErrNotEnrolled
		}
		return ws, nil
	}
	if errors.Is(fmtErr, errMissingFormatMarker) && ws.validateRecoverablePartialLayout() == nil {
		_ = ws.Close()
		return nil, ErrNotEnrolled
	}
	_ = ws.Close()
	return nil, fmtErr
}

func openOrInitWorkspace(ctx context.Context, stateDir string) (*Workspace, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		ws, err := openOrInitWorkspaceOnce(ctx, stateDir)
		if errors.Is(err, errWorkspaceRemoved) {
			continue
		}
		return ws, err
	}
}

func openOrInitWorkspaceOnce(ctx context.Context, stateDir string) (*Workspace, error) {
	dirFD, _, err := openDirNoFollow(stateDir, true)
	if err == nil {
		return finishExistingOrPartialWorkspace(ctx, stateDir, dirFD)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	// State directory does not exist yet: validate ancestors and parent, stage
	// the full initial layout in a private sibling temp dir, and atomically
	// publish it with RENAME_NOREPLACE.
	parentDir := filepath.Dir(stateDir)
	baseName := filepath.Base(stateDir)
	if err := validateSingleName(baseName); err != nil {
		return nil, err
	}
	parentFD, parentSt, err := openDirNoFollow(parentDir, false)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(parentFD)

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, fmt.Errorf("random staging suffix: %w", err)
	}
	stageName := ".gw.init." + hex.EncodeToString(rnd[:])
	stagePath := filepath.Join(parentDir, stageName)

	created, err := stageInitialWorkspaceDir(parentFD, parentSt, parentDir, stageName, baseName)
	if err != nil {
		_ = os.RemoveAll(stagePath)
		return nil, err
	}

	pubErr := renameNoReplaceAt(parentFD, stageName, parentFD, baseName)
	if pubErr != nil {
		_ = os.RemoveAll(stagePath)
		if errors.Is(pubErr, syscall.EEXIST) || errors.Is(pubErr, syscall.ENOTEMPTY) {
			// Another concurrent init published stateDir first; open and validate it.
			existingFD, _, openErr := openDirNoFollow(stateDir, true)
			if errors.Is(openErr, os.ErrNotExist) {
				return nil, errWorkspaceRemoved
			}
			if openErr != nil {
				return nil, openErr
			}
			return finishExistingOrPartialWorkspace(ctx, stateDir, existingFD)
		}
		return nil, fmt.Errorf("publish workspace directory %s: %w", stateDir, pubErr)
	}
	if err := syscall.Fsync(parentFD); err != nil {
		return nil, fmt.Errorf("fsync parent directory %s: %w", parentDir, err)
	}

	newFD, newSt, err := openDirNoFollow(stateDir, true)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errWorkspaceRemoved
	}
	if err != nil {
		return nil, err
	}
	created.valid = sameFileID(newSt, created.dir)
	return &Workspace{
		Path:    stateDir,
		created: created,
		dirFD:   newFD,
	}, nil
}

func stageInitialWorkspaceDir(parentFD int, parentSt syscall.Stat_t, parentDir, stageName, baseName string) (createdWorkspace, error) {
	if err := syscall.Mkdirat(parentFD, stageName, dirModePrivate); err != nil {
		return createdWorkspace{}, fmt.Errorf("create staging workspace directory: %w", err)
	}
	stageFD, err := openPrivateSubdir(parentFD, stageName)
	if err != nil {
		return createdWorkspace{}, err
	}
	defer syscall.Close(stageFD)

	var dirSt syscall.Stat_t
	if err := syscall.Fstat(stageFD, &dirSt); err != nil {
		return createdWorkspace{}, fmt.Errorf("stat staging workspace directory: %w", err)
	}

	if err := writeFileExclusiveAt(stageFD, lockFilename, nil); err != nil {
		return createdWorkspace{}, fmt.Errorf("create workspace lock: %w", err)
	}
	var lockSt unix.Stat_t
	if err := unix.Fstatat(stageFD, lockFilename, &lockSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return createdWorkspace{}, fmt.Errorf("stat workspace lock: %w", err)
	}

	gensFD, err := ensurePrivateSubdir(stageFD, gensDirName)
	if err != nil {
		return createdWorkspace{}, err
	}
	var gensSt syscall.Stat_t
	if err := syscall.Fstat(gensFD, &gensSt); err != nil {
		_ = syscall.Close(gensFD)
		return createdWorkspace{}, fmt.Errorf("stat workspace gens directory: %w", err)
	}
	if err := syscall.Fsync(gensFD); err != nil {
		_ = syscall.Close(gensFD)
		return createdWorkspace{}, err
	}
	if err := syscall.Close(gensFD); err != nil {
		return createdWorkspace{}, err
	}
	if err := writeFileExclusiveAt(stageFD, formatFilename, []byte(formatMarker)); err != nil {
		return createdWorkspace{}, fmt.Errorf("create workspace format marker: %w", err)
	}
	var fmtSt unix.Stat_t
	if err := unix.Fstatat(stageFD, formatFilename, &fmtSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return createdWorkspace{}, fmt.Errorf("stat workspace format marker: %w", err)
	}
	if err := syscall.Fsync(stageFD); err != nil {
		return createdWorkspace{}, err
	}
	return createdWorkspace{
		parentDir: parentDir,
		baseName:  baseName,
		parent:    fileIDFromStat(parentSt),
		dir:       fileIDFromStat(dirSt),
		gens:      fileIDFromStat(gensSt),
		format:    fileIDFromUnixStat(fmtSt),
		lock:      fileIDFromUnixStat(lockSt),
	}, nil
}

// finishExistingOrPartialWorkspace handles an existing 0700 uid-owned directory:
//   - If it has our valid format marker: ensures lock and gens/.
//   - If it lacks a format marker: accepts ONLY a completely empty directory or
//     a strictly validated interrupted-init partial layout (containing only
//     valid private lock, gens, and/or init temp files), completing
//     initialization under the lock. Any unrecognized file causes immediate
//     refusal without deleting or modifying anything.
func finishExistingOrPartialWorkspace(ctx context.Context, stateDir string, dirFD int) (*Workspace, error) {
	ws := &Workspace{
		Path:  stateDir,
		dirFD: dirFD,
	}

	if ws.verifyFormatMarker() == nil {
		if err := ws.ensureLayoutLockedOrExisting(ctx); err != nil {
			_ = ws.Close()
			return nil, err
		}
		return ws, nil
	}

	if err := ws.validateRecoverablePartialLayout(); err != nil {
		_ = ws.Close()
		return nil, rejectPath("%s is an unrecognized directory; refusing to modify it (choose a different %s)", stateDir, EnvDir)
	}
	if err := ws.initLayout(ctx); err != nil {
		_ = ws.Close()
		return nil, err
	}
	return ws, nil
}
