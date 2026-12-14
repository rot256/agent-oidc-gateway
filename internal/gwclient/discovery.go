package gwclient

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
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
	isEmpty, err := ws.classifyFormatAndEmpty()
	if err != nil {
		_ = ws.Close()
		if errors.Is(err, errMissingFormatMarker) {
			return nil, rejectPath("%s is an unrecognized directory; refusing to modify it (choose a different %s)", stateDir, EnvDir)
		}
		return nil, err
	}
	if isEmpty {
		_ = ws.Close()
		return nil, errNoInheritedWorkspace
	}
	return ws, nil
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
	isEmpty, err := ws.classifyFormatAndEmpty()
	if err != nil {
		_ = ws.Close()
		return nil, err
	}
	if isEmpty {
		_ = ws.Close()
		return nil, ErrNotEnrolled
	}
	return ws, nil
}

func openOrInitWorkspace(ctx context.Context, stateDir string) (*Workspace, error) {
	dirFD, _, err := openDirNoFollow(stateDir, true)
	if err == nil {
		ws := &Workspace{Path: stateDir, dirFD: dirFD}
		if ws.verifyFormatMarker() == nil {
			if hasLock, lockErr := ws.hasValidLockFile(); lockErr == nil && hasLock {
				if gensFD, gensErr := openPrivateSubdir(ws.dirFD, gensDirName); gensErr == nil {
					_ = syscall.Close(gensFD)
					return ws, nil
				}
			}
		}
		_ = ws.Close()
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	// State directory does not exist yet or has an incomplete layout: serialize
	// on the parent directory lock so ResolveForInit never races with an
	// in-flight in-memory enrollment on a missing or pre-created directory.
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

	parentLock, err := acquireParentDirLock(ctx, parentFD, parentDir)
	if err != nil {
		return nil, err
	}
	parentUnlocked := false
	unlockParent := func() {
		if !parentUnlocked {
			parentUnlocked = true
			_ = parentLock.Unlock()
		}
	}
	defer unlockParent()

	// Validate that parentDir still refers to the locked descriptor before
	// inspecting or modifying stateDir (prevents redirecting into a replacement
	// project if parentDir moved while we waited on parentLock).
	if err := verifyDirPathMatchesStat(parentDir, false, parentSt, false); err != nil {
		return nil, err
	}

	// Recheck stateDir under the parent directory lock before staging so
	// concurrent Init / ResolveForInit calls serialize cleanly.
	existingFD, _, openErr := openDirNoFollow(stateDir, true)
	if openErr == nil {
		return finishExistingOrPartialWorkspace(ctx, stateDir, existingFD)
	}
	if !errors.Is(openErr, os.ErrNotExist) {
		return nil, openErr
	}

	stageName, stageFD, stageSt, err := createPrivateStageDir(parentFD, parentDir)
	if err != nil {
		return nil, err
	}
	staged := newStagedTree(stageName, stageFD, stageSt)
	defer staged.Close()
	cleanupStage := func() {
		_ = removeStageDirFunc(parentFD, staged)
		staged.Close()
	}

	if err := initStageLayoutTracked(staged, filepath.Join(parentDir, stageName)); err != nil {
		cleanupStage()
		return nil, err
	}

	mismatch, pubErr := publishStageDirAt(parentFD, parentDir, stateDir, stageName, stageSt)
	if pubErr != nil {
		if mismatch {
			staged.Close()
			return nil, pubErr
		}
		cleanupStage()
		if errors.Is(pubErr, syscall.EEXIST) || errors.Is(pubErr, syscall.ENOTEMPTY) {
			existingFD, _, openErr := openDirNoFollow(stateDir, true)
			if openErr != nil {
				return nil, openErr
			}
			return finishExistingOrPartialWorkspace(ctx, stateDir, existingFD)
		}
		return nil, fmt.Errorf("publish workspace directory %s: %w", stateDir, pubErr)
	}
	staged.Close()
	if err := fsyncParentDirFunc(parentFD); err != nil {
		return nil, fmt.Errorf("fsync parent directory %s: %w", parentDir, err)
	}
	unlockParent()

	newFD, _, err := openDirNoFollow(stateDir, true)
	if err != nil {
		return nil, err
	}
	return &Workspace{
		Path:  stateDir,
		dirFD: newFD,
	}, nil
}

func initStageLayoutTracked(st *stagedTree, stageDir string) error {
	lockSt, lockCreated, err := writeFileExclusiveStatAt(st.stageFD, lockFilename, nil)
	if lockCreated {
		st.rootFiles = append(st.rootFiles, newTrackedEntry(lockFilename, lockSt))
	}
	if err != nil {
		return fmt.Errorf("create workspace lock: %w", err)
	}

	gensFD, gensSt, err := createPrivateSubdirExclusive(st.stageFD, stageDir, gensDirName)
	if err != nil {
		return fmt.Errorf("create gens directory: %w", err)
	}
	st.gensFD = gensFD
	st.gensSt = gensSt
	st.hasGens = true
	if err := fsyncDirFunc(gensFD); err != nil {
		return err
	}

	formatSt, formatCreated, err := writeFileExclusiveStatAt(st.stageFD, formatFilename, []byte(formatMarker))
	if formatCreated {
		st.rootFiles = append(st.rootFiles, newTrackedEntry(formatFilename, formatSt))
	}
	if err != nil {
		return fmt.Errorf("create workspace format marker: %w", err)
	}
	return fsyncDirFunc(st.stageFD)
}

// finishExistingOrPartialWorkspace handles an existing 0700 uid-owned directory:
//   - If it has our valid format marker: ensures lock and gens/.
//   - If it lacks a format marker: accepts ONLY a completely empty directory or
//     a strictly validated interrupted-init partial layout (containing only
//     valid private lock, gens, and/or init temp files), completing
//     initialization under the lock. If another concurrent init completed
//     formatting between the missing-marker check and the partial scan, it
//     rechecks the format marker once before refusing. Any unrecognized file
//     causes immediate refusal without deleting or modifying anything.
func finishExistingOrPartialWorkspace(ctx context.Context, stateDir string, dirFD int) (*Workspace, error) {
	ws := &Workspace{
		Path:  stateDir,
		dirFD: dirFD,
	}

	fmtErr := ws.verifyFormatMarker()
	if fmtErr == nil {
		if err := ws.ensureLayoutLockedOrExisting(ctx); err != nil {
			_ = ws.Close()
			return nil, err
		}
		return ws, nil
	}
	if !errors.Is(fmtErr, errMissingFormatMarker) {
		_ = ws.Close()
		return nil, fmtErr
	}
	if afterVerifyMissingFormatHook != nil {
		afterVerifyMissingFormatHook(ws.Path)
	}
	if err := ws.validateRecoverablePartialLayout(); err != nil {
		// Another concurrent init may have finished formatting/enrolling this
		// pre-created directory before our partial scan ran.
		if ws.verifyFormatMarker() == nil {
			if err := ws.ensureLayoutLockedOrExisting(ctx); err != nil {
				_ = ws.Close()
				return nil, err
			}
			return ws, nil
		}
		_ = ws.Close()
		return nil, rejectPath("%s is an unrecognized directory; refusing to modify it (choose a different %s)", stateDir, EnvDir)
	}
	if err := ws.initLayout(ctx); err != nil {
		_ = ws.Close()
		return nil, err
	}
	return ws, nil
}
