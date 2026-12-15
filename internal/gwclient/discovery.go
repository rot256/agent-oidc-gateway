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
	// BX_DIR is unset.
	DefaultStateDirName = ".bx"
)

var (
	// ErrWorkspaceNotFound indicates no .bx (or legacy .gw) workspace directory
	// was found up to the filesystem root or configured BX_CEILING_DIRECTORIES
	// (or BX_DIR does not exist yet).
	ErrWorkspaceNotFound = errors.New("workspace not found; run \"bx init\" to enroll")
	// ErrWorkspaceDisappeared indicates a discovered workspace candidate vanished
	// before it could be opened.
	ErrWorkspaceDisappeared = errors.New("discovered workspace disappeared")
)

type workspaceDisappearedError struct {
	path string
}

func (e *workspaceDisappearedError) Error() string {
	return fmt.Sprintf("discovered workspace %s disappeared before it could be opened; retry or run \"bx init\" to repair the workspace", e.path)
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

// inspectStateDirAtLevel checks a single directory for DefaultStateDirName
// (.bx) or LegacyStateDirName (.gw). If neither is seen, it rechecks .bx once
// at the same level before reporting absence so a concurrent .gw -> .bx
// migration between the two probes never causes callers to ascend into a
// parent workspace.
func inspectStateDirAtLevel(dir string) (candidate string, legacy bool, found bool, err error) {
	bxCand := filepath.Join(dir, DefaultStateDirName)
	_, lerr := os.Lstat(bxCand)
	if lerr == nil {
		return bxCand, false, true, nil
	}
	if !errors.Is(lerr, os.ErrNotExist) {
		return "", false, false, rejectPath("inspect %s: %v", bxCand, lerr)
	}
	if afterDiscoverBXMissHook != nil {
		afterDiscoverBXMissHook(dir)
	}
	gwCand := filepath.Join(dir, LegacyStateDirName)
	_, lerr = os.Lstat(gwCand)
	if lerr == nil {
		return gwCand, true, true, nil
	}
	if !errors.Is(lerr, os.ErrNotExist) {
		return "", false, false, rejectPath("inspect %s: %v", gwCand, lerr)
	}
	// Recheck .bx at the same level in case a concurrent migration renamed
	// .gw -> .bx between the initial .bx check and the .gw check.
	_, lerr = os.Lstat(bxCand)
	if lerr == nil {
		return bxCand, false, true, nil
	}
	if !errors.Is(lerr, os.ErrNotExist) {
		return "", false, false, rejectPath("inspect %s: %v", bxCand, lerr)
	}
	return "", false, false, nil
}

// walkForStateDir walks upward from startDir looking for DefaultStateDirName
// (.bx), falling back to LegacyStateDirName (.gw) at each level when .bx is
// absent. Directories listed in ceilings are never searched (neither when
// starting directly in a ceiling directory nor when ascending into one). If any
// entry exists at <dir>/.bx or <dir>/.gw (even a symlink, file, or bad
// directory), the walk stops immediately and returns it so callers never walk
// past a rejected candidate.
func walkForStateDir(startDir string, ceilings map[string]bool) (candidate string, legacy bool, found bool, err error) {
	dir := startDir
	for {
		if ceilings[dir] {
			return "", false, false, nil
		}
		cand, legacy, found, err := inspectStateDirAtLevel(dir)
		if err != nil || found {
			return cand, legacy, found, err
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", false, false, nil
		}
		dir = parent
	}
}

// afterDiscoverCandidateHook is a package-internal test hook invoked after
// walkForStateDir locates a candidate .gw path and before opening it, allowing
// deterministic testing of candidate-disappearance races.
var (
	afterDiscoverBXMissHook    func(dir string)
	afterDiscoverCandidateHook func(cand string)
)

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
		ws, err := openValidatedExistingWorkspace(envDir)
		if errors.Is(err, ErrWorkspaceNotFound) || errors.Is(err, ErrNotEnrolled) {
			if migratedErr := checkExplicitMigratedSibling(envDir); migratedErr != nil {
				return nil, migratedErr
			}
		}
		return ws, err
	}

	ceilings, err := ParseCeilingDirs(getenv(EnvCeilingDirs))
	if err != nil {
		return nil, err
	}
	startDir, err := resolveWorkingDir(cwd)
	if err != nil {
		return nil, err
	}

	cand, legacy, found, err := walkForStateDir(startDir, ceilings)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, ErrWorkspaceNotFound
	}
	const maxLegacyMigrationRetries = 3
	for attempt := 0; attempt < maxLegacyMigrationRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if afterDiscoverCandidateHook != nil {
			afterDiscoverCandidateHook(cand)
		}
		ws, err := openValidatedExistingWorkspace(cand)
		if err == nil {
			ws.Inherited = filepath.Dir(cand) != startDir
			ws.LegacyStateDir = legacy
			return ws, nil
		}
		if errors.Is(err, ErrWorkspaceNotFound) {
			if legacy && attempt+1 < maxLegacyMigrationRetries {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				nextCand, nextLegacy, nextFound, levelErr := inspectStateDirAtLevel(filepath.Dir(cand))
				if levelErr != nil {
					return nil, levelErr
				}
				if nextFound {
					cand, legacy = nextCand, nextLegacy
					continue
				}
			}
			return nil, &workspaceDisappearedError{path: cand}
		}
		return nil, err
	}
	return nil, &workspaceDisappearedError{path: cand}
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
		if isMissingOrEmptyDir(envDir) {
			if migratedErr := checkExplicitMigratedSibling(envDir); migratedErr != nil {
				return nil, migratedErr
			}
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

	cand, legacy, found, err := walkForStateDir(startDir, ceilings)
	if err != nil {
		return nil, err
	}
	own := filepath.Join(startDir, DefaultStateDirName)
	const maxLegacyMigrationRetries = 3
	for attempt := 0; attempt < maxLegacyMigrationRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !found || cand == own {
			return openOrInitWorkspace(ctx, own)
		}
		ws, err := openInheritedWorkspace(cand)
		if errors.Is(err, errNoInheritedWorkspace) {
			if legacy && attempt+1 < maxLegacyMigrationRetries {
				nextCand, nextLegacy, nextFound, levelErr := inspectStateDirAtLevel(filepath.Dir(cand))
				if levelErr != nil {
					return nil, levelErr
				}
				if nextFound && nextCand != cand {
					cand, legacy = nextCand, nextLegacy
					continue
				}
			}
			return openOrInitWorkspace(ctx, own)
		}
		if err == nil {
			ws.Inherited = filepath.Dir(cand) != startDir
			ws.LegacyStateDir = legacy
		}
		return ws, err
	}
	return openOrInitWorkspace(ctx, own)
}

// errNoInheritedWorkspace: the .gw found in a parent directory is gone, or
// holds only an empty or interrupted initial layout, so it has no enrollment.
var errNoInheritedWorkspace = errors.New("no workspace in the parent directory")

// openInheritedWorkspace opens a .gw found in a parent directory for gw init
// without creating, repairing or otherwise modifying anything in it. It
// returns errNoInheritedWorkspace when the directory is missing or empty,
// returns the workspace when it holds an enrolled identity, and refuses any
// non-empty incomplete or unrecognized directory.
func openInheritedWorkspace(stateDir string) (*Workspace, error) {
	dirFD, _, err := openDirNoFollow(stateDir, true)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errNoInheritedWorkspace
	}
	if err != nil {
		return nil, err
	}
	ws := &Workspace{Path: stateDir, Inherited: true, dirFD: dirFD}
	empty, err := ws.isEmptyDir()
	if err != nil {
		_ = ws.Close()
		return nil, err
	}
	if empty {
		_ = ws.Close()
		return nil, errNoInheritedWorkspace
	}
	enrolled, err := ws.hasEnrolledLayout()
	if err != nil {
		_ = ws.Close()
		return nil, err
	}
	if !enrolled {
		rejectErr := ws.rejectNonWorkspaceDirError()
		_ = ws.Close()
		return nil, rejectErr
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
	empty, err := ws.isEmptyDir()
	if err != nil {
		_ = ws.Close()
		return nil, err
	}
	if empty {
		_ = ws.Close()
		return nil, ErrNotEnrolled
	}
	complete, err := ws.hasCompleteLayout()
	if err != nil {
		_ = ws.Close()
		return nil, err
	}
	if !complete {
		rejectErr := ws.rejectNonWorkspaceDirError()
		_ = ws.Close()
		return nil, rejectErr
	}
	return ws, nil
}

func openOrInitWorkspace(ctx context.Context, stateDir string) (*Workspace, error) {
	dirFD, _, err := openDirNoFollow(stateDir, true)
	if err == nil {
		ws := &Workspace{Path: stateDir, dirFD: dirFD}
		if ok, checkErr := ws.hasCompleteLayout(); checkErr == nil && ok {
			return ws, nil
		}
		_ = ws.Close()
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	// State directory does not exist yet or is empty: always serialize on the
	// parent directory lock, stage the complete layout in a private sibling
	// directory, and publish atomically via rename (never building in place).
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
	// inspecting or modifying stateDir.
	if err := verifyDirPathMatchesStat(parentDir, false, parentSt, false); err != nil {
		return nil, err
	}

	replaceEmpty := false
	existingFD, _, openErr := openDirNoFollow(stateDir, true)
	if openErr == nil {
		ws := &Workspace{Path: stateDir, dirFD: existingFD}
		complete, checkErr := ws.hasCompleteLayout()
		if checkErr != nil {
			_ = ws.Close()
			return nil, checkErr
		}
		if complete {
			return ws, nil
		}
		empty, emptyErr := ws.isEmptyDir()
		if emptyErr != nil {
			_ = ws.Close()
			return nil, emptyErr
		}
		if !empty {
			rejectErr := ws.rejectNonWorkspaceDirError()
			_ = ws.Close()
			return nil, rejectErr
		}
		_ = ws.Close()
		replaceEmpty = true
	} else if !errors.Is(openErr, os.ErrNotExist) {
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

	renamed, mismatch, pubErr := publishStageDirAt(parentFD, parentDir, stateDir, stageName, stageSt, replaceEmpty)
	if !renamed {
		if mismatch {
			staged.Close()
			return nil, pubErr
		}
		cleanupStage()
		return nil, fmt.Errorf("publish workspace directory %s: %w", stateDir, pubErr)
	}
	staged.Close()
	if err := fsyncParentDirFunc(parentFD); err != nil {
		return nil, fmt.Errorf("fsync parent directory %s: %w", parentDir, err)
	}
	if pubErr != nil {
		return nil, pubErr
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
		return wrapCommitStep(commitStepCreateWorkspaceLock, fmt.Errorf("create workspace lock: %w", err))
	}

	gensFD, gensSt, err := createPrivateSubdirExclusive(st.stageFD, stageDir, gensDirName)
	if err != nil {
		return wrapCommitStep(commitStepCreateGensDir, fmt.Errorf("create gens directory: %w", err))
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
		return wrapCommitStep(commitStepWriteFormatMarker, fmt.Errorf("create workspace format marker: %w", err))
	}
	return fsyncDirFunc(st.stageFD)
}
