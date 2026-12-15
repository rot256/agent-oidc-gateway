package gwclient

import (
	"context"
	"crypto/mldsa"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

var (
	// ErrMigrationTargetExists reports that a .bx workspace already exists at
	// the migration destination alongside .gw so bx migrate-workspace refused
	// to overwrite it.
	ErrMigrationTargetExists = errors.New("target .bx workspace already exists")
	// ErrAlreadyMigrated reports that the workspace is already at .bx (with no
	// legacy .gw remaining).
	ErrAlreadyMigrated = errors.New("workspace is already migrated")
	// ErrWorkspaceBusy reports that the workspace lock is held by another
	// process and could not be acquired within migrateLockTimeout.
	ErrWorkspaceBusy = errors.New("workspace is locked by another process")
)

// migrateLockTimeout bounds how long MigrateWorkspace waits for the workspace
// exclusive lock before failing with ErrWorkspaceBusy. Overridable in tests.
var migrateLockTimeout = 250 * time.Millisecond

// Test hooks for exercising migration crash/failure interleavings.
var (
	migrateAfterRenameHook  func()
	migrateUpdateRecordHook = func(w *Workspace, genID string, privKey *mldsa.PrivateKey, rec GenerationRecord) (*LoadedGeneration, error) {
		return w.updateGenerationRecordLocked(genID, privKey, rec)
	}
)

// MigrateResult describes a completed .gw -> .bx workspace migration.
type MigrateResult struct {
	FromPath         string
	ToPath           string
	Generation       string
	ExplicitSelector bool
}

// isMissingOrEmptyDir reports whether path does not exist or is a validated
// empty private directory.
func isMissingOrEmptyDir(path string) bool {
	fd, _, err := openDirNoFollow(path, true)
	if errors.Is(err, os.ErrNotExist) {
		return true
	}
	if err != nil {
		return false
	}
	ws := &Workspace{Path: path, dirFD: fd}
	empty, emptyErr := ws.isEmptyDir()
	_ = ws.Close()
	return emptyErr == nil && empty
}

// checkExplicitMigratedSibling checks whether an explicit BX_DIR/GW_DIR path
// naming a missing or empty legacy .gw directory has a sibling .bx workspace.
// If the sibling .bx holds an enrolled identity, it returns
// workspaceMigratedError so commands and auto-enrollment never enroll a second
// identity at the stale .gw path. Any access, I/O, or invalid-layout error
// inspecting sibling .bx is propagated rather than treated as permission to
// enroll.
func checkExplicitMigratedSibling(envDir string) error {
	if filepath.Base(envDir) != LegacyStateDirName {
		return nil
	}
	siblingBX := filepath.Join(filepath.Dir(envDir), DefaultStateDirName)
	ws, err := openValidatedExistingWorkspace(siblingBX)
	if err != nil {
		if errors.Is(err, ErrWorkspaceNotFound) {
			return nil
		}
		if errors.Is(err, ErrNotEnrolled) {
			// openValidatedExistingWorkspace returns ErrNotEnrolled for an
			// empty directory; an empty sibling .bx holds no migrated identity.
			return nil
		}
		return fmt.Errorf("inspect sibling workspace %s: %w", siblingBX, err)
	}
	defer func() { _ = ws.Close() }()
	enrolled, enrollErr := ws.hasEnrolledLayout()
	if enrollErr != nil {
		return fmt.Errorf("inspect sibling workspace %s: %w", siblingBX, enrollErr)
	}
	if enrolled {
		return &workspaceMigratedError{oldPath: envDir, newPath: siblingBX}
	}
	empty, emptyErr := ws.isEmptyDir()
	if emptyErr != nil {
		return fmt.Errorf("inspect sibling workspace %s: %w", siblingBX, emptyErr)
	}
	if !empty {
		return fmt.Errorf("inspect sibling workspace %s: %w", siblingBX, ws.rejectNonWorkspaceDirError())
	}
	return nil
}

// MigrateWorkspace atomically renames a legacy .gw workspace directory to .bx
// under the parent directory lock and workspace exclusive lock, refusing if
// .bx already exists or if another process holds the workspace lock.
//
// The no-replace rename is the single atomic commit point: because the
// workspace loader accepts the verified sibling .gw -> .bx path swap directly,
// updating record.json and removing stale cached aws-config after the rename
// are best-effort optimizations whose failure cannot make the identity
// unusable.
func MigrateWorkspace(ctx context.Context, cwd string, getenv GetenvFunc) (MigrateResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return MigrateResult{}, err
	}
	getenv = defaultGetenv(getenv)

	var src, dst string
	explicit := false
	if envDir := getenv(EnvDir); envDir != "" {
		explicit = true
		if err := validateCleanAbsPath(envDir); err != nil {
			return MigrateResult{}, safeWrap(fmt.Sprintf("%s must be a clean absolute path", EnvDir), err)
		}
		if filepath.Base(envDir) == DefaultStateDirName {
			if ws, err := openValidatedExistingWorkspace(envDir); err == nil {
				_ = ws.Close()
				return MigrateResult{}, withHint(safeWrap(
					fmt.Sprintf("workspace at %s is already migrated", envDir),
					ErrAlreadyMigrated,
				))
			}
		}
		if filepath.Base(envDir) != LegacyStateDirName {
			return MigrateResult{}, safeWrap(
				fmt.Sprintf("%s points to %s, not a legacy %s workspace; unset %s to migrate a %s directory",
					EnvDir, envDir, LegacyStateDirName, EnvDir, LegacyStateDirName),
				ErrPathRejected,
			)
		}
		src = envDir
		dst = filepath.Join(filepath.Dir(envDir), DefaultStateDirName)
	} else {
		ceilings, err := ParseCeilingDirs(getenv(EnvCeilingDirs))
		if err != nil {
			return MigrateResult{}, err
		}
		startDir, err := resolveWorkingDir(cwd)
		if err != nil {
			return MigrateResult{}, err
		}
		cand, legacy, found, err := walkForStateDir(startDir, ceilings)
		if err != nil {
			return MigrateResult{}, err
		}
		if !found {
			return MigrateResult{}, safeWrap(
				fmt.Sprintf("no legacy %s workspace found", LegacyStateDirName),
				ErrWorkspaceNotFound,
			)
		}
		if !legacy {
			siblingGW := filepath.Join(filepath.Dir(cand), LegacyStateDirName)
			if _, lerr := os.Lstat(siblingGW); lerr == nil {
				return MigrateResult{}, safeWrap(
					fmt.Sprintf("cannot migrate %s: %s already exists", siblingGW, cand),
					ErrMigrationTargetExists,
				)
			}
			return MigrateResult{}, withHint(safeWrap(
				fmt.Sprintf("workspace at %s is already migrated", cand),
				ErrAlreadyMigrated,
			))
		}
		src = cand
		dst = filepath.Join(filepath.Dir(cand), DefaultStateDirName)
	}

	parentDir := filepath.Dir(src)
	parentFD, parentSt, err := openDirNoFollow(parentDir, false)
	if err != nil {
		return MigrateResult{}, err
	}
	defer syscall.Close(parentFD)

	parentLock, err := acquireParentDirLock(ctx, parentFD, parentDir)
	if err != nil {
		return MigrateResult{}, err
	}
	defer parentLock.Unlock()

	if err := verifyDirPathMatchesStat(parentDir, false, parentSt, false); err != nil {
		return MigrateResult{}, err
	}

	var srcSt unix.Stat_t
	srcStatErr := fstatatFunc(parentFD, LegacyStateDirName, &srcSt, unix.AT_SYMLINK_NOFOLLOW)
	var dstSt unix.Stat_t
	dstStatErr := fstatatFunc(parentFD, DefaultStateDirName, &dstSt, unix.AT_SYMLINK_NOFOLLOW)

	if errors.Is(srcStatErr, syscall.ENOENT) && dstStatErr == nil {
		if existing, oerr := openValidatedExistingWorkspace(dst); oerr == nil {
			_ = existing.Close()
			msg := fmt.Sprintf("workspace at %s is already migrated", dst)
			if explicit {
				msg = fmt.Sprintf("workspace at %s is already migrated; set %s=%s and unset GW_DIR, or unset both to use discovery", dst, EnvDir, dst)
			}
			return MigrateResult{}, withHint(safeWrap(msg, ErrAlreadyMigrated))
		}
		return MigrateResult{}, safeWrap(
			fmt.Sprintf("no legacy %s workspace at %s", LegacyStateDirName, src),
			ErrWorkspaceNotFound,
		)
	}
	if dstStatErr == nil {
		return MigrateResult{}, safeWrap(
			fmt.Sprintf("cannot migrate %s: %s already exists", src, dst),
			ErrMigrationTargetExists,
		)
	}
	if !errors.Is(dstStatErr, syscall.ENOENT) {
		return MigrateResult{}, fmt.Errorf("inspect %s: %w", dst, dstStatErr)
	}

	ws, err := openValidatedExistingWorkspace(src)
	if err != nil {
		return MigrateResult{}, err
	}
	defer ws.Close()

	lockCtx, cancel := context.WithTimeout(ctx, migrateLockTimeout)
	wsLock, err := ws.LockExclusiveContext(lockCtx)
	cancel()
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return MigrateResult{}, ctxErr
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return MigrateResult{}, safeWrap(
				fmt.Sprintf("workspace at %s is locked by another process; wait for other commands to finish and retry", src),
				ErrWorkspaceBusy,
			)
		}
		return MigrateResult{}, err
	}
	defer wsLock.Unlock()

	var loaded *LoadedGeneration
	curID, err := ws.CurrentGenerationID()
	switch {
	case err == nil:
		loaded, err = ws.loadGenerationFilesLocked(curID)
		if err != nil {
			return MigrateResult{}, err
		}
	case errors.Is(err, ErrNotEnrolled):
		curID = ""
	default:
		return MigrateResult{}, err
	}

	if err := renameNoReplaceAt(parentFD, LegacyStateDirName, parentFD, DefaultStateDirName); err != nil {
		if errors.Is(err, syscall.EEXIST) {
			return MigrateResult{}, safeWrap(
				fmt.Sprintf("cannot migrate %s: %s already exists", src, dst),
				ErrMigrationTargetExists,
			)
		}
		return MigrateResult{}, fmt.Errorf("rename %s to %s: %w", src, dst, err)
	}
	if migrateAfterRenameHook != nil {
		migrateAfterRenameHook()
	}

	parentSyncErr := fsyncParentDirFunc(parentFD)

	// From this point on, the workspace is already at dst and fully usable:
	// rewriting record.json, dropping stale aws-config, and syncing ws.dirFD
	// are purely best-effort optimizations; failures here are harmless.
	ws.Path = dst
	ws.LegacyStateDir = false
	if loaded != nil {
		_, _ = migrateUpdateRecordHook(ws, loaded.ID, loaded.PrivateKey, loaded.Record)
		if genFD, gerr := ws.openGenerationDir(loaded.ID); gerr == nil {
			if cfgFD, cerr := openPrivateSubdir(genFD, cfgDirName); cerr == nil {
				_ = unix.Unlinkat(cfgFD, awsConfigFilename, 0)
				_ = fsyncDirFunc(cfgFD)
				_ = syscall.Close(cfgFD)
			}
			_ = syscall.Close(genFD)
		}
	}
	_ = fsyncDirFunc(ws.dirFD)

	res := MigrateResult{
		FromPath:         src,
		ToPath:           dst,
		Generation:       curID,
		ExplicitSelector: explicit,
	}
	if parentSyncErr != nil {
		msg := fmt.Sprintf("workspace migrated from %s to %s, but syncing parent directory %s failed (durability uncertain); verify with \"bx status\"", src, dst, parentDir)
		if explicit {
			msg += fmt.Sprintf("; set %s=%s and unset GW_DIR, or unset both to use discovery", EnvDir, dst)
		}
		return res, withHint(safeWrap(msg, fmt.Errorf("%w: %w", ErrDurabilityUncertain, parentSyncErr)))
	}
	return res, nil
}
