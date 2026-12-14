package gwclient

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

var (
	// ErrMigrationTargetExists reports that a .bx workspace already exists at
	// the migration destination so bx migrate-workspace refused to overwrite it.
	ErrMigrationTargetExists = errors.New("target .bx workspace already exists")
	// ErrWorkspaceBusy reports that the workspace lock is held by another
	// process and could not be acquired within migrateLockTimeout.
	ErrWorkspaceBusy = errors.New("workspace is locked by another process")
)

// migrateLockTimeout bounds how long MigrateWorkspace waits for the workspace
// exclusive lock before failing with ErrWorkspaceBusy. Overridable in tests.
var migrateLockTimeout = 250 * time.Millisecond

// MigrateResult describes a completed .gw -> .bx workspace migration.
type MigrateResult struct {
	FromPath   string
	ToPath     string
	Generation string
}

// MigrateWorkspace atomically renames a legacy .gw workspace directory to .bx
// under the parent directory lock and workspace exclusive lock, refusing if
// .bx already exists or if another process holds the workspace lock. It updates
// the active generation record's workspace_path so the migrated workspace loads
// without re-enrolling.
func MigrateWorkspace(ctx context.Context, cwd string, getenv GetenvFunc) (MigrateResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return MigrateResult{}, err
	}
	getenv = defaultGetenv(getenv)

	var src, dst string
	if envDir := getenv(EnvDir); envDir != "" {
		if err := validateCleanAbsPath(envDir); err != nil {
			return MigrateResult{}, safeWrap(fmt.Sprintf("%s must be a clean absolute path", EnvDir), err)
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
			return MigrateResult{}, safeWrap(
				fmt.Sprintf("workspace is already at %s; nothing to migrate", cand),
				ErrMigrationTargetExists,
			)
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

	var dstSt unix.Stat_t
	if statErr := fstatatFunc(parentFD, DefaultStateDirName, &dstSt, unix.AT_SYMLINK_NOFOLLOW); statErr == nil {
		return MigrateResult{}, safeWrap(
			fmt.Sprintf("cannot migrate %s: %s already exists", src, dst),
			ErrMigrationTargetExists,
		)
	} else if !errors.Is(statErr, syscall.ENOENT) {
		return MigrateResult{}, fmt.Errorf("inspect %s: %w", dst, statErr)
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
	if err := fsyncParentDirFunc(parentFD); err != nil {
		return MigrateResult{}, fmt.Errorf("sync parent directory %s: %w", parentDir, err)
	}

	ws.Path = dst
	ws.LegacyStateDir = false
	if loaded != nil {
		if _, err := ws.updateGenerationRecordLocked(loaded.ID, loaded.PrivateKey, loaded.Record); err != nil {
			return MigrateResult{}, fmt.Errorf("update migrated workspace record at %s: %w", dst, err)
		}
		// Drop any cached aws-config that referenced the old .gw path so the
		// next bx aws / bx run regenerates it for .bx.
		if genFD, gerr := ws.openGenerationDir(loaded.ID); gerr == nil {
			if cfgFD, cerr := openPrivateSubdir(genFD, cfgDirName); cerr == nil {
				_ = unix.Unlinkat(cfgFD, awsConfigFilename, 0)
				_ = fsyncDirFunc(cfgFD)
				_ = syscall.Close(cfgFD)
			}
			_ = syscall.Close(genFD)
		}
	}
	if err := fsyncDirFunc(ws.dirFD); err != nil {
		return MigrateResult{}, fmt.Errorf("sync migrated workspace %s: %w", dst, err)
	}

	return MigrateResult{
		FromPath:   src,
		ToPath:     dst,
		Generation: curID,
	}, nil
}
