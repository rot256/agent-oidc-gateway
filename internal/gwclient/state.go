package gwclient

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/strictjson"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
	"golang.org/x/sys/unix"
)

const (
	formatFilename  = "format"
	formatMarker    = "gw-state-v1\n"
	lockFilename    = "lock"
	currentFilename = "current"
	gensDirName     = "gens"
	keyFilename     = "key.pem"
	recordFilename  = "record.json"

	recordSchemaVersion = 1
	maxMetadataBytes    = 128 << 10
	maxKeyFileBytes     = 32 << 10
)

var (
	// ErrNotEnrolled indicates a valid workspace directory exists but has no
	// published enrollment generation yet.
	ErrNotEnrolled = errors.New("workspace has no active enrollment; run \"bx init\" to enroll")
	// ErrGenerationRetired indicates a requested generation is no longer the
	// workspace's published current generation.
	ErrGenerationRetired = errors.New("generation is no longer current; rewire or run \"bx init\"")
	// ErrWorkspaceRelocated indicates the workspace state record was created at
	// a different directory path than where it is being opened.
	ErrWorkspaceRelocated = errors.New("workspace state path mismatch")
	// ErrWorkspaceMigrated indicates an explicit BX_DIR/GW_DIR pointed at a
	// missing .gw path while a sibling .bx workspace already holds the migrated
	// identity.
	ErrWorkspaceMigrated = errors.New("workspace was migrated to .bx")

	// errMissingFormatMarker distinguishes a missing format file from a
	// corrupt, unreadable, or non-regular format entry.
	errMissingFormatMarker = errors.New("missing format marker")
)

type workspaceMigratedError struct {
	oldPath string
	newPath string
}

func (e *workspaceMigratedError) Error() string {
	return fmt.Sprintf("workspace %s was migrated to %s; set %s=%s and unset GW_DIR, or unset both to use discovery",
		e.oldPath, e.newPath, EnvDir, e.newPath)
}

func (e *workspaceMigratedError) Unwrap() error            { return ErrWorkspaceMigrated }
func (e *workspaceMigratedError) hasRemediationHint() bool { return true }

func isSiblingLegacyMigrationPath(recordedPath, openedPath string) bool {
	if recordedPath == "" || openedPath == "" || recordedPath == openedPath {
		return false
	}
	if filepath.Dir(recordedPath) != filepath.Dir(openedPath) {
		return false
	}
	recBase := filepath.Base(recordedPath)
	openBase := filepath.Base(openedPath)
	return (recBase == LegacyStateDirName && openBase == DefaultStateDirName) ||
		(recBase == DefaultStateDirName && openBase == LegacyStateDirName)
}

// verifyPathMatchesOpenFDLocked verifies that w.Path on disk still resolves to
// the exact same directory inode (dev:ino) as w.dirFD.
func (w *Workspace) verifyPathMatchesOpenFDLocked() error {
	if w == nil || w.dirFD < 0 {
		return errors.New("workspace is closed")
	}
	var openSt syscall.Stat_t
	if err := syscall.Fstat(w.dirFD, &openSt); err != nil {
		return fmt.Errorf("stat open workspace descriptor: %w", err)
	}
	return verifyDirPathMatchesStat(w.Path, true, openSt, true)
}

// verifySiblingMigrationPathLocked checks whether a generation recorded at
// recordedPath may be loaded at w.Path as an atomic sibling .gw <-> .bx
// migration: same parent directory, w.Path resolves to w.dirFD's exact (dev,
// ino), and recordedPath does not exist as a different directory inode (so a
// copy next to the original is still rejected).
func (w *Workspace) verifySiblingMigrationPathLocked(recordedPath string) error {
	if !isSiblingLegacyMigrationPath(recordedPath, w.Path) {
		return &workspaceRelocatedError{createdAt: recordedPath, openedAt: w.Path}
	}
	var openSt syscall.Stat_t
	if err := syscall.Fstat(w.dirFD, &openSt); err != nil {
		return fmt.Errorf("stat open workspace descriptor: %w", err)
	}
	if err := verifyDirPathMatchesStat(w.Path, true, openSt, true); err != nil {
		return &workspaceRelocatedError{createdAt: recordedPath, openedAt: w.Path}
	}
	oldFD, oldSt, oldErr := openDirNoFollow(recordedPath, true)
	switch {
	case errors.Is(oldErr, os.ErrNotExist):
		return nil
	case oldErr == nil:
		_ = syscall.Close(oldFD)
		if sameFileIdentity(openSt, oldSt) {
			return nil
		}
		return &workspaceRelocatedError{createdAt: recordedPath, openedAt: w.Path}
	default:
		return &workspaceRelocatedError{createdAt: recordedPath, openedAt: w.Path}
	}
}

// maybeRewriteMigratedRecordLocked lazily updates a migrated generation's
// recorded workspace_path to w.Path under the caller's exclusive workspace
// lock. Any error is treated as harmless because the loader accepts the
// verified sibling .gw -> .bx path swap directly.
func (w *Workspace) maybeRewriteMigratedRecordLocked(genID string) {
	if w == nil || w.dirFD < 0 || filepath.Base(w.Path) != DefaultStateDirName {
		return
	}
	genFD, err := w.openGenerationDir(genID)
	if err != nil {
		return
	}
	recBytes, err := readPrivateFileAt(genFD, recordFilename, maxMetadataBytes)
	if err != nil {
		_ = syscall.Close(genFD)
		return
	}
	rec, err := decodeGenerationRecord(recBytes)
	if err != nil || rec.WorkspacePath == w.Path || !isSiblingLegacyMigrationPath(rec.WorkspacePath, w.Path) {
		_ = syscall.Close(genFD)
		return
	}
	keyPEM, err := readPrivateFileAt(genFD, keyFilename, maxKeyFileBytes)
	_ = syscall.Close(genFD)
	if err != nil {
		return
	}
	privKey, err := parseMLDSA65PrivateKeyPEM(keyPEM)
	if err != nil {
		return
	}
	_, _ = w.updateGenerationRecordLocked(genID, privKey, rec)
}

type workspaceRelocatedError struct {
	createdAt string
	openedAt  string
}

func (e *workspaceRelocatedError) Error() string {
	return fmt.Sprintf("workspace state was created at %s, not %s; restore the original location or enroll into a fresh empty directory (or set %s)", e.createdAt, e.openedAt, EnvDir)
}

func (e *workspaceRelocatedError) Unwrap() error            { return ErrWorkspaceRelocated }
func (e *workspaceRelocatedError) hasRemediationHint() bool { return true }

// Workspace represents an open, security-validated .bx (or legacy .gw) state
// directory held by an O_DIRECTORY file descriptor.
type Workspace struct {
	Path string
	// Inherited is true when discovery found Path in a parent of the
	// working directory rather than through BX_DIR or in the working
	// directory itself. bx init never replaces such an enrollment without
	// --replace.
	Inherited bool
	// LegacyStateDir is true when discovery fell back to a legacy .gw
	// workspace directory instead of .bx.
	LegacyStateDir bool
	dirFD          int
}

const (
	stageNamePrefix        = ".bx.init."
	stageSuffixHexLen      = 16
	maxStageCreateAttempts = 16
)

// ErrParentLockBusy indicates the workspace parent directory flock could not
// be acquired within parentLockTimeout (another bx init is creating a
// workspace here, or another process holds a flock on the parent directory).
var ErrParentLockBusy = errors.New("another bx init is creating a workspace here")

// parentLockTimeout bounds waiting on the parent directory flock when ctx has
// no shorter deadline, preventing hangs when a caller already holds a flock on
// the parent directory (for example `flock -F . gw init`). Overridden in tests.
var parentLockTimeout = 35 * time.Second

// Test hooks for staging name collisions, cleanup I/O failures, and parent
// directory locking failures.
var (
	stageNameGen       = defaultStageName
	removeStageDirFunc = removeTrackedStageTree
	parentDirFlockFunc = acquireFlockContext
)

func claimLeftoverReport(flag *atomic.Bool) bool {
	if flag == nil {
		return true
	}
	return flag.CompareAndSwap(false, true)
}

func defaultStageName(int) (string, error) {
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", fmt.Errorf("random staging suffix: %w", err)
	}
	return stageNamePrefix + hex.EncodeToString(rnd[:]), nil
}

func sameFileIdentity(a, b syscall.Stat_t) bool {
	return uint64(a.Dev) == uint64(b.Dev) && uint64(a.Ino) == uint64(b.Ino)
}

func verifyDirPathMatchesStat(dirPath string, requirePrivate bool, expected syscall.Stat_t, mayHaveBoundIdentity bool) error {
	advice := "re-run bx init at the new path"
	if mayHaveBoundIdentity {
		advice = fmt.Sprintf("restore the original location or enroll into a fresh empty directory (or set %s)", EnvDir)
	}
	fd, st, err := openDirNoFollow(dirPath, requirePrivate)
	if err != nil {
		return safeWrap(
			fmt.Sprintf("workspace directory %s was moved or replaced during enrollment; %s", dirPath, advice),
			fmt.Errorf("%w: %w", ErrWorkspaceRelocated, err),
		)
	}
	_ = syscall.Close(fd)
	if !sameFileIdentity(st, expected) {
		return safeWrap(
			fmt.Sprintf("workspace directory %s was moved or replaced during enrollment; %s", dirPath, advice),
			ErrWorkspaceRelocated,
		)
	}
	return nil
}

type trackedEntry struct {
	name string
	dev  uint64
	ino  uint64
}

func newTrackedEntry(name string, st syscall.Stat_t) trackedEntry {
	return trackedEntry{name: name, dev: uint64(st.Dev), ino: uint64(st.Ino)}
}

// stagedTree records every entry created by this call inside a private staging
// directory, along with open directory descriptors and (dev, ino) identities,
// so failed-commit cleanup removes ONLY unchanged entries created by this call.
type stagedTree struct {
	stageName string
	stageFD   int
	stageSt   syscall.Stat_t

	rootFiles []trackedEntry

	gensFD  int
	gensSt  syscall.Stat_t
	hasGens bool

	genName  string
	genFD    int
	genSt    syscall.Stat_t
	hasGen   bool
	genFiles []trackedEntry
}

func newStagedTree(stageName string, stageFD int, stageSt syscall.Stat_t) *stagedTree {
	return &stagedTree{
		stageName: stageName,
		stageFD:   stageFD,
		stageSt:   stageSt,
		gensFD:    -1,
		genFD:     -1,
	}
}

func (st *stagedTree) Close() {
	if st == nil {
		return
	}
	if st.genFD >= 0 {
		_ = syscall.Close(st.genFD)
		st.genFD = -1
	}
	if st.gensFD >= 0 {
		_ = syscall.Close(st.gensFD)
		st.gensFD = -1
	}
	if st.stageFD >= 0 {
		_ = syscall.Close(st.stageFD)
		st.stageFD = -1
	}
}

func verifyDirHasOnlyAllowedNames(dirFD int, allowed map[string]bool) error {
	names, err := listDirNamesAt(dirFD)
	if err != nil {
		return err
	}
	for _, name := range names {
		if !allowed[name] {
			return fmt.Errorf("unexpected entry %q", name)
		}
	}
	return nil
}

func verifyTrackedFileAt(dirFD int, e trackedEntry) error {
	var atSt unix.Stat_t
	if err := unix.Fstatat(dirFD, e.name, &atSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil
		}
		return err
	}
	if uint64(atSt.Dev) != e.dev || uint64(atSt.Ino) != e.ino {
		return fmt.Errorf("entry %q changed identity", e.name)
	}
	return nil
}

func unlinkTrackedFileAt(dirFD int, e trackedEntry) error {
	if err := verifyTrackedFileAt(dirFD, e); err != nil {
		return err
	}
	if err := unlinkatFunc(dirFD, e.name, 0); err != nil && !errors.Is(err, syscall.ENOENT) {
		return err
	}
	return nil
}

func removeTrackedEmptyDirAt(parentFD int, name string, expected syscall.Stat_t) error {
	var atSt unix.Stat_t
	if err := unix.Fstatat(parentFD, name, &atSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil
		}
		return err
	}
	if uint64(atSt.Dev) != uint64(expected.Dev) || uint64(atSt.Ino) != uint64(expected.Ino) {
		return fmt.Errorf("directory %q changed identity", name)
	}
	if err := unlinkatFunc(parentFD, name, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, syscall.ENOENT) {
		return err
	}
	return nil
}

// removeTrackedStageTree removes ONLY unchanged entries created by this call
// inside st (verified by name and dev:ino) and removes directories only via
// kernel-enforced AT_REMOVEDIR on empty directories. All directory and entry
// identities are checked before any unlink occurs; if any unexpected entry or
// identity mismatch is found, cleanup stops untouched and returns an error so
// the caller preserves it and warns.
func removeTrackedStageTree(parentFD int, st *stagedTree) error {
	if st == nil || st.stageFD < 0 {
		return nil
	}
	var parentEntrySt unix.Stat_t
	if err := unix.Fstatat(parentFD, st.stageName, &parentEntrySt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return fmt.Errorf("staging directory %q no longer at expected name: %w", st.stageName, err)
	}
	if uint64(parentEntrySt.Dev) != uint64(st.stageSt.Dev) || uint64(parentEntrySt.Ino) != uint64(st.stageSt.Ino) {
		return fmt.Errorf("staging directory %q changed identity", st.stageName)
	}
	var curStageSt syscall.Stat_t
	if err := syscall.Fstat(st.stageFD, &curStageSt); err != nil {
		return err
	}
	if !sameFileIdentity(curStageSt, st.stageSt) {
		return errors.New("staging directory identity changed")
	}

	// Pre-validate every directory and tracked file before deleting anything.
	allowedRoot := make(map[string]bool, len(st.rootFiles)+1)
	for _, f := range st.rootFiles {
		allowedRoot[f.name] = true
		if err := verifyTrackedFileAt(st.stageFD, f); err != nil {
			return err
		}
	}
	if st.hasGens && st.gensFD >= 0 {
		allowedRoot[gensDirName] = true
		var curGensSt syscall.Stat_t
		if err := syscall.Fstat(st.gensFD, &curGensSt); err != nil {
			return err
		}
		if !sameFileIdentity(curGensSt, st.gensSt) {
			return errors.New("staged gens directory identity changed")
		}
		var atGensSt unix.Stat_t
		if err := unix.Fstatat(st.stageFD, gensDirName, &atGensSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return err
		}
		if uint64(atGensSt.Dev) != uint64(st.gensSt.Dev) || uint64(atGensSt.Ino) != uint64(st.gensSt.Ino) {
			return errors.New("staged gens directory entry changed identity")
		}
		allowedGens := map[string]bool{}
		if st.hasGen && st.genFD >= 0 {
			allowedGens[st.genName] = true
			var curGenSt syscall.Stat_t
			if err := syscall.Fstat(st.genFD, &curGenSt); err != nil {
				return err
			}
			if !sameFileIdentity(curGenSt, st.genSt) {
				return errors.New("staged generation directory identity changed")
			}
			var atGenSt unix.Stat_t
			if err := unix.Fstatat(st.gensFD, st.genName, &atGenSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				return err
			}
			if uint64(atGenSt.Dev) != uint64(st.genSt.Dev) || uint64(atGenSt.Ino) != uint64(st.genSt.Ino) {
				return errors.New("staged generation directory entry changed identity")
			}
			allowedGen := make(map[string]bool, len(st.genFiles))
			for _, f := range st.genFiles {
				allowedGen[f.name] = true
				if err := verifyTrackedFileAt(st.genFD, f); err != nil {
					return err
				}
			}
			if err := verifyDirHasOnlyAllowedNames(st.genFD, allowedGen); err != nil {
				return err
			}
		}
		if err := verifyDirHasOnlyAllowedNames(st.gensFD, allowedGens); err != nil {
			return err
		}
	}
	if err := verifyDirHasOnlyAllowedNames(st.stageFD, allowedRoot); err != nil {
		return err
	}

	// Unlink verified entries bottom-up.
	if st.hasGen && st.genFD >= 0 {
		for _, f := range st.genFiles {
			if err := unlinkTrackedFileAt(st.genFD, f); err != nil {
				return err
			}
		}
		if err := removeTrackedEmptyDirAt(st.gensFD, st.genName, st.genSt); err != nil {
			return err
		}
	}
	if st.hasGens && st.gensFD >= 0 {
		if err := removeTrackedEmptyDirAt(st.stageFD, gensDirName, st.gensSt); err != nil {
			return err
		}
	}
	for _, f := range st.rootFiles {
		if err := unlinkTrackedFileAt(st.stageFD, f); err != nil {
			return err
		}
	}
	return removeTrackedEmptyDirAt(parentFD, st.stageName, st.stageSt)
}

// createPrivateStageDir exclusively creates a new private sibling staging
// directory inside parentFD, normalizing its mode to 0700 (clearing any
// inherited setgid bit) via its open descriptor. On a name collision (EEXIST),
// it retries with a fresh name without touching the existing directory.
func createPrivateStageDir(parentFD int, parentDir string) (string, int, syscall.Stat_t, error) {
	for attempt := 0; attempt < maxStageCreateAttempts; attempt++ {
		stageName, err := stageNameGen(attempt)
		if err != nil {
			return "", -1, syscall.Stat_t{}, err
		}
		stageFD, stageSt, err := createPrivateSubdirExclusive(parentFD, parentDir, stageName)
		if err == nil {
			return stageName, stageFD, stageSt, nil
		}
		if errors.Is(err, syscall.EEXIST) {
			continue
		}
		return "", -1, syscall.Stat_t{}, err
	}
	return "", -1, syscall.Stat_t{}, errors.New("create staging workspace directory: exceeded name collision retries")
}

// publishStageDirAt atomically publishes the staged directory at stageName to
// stateDir. When replaceEmpty is false (missing destination) it uses
// RENAME_NOREPLACE / RENAME_EXCL; when replaceEmpty is true (pre-created empty
// directory) it uses plain renameat(2), which atomically replaces an empty
// directory on both Linux and Darwin and fails with ENOTEMPTY/EEXIST if
// anything appeared inside.
//
// Return values distinguish three independent facts:
//   - renamed: true once the rename syscall itself succeeded (so the caller
//     MUST attempt parent sync and keep the published workspace even if the
//     post-rename verification check fails);
//   - mismatch: true ONLY on an actual identity mismatch or missing entry (NOT
//     on a syscall I/O error such as EIO);
//   - err: nil on full success, or the underlying error.
func publishStageDirAt(parentFD int, parentDir, stateDir, stageName string, stageSt syscall.Stat_t, replaceEmpty bool) (renamed bool, mismatch bool, err error) {
	baseName := filepath.Base(stateDir)
	stagePath := filepath.Join(parentDir, stageName)

	var srcSt unix.Stat_t
	if statErr := fstatatFunc(parentFD, stageName, &srcSt, unix.AT_SYMLINK_NOFOLLOW); statErr != nil {
		if errors.Is(statErr, syscall.ENOENT) {
			return false, true, safeWrap(
				fmt.Sprintf("staging directory %s disappeared before publication; leaving both untouched (staged generation is not at %s)", stagePath, stateDir),
				ErrWorkspaceRelocated,
			)
		}
		return false, false, fmt.Errorf("stat staging directory %s: %w", stagePath, statErr)
	}
	if uint64(srcSt.Dev) != uint64(stageSt.Dev) || uint64(srcSt.Ino) != uint64(stageSt.Ino) {
		return false, true, safeWrap(
			fmt.Sprintf("staging directory %s was moved or replaced before publication; leaving both untouched (staged generation remains in the moved directory, not %s)", stagePath, stateDir),
			ErrWorkspaceRelocated,
		)
	}

	var pubErr error
	if replaceEmpty {
		pubErr = unix.Renameat(parentFD, stageName, parentFD, baseName)
	} else {
		pubErr = renameNoReplaceAt(parentFD, stageName, parentFD, baseName)
	}
	if pubErr != nil {
		return false, false, pubErr
	}

	var dstSt unix.Stat_t
	if statErr := fstatatFunc(parentFD, baseName, &dstSt, unix.AT_SYMLINK_NOFOLLOW); statErr != nil {
		if errors.Is(statErr, syscall.ENOENT) {
			return true, true, safeWrap(
				fmt.Sprintf("published directory %s disappeared immediately after rename", stateDir),
				ErrWorkspaceRelocated,
			)
		}
		return true, false, fmt.Errorf("verify published directory %s: %w", stateDir, statErr)
	}
	if uint64(dstSt.Dev) != uint64(stageSt.Dev) || uint64(dstSt.Ino) != uint64(stageSt.Ino) {
		return true, true, safeWrap(
			fmt.Sprintf("published directory %s did not match the staged directory %s; leaving both untouched (staged generation remains in its moved location)", stateDir, stagePath),
			ErrWorkspaceRelocated,
		)
	}
	return true, false, nil
}

// acquireParentDirLock takes an exclusive flock on a duplicate of the already
// validated parent directory descriptor so concurrent brand-new workspace
// creations under parentDir serialize before enrolling. The wait is bounded by
// parentLockTimeout so callers that already hold a flock on parentDir fail
// with a clear busy error instead of hanging indefinitely. Closing the
// returned lock unlocks the flock without closing parentFD.
func acquireParentDirLock(ctx context.Context, parentFD int, parentDir string) (*WorkspaceLock, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dupFD, err := unix.FcntlInt(uintptr(parentFD), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, safeWrap(
			fmt.Sprintf("could not lock workspace parent directory %s before enrolling; ensure the filesystem supports flock", parentDir),
			err,
		)
	}
	lockCtx, cancel := context.WithTimeout(ctx, parentLockTimeout)
	defer cancel()
	lock, err := parentDirFlockFunc(lockCtx, dupFD, syscall.LOCK_EX)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, safeWrap(
				fmt.Sprintf("timed out waiting to lock %s: another bx init is creating a workspace here (or another process holds a flock on this directory)", parentDir),
				ErrParentLockBusy,
			)
		}
		return nil, safeWrap(
			fmt.Sprintf("could not lock workspace parent directory %s before enrolling; ensure the filesystem supports flock", parentDir),
			err,
		)
	}
	return lock, nil
}

func isStageDirName(name string) bool {
	suffix, ok := strings.CutPrefix(name, stageNamePrefix)
	if !ok {
		suffix, ok = strings.CutPrefix(name, LegacyStageNamePrefix)
	}
	if !ok || len(suffix) != stageSuffixHexLen {
		return false
	}
	for i := 0; i < len(suffix); i++ {
		c := suffix[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

type leftoverStageKind int

const (
	leftoverStageNone leftoverStageKind = iota
	leftoverStageAbandoned
	leftoverStageInspect
)

func classifyLeftoverStageDir(parentFD int, parentDir, name string) leftoverStageKind {
	if !isStageDirName(name) {
		return leftoverStageNone
	}
	fd, err := openPrivateSubdir(parentFD, name)
	if err != nil {
		return leftoverStageNone
	}
	fullPath := filepath.Join(parentDir, name)
	ws := &Workspace{Path: fullPath, dirFD: fd}
	defer ws.Close()

	// Never treat a directory with a current generation bound to it as a
	// disposable leftover stage (for example GW_DIR ending in .gw.init.<hex>).
	var curSt unix.Stat_t
	curErr := unix.Fstatat(ws.dirFD, currentFilename, &curSt, unix.AT_SYMLINK_NOFOLLOW)
	if curErr == nil {
		if ws.hasBoundCurrentGeneration(fullPath) {
			return leftoverStageNone
		}
		return leftoverStageInspect
	}
	if !errors.Is(curErr, syscall.ENOENT) {
		return leftoverStageInspect
	}

	// Non-blocking lock check: if another gw process holds this workspace's
	// own lock (for example a pre-created GW_DIR whose enrollment POST is in
	// flight), skip it without warning.
	hasLock := false
	lockFD, lockErr := unix.Openat(ws.dirFD, lockFilename, syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if lockErr == nil {
		var lockSt syscall.Stat_t
		if err := syscall.Fstat(lockFD, &lockSt); err != nil || validatePrivateFileStat(lockFilename, lockSt, uint32(os.Geteuid())) != nil {
			_ = syscall.Close(lockFD)
			return leftoverStageInspect
		}
		if err := syscall.Flock(lockFD, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			_ = syscall.Close(lockFD)
			if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
				return leftoverStageNone
			}
			return leftoverStageInspect
		}
		_ = syscall.Flock(lockFD, syscall.LOCK_UN)
		_ = syscall.Close(lockFD)
		hasLock = true
	} else if !errors.Is(lockErr, syscall.ENOENT) {
		return leftoverStageInspect
	}

	// Reserve removal advice strictly for clearly abandoned stages matching
	// the exact expected layout (format + unlocked lock + empty 0700 gens, no
	// extra entries, no current). Anything ambiguous gets inspection advice.
	names, err := listDirNamesAt(ws.dirFD)
	if err != nil {
		return leftoverStageInspect
	}
	if len(names) == 0 {
		return leftoverStageInspect
	}
	hasFormat := false
	hasGens := false
	for _, entry := range names {
		switch entry {
		case formatFilename:
			hasFormat = true
		case lockFilename:
			// verified above
		case gensDirName:
			hasGens = true
		default:
			return leftoverStageInspect
		}
	}
	if !hasFormat || !hasLock || !hasGens {
		return leftoverStageInspect
	}
	if ws.verifyFormatMarker() != nil {
		return leftoverStageInspect
	}
	gensFD, err := openPrivateSubdir(ws.dirFD, gensDirName)
	if err != nil {
		return leftoverStageInspect
	}
	gensNames, err := listDirNamesAt(gensFD)
	_ = syscall.Close(gensFD)
	if err != nil || len(gensNames) != 0 {
		return leftoverStageInspect
	}
	return leftoverStageAbandoned
}

// hasBoundCurrentGeneration reports whether w has a valid current generation
// record whose WorkspacePath matches expectedPath (checked read-only without
// locking so diagnostics never block).
func (w *Workspace) hasBoundCurrentGeneration(expectedPath string) bool {
	genID, err := w.CurrentGenerationID()
	if err != nil || genID == "" {
		return false
	}
	gensFD, err := openPrivateSubdir(w.dirFD, gensDirName)
	if err != nil {
		return false
	}
	defer syscall.Close(gensFD)
	genFD, err := openPrivateSubdir(gensFD, genID)
	if err != nil {
		return false
	}
	defer syscall.Close(genFD)
	raw, err := readPrivateFileAt(genFD, recordFilename, maxMetadataBytes)
	if err != nil {
		return false
	}
	var rec GenerationRecord
	if err := strictjson.Unmarshal(raw, &rec); err != nil {
		return false
	}
	return rec.WorkspacePath == expectedPath
}

// warnLeftoverStageDirsAt reports any abandoned .gw.init.<hex> staging
// directories in parentFD (skipping skipName) without deleting them. Callers
// should hold parentLock or have verified no active creator holds parentLock.
func warnLeftoverStageDirsAt(w io.Writer, parentFD int, parentDir, skipName string) {
	if w == nil {
		return
	}
	names, err := listDirNamesAt(parentFD)
	if err != nil {
		return
	}
	type entry struct {
		name string
		kind leftoverStageKind
	}
	var leftover []entry
	for _, name := range names {
		if name == skipName {
			continue
		}
		if kind := classifyLeftoverStageDir(parentFD, parentDir, name); kind != leftoverStageNone {
			leftover = append(leftover, entry{name: name, kind: kind})
		}
	}
	slices.SortFunc(leftover, func(a, b entry) int { return strings.Compare(a.name, b.name) })
	for _, item := range leftover {
		full := SanitizeDisplayText(filepath.Join(parentDir, item.name))
		switch item.kind {
		case leftoverStageAbandoned:
			fmt.Fprintf(w, "bx: warning: found leftover temporary enrollment directory %s (remove it manually if no bx init is running)\n", full)
		case leftoverStageInspect:
			fmt.Fprintf(w, "bx: warning: found temporary enrollment directory %s with unexpected state (inspect before removing if no bx init is running)\n", full)
		}
	}
}

// WarnLeftoverStageDirs reports any abandoned temporary enrollment directories
// next to workspacePath (excluding workspacePath itself) without deleting
// them. If an active enrollment holds the parent directory lock, it stays
// silent to avoid false warnings.
func WarnLeftoverStageDirs(w io.Writer, workspacePath string) {
	if w == nil || workspacePath == "" {
		return
	}
	parentDir := filepath.Dir(workspacePath)
	skipName := filepath.Base(workspacePath)
	parentFD, _, err := openDirNoFollow(parentDir, false)
	if err != nil {
		return
	}
	defer syscall.Close(parentFD)
	if err := syscall.Flock(parentFD, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return
	}
	defer syscall.Flock(parentFD, syscall.LOCK_UN)
	warnLeftoverStageDirsAt(w, parentFD, parentDir, skipName)
}

// WarnLeftoverStageDirsForCwd reports abandoned temporary enrollment
// directories next to the target workspace path (GW_DIR or <cwd>/.gw) when
// session setup stopped at a missing workspace, without creating or deleting
// anything.
func WarnLeftoverStageDirsForCwd(w io.Writer, cwd string, getenv GetenvFunc) {
	if w == nil {
		return
	}
	getenv = defaultGetenv(getenv)
	if envDir := getenv(EnvDir); envDir != "" {
		if validateCleanAbsPath(envDir) == nil {
			WarnLeftoverStageDirs(w, envDir)
		}
		return
	}
	startDir, err := resolveWorkingDir(cwd)
	if err != nil {
		return
	}
	WarnLeftoverStageDirs(w, filepath.Join(startDir, DefaultStateDirName))
}

// Close releases the workspace directory file descriptor.
func (w *Workspace) Close() error {
	if w == nil || w.dirFD < 0 {
		return nil
	}
	fd := w.dirFD
	w.dirFD = -1
	return syscall.Close(fd)
}

// WorkspaceLock holds a flock on an open workspace state descriptor.
type WorkspaceLock struct {
	fd int
}

// Unlock releases the flock and closes the lock file descriptor.
func (l *WorkspaceLock) Unlock() error {
	if l == nil || l.fd < 0 {
		return nil
	}
	fd := l.fd
	l.fd = -1
	unlockErr := syscall.Flock(fd, syscall.LOCK_UN)
	closeErr := syscall.Close(fd)
	if unlockErr != nil {
		return unlockErr
	}
	return closeErr
}

// LockExclusive acquires an exclusive flock on the stable root lock file.
func (w *Workspace) LockExclusive() (*WorkspaceLock, error) {
	return w.LockExclusiveContext(context.Background())
}

// LockExclusiveContext acquires an exclusive flock on the stable root lock file,
// aborting promptly if ctx is canceled while waiting.
func (w *Workspace) LockExclusiveContext(ctx context.Context) (*WorkspaceLock, error) {
	return w.acquireLock(ctx, syscall.LOCK_EX)
}

// LockShared acquires a shared flock on the stable root lock file.
func (w *Workspace) LockShared() (*WorkspaceLock, error) {
	return w.LockSharedContext(context.Background())
}

// LockSharedContext acquires a shared flock on the stable root lock file,
// aborting promptly if ctx is canceled while waiting.
func (w *Workspace) LockSharedContext(ctx context.Context) (*WorkspaceLock, error) {
	return w.acquireLock(ctx, syscall.LOCK_SH)
}

func (w *Workspace) acquireLock(ctx context.Context, how int) (*WorkspaceLock, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if w == nil || w.dirFD < 0 {
		return nil, errors.New("workspace is closed")
	}
	// Open with O_NONBLOCK before fstat so a FIFO in place of lock cannot hang.
	fd, err := unix.Openat(w.dirFD, lockFilename, syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open workspace lock: %w", err)
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("stat workspace lock: %w", err)
	}
	if err := validatePrivateFileStat(lockFilename, st, uint32(os.Geteuid())); err != nil {
		_ = syscall.Close(fd)
		return nil, err
	}

	return acquireFlockContext(ctx, fd, how)
}

// acquireFlockContext takes ownership of fd on success and failure.
func acquireFlockContext(ctx context.Context, fd int, how int) (*WorkspaceLock, error) {
	wait := 5 * time.Millisecond
	for {
		if err := ctx.Err(); err != nil {
			_ = syscall.Close(fd)
			return nil, err
		}
		err := syscall.Flock(fd, how|syscall.LOCK_NB)
		if err == nil {
			return &WorkspaceLock{fd: fd}, nil
		}
		if errors.Is(err, syscall.EINTR) {
			if ctxErr := ctx.Err(); ctxErr != nil {
				_ = syscall.Close(fd)
				return nil, ctxErr
			}
			continue
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			_ = syscall.Close(fd)
			return nil, fmt.Errorf("flock workspace: %w", err)
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			_ = syscall.Close(fd)
			return nil, ctx.Err()
		case <-timer.C:
		}
		if wait < 20*time.Millisecond {
			wait *= 2
		}
	}
}

func (w *Workspace) verifyFormatMarker() error {
	raw, err := readPrivateFileAt(w.dirFD, formatFilename, 64)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %s is %w (unrecognized directory)", ErrPathRejected, w.Path, errMissingFormatMarker)
		}
		return err
	}
	if string(raw) != formatMarker {
		return rejectPath("%s has unsupported format marker", w.Path)
	}
	return nil
}

func incompleteWorkspaceError(path string) error {
	return safeWrap(
		fmt.Sprintf("incomplete workspace at %s; remove the incomplete workspace at %s, or point %s at an empty directory", path, path, EnvDir),
		ErrPathRejected,
	)
}

func unrecognizedDirectoryError(path string) error {
	return safeWrap(
		fmt.Sprintf("%s is not empty and is not a bx workspace; inspect it, or point %s at a new empty directory", path, EnvDir),
		ErrPathRejected,
	)
}

// isRecognizedLeftoverLayout reports whether a non-empty directory contains
// ONLY recognized empty/disposable gw layout entries (a valid 0600 format
// marker, a 0-byte 0600 lock file, and/or an empty 0700 gens directory) with
// no `current` pointer and no other files. Removal advice is given only when
// this strict check passes so gw never advises deleting user files.
func (w *Workspace) isRecognizedLeftoverLayout() bool {
	if w == nil || w.dirFD < 0 {
		return false
	}
	entries, err := listDirNamesAt(w.dirFD)
	if err != nil || len(entries) == 0 {
		return false
	}
	uid := uint32(os.Geteuid())
	for _, name := range entries {
		switch name {
		case formatFilename:
			if w.verifyFormatMarker() != nil {
				return false
			}
		case lockFilename:
			fd, err := unix.Openat(w.dirFD, lockFilename, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
			if err != nil {
				return false
			}
			var st syscall.Stat_t
			ferr := syscall.Fstat(fd, &st)
			_ = syscall.Close(fd)
			if ferr != nil || validatePrivateFileStat(lockFilename, st, uid) != nil || st.Size != 0 {
				return false
			}
		case gensDirName:
			gensFD, err := openPrivateSubdir(w.dirFD, gensDirName)
			if err != nil {
				return false
			}
			gensEntries, lerr := listDirNamesAt(gensFD)
			_ = syscall.Close(gensFD)
			if lerr != nil || len(gensEntries) != 0 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func (w *Workspace) rejectNonWorkspaceDirError() error {
	if w.isRecognizedLeftoverLayout() {
		return incompleteWorkspaceError(w.Path)
	}
	return unrecognizedDirectoryError(w.Path)
}

func (w *Workspace) isEmptyDir() (bool, error) {
	entries, err := listDirNamesAt(w.dirFD)
	if err != nil {
		return false, err
	}
	return len(entries) == 0, nil
}

// hasCompleteLayout reports whether w has a valid format marker, a valid
// private lock file, and a valid private gens directory (read-only).
func (w *Workspace) hasCompleteLayout() (bool, error) {
	if err := w.verifyFormatMarker(); err != nil {
		if errors.Is(err, errMissingFormatMarker) {
			return false, nil
		}
		return false, err
	}
	hasLock, err := w.hasValidLockFile()
	if err != nil || !hasLock {
		return false, err
	}
	gensFD, err := openPrivateSubdir(w.dirFD, gensDirName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	_ = syscall.Close(gensFD)
	return true, nil
}

// hasEnrolledLayout reports whether w has a complete workspace layout AND a
// valid `current` generation pointer (read-only).
func (w *Workspace) hasEnrolledLayout() (bool, error) {
	ok, err := w.hasCompleteLayout()
	if err != nil || !ok {
		return false, err
	}
	_, err = w.CurrentGenerationID()
	if errors.Is(err, ErrNotEnrolled) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func (w *Workspace) hasValidLockFile() (bool, error) {
	fd, err := unix.Openat(w.dirFD, lockFilename, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return false, nil
		}
		if errors.Is(err, syscall.ELOOP) {
			return false, rejectPath("%s must not be a symlink", lockFilename)
		}
		return false, fmt.Errorf("open workspace lock: %w", err)
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return false, err
	}
	if err := validatePrivateFileStat(lockFilename, st, uint32(os.Geteuid())); err != nil {
		return false, err
	}
	return true, nil
}

// isCurrentTempName reports whether name matches a private temporary file
// created by writeFileAtomicAt for `current` (.tmp.current.<16hex>).
func isCurrentTempName(name string) bool {
	return isAtomicTempName(name, currentFilename)
}

// isRecordTempName reports whether name matches a private temporary file
// created by writeFileAtomicAt for `record.json` (.tmp.record.json.<16hex>).
func isRecordTempName(name string) bool {
	return isAtomicTempName(name, recordFilename)
}

func isAtomicTempName(name, target string) bool {
	prefix := atomicTempPrefix + target + "."
	if !strings.HasPrefix(name, prefix) {
		return false
	}
	suffix := strings.TrimPrefix(name, prefix)
	if len(suffix) != 16 {
		return false
	}
	for i := 0; i < len(suffix); i++ {
		c := suffix[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// cleanupStaleRecordTempsLocked best-effort removes strictly matched private
// `.tmp.record.json.<16hex>` files left inside genFD by a previously killed
// record rewrite. Caller must hold LockExclusive.
func cleanupStaleRecordTempsLocked(genFD int) {
	names, err := listDirNamesAt(genFD)
	if err != nil {
		return
	}
	euid := uint32(os.Geteuid())
	removed := false
	for _, name := range names {
		if !isRecordTempName(name) {
			continue
		}
		var st unix.Stat_t
		if err := fstatatFunc(genFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			continue
		}
		if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Uid != euid || uint32(st.Mode)&0o077 != 0 {
			continue
		}
		if err := unlinkatFunc(genFD, name, 0); err == nil {
			removed = true
		}
	}
	if removed {
		_ = fsyncDirFunc(genFD)
	}
}

// GenerationRecord is the single atomic JSON file storing one generation's
// certificate, issuer certificate, identity metadata, origin, and creation path.
type GenerationRecord struct {
	Version        int    `json:"version"`
	Generation     string `json:"generation"`
	Origin         string `json:"origin"`
	WorkspacePath  string `json:"workspace_path"`
	Name           string `json:"name"`
	Client         string `json:"client"`
	PrincipalID    string `json:"principal_id"`
	Nonce          string `json:"nonce"`
	IssuerSPKI     string `json:"issuer_spki"`
	LeafSPKI       string `json:"leaf_spki"`
	EnrolledAt     string `json:"enrolled_at"`
	NotBefore      string `json:"not_before"`
	NotAfter       string `json:"not_after"`
	CertificatePEM string `json:"certificate_pem"`
	IssuerCertPEM  string `json:"issuer_cert_pem"`
	UpdatedAt      string `json:"updated_at"`
}

// LoadedGeneration holds the verified private key, certificates, TLS client
// cert, and parsed timestamps for a workspace generation.
type LoadedGeneration struct {
	ID            string
	Dir           string
	Record        GenerationRecord
	PrivateKey    *mldsa.PrivateKey
	LeafCert      *x509.Certificate
	IssuerCert    *x509.Certificate
	ClientTLSCert tls.Certificate
	Nonce         [16]byte
	EnrolledAt    time.Time
	NotBefore     time.Time
	NotAfter      time.Time
}

func validateGenerationID(id string) error {
	if len(id) != 32 {
		return rejectPath("invalid generation ID length %d", len(id))
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return rejectPath("invalid generation ID")
		}
	}
	return nil
}

func newGenerationID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate generation ID: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

// afterOpenCurrentBeforeStatHook is a test hook invoked in CurrentGenerationID
// right after opening `current` and before fstat, allowing deterministic
// testing of an atomic `current` replacement occurring mid-read.
var (
	afterOpenCurrentBeforeStatHook func()
	readCurrentFileFunc            = func(f *os.File) ([]byte, error) {
		return io.ReadAll(io.LimitReader(f, 129))
	}
)

// CurrentGenerationID returns the active generation ID, or ErrNotEnrolled if
// no generation has been published yet. If a concurrent atomic replacement
// unlinks the opened `current` inode between open and fstat (nlink == 0), it
// reopens and strictly validates the newly published pointer (bounded retry).
func (w *Workspace) CurrentGenerationID() (string, error) {
	euid := uint32(os.Geteuid())
	for attempt := range 3 {
		fd, err := unix.Openat(w.dirFD, currentFilename, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
		if err != nil {
			if errors.Is(err, syscall.ENOENT) {
				return "", ErrNotEnrolled
			}
			if errors.Is(err, syscall.ELOOP) {
				return "", rejectPath("%s must not be a symlink", currentFilename)
			}
			return "", fmt.Errorf("open %s: %w", currentFilename, err)
		}
		if attempt == 0 && afterOpenCurrentBeforeStatHook != nil {
			afterOpenCurrentBeforeStatHook()
		}
		var st syscall.Stat_t
		if err := syscall.Fstat(fd, &st); err != nil {
			_ = syscall.Close(fd)
			return "", fmt.Errorf("stat %s: %w", currentFilename, err)
		}
		// Atomic rename of a replacement `current` drops the superseded inode's
		// link count to 0. Reopen and validate the newly visible file rather
		// than rejecting a legitimate concurrent replacement.
		if st.Mode&syscall.S_IFMT == syscall.S_IFREG &&
			st.Uid == euid &&
			uint32(st.Mode)&modePermMask == fileModePrivate &&
			st.Nlink == 0 && attempt < 2 {
			_ = syscall.Close(fd)
			continue
		}
		if err := validatePrivateFileMode(currentFilename, st, euid, fileModePrivate); err != nil {
			_ = syscall.Close(fd)
			return "", err
		}
		f := os.NewFile(uintptr(fd), currentFilename)
		raw, err := readCurrentFileFunc(f)
		_ = f.Close()
		if err != nil {
			return "", fmt.Errorf("read %s: %w", currentFilename, err)
		}
		if int64(len(raw)) > 128 {
			return "", rejectPath("%s exceeds maximum size (128 bytes)", currentFilename)
		}
		id := strings.TrimSuffix(string(raw), "\n")
		if err := validateGenerationID(id); err != nil {
			return "", err
		}
		return id, nil
	}
	return "", rejectPath("%s changed repeatedly while reading", currentFilename)
}

// LoadCurrentGeneration reads and strictly validates the active generation
// under a shared workspace lock. It does not fail solely because the
// certificate has expired so callers can distinguish expiry from corruption.
func (w *Workspace) LoadCurrentGeneration() (*LoadedGeneration, error) {
	return w.LoadCurrentGenerationContext(context.Background())
}

// LoadCurrentGenerationContext reads and strictly validates the active
// generation under a shared workspace lock, aborting if ctx is canceled.
func (w *Workspace) LoadCurrentGenerationContext(ctx context.Context) (*LoadedGeneration, error) {
	lock, err := w.LockSharedContext(ctx)
	if err != nil {
		return nil, err
	}
	defer lock.Unlock()
	return w.loadCurrentGenerationLocked()
}

func (w *Workspace) loadCurrentGenerationLocked() (*LoadedGeneration, error) {
	genID, err := w.CurrentGenerationID()
	if err != nil {
		return nil, err
	}
	return w.loadGenerationFilesLocked(genID)
}

// LoadGeneration reads and strictly validates a specific generation under a
// shared workspace lock, using the single published `current` pointer as the
// sole retirement authority: any generation other than `current` is rejected
// with ErrGenerationRetired immediately, with no separate retirement marker
// crash window.
func (w *Workspace) LoadGeneration(genID string) (*LoadedGeneration, error) {
	return w.LoadGenerationContext(context.Background(), genID)
}

// LoadGenerationContext reads and strictly validates a specific generation
// under a shared workspace lock, aborting if ctx is canceled.
func (w *Workspace) LoadGenerationContext(ctx context.Context, genID string) (*LoadedGeneration, error) {
	if err := validateGenerationID(genID); err != nil {
		return nil, err
	}
	lock, err := w.LockSharedContext(ctx)
	if err != nil {
		return nil, err
	}
	defer lock.Unlock()

	curID, err := w.CurrentGenerationID()
	if err != nil {
		return nil, err
	}
	if curID != genID {
		return nil, fmt.Errorf("%w: %s", ErrGenerationRetired, genID)
	}
	return w.loadGenerationFilesLocked(genID)
}

func (w *Workspace) openGenerationDir(genID string) (int, error) {
	gensFD, err := openPrivateSubdir(w.dirFD, gensDirName)
	if err != nil {
		return -1, err
	}
	defer syscall.Close(gensFD)
	return openPrivateSubdir(gensFD, genID)
}

func (w *Workspace) loadGenerationFilesLocked(genID string) (*LoadedGeneration, error) {
	if err := validateGenerationID(genID); err != nil {
		return nil, err
	}
	genFD, err := w.openGenerationDir(genID)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(genFD)

	keyPEM, err := readPrivateFileAt(genFD, keyFilename, maxKeyFileBytes)
	if err != nil {
		return nil, fmt.Errorf("read generation key: %w", err)
	}
	privKey, err := parseMLDSA65PrivateKeyPEM(keyPEM)
	if err != nil {
		return nil, &UnreadableEnrollmentError{Err: fmt.Errorf("parse generation key: %w", err)}
	}

	recBytes, err := readPrivateFileAt(genFD, recordFilename, maxMetadataBytes)
	if err != nil {
		return nil, fmt.Errorf("read generation record: %w", err)
	}
	rec, err := decodeGenerationRecord(recBytes)
	if err != nil {
		return nil, &UnreadableEnrollmentError{Err: err}
	}

	allowSiblingPath := false
	if rec.WorkspacePath != w.Path {
		if err := w.verifySiblingMigrationPathLocked(rec.WorkspacePath); err != nil {
			return nil, err
		}
		allowSiblingPath = true
	}

	gen, err := validateLoadedGenerationWithMigration(w.Path, genID, privKey, rec, allowSiblingPath)
	var relocated *workspaceRelocatedError
	if err != nil && !errors.As(err, &relocated) {
		return nil, &UnreadableEnrollmentError{Err: err}
	}
	return gen, err
}

// UnreadableEnrollmentError reports an enrollment whose stored key or
// record gw cannot use: written by another gw version, or damaged. gw init
// replaces it.
type UnreadableEnrollmentError struct {
	Err error
}

func (e *UnreadableEnrollmentError) Error() string {
	return "workspace enrollment cannot be read: " + e.Err.Error()
}

func (e *UnreadableEnrollmentError) Unwrap() error { return e.Err }

func decodeGenerationRecord(data []byte) (GenerationRecord, error) {
	var rec GenerationRecord
	if err := strictjson.Unmarshal(data, &rec, jsonv2.RejectUnknownMembers(true)); err != nil {
		return GenerationRecord{}, fmt.Errorf("decode generation record: %w", err)
	}
	return rec, nil
}

func validateLoadedGeneration(wsPath, genID string, privKey *mldsa.PrivateKey, rec GenerationRecord) (*LoadedGeneration, error) {
	return validateLoadedGenerationWithMigration(wsPath, genID, privKey, rec, false)
}

func validateLoadedGenerationWithMigration(wsPath, genID string, privKey *mldsa.PrivateKey, rec GenerationRecord, allowSiblingMigration bool) (*LoadedGeneration, error) {
	if rec.Version != recordSchemaVersion {
		return nil, fmt.Errorf("unsupported generation record version %d", rec.Version)
	}
	if rec.Generation != genID {
		return nil, fmt.Errorf("generation record ID %q does not match directory %q", rec.Generation, genID)
	}
	if rec.WorkspacePath != wsPath && !(allowSiblingMigration && isSiblingLegacyMigrationPath(rec.WorkspacePath, wsPath)) {
		return nil, &workspaceRelocatedError{createdAt: rec.WorkspacePath, openedAt: wsPath}
	}
	canonOrigin, err := tlsutil.CanonicalizeOrigin(rec.Origin)
	if err != nil || canonOrigin.Canonical != rec.Origin {
		return nil, errors.New("generation record has invalid origin")
	}
	if _, _, err := agentpki.ValidateName(rec.Name); err != nil {
		return nil, fmt.Errorf("generation record name invalid: %w", err)
	}
	nonce, err := agentpki.ParseNonceHex(rec.Nonce)
	if err != nil {
		return nil, fmt.Errorf("generation record nonce invalid: %w", err)
	}
	enrolledAt, err := time.Parse(time.RFC3339Nano, rec.EnrolledAt)
	if err != nil {
		return nil, fmt.Errorf("generation record enrolled_at invalid: %w", err)
	}
	notBefore, err := time.Parse(time.RFC3339Nano, rec.NotBefore)
	if err != nil {
		return nil, fmt.Errorf("generation record not_before invalid: %w", err)
	}
	notAfter, err := time.Parse(time.RFC3339Nano, rec.NotAfter)
	if err != nil {
		return nil, fmt.Errorf("generation record not_after invalid: %w", err)
	}

	issuerCert, err := agentpki.ParseAndValidateCACert([]byte(rec.IssuerCertPEM))
	if err != nil {
		return nil, fmt.Errorf("generation issuer cert invalid: %w", err)
	}
	leafDERs, err := agentpki.DecodeStrictPEMBlocks([]byte(rec.CertificatePEM), "CERTIFICATE", 1)
	if err != nil || len(leafDERs) != 1 {
		return nil, errors.New("generation leaf cert PEM invalid")
	}
	leafCert, err := x509.ParseCertificate(leafDERs[0])
	if err != nil {
		return nil, fmt.Errorf("parse generation leaf cert: %w", err)
	}
	if err := agentpki.ValidateLeafProfile(leafCert); err != nil {
		return nil, fmt.Errorf("generation leaf cert profile invalid: %w", err)
	}
	if !privKey.PublicKey().Equal(leafCert.PublicKey) {
		return nil, errors.New("generation private key does not match leaf certificate")
	}
	if leafCert.Subject.CommonName != rec.Name {
		return nil, errors.New("generation leaf CN does not match record name")
	}
	if err := leafCert.CheckSignatureFrom(issuerCert); err != nil {
		return nil, fmt.Errorf("generation leaf signature invalid for issuer: %w", err)
	}

	leafSPKI := agentpki.SPKIDigest(leafCert.RawSubjectPublicKeyInfo)
	if !agentpki.EqualSPKIDigest(leafSPKI, rec.LeafSPKI) {
		return nil, errors.New("generation leaf SPKI digest mismatch")
	}
	issuerSPKI := agentpki.SPKIDigest(issuerCert.RawSubjectPublicKeyInfo)
	if !agentpki.EqualSPKIDigest(issuerSPKI, rec.IssuerSPKI) {
		return nil, errors.New("generation issuer SPKI digest mismatch")
	}
	if !leafCert.NotBefore.UTC().Equal(notBefore.UTC()) || !leafCert.NotAfter.UTC().Equal(notAfter.UTC()) {
		return nil, errors.New("generation record validity timestamps do not match leaf certificate")
	}

	expectedID := agentpki.ComputePrincipalID(
		nonce,
		agentpki.SPKISHA256(issuerCert.RawSubjectPublicKeyInfo),
		leafCert.RawSubjectPublicKeyInfo,
		rec.Name,
		rec.Client,
		enrolledAt.UTC().UnixNano(),
	)
	if expectedID != rec.PrincipalID {
		return nil, errors.New("generation principal ID does not match verified identity")
	}

	return &LoadedGeneration{
		ID:         genID,
		Dir:        filepath.Join(wsPath, gensDirName, genID),
		Record:     rec,
		PrivateKey: privKey,
		LeafCert:   leafCert,
		IssuerCert: issuerCert,
		ClientTLSCert: tls.Certificate{
			Certificate: [][]byte{bytes.Clone(leafCert.Raw)},
			PrivateKey:  privKey,
			Leaf:        leafCert,
		},
		Nonce:      nonce,
		EnrolledAt: enrolledAt.UTC(),
		NotBefore:  notBefore.UTC(),
		NotAfter:   notAfter.UTC(),
	}, nil
}

// currentPointerExpectation governs how stageAndPublishGenerationCheckedLocked
// updates the workspace's `current` pointer:
//   - replace=false: first pointer in a brand-new or empty workspace, using
//     no-replace O_CREAT|O_EXCL semantics so a caller entry at `current` is
//     never overwritten.
//   - replace=true: compare-then-swap replacement of an existing enrolled
//     identity, verifying `current` still has expectedSt (dev:ino) and
//     expectedID immediately before committing.
type currentPointerExpectation struct {
	replace    bool
	expectedID string
	expectedSt unix.Stat_t
}

// stageAndPublishGenerationLocked stages a complete new generation (key.pem,
// record.json), fsyncs everything, and publishes `current`. When `current`
// already exists it snapshots its identity first for compare-then-swap; when
// absent it uses no-replace semantics.
// Caller must hold LockExclusive.
func (w *Workspace) stageAndPublishGenerationLocked(genID string, keyPEM []byte, rec GenerationRecord) (*LoadedGeneration, error) {
	var expect currentPointerExpectation
	var curSt unix.Stat_t
	if err := unix.Fstatat(w.dirFD, currentFilename, &curSt, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		curID, idErr := w.CurrentGenerationID()
		if idErr != nil {
			return nil, fmt.Errorf("read current generation before replace: %w", idErr)
		}
		expect = currentPointerExpectation{replace: true, expectedID: curID, expectedSt: curSt}
	} else if !errors.Is(err, syscall.ENOENT) {
		return nil, fmt.Errorf("stat current generation: %w", err)
	}
	loaded, _, _, err := w.stageAndPublishGenerationCheckedLocked(genID, keyPEM, rec, expect, nil)
	return loaded, err
}

// removeUnpublishedGenHook is overridden only in tests to simulate cleanup
// failures of an unpublished generation directory.
var removeUnpublishedGenHook func(gensFD int, genID string) error

// stageAndPublishGenerationCheckedLocked writes a new generation directory,
// fsyncs it, and publishes `current` (via synced private temp + renameNoReplaceAt
// for the first pointer, or compare-then-swap + atomic Renameat for replacement).
//
// Once `current` has been renamed into place (published == true), this function
// NEVER deletes the generation directory even if the trailing directory fsync
// fails; instead it returns (loaded, true, "", syncErr) so the caller preserves
// the published identity and reports uncertain durability.
//
// If any step before `current` becomes visible fails, cleanup removes ONLY the
// unpublished entries created by this call (verified by name and dev:ino) and
// returns retainedPath != "" (plus a warning if warnings != nil) if cleanup fails.
func (w *Workspace) stageAndPublishGenerationCheckedLocked(
	genID string,
	keyPEM []byte,
	rec GenerationRecord,
	expect currentPointerExpectation,
	warnings io.Writer,
) (loaded *LoadedGeneration, published bool, retainedPath string, err error) {
	if err := validateGenerationID(genID); err != nil {
		return nil, false, "", err
	}
	privKey, err := parseMLDSA65PrivateKeyPEM(keyPEM)
	if err != nil {
		return nil, false, "", err
	}
	rec.Version = recordSchemaVersion
	rec.Generation = genID
	rec.WorkspacePath = w.Path
	loaded, err = validateLoadedGeneration(w.Path, genID, privKey, rec)
	if err != nil {
		return nil, false, "", err
	}

	gensPath := filepath.Join(w.Path, gensDirName)
	var (
		gensFD      int
		gensSt      syscall.Stat_t
		createdGens bool
	)
	gensFD, gensSt, err = createPrivateSubdirExclusive(w.dirFD, w.Path, gensDirName)
	if err == nil {
		createdGens = true
	} else if errors.Is(err, syscall.EEXIST) {
		gensFD, err = openPrivateSubdir(w.dirFD, gensDirName)
		if err != nil {
			return nil, false, "", err
		}
	} else {
		return nil, false, "", wrapCommitStep(commitStepCreateGensDir, fmt.Errorf("create gens directory: %w", err))
	}
	defer syscall.Close(gensFD)

	genPath := filepath.Join(gensPath, genID)
	genFD, genSt, err := createPrivateSubdirExclusive(gensFD, gensPath, genID)
	if err != nil {
		var ret string
		if createdGens {
			if rmErr := removeTrackedEmptyDirAt(w.dirFD, gensDirName, gensSt); rmErr != nil {
				if warnings != nil {
					fmt.Fprintf(warnings, "bx: warning: could not remove unpublished gens directory %s (%s)\n",
						SanitizeDisplayText(gensPath), FormatClientError(rmErr))
				}
				ret = gensPath
			}
		}
		return nil, false, ret, wrapCommitStep(commitStepCreateGenDir, fmt.Errorf("create generation directory %s: %w", genID, err))
	}
	var genFiles []trackedEntry
	cleanupGen := func(extraErr error) string {
		var retained []string
		var rf *retainedFileError
		if errors.As(extraErr, &rf) {
			rfPath := filepath.Join(w.Path, rf.name)
			if rf.name == keyFilename || rf.name == recordFilename {
				rfPath = filepath.Join(genPath, rf.name)
			}
			if warnings != nil {
				fmt.Fprintf(warnings, "bx: warning: could not remove temporary file %s (%s)\n",
					SanitizeDisplayText(rfPath), FormatClientError(rf.cleanErr))
			}
			retained = append(retained, rfPath)
		}
		var cleanErr error
		if removeUnpublishedGenHook != nil {
			cleanErr = removeUnpublishedGenHook(gensFD, genID)
		} else {
			allowed := make(map[string]bool, len(genFiles))
			for _, f := range genFiles {
				allowed[f.name] = true
				if verifyErr := verifyTrackedFileAt(genFD, f); verifyErr != nil && cleanErr == nil {
					cleanErr = verifyErr
				}
			}
			if cleanErr == nil {
				cleanErr = verifyDirHasOnlyAllowedNames(genFD, allowed)
			}
			if cleanErr == nil {
				for _, f := range genFiles {
					if uerr := unlinkTrackedFileAt(genFD, f); uerr != nil && cleanErr == nil {
						cleanErr = uerr
					}
				}
			}
			if cleanErr == nil {
				cleanErr = removeTrackedEmptyDirAt(gensFD, genID, genSt)
			}
		}
		if cleanErr != nil {
			if warnings != nil {
				fmt.Fprintf(warnings, "bx: warning: could not remove unpublished generation directory %s (%s)\n",
					SanitizeDisplayText(genPath), FormatClientError(cleanErr))
			}
			retained = append(retained, genPath)
		} else if createdGens {
			if rmErr := removeTrackedEmptyDirAt(w.dirFD, gensDirName, gensSt); rmErr != nil {
				if warnings != nil {
					fmt.Fprintf(warnings, "bx: warning: could not remove unpublished gens directory %s (%s)\n",
						SanitizeDisplayText(gensPath), FormatClientError(rmErr))
				}
				retained = append(retained, gensPath)
			}
		}
		return strings.Join(retained, ", ")
	}
	defer syscall.Close(genFD)

	keySt, keyCreated, err := writeFileExclusiveStatAt(genFD, keyFilename, keyPEM)
	if keyCreated {
		genFiles = append(genFiles, newTrackedEntry(keyFilename, keySt))
	}
	if err != nil {
		return nil, false, cleanupGen(err), wrapCommitStep(commitStepWriteGenKey, fmt.Errorf("write generation key: %w", err))
	}

	recJSON, err := strictjson.Marshal(rec, jsontext.WithIndent("  "))
	if err != nil {
		return nil, false, cleanupGen(nil), fmt.Errorf("marshal generation record: %w", err)
	}
	recJSON = append(recJSON, '\n')
	recSt, recCreated, err := writeFileExclusiveStatAt(genFD, recordFilename, recJSON)
	if recCreated {
		genFiles = append(genFiles, newTrackedEntry(recordFilename, recSt))
	}
	if err != nil {
		return nil, false, cleanupGen(err), wrapCommitStep(commitStepWriteGenRecord, fmt.Errorf("write generation record: %w", err))
	}

	if err := fsyncDirFunc(genFD); err != nil {
		return nil, false, cleanupGen(nil), wrapCommitStep(commitStepSyncGenDir, fmt.Errorf("fsync generation directory: %w", err))
	}
	if err := fsyncDirFunc(gensFD); err != nil {
		return nil, false, cleanupGen(nil), wrapCommitStep(commitStepSyncGensDir, fmt.Errorf("fsync gens directory: %w", err))
	}

	if !expect.replace {
		_, pub, pubErr := writeFileNoReplaceAtomicSplitSyncAt(w.dirFD, currentFilename, []byte(genID+"\n"))
		if pubErr != nil {
			if pub {
				// Pointer is already visible: NEVER delete its target generation.
				return loaded, true, "", pubErr
			}
			ret := cleanupGen(pubErr)
			if errors.Is(pubErr, syscall.EEXIST) {
				return nil, false, ret, safeWrap("workspace current pointer already exists unexpectedly; leaving it intact", ErrPathRejected)
			}
			return nil, false, ret, wrapCommitStep(commitStepPublishCurrentPointer, fmt.Errorf("publish current generation: %w", pubErr))
		}
		return loaded, true, "", nil
	}

	// Compare-then-swap: verify current still refers to the exact expected file
	// and generation immediately before committing the replacement. Distinguish
	// syscall errors (e.g. EIO) from actual outside changes.
	var curSt unix.Stat_t
	if err := fstatatFunc(w.dirFD, currentFilename, &curSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		ret := cleanupGen(nil)
		if errors.Is(err, syscall.ENOENT) {
			return nil, false, ret, safeWrap("workspace current pointer was removed during enrollment; leaving it intact", ErrPathRejected)
		}
		return nil, false, ret, fmt.Errorf("stat current pointer: %w", err)
	}
	if uint64(curSt.Dev) != uint64(expect.expectedSt.Dev) || uint64(curSt.Ino) != uint64(expect.expectedSt.Ino) {
		return nil, false, cleanupGen(nil), safeWrap("workspace current pointer was moved or replaced during enrollment; leaving it intact", ErrPathRejected)
	}
	curID, err := w.CurrentGenerationID()
	if err != nil {
		ret := cleanupGen(nil)
		if errors.Is(err, ErrNotEnrolled) || errors.Is(err, ErrPathRejected) {
			return nil, false, ret, safeWrap("workspace current generation changed during enrollment; leaving it intact", ErrPathRejected)
		}
		return nil, false, ret, fmt.Errorf("read current pointer: %w", err)
	}
	if curID != expect.expectedID {
		return nil, false, cleanupGen(nil), safeWrap("workspace current generation changed during enrollment; leaving it intact", ErrPathRejected)
	}
	_, pub, pubErr := writeFileAtomicSplitSyncAtMode(w.dirFD, currentFilename, []byte(genID+"\n"), fileModePrivate)
	if pubErr != nil {
		if pub {
			// Replacement pointer is already visible: NEVER delete its target generation.
			return loaded, true, "", pubErr
		}
		return nil, false, cleanupGen(pubErr), wrapCommitStep(commitStepPublishCurrentPointer, fmt.Errorf("publish current generation: %w", pubErr))
	}

	return loaded, true, "", nil
}

// stageGenerationTracked writes the generation directory, key.pem, record.json,
// and no-replace `current` pointer inside a brand-new stagedTree, recording
// every created entry by (name, dev, ino) — even if a trailing directory fsync
// fails — so failed-commit cleanup removes only unchanged entries created by
// this call.
func stageGenerationTracked(
	st *stagedTree,
	stageDir, stateDir, genID string,
	keyPEM []byte,
	rec GenerationRecord,
) (*LoadedGeneration, error) {
	if err := validateGenerationID(genID); err != nil {
		return nil, err
	}
	privKey, err := parseMLDSA65PrivateKeyPEM(keyPEM)
	if err != nil {
		return nil, err
	}
	rec.Version = recordSchemaVersion
	rec.Generation = genID
	rec.WorkspacePath = stateDir
	loaded, err := validateLoadedGeneration(stateDir, genID, privKey, rec)
	if err != nil {
		return nil, err
	}

	genFD, genSt, err := createPrivateSubdirExclusive(st.gensFD, filepath.Join(stageDir, gensDirName), genID)
	if err != nil {
		return nil, wrapCommitStep(commitStepCreateGenDir, fmt.Errorf("create generation directory %s: %w", genID, err))
	}
	st.genName = genID
	st.genFD = genFD
	st.genSt = genSt
	st.hasGen = true

	keySt, keyCreated, err := writeFileExclusiveStatAt(genFD, keyFilename, keyPEM)
	if keyCreated {
		st.genFiles = append(st.genFiles, newTrackedEntry(keyFilename, keySt))
	}
	if err != nil {
		return nil, wrapCommitStep(commitStepWriteGenKey, fmt.Errorf("write generation key: %w", err))
	}

	recJSON, err := strictjson.Marshal(rec, jsontext.WithIndent("  "))
	if err != nil {
		return nil, fmt.Errorf("marshal generation record: %w", err)
	}
	recJSON = append(recJSON, '\n')
	recSt, recCreated, err := writeFileExclusiveStatAt(genFD, recordFilename, recJSON)
	if recCreated {
		st.genFiles = append(st.genFiles, newTrackedEntry(recordFilename, recSt))
	}
	if err != nil {
		return nil, wrapCommitStep(commitStepWriteGenRecord, fmt.Errorf("write generation record: %w", err))
	}

	if err := fsyncDirFunc(genFD); err != nil {
		return nil, wrapCommitStep(commitStepSyncGenDir, fmt.Errorf("fsync generation directory: %w", err))
	}
	if err := fsyncDirFunc(st.gensFD); err != nil {
		return nil, wrapCommitStep(commitStepSyncGensDir, fmt.Errorf("fsync gens directory: %w", err))
	}

	curSt, curCreated, err := writeFileNoReplaceAtomicSplitSyncAt(st.stageFD, currentFilename, []byte(genID+"\n"))
	if curCreated {
		st.rootFiles = append(st.rootFiles, newTrackedEntry(currentFilename, curSt))
	}
	if err != nil {
		return nil, wrapCommitStep(commitStepPublishCurrentPointer, fmt.Errorf("publish current generation: %w", err))
	}
	return loaded, nil
}

// checkPrunableGenerationsLocked inspects retired generations read-only without
// deleting or modifying anything. It mirrors pruneGenerationsLocked's safety
// checks so Init can refuse unprunable leftover generations before contacting
// Bxtion without mutating the filesystem before acceptance.
func (w *Workspace) checkPrunableGenerationsLocked() error {
	current, err := w.CurrentGenerationID()
	if err != nil && !errors.Is(err, ErrNotEnrolled) {
		return err
	}
	gensPath := filepath.Join(w.Path, gensDirName)
	gensFD, err := openPruneDirAt(w.dirFD, gensDirName)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) || errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("open %q for cleanup: %w", gensPath, err)
	}
	defer syscall.Close(gensFD)
	var gensStat syscall.Stat_t
	if err := syscall.Fstat(gensFD, &gensStat); err != nil {
		return fmt.Errorf("stat %q: %w", gensPath, err)
	}
	if err := validatePrivateDirStat(gensPath, gensStat, uint32(os.Geteuid())); err != nil {
		return err
	}

	names, err := listDirNamesAt(gensFD)
	if err != nil {
		return fmt.Errorf("list %q: %w", gensPath, err)
	}
	var checkErr error
	for _, name := range names {
		if name == current || validateGenerationID(name) != nil {
			continue
		}
		if err := checkGenerationEntryPrunableAt(gensFD, name, uint64(gensStat.Dev), true); err != nil && !errors.Is(err, os.ErrNotExist) {
			checkErr = errors.Join(checkErr, fmt.Errorf("remove %q: %w", filepath.Join(gensPath, name), err))
		}
	}
	return checkErr
}

// pruneGenerationsLocked removes retired generations and abandoned enrollment
// stages. Caller must hold LockExclusive throughout the scan and deletion.
func (w *Workspace) pruneGenerationsLocked() error {
	current, err := w.CurrentGenerationID()
	if err != nil && !errors.Is(err, ErrNotEnrolled) {
		return err
	}
	gensPath := filepath.Join(w.Path, gensDirName)
	gensFD, err := openPruneDirAt(w.dirFD, gensDirName)
	if err != nil {
		return fmt.Errorf("open %q for cleanup: %w", gensPath, err)
	}
	defer syscall.Close(gensFD)
	var gensStat syscall.Stat_t
	if err := syscall.Fstat(gensFD, &gensStat); err != nil {
		return fmt.Errorf("stat %q: %w", gensPath, err)
	}
	if err := validatePrivateDirStat(gensPath, gensStat, uint32(os.Geteuid())); err != nil {
		return err
	}

	names, err := listDirNamesAt(gensFD)
	if err != nil {
		return fmt.Errorf("list %q: %w", gensPath, err)
	}
	var pruneErr error
	for _, name := range names {
		if name == current || validateGenerationID(name) != nil {
			continue
		}
		err := removeGenerationEntryAt(gensFD, name, uint64(gensStat.Dev), true)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			pruneErr = errors.Join(pruneErr, fmt.Errorf("remove %q: %w", filepath.Join(gensPath, name), err))
		}
	}
	if err := syscall.Fsync(gensFD); err != nil {
		pruneErr = errors.Join(pruneErr, fmt.Errorf("fsync %q: %w", gensPath, err))
	}

	// Also clean up strictly validated abandoned `.tmp.current.<16hex>` debris
	// left in the workspace root by an interrupted replacement pointer write.
	var retainedTemps []string
	var tempCause error
	if rootNames, lerr := listDirNamesAt(w.dirFD); lerr == nil {
		cleanedRoot := false
		for _, name := range rootNames {
			if !isCurrentTempName(name) {
				continue
			}
			fullPath := filepath.Join(w.Path, name)
			raw, rerr := readPrivateFileAt(w.dirFD, name, 128)
			if rerr != nil {
				retainedTemps = append(retainedTemps, fmt.Sprintf("%s (%s)", fullPath, FormatClientError(rerr)))
				tempCause = errors.Join(tempCause, fmt.Errorf("inspect %q: %w", fullPath, rerr))
				continue
			}
			if trimmed := strings.TrimSuffix(string(raw), "\n"); trimmed != "" && validateGenerationID(trimmed) != nil {
				retainedTemps = append(retainedTemps, fmt.Sprintf("%s (unexpected contents)", fullPath))
				tempCause = errors.Join(tempCause, fmt.Errorf("unexpected contents in %q", fullPath))
				continue
			}
			if uerr := unlinkatFunc(w.dirFD, name, 0); uerr != nil && !errors.Is(uerr, syscall.ENOENT) {
				retainedTemps = append(retainedTemps, fmt.Sprintf("%s (%s)", fullPath, FormatClientError(uerr)))
				tempCause = errors.Join(tempCause, fmt.Errorf("remove %q: %w", fullPath, uerr))
				continue
			}
			cleanedRoot = true
		}
		if cleanedRoot {
			if serr := fsyncDirFunc(w.dirFD); serr != nil {
				pruneErr = errors.Join(pruneErr, fmt.Errorf("fsync %q: %w", w.Path, serr))
			}
		}
	}
	if len(retainedTemps) > 0 {
		msg := fmt.Sprintf("could not clean temporary pointer file %s", strings.Join(retainedTemps, "; "))
		if pruneErr != nil {
			msg = fmt.Sprintf("%s; %s", FormatClientError(pruneErr), msg)
		}
		pruneErr = safeWrap(msg, errors.Join(pruneErr, tempCause))
	}
	return pruneErr
}

// updateGenerationRecordLocked atomically replaces record.json for genID ONLY
// if genID is still the active current generation. Caller must hold
// LockExclusive.
func (w *Workspace) updateGenerationRecordLocked(genID string, privKey *mldsa.PrivateKey, rec GenerationRecord) (*LoadedGeneration, error) {
	curID, err := w.CurrentGenerationID()
	if err != nil {
		return nil, err
	}
	if curID != genID {
		return nil, fmt.Errorf("%w: generation %s was replaced by %s", ErrGenerationRetired, genID, curID)
	}

	rec.Version = recordSchemaVersion
	rec.Generation = genID
	rec.WorkspacePath = w.Path
	loaded, err := validateLoadedGeneration(w.Path, genID, privKey, rec)
	if err != nil {
		return nil, err
	}

	genFD, err := w.openGenerationDir(genID)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(genFD)

	recJSON, err := strictjson.Marshal(rec, jsontext.WithIndent("  "))
	if err != nil {
		return nil, fmt.Errorf("marshal generation record: %w", err)
	}
	recJSON = append(recJSON, '\n')
	if err := writeFileAtomicAt(genFD, recordFilename, recJSON); err != nil {
		return nil, fmt.Errorf("update generation record: %w", err)
	}
	cleanupStaleRecordTempsLocked(genFD)
	return loaded, nil
}

func generateMLDSA65Key() (*mldsa.PrivateKey, []byte, error) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, nil, fmt.Errorf("generate ML-DSA-65 key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal ML-DSA-65 PKCS#8 key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	return priv, keyPEM, nil
}

func parseMLDSA65PrivateKeyPEM(raw []byte) (*mldsa.PrivateKey, error) {
	blocks, err := agentpki.DecodeStrictPEMBlocks(raw, "PRIVATE KEY", 1)
	if err != nil || len(blocks) != 1 {
		return nil, errors.New("invalid private key PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(blocks[0])
	if err != nil {
		return nil, errors.New("invalid PKCS#8 private key")
	}
	priv, ok := parsed.(*mldsa.PrivateKey)
	if !ok || priv.PublicKey().Parameters() != mldsa.MLDSA65() {
		return nil, errors.New("private key must be ML-DSA-65")
	}
	return priv, nil
}
