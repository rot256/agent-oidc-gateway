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
	ErrNotEnrolled = errors.New("workspace has no active enrollment; run \"gw init\" to enroll")
	// ErrGenerationRetired indicates a requested generation is no longer the
	// workspace's published current generation.
	ErrGenerationRetired = errors.New("generation is no longer current; rewire or run \"gw init\"")
	// ErrWorkspaceRelocated indicates the workspace state record was created at
	// a different directory path than where it is being opened.
	ErrWorkspaceRelocated = errors.New("workspace state path mismatch")

	// errMissingFormatMarker distinguishes a missing format file from a
	// corrupt, unreadable, or non-regular format entry.
	errMissingFormatMarker = errors.New("missing format marker")
)

type workspaceRelocatedError struct {
	createdAt string
	openedAt  string
}

func (e *workspaceRelocatedError) Error() string {
	return fmt.Sprintf("workspace state was created at %s, not %s; restore the original location or enroll into a fresh empty directory (or set %s)", e.createdAt, e.openedAt, EnvDir)
}

func (e *workspaceRelocatedError) Unwrap() error            { return ErrWorkspaceRelocated }
func (e *workspaceRelocatedError) hasRemediationHint() bool { return true }

// Workspace represents an open, security-validated .gw state directory held by
// an O_DIRECTORY file descriptor.
type Workspace struct {
	Path string
	// Inherited is true when discovery found Path in a parent of the
	// working directory rather than through GW_DIR or in the working
	// directory itself. gw init never replaces such an enrollment without
	// --replace.
	Inherited bool
	dirFD     int
}

const (
	stageNamePrefix        = ".gw.init."
	stageSuffixHexLen      = 16
	maxStageCreateAttempts = 16
)

// ErrParentLockBusy indicates the workspace parent directory flock could not
// be acquired within parentLockTimeout (another gw init is creating a
// workspace here, or another process holds a flock on the parent directory).
var ErrParentLockBusy = errors.New("another gw init is creating a workspace here")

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
	advice := "re-run gw init at the new path"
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
	if err := unix.Unlinkat(dirFD, e.name, 0); err != nil && !errors.Is(err, syscall.ENOENT) {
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
	if err := unix.Unlinkat(parentFD, name, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, syscall.ENOENT) {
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
// stateDir via RENAME_NOREPLACE / RENAME_EXCL after verifying that stageName
// still matches the retained descriptor identity (dev:ino), and confirms the
// published destination identity immediately after the rename.
//
// Threat-model assumption: the project's parent directory is trusted (only the
// user and their own processes modify it). Because POSIX has no rename-by-fd
// syscall, a narrow stat-then-rename window remains if an outside process
// mutates stageName between the pre-rename fstatat and renameNoReplaceAt; the
// post-rename fstatat detects any mismatch and refuses without deleting either
// directory.
//
// Returns mismatch=true when a source or destination identity mismatch occurred
// (in which case callers must leave both directories untouched).
func publishStageDirAt(parentFD int, parentDir, stateDir, stageName string, stageSt syscall.Stat_t) (mismatch bool, err error) {
	baseName := filepath.Base(stateDir)
	stagePath := filepath.Join(parentDir, stageName)

	var srcSt unix.Stat_t
	if statErr := unix.Fstatat(parentFD, stageName, &srcSt, unix.AT_SYMLINK_NOFOLLOW); statErr != nil ||
		uint64(srcSt.Dev) != uint64(stageSt.Dev) || uint64(srcSt.Ino) != uint64(stageSt.Ino) {
		return true, safeWrap(
			fmt.Sprintf("staging directory %s was moved or replaced before publication; leaving both untouched (staged generation remains in the moved directory, not %s)", stagePath, stateDir),
			ErrWorkspaceRelocated,
		)
	}

	if pubErr := renameNoReplaceAt(parentFD, stageName, parentFD, baseName); pubErr != nil {
		return false, pubErr
	}

	var dstSt unix.Stat_t
	if statErr := unix.Fstatat(parentFD, baseName, &dstSt, unix.AT_SYMLINK_NOFOLLOW); statErr != nil ||
		uint64(dstSt.Dev) != uint64(stageSt.Dev) || uint64(dstSt.Ino) != uint64(stageSt.Ino) {
		return true, safeWrap(
			fmt.Sprintf("published directory %s did not match the staged directory %s; leaving both untouched (staged generation remains in its moved location)", stateDir, stagePath),
			ErrWorkspaceRelocated,
		)
	}
	return false, nil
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
				fmt.Sprintf("timed out waiting to lock %s: another gw init is creating a workspace here (or another process holds a flock on this directory)", parentDir),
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
			fmt.Fprintf(w, "gw: warning: found leftover temporary enrollment directory %s (remove it manually if no gw init is running)\n", full)
		case leftoverStageInspect:
			fmt.Fprintf(w, "gw: warning: found temporary enrollment directory %s with unexpected state (inspect before removing if no gw init is running)\n", full)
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

func (w *Workspace) hasLockEntry() (bool, error) {
	var st unix.Stat_t
	err := unix.Fstatat(w.dirFD, lockFilename, &st, unix.AT_SYMLINK_NOFOLLOW)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, err
}

// validateProvablyEmptyFormattedLayout returns nil only if w has a valid
// format marker, no lock file, and contains solely entries that cannot hold
// an enrollment: format, an optional empty private gens directory, and/or
// valid initialization temp files. Any other entry (such as current or a
// non-empty gens directory) is rejected so damaged state that may hold an
// identity is never silently passed over.
func (w *Workspace) validateProvablyEmptyFormattedLayout() error {
	entries, err := listDirNamesAt(w.dirFD)
	if err != nil {
		return err
	}
	for _, name := range entries {
		switch {
		case name == formatFilename:
			// Already verified by verifyFormatMarker.
		case name == gensDirName:
			gensFD, oerr := openPrivateSubdir(w.dirFD, gensDirName)
			if oerr != nil {
				return oerr
			}
			sub, lerr := listDirNamesAt(gensFD)
			_ = syscall.Close(gensFD)
			if lerr != nil || len(sub) != 0 {
				return errors.New("non-empty gens directory without lock file")
			}
		case isInitTempName(name):
			if _, rerr := readPrivateFileAt(w.dirFD, name, 64); rerr != nil {
				return fmt.Errorf("invalid init temp %q: %w", name, rerr)
			}
		default:
			return fmt.Errorf("unexpected entry %q without lock file", name)
		}
	}
	return nil
}

// isInitTempName reports whether name matches a staging temp created by
// writeFileAtomicAt during workspace initialization (.tmp.format.<16hex>).
func isInitTempName(name string) bool {
	prefix := ".tmp." + formatFilename + "."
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

// validateRecoverablePartialLayout returns nil only if w contains solely a
// subset of an empty or interrupted initial gw layout: valid 0600 lock, valid
// empty 0700 gens directory, and/or strictly validated 0600 initialization temp
// files (.tmp.format.<16hex>). Any other entry causes refusal without modifying
// the directory.
func (w *Workspace) validateRecoverablePartialLayout() error {
	entries, err := listDirNamesAt(w.dirFD)
	if err != nil {
		return err
	}
	for _, name := range entries {
		switch {
		case name == lockFilename:
			raw, rerr := readPrivateFileAt(w.dirFD, lockFilename, 0)
			if rerr != nil || len(raw) != 0 {
				return errors.New("unexpected lock file in partial layout")
			}
		case name == gensDirName:
			gensFD, oerr := openPrivateSubdir(w.dirFD, gensDirName)
			if oerr != nil {
				return oerr
			}
			sub, lerr := listDirNamesAt(gensFD)
			_ = syscall.Close(gensFD)
			if lerr != nil || len(sub) != 0 {
				return errors.New("non-empty gens directory without format marker")
			}
		case isInitTempName(name):
			// Must be a private regular 0600 uid-owned nlink==1 file <= 64 bytes.
			if _, rerr := readPrivateFileAt(w.dirFD, name, 64); rerr != nil {
				return fmt.Errorf("invalid init temp %q: %w", name, rerr)
			}
		default:
			return fmt.Errorf("unrecognized entry %q", name)
		}
	}
	return nil
}

// afterVerifyMissingFormatHook is a package-internal test hook invoked after
// observing a missing format marker and before scanning a partial layout,
// allowing deterministic tests of concurrent pre-created dir completion.
var afterVerifyMissingFormatHook func(path string)

// classifyFormatAndEmpty checks whether w is a complete/usable workspace
// (isEmpty=false, err=nil), a strictly validated empty or recoverable partial
// directory holding no enrollment (isEmpty=true, err=nil), or an invalid /
// unrecognized directory (err!=nil). If another process completes formatting
// between the missing-marker check and the partial-layout scan, it rechecks
// the format marker once instead of rejecting the completed workspace.
func (w *Workspace) classifyFormatAndEmpty() (isEmpty bool, err error) {
	for attempt := range 2 {
		fmtErr := w.verifyFormatMarker()
		if fmtErr == nil {
			hasLock, lockErr := w.hasLockEntry()
			if lockErr == nil && !hasLock && w.validateProvablyEmptyFormattedLayout() == nil {
				return true, nil
			}
			return false, nil
		}
		if !errors.Is(fmtErr, errMissingFormatMarker) {
			return false, fmtErr
		}
		if attempt == 0 && afterVerifyMissingFormatHook != nil {
			afterVerifyMissingFormatHook(w.Path)
		}
		if w.validateRecoverablePartialLayout() == nil {
			return true, nil
		}
		if attempt == 0 && w.verifyFormatMarker() == nil {
			continue
		}
		return false, fmtErr
	}
	return false, rejectPath("%s is an unrecognized directory", w.Path)
}

func (w *Workspace) cleanInitTempsLocked() error {
	entries, err := listDirNamesAt(w.dirFD)
	if err != nil {
		return err
	}
	cleaned := false
	for _, name := range entries {
		if !isInitTempName(name) {
			continue
		}
		if err := unix.Unlinkat(w.dirFD, name, 0); err != nil && !errors.Is(err, syscall.ENOENT) {
			return fmt.Errorf("remove abandoned init temp %s: %w", name, err)
		}
		cleaned = true
	}
	if cleaned {
		return syscall.Fsync(w.dirFD)
	}
	return nil
}

func (w *Workspace) initLayout(ctx context.Context) error {
	// Create stable lock file first (never replaced once created).
	if err := w.ensureLockFile(); err != nil {
		return err
	}
	lock, err := w.LockExclusiveContext(ctx)
	if err != nil {
		return err
	}
	defer lock.Unlock()

	// Recheck layout under the exclusive lock: either another concurrent init
	// finished writing the format marker, or this is a strictly validated
	// recoverable partial layout whose abandoned init temps can be cleaned.
	if w.verifyFormatMarker() != nil {
		if err := w.validateRecoverablePartialLayout(); err != nil {
			return rejectPath("%s is an unrecognized directory; refusing to modify it (choose a different %s)", w.Path, EnvDir)
		}
		if err := w.cleanInitTempsLocked(); err != nil {
			return err
		}
	}

	gensFD, err := ensurePrivateSubdir(w.dirFD, gensDirName)
	if err != nil {
		return err
	}
	if err := syscall.Close(gensFD); err != nil {
		return err
	}
	if err := w.ensureFormatMarkerLocked(); err != nil {
		return err
	}
	return syscall.Fsync(w.dirFD)
}

func (w *Workspace) ensureLayoutLockedOrExisting(ctx context.Context) error {
	if err := w.ensureLockFile(); err != nil {
		return err
	}
	lock, err := w.LockExclusiveContext(ctx)
	if err != nil {
		return err
	}
	defer lock.Unlock()

	// Revalidate the format marker under the exclusive lock so we never treat
	// an incomplete or missing-format directory as a complete workspace.
	if fmtErr := w.verifyFormatMarker(); fmtErr != nil {
		if !errors.Is(fmtErr, errMissingFormatMarker) {
			return fmtErr
		}
		if err := w.validateRecoverablePartialLayout(); err != nil {
			return rejectPath("%s is an unrecognized directory; refusing to modify it (choose a different %s)", w.Path, EnvDir)
		}
		if err := w.cleanInitTempsLocked(); err != nil {
			return err
		}
		gensFD, err := ensurePrivateSubdir(w.dirFD, gensDirName)
		if err != nil {
			return err
		}
		if err := syscall.Close(gensFD); err != nil {
			return err
		}
		if err := w.ensureFormatMarkerLocked(); err != nil {
			return err
		}
		return syscall.Fsync(w.dirFD)
	}

	gensFD, err := ensurePrivateSubdir(w.dirFD, gensDirName)
	if err != nil {
		return err
	}
	return syscall.Close(gensFD)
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

func (w *Workspace) ensureLockFile() error {
	fd, err := unix.Openat(w.dirFD, lockFilename, syscall.O_RDWR|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, fileModePrivate)
	if err == nil {
		if _, normErr := normalizeAndValidateNewFileFD(fd, lockFilename, fileModePrivate); normErr != nil {
			_ = syscall.Close(fd)
			_ = unix.Unlinkat(w.dirFD, lockFilename, 0)
			return normErr
		}
		syncErr := syscall.Fsync(fd)
		closeErr := syscall.Close(fd)
		if syncErr != nil {
			_ = unix.Unlinkat(w.dirFD, lockFilename, 0)
			return syncErr
		}
		if closeErr != nil {
			_ = unix.Unlinkat(w.dirFD, lockFilename, 0)
			return closeErr
		}
		return fsyncDirFunc(w.dirFD)
	}
	if !errors.Is(err, syscall.EEXIST) {
		return fmt.Errorf("create workspace lock: %w", err)
	}
	// Verify existing lock file with O_NONBLOCK so a FIFO cannot hang.
	// Pre-existing files are never chmodded.
	fd, err = unix.Openat(w.dirFD, lockFilename, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return fmt.Errorf("open workspace lock: %w", err)
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return err
	}
	return validatePrivateFileStat(lockFilename, st, uint32(os.Geteuid()))
}

func (w *Workspace) ensureFormatMarkerLocked() error {
	raw, err := readPrivateFileAt(w.dirFD, formatFilename, 64)
	if err == nil {
		if string(raw) != formatMarker {
			return rejectPath("%s has unsupported format marker", w.Path)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return writeFileAtomicAt(w.dirFD, formatFilename, []byte(formatMarker))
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

// CurrentGenerationID returns the active generation ID, or ErrNotEnrolled if
// no generation has been published yet.
func (w *Workspace) CurrentGenerationID() (string, error) {
	raw, err := readPrivateFileAt(w.dirFD, currentFilename, 128)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", ErrNotEnrolled
		}
		return "", err
	}
	id := strings.TrimSuffix(string(raw), "\n")
	if err := validateGenerationID(id); err != nil {
		return "", err
	}
	return id, nil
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

	gen, err := validateLoadedGeneration(w.Path, genID, privKey, rec)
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
	if rec.Version != recordSchemaVersion {
		return nil, fmt.Errorf("unsupported generation record version %d", rec.Version)
	}
	if rec.Generation != genID {
		return nil, fmt.Errorf("generation record ID %q does not match directory %q", rec.Generation, genID)
	}
	if rec.WorkspacePath != wsPath {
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
		return nil, false, "", fmt.Errorf("create gens directory: %w", err)
	}
	defer syscall.Close(gensFD)

	genPath := filepath.Join(gensPath, genID)
	genFD, genSt, err := createPrivateSubdirExclusive(gensFD, gensPath, genID)
	if err != nil {
		if createdGens {
			_ = removeTrackedEmptyDirAt(w.dirFD, gensDirName, gensSt)
		}
		return nil, false, "", fmt.Errorf("create generation directory %s: %w", genID, err)
	}
	var genFiles []trackedEntry
	cleanupGen := func() string {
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
			if cleanErr == nil && createdGens {
				_ = removeTrackedEmptyDirAt(w.dirFD, gensDirName, gensSt)
			}
		}
		if cleanErr != nil {
			if warnings != nil {
				fmt.Fprintf(warnings, "gw: warning: could not remove unpublished generation directory %s (%s)\n",
					SanitizeDisplayText(genPath), FormatClientError(cleanErr))
			}
			return genPath
		}
		return ""
	}
	defer syscall.Close(genFD)

	keySt, keyCreated, err := writeFileExclusiveStatAt(genFD, keyFilename, keyPEM)
	if keyCreated {
		genFiles = append(genFiles, newTrackedEntry(keyFilename, keySt))
	}
	if err != nil {
		return nil, false, cleanupGen(), fmt.Errorf("write generation key: %w", err)
	}

	recJSON, err := strictjson.Marshal(rec, jsontext.WithIndent("  "))
	if err != nil {
		return nil, false, cleanupGen(), fmt.Errorf("marshal generation record: %w", err)
	}
	recJSON = append(recJSON, '\n')
	recSt, recCreated, err := writeFileExclusiveStatAt(genFD, recordFilename, recJSON)
	if recCreated {
		genFiles = append(genFiles, newTrackedEntry(recordFilename, recSt))
	}
	if err != nil {
		return nil, false, cleanupGen(), fmt.Errorf("write generation record: %w", err)
	}

	if err := fsyncDirFunc(genFD); err != nil {
		return nil, false, cleanupGen(), fmt.Errorf("fsync generation directory: %w", err)
	}
	if err := fsyncDirFunc(gensFD); err != nil {
		return nil, false, cleanupGen(), fmt.Errorf("fsync gens directory: %w", err)
	}

	if !expect.replace {
		_, pub, pubErr := writeFileNoReplaceAtomicSplitSyncAt(w.dirFD, currentFilename, []byte(genID+"\n"))
		if pubErr != nil {
			if pub {
				// Pointer is already visible: NEVER delete its target generation.
				return loaded, true, "", pubErr
			}
			ret := cleanupGen()
			if errors.Is(pubErr, syscall.EEXIST) {
				return nil, false, ret, safeWrap("workspace current pointer already exists unexpectedly; leaving it intact", ErrPathRejected)
			}
			return nil, false, ret, fmt.Errorf("publish current generation: %w", pubErr)
		}
		return loaded, true, "", nil
	}

	// Compare-then-swap: verify current still refers to the exact expected file
	// and generation immediately before committing the replacement.
	var curSt unix.Stat_t
	if err := unix.Fstatat(w.dirFD, currentFilename, &curSt, unix.AT_SYMLINK_NOFOLLOW); err != nil ||
		uint64(curSt.Dev) != uint64(expect.expectedSt.Dev) || uint64(curSt.Ino) != uint64(expect.expectedSt.Ino) {
		return nil, false, cleanupGen(), safeWrap("workspace current pointer was moved or replaced during enrollment; leaving it intact", ErrPathRejected)
	}
	curID, err := w.CurrentGenerationID()
	if err != nil || curID != expect.expectedID {
		return nil, false, cleanupGen(), safeWrap("workspace current generation changed during enrollment; leaving it intact", ErrPathRejected)
	}
	_, pub, pubErr := writeFileAtomicSplitSyncAtMode(w.dirFD, currentFilename, []byte(genID+"\n"), fileModePrivate)
	if pubErr != nil {
		if pub {
			// Replacement pointer is already visible: NEVER delete its target generation.
			return loaded, true, "", pubErr
		}
		return nil, false, cleanupGen(), fmt.Errorf("publish current generation: %w", pubErr)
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
		return nil, fmt.Errorf("create generation directory %s: %w", genID, err)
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
		return nil, fmt.Errorf("write generation key: %w", err)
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
		return nil, fmt.Errorf("write generation record: %w", err)
	}

	if err := fsyncDirFunc(genFD); err != nil {
		return nil, fmt.Errorf("fsync generation directory: %w", err)
	}
	if err := fsyncDirFunc(st.gensFD); err != nil {
		return nil, fmt.Errorf("fsync gens directory: %w", err)
	}

	curSt, curCreated, err := writeFileNoReplaceAtomicSplitSyncAt(st.stageFD, currentFilename, []byte(genID+"\n"))
	if curCreated {
		st.rootFiles = append(st.rootFiles, newTrackedEntry(currentFilename, curSt))
	}
	if err != nil {
		return nil, fmt.Errorf("publish current generation: %w", err)
	}
	return loaded, nil
}

// checkPrunableGenerationsLocked inspects retired generations read-only without
// deleting or modifying anything. It mirrors pruneGenerationsLocked's safety
// checks so Init can refuse unprunable leftover generations before contacting
// the gateway without mutating the filesystem before acceptance.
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
