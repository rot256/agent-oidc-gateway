package gwclient

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	dirModePrivate   = 0o700
	fileModePrivate  = 0o600
	fileModeReadOnly = 0o400
	modePermMask     = 0o7777
	atomicTempPrefix = ".tmp."
	tempSuffixBytes  = 8
)

var (
	// ErrPathRejected indicates a candidate workspace path failed security
	// validation (symlink, wrong owner/mode, writable ancestor, or unrecognized
	// directory). Discovery must stop and refuse rather than walking upward past
	// it.
	ErrPathRejected = errors.New("workspace path rejected")
)

func rejectPath(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrPathRejected, fmt.Sprintf(format, args...))
}

// validateCleanAbsPath checks that p is a clean, absolute path with no NUL
// bytes or control characters.
func validateCleanAbsPath(p string) error {
	if p == "" {
		return rejectPath("path is empty")
	}
	if !filepath.IsAbs(p) {
		return rejectPath("path must be absolute: %q", p)
	}
	if strings.ContainsAny(p, "\x00\r\n") {
		return rejectPath("path contains control characters")
	}
	if filepath.Clean(p) != p {
		return rejectPath("path must be clean (no . or .. or redundant slashes): %q", p)
	}
	return nil
}

// splitAbsComponents splits a clean absolute path ("/a/b/c") into ["a","b","c"].
// For "/", it returns nil.
func splitAbsComponents(cleanAbs string) []string {
	if cleanAbs == "/" {
		return nil
	}
	return strings.Split(strings.TrimPrefix(cleanAbs, "/"), "/")
}

// checkAncestorSafe validates an ancestor directory A given its immediate child
// along our path (childUID, or creatingLeaf=true when the immediate child is
// the final .gw directory about to be created by euid).
//
// Rejects:
//   - non-directories
//   - ancestors owned by any uid other than root (see rootOwned) or euid
//   - group- or world-writable ancestors, EXCEPT root- or caller-owned sticky
//     directories (mode & S_ISVTX != 0) whose immediate child is owned by
//     euid (or is about to be created by euid).
func checkAncestorSafe(ancestorPath string, st syscall.Stat_t, euid uint32, childUID uint32, creatingLeaf bool) error {
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return rejectPath("ancestor %s is not a directory", ancestorPath)
	}
	if !rootOwned(st.Uid) && st.Uid != euid {
		return rejectPath("ancestor %s is owned by uid %d (expected %d or root)", ancestorPath, st.Uid, euid)
	}
	if st.Mode&0o022 != 0 {
		isTrustedSticky := (rootOwned(st.Uid) || st.Uid == euid) && (st.Mode&syscall.S_ISVTX) != 0
		childOwnedByUser := creatingLeaf || childUID == euid
		if !(isTrustedSticky && childOwnedByUser) {
			return rejectPath("ancestor %s is writable by group or others (mode %04o)", ancestorPath, st.Mode&modePermMask)
		}
	}
	return nil
}

// openDirNoFollow walks from "/" to cleanAbs using fd-relative openat with
// O_NOFOLLOW|O_DIRECTORY|O_CLOEXEC on every component, checking ancestor
// ownership and writability at every step. Ancestors are opened with O_PATH,
// which needs only search permission, so a parent the caller may traverse but
// not list (for example a sandbox hiding a home directory) is still checked.
// Only the final directory is opened for reading.
//
// If requireLeafPrivate is true, the final directory must be owned by euid with
// exact mode 0700. If requireLeafPrivate is false, the final directory is
// checked as a safe parent for a leaf being created by euid.
//
// Returns the open directory fd (caller must close) and its Stat_t.
// Returns os.ErrNotExist if the final component does not exist (and all
// preceding ancestors are valid).
func openDirNoFollow(cleanAbs string, requireLeafPrivate bool) (int, syscall.Stat_t, error) {
	return openDirNoFollowMode(cleanAbs, requireLeafPrivate, true)
}

// openDirPathNoFollow is like openDirNoFollow(cleanAbs, false), except the
// final directory is also opened with O_PATH. Callers may only use the
// returned fd with fstat, *at syscalls, and close (not readdir or fsync).
func openDirPathNoFollow(cleanAbs string) (int, syscall.Stat_t, error) {
	return openDirNoFollowMode(cleanAbs, false, false)
}

func openDirNoFollowMode(cleanAbs string, requireLeafPrivate, readLeaf bool) (int, syscall.Stat_t, error) {
	if err := validateCleanAbsPath(cleanAbs); err != nil {
		return -1, syscall.Stat_t{}, err
	}
	euid := uint32(os.Geteuid())

	parts := splitAbsComponents(cleanAbs)
	curFD, err := syscall.Open("/", dirOpenFlags(readLeaf && len(parts) == 0), 0)
	if err != nil {
		return -1, syscall.Stat_t{}, fmt.Errorf("open root directory: %w", err)
	}
	var curSt syscall.Stat_t
	if err := syscall.Fstat(curFD, &curSt); err != nil {
		_ = syscall.Close(curFD)
		return -1, syscall.Stat_t{}, fmt.Errorf("stat root directory: %w", err)
	}
	curPath := "/"

	if len(parts) == 0 {
		if requireLeafPrivate {
			_ = syscall.Close(curFD)
			return -1, syscall.Stat_t{}, rejectPath("state directory cannot be /")
		}
		if err := checkAncestorSafe("/", curSt, euid, euid, true); err != nil {
			_ = syscall.Close(curFD)
			return -1, syscall.Stat_t{}, err
		}
		return curFD, curSt, nil
	}

	for i, part := range parts {
		nextPath := filepath.Join(curPath, part)
		isLast := i == len(parts)-1

		nextFD, openErr := unix.Openat(curFD, part, dirOpenFlags(readLeaf && isLast)|syscall.O_NOFOLLOW, 0)
		if openErr != nil {
			if errors.Is(openErr, syscall.ENOTDIR) {
				// On Linux, O_DIRECTORY|O_NOFOLLOW returns ENOTDIR (not ELOOP) for
				// symlinks as well as non-directories; fstatat distinguishes them.
				var lst unix.Stat_t
				isSymlink := unix.Fstatat(curFD, part, &lst, unix.AT_SYMLINK_NOFOLLOW) == nil &&
					lst.Mode&syscall.S_IFMT == syscall.S_IFLNK
				_ = syscall.Close(curFD)
				if isSymlink {
					return -1, syscall.Stat_t{}, rejectPath("%s must not be a symlink", nextPath)
				}
				return -1, syscall.Stat_t{}, rejectPath("%s is not a directory", nextPath)
			}
			_ = syscall.Close(curFD)
			if errors.Is(openErr, syscall.ENOENT) {
				if isLast {
					return -1, syscall.Stat_t{}, os.ErrNotExist
				}
				return -1, syscall.Stat_t{}, fmt.Errorf("ancestor %s: %w", nextPath, os.ErrNotExist)
			}
			return -1, syscall.Stat_t{}, rejectPath("open %s: %v", nextPath, openErr)
		}

		var nextSt syscall.Stat_t
		if err := syscall.Fstat(nextFD, &nextSt); err != nil {
			_ = syscall.Close(nextFD)
			_ = syscall.Close(curFD)
			return -1, syscall.Stat_t{}, fmt.Errorf("stat %s: %w", nextPath, err)
		}

		// Validate the parent directory now that we know the child's UID.
		if err := checkAncestorSafe(curPath, curSt, euid, nextSt.Uid, false); err != nil {
			_ = syscall.Close(nextFD)
			_ = syscall.Close(curFD)
			return -1, syscall.Stat_t{}, err
		}

		_ = syscall.Close(curFD)
		curFD = nextFD
		curSt = nextSt
		curPath = nextPath
	}

	if requireLeafPrivate {
		if err := validatePrivateDirStat(cleanAbs, curSt, euid); err != nil {
			_ = syscall.Close(curFD)
			return -1, syscall.Stat_t{}, err
		}
	} else {
		// Final directory is being validated as the parent of a leaf about to be created.
		if err := checkAncestorSafe(cleanAbs, curSt, euid, euid, true); err != nil {
			_ = syscall.Close(curFD)
			return -1, syscall.Stat_t{}, err
		}
	}
	return curFD, curSt, nil
}

func validatePrivateDirStat(label string, st syscall.Stat_t, euid uint32) error {
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return rejectPath("%s is not a directory", label)
	}
	if st.Uid != euid {
		return rejectPath("%s is owned by uid %d (expected %d)", label, st.Uid, euid)
	}
	if perm := st.Mode & modePermMask; perm != dirModePrivate {
		return rejectPath("%s permissions must be 0700 (got %04o)", label, perm)
	}
	return nil
}

func validatePrivateFileStat(label string, st syscall.Stat_t, euid uint32) error {
	return validatePrivateFileMode(label, st, euid, fileModePrivate)
}

func validatePrivateFileMode(label string, st syscall.Stat_t, euid, mode uint32) error {
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return rejectPath("%s must be a regular file", label)
	}
	if st.Uid != euid {
		return rejectPath("%s is owned by uid %d (expected %d)", label, st.Uid, euid)
	}
	if perm := uint32(st.Mode) & modePermMask; perm != mode {
		return rejectPath("%s permissions must be %04o (got %04o)", label, mode, perm)
	}
	if st.Nlink != 1 {
		return rejectPath("%s has suspicious link count %d (expected 1)", label, st.Nlink)
	}
	return nil
}

// openPrivateSubdir opens an immediate child directory of parentFD without
// following symlinks and verifies ownership and mode 0700.
func openPrivateSubdir(parentFD int, name string) (int, error) {
	if err := validateSingleName(name); err != nil {
		return -1, err
	}
	fd, err := unix.Openat(parentFD, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return -1, os.ErrNotExist
		}
		if errors.Is(err, syscall.ELOOP) {
			return -1, rejectPath("%s must not be a symlink", name)
		}
		if errors.Is(err, syscall.ENOTDIR) {
			return -1, rejectPath("%s is not a directory (or is a symlink)", name)
		}
		return -1, fmt.Errorf("open subdir %s: %w", name, err)
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		_ = syscall.Close(fd)
		return -1, fmt.Errorf("stat subdir %s: %w", name, err)
	}
	if err := validatePrivateDirStat(name, st, uint32(os.Geteuid())); err != nil {
		_ = syscall.Close(fd)
		return -1, err
	}
	return fd, nil
}

// removeEmptyCreatedDirHook is overridden only in tests to simulate cleanup
// failures after an exclusive mkdir fails validation.
var removeEmptyCreatedDirHook func(parentFD int, name string) error

// createPrivateSubdirExclusive creates an immediate child directory of parentFD
// with mode 0700 (returning syscall.EEXIST if it already exists), opens it
// without following symlinks, normalizes its mode via fchmod on the open
// descriptor (clearing any inherited setgid bit from a setgid parent), and
// validates that it is a uid-owned 0700 directory.
//
// Creation is tracked separately from open/validation: if opening, fchmod, or
// validation fails after mkdir succeeds (for example under umask 0400), it
// removes the directory only if it is empty and its (dev, ino) identity is
// confirmed; otherwise it preserves it and names the path in the error.
func createPrivateSubdirExclusive(parentFD int, parentDir, name string) (int, syscall.Stat_t, error) {
	if err := validateSingleName(name); err != nil {
		return -1, syscall.Stat_t{}, err
	}
	if err := unix.Mkdirat(parentFD, name, dirModePrivate); err != nil {
		return -1, syscall.Stat_t{}, err
	}

	euid := uint32(os.Geteuid())
	fullName := name
	if parentDir != "" {
		fullName = filepath.Join(parentDir, name)
	}
	var createdSt unix.Stat_t
	createdStatErr := unix.Fstatat(parentFD, name, &createdSt, unix.AT_SYMLINK_NOFOLLOW)
	cleanupEmptyCreated := func() error {
		if createdStatErr != nil || createdSt.Mode&syscall.S_IFMT != syscall.S_IFDIR || createdSt.Uid != euid {
			return errors.New("could not confirm newly created directory identity")
		}
		var curSt unix.Stat_t
		if err := unix.Fstatat(parentFD, name, &curSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, syscall.ENOENT) {
				return nil
			}
			return err
		}
		if uint64(curSt.Dev) != uint64(createdSt.Dev) || uint64(curSt.Ino) != uint64(createdSt.Ino) ||
			curSt.Mode&syscall.S_IFMT != syscall.S_IFDIR || curSt.Uid != euid {
			return errors.New("directory identity changed before cleanup")
		}
		if removeEmptyCreatedDirHook != nil {
			return removeEmptyCreatedDirHook(parentFD, name)
		}
		if err := unix.Unlinkat(parentFD, name, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, syscall.ENOENT) {
			return err
		}
		return nil
	}

	failAfterMkdir := func(openOrValErr error, isOpenPermErr bool) (int, syscall.Stat_t, error) {
		if cleanErr := cleanupEmptyCreated(); cleanErr != nil {
			return -1, syscall.Stat_t{}, safeWrap(
				fmt.Sprintf("failed to initialize temporary directory %s and could not safely remove it (%s)", fullName, FormatClientError(cleanErr)),
				openOrValErr,
			)
		}
		if isOpenPermErr {
			return -1, syscall.Stat_t{}, safeWrap(
				fmt.Sprintf("newly created directory %s is not readable by owner (check umask; mode 0700 is required)", fullName),
				openOrValErr,
			)
		}
		return -1, syscall.Stat_t{}, openOrValErr
	}

	fd, err := unix.Openat(parentFD, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		isPerm := errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM)
		return failAfterMkdir(fmt.Errorf("open new subdir %s: %w", fullName, err), isPerm)
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		_ = syscall.Close(fd)
		return failAfterMkdir(fmt.Errorf("stat new subdir %s: %w", fullName, err), false)
	}
	if createdStatErr == nil && (uint64(st.Dev) != uint64(createdSt.Dev) || uint64(st.Ino) != uint64(createdSt.Ino)) {
		_ = syscall.Close(fd)
		return failAfterMkdir(rejectPath("%s changed identity during creation", fullName), false)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR || st.Uid != euid {
		_ = syscall.Close(fd)
		return failAfterMkdir(validatePrivateDirStat(fullName, st, euid), false)
	}
	if uint32(st.Mode)&modePermMask != dirModePrivate {
		if err := unix.Fchmod(fd, dirModePrivate); err != nil {
			_ = syscall.Close(fd)
			return failAfterMkdir(fmt.Errorf("chmod new subdir %s: %w", fullName, err), false)
		}
		if err := syscall.Fstat(fd, &st); err != nil {
			_ = syscall.Close(fd)
			return failAfterMkdir(fmt.Errorf("restat new subdir %s: %w", fullName, err), false)
		}
	}
	if err := validatePrivateDirStat(fullName, st, euid); err != nil {
		_ = syscall.Close(fd)
		return failAfterMkdir(err, false)
	}
	return fd, st, nil
}

// ensurePrivateSubdir opens or creates an immediate 0700 child directory of
// parentFD without following symlinks, verifying owner and mode 0700. Mode
// normalization via fchmod runs only when this call just created the directory;
// pre-existing caller-owned directories remain subject to strict 0700 checks.
func ensurePrivateSubdir(parentFD int, name string) (int, error) {
	fd, _, err := createPrivateSubdirExclusive(parentFD, "", name)
	if err == nil {
		return fd, nil
	}
	if errors.Is(err, syscall.EEXIST) {
		return openPrivateSubdir(parentFD, name)
	}
	return -1, fmt.Errorf("mkdir %s: %w", name, err)
}

// readPrivateFileAt reads a regular 0600 uid-owned nlink==1 file from dirFD
// without following symlinks, using O_NONBLOCK before fstat so FIFOs or special
// files cannot hang validation.
func readPrivateFileAt(dirFD int, name string, maxBytes int64) ([]byte, error) {
	return readPrivateFileAtMode(dirFD, name, maxBytes, fileModePrivate)
}

func readPrivateFileAtMode(dirFD int, name string, maxBytes int64, mode uint32) ([]byte, error) {
	if err := validateSingleName(name); err != nil {
		return nil, err
	}
	fd, err := unix.Openat(dirFD, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil, os.ErrNotExist
		}
		if errors.Is(err, syscall.ELOOP) {
			return nil, rejectPath("%s must not be a symlink", name)
		}
		return nil, fmt.Errorf("open %s: %w", name, err)
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()

	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return nil, fmt.Errorf("stat %s: %w", name, err)
	}
	if err := validatePrivateFileMode(name, st, uint32(os.Geteuid()), mode); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", name, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, rejectPath("%s exceeds maximum size (%d bytes)", name, maxBytes)
	}
	return data, nil
}

// Test hooks for deterministic local I/O fault injection and reader-concurrency tests.
var (
	fsyncDirFunc                 = syscall.Fsync
	fstatatFunc                  = unix.Fstatat
	unlinkatFunc                 = unix.Unlinkat
	writeFileDataFunc            = writeFullAndSync
	afterCreateExclusiveTempHook func(dirFD int, tmpName string)
)

// retainedFileError records that a write, close, or rename failed and removing
// the newly created file name in dirFD also failed, leaving name on disk.
type retainedFileError struct {
	name     string
	cleanErr error
	cause    error
}

func (e *retainedFileError) Error() string { return e.cause.Error() }
func (e *retainedFileError) Unwrap() error { return e.cause }

func unlinkOrRetain(dirFD int, name string, cause error) error {
	if uerr := unlinkatFunc(dirFD, name, 0); uerr != nil && !errors.Is(uerr, syscall.ENOENT) {
		return &retainedFileError{name: name, cleanErr: uerr, cause: cause}
	}
	return cause
}

// normalizeAndValidateNewFileFD ensures an exclusively created file descriptor
// has the exact requested permission bits (independent of process umask) and
// satisfies private regular-file invariants before any data is published.
func normalizeAndValidateNewFileFD(fd int, name string, mode uint32) (syscall.Stat_t, error) {
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return syscall.Stat_t{}, fmt.Errorf("stat %s: %w", name, err)
	}
	if uint32(st.Mode)&modePermMask != mode {
		if err := unix.Fchmod(fd, mode); err != nil {
			return syscall.Stat_t{}, fmt.Errorf("chmod %s: %w", name, err)
		}
		if err := syscall.Fstat(fd, &st); err != nil {
			return syscall.Stat_t{}, fmt.Errorf("restat %s: %w", name, err)
		}
	}
	if err := validatePrivateFileMode(name, st, uint32(os.Geteuid()), mode); err != nil {
		return syscall.Stat_t{}, err
	}
	return st, nil
}

// writeFileAtomicAt writes data to name inside dirFD using exclusive temp
// creation (O_CREAT|O_EXCL|O_NOFOLLOW, 0600), mode normalization, fsync,
// atomic Renameat, and dirFD fsync.
func writeFileAtomicAt(dirFD int, name string, data []byte) error {
	return writeFileAtomicAtMode(dirFD, name, data, fileModePrivate)
}

func writeFileAtomicAtMode(dirFD int, name string, data []byte, mode uint32) error {
	_, _, err := writeFileAtomicSplitSyncAtMode(dirFD, name, data, mode)
	return err
}

// writeFileAtomicSplitSyncAtMode atomically replaces name in dirFD from a
// mode-normalized, fsynced private temp file. It reports published=true once
// Renameat has succeeded, even if the trailing directory fsync fails, so callers
// never roll back or delete targets of an already-visible pointer.
func writeFileAtomicSplitSyncAtMode(dirFD int, name string, data []byte, mode uint32) (syscall.Stat_t, bool, error) {
	if err := validateSingleName(name); err != nil {
		return syscall.Stat_t{}, false, err
	}
	tmpName, st, err := writeExclusiveTempAtModeStat(dirFD, atomicTempPrefix+name+".", data, mode)
	if err != nil {
		return syscall.Stat_t{}, false, err
	}
	if err := unix.Renameat(dirFD, tmpName, dirFD, name); err != nil {
		return syscall.Stat_t{}, false, unlinkOrRetain(dirFD, tmpName, fmt.Errorf("rename %s: %w", name, err))
	}
	if err := fsyncDirFunc(dirFD); err != nil {
		return st, true, fmt.Errorf("fsync dir after writing %s: %w", name, err)
	}
	return st, true, nil
}

// writeFileNoReplaceAtomicSplitSyncAt publishes a brand-new private 0600 file
// at name in dirFD by writing, mode-normalizing, and fsyncing a private temp
// file and then publishing it with renameNoReplaceAt (RENAME_NOREPLACE /
// RENAME_EXCL). Concurrent readers never observe an empty or partial file.
// It returns published=true as soon as renameNoReplaceAt succeeds, even if the
// trailing directory fsync fails.
func writeFileNoReplaceAtomicSplitSyncAt(dirFD int, name string, data []byte) (syscall.Stat_t, bool, error) {
	if err := validateSingleName(name); err != nil {
		return syscall.Stat_t{}, false, err
	}
	tmpName, st, err := writeExclusiveTempAtModeStat(dirFD, atomicTempPrefix+name+".", data, fileModePrivate)
	if err != nil {
		return syscall.Stat_t{}, false, err
	}
	if err := renameNoReplaceAt(dirFD, tmpName, dirFD, name); err != nil {
		return syscall.Stat_t{}, false, unlinkOrRetain(dirFD, tmpName, fmt.Errorf("publish %s: %w", name, err))
	}
	if err := fsyncDirFunc(dirFD); err != nil {
		return st, true, fmt.Errorf("fsync dir after publishing %s: %w", name, err)
	}
	return st, true, nil
}

// writeFileExclusiveAt creates a new 0600 regular file inside dirFD without
// overwriting an existing file, normalizing its mode via fchmod and fsyncing
// both file and dirFD.
func writeFileExclusiveAt(dirFD int, name string, data []byte) error {
	_, _, err := writeFileExclusiveStatAt(dirFD, name, data)
	return err
}

// writeFileExclusiveStatAt creates a new 0600 regular file inside dirFD without
// overwriting an existing file, normalizes its mode via fchmod, records its
// (dev, ino) via fstat before closing, and fsyncs both file and dirFD.
//
// It returns created=true together with st whenever the file was left on disk
// (including when the trailing dirFD fsync fails or when cleanup unlink fails),
// so callers can track and safely remove or report unpublished files they created.
func writeFileExclusiveStatAt(dirFD int, name string, data []byte) (syscall.Stat_t, bool, error) {
	if err := validateSingleName(name); err != nil {
		return syscall.Stat_t{}, false, err
	}
	fd, err := unix.Openat(dirFD, name, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, fileModePrivate)
	if err != nil {
		return syscall.Stat_t{}, false, fmt.Errorf("create %s: %w", name, err)
	}
	st, err := normalizeAndValidateNewFileFD(fd, name, fileModePrivate)
	if err != nil {
		_ = syscall.Close(fd)
		retErr := unlinkOrRetain(dirFD, name, err)
		var rf *retainedFileError
		return st, errors.As(retErr, &rf), retErr
	}
	f := os.NewFile(uintptr(fd), name)
	if err := writeFileDataFunc(f, data); err != nil {
		_ = f.Close()
		retErr := unlinkOrRetain(dirFD, name, fmt.Errorf("write %s: %w", name, err))
		var rf *retainedFileError
		return st, errors.As(retErr, &rf), retErr
	}
	if err := f.Close(); err != nil {
		retErr := unlinkOrRetain(dirFD, name, fmt.Errorf("close %s: %w", name, err))
		var rf *retainedFileError
		return st, errors.As(retErr, &rf), retErr
	}
	if err := fsyncDirFunc(dirFD); err != nil {
		return st, true, fmt.Errorf("fsync dir after creating %s: %w", name, err)
	}
	return st, true, nil
}

// writeExclusiveTempAt creates a randomized exclusive 0600 file in dirFD,
// normalizes its mode via fchmod, writes all data, fsyncs, and closes it.
// Returns the temp filename.
func writeExclusiveTempAt(dirFD int, prefix string, data []byte) (string, error) {
	tmpName, _, err := writeExclusiveTempAtModeStat(dirFD, prefix, data, fileModePrivate)
	return tmpName, err
}

func writeExclusiveTempAtMode(dirFD int, prefix string, data []byte, mode uint32) (string, error) {
	tmpName, _, err := writeExclusiveTempAtModeStat(dirFD, prefix, data, mode)
	return tmpName, err
}

func writeExclusiveTempAtModeStat(dirFD int, prefix string, data []byte, mode uint32) (string, syscall.Stat_t, error) {
	var rnd [tempSuffixBytes]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", syscall.Stat_t{}, fmt.Errorf("random temp suffix: %w", err)
	}
	tmpName := prefix + hex.EncodeToString(rnd[:])
	fd, err := unix.Openat(dirFD, tmpName, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, mode)
	if err != nil {
		return "", syscall.Stat_t{}, fmt.Errorf("create temp %s: %w", tmpName, err)
	}
	st, err := normalizeAndValidateNewFileFD(fd, tmpName, mode)
	if err != nil {
		_ = syscall.Close(fd)
		return "", syscall.Stat_t{}, unlinkOrRetain(dirFD, tmpName, err)
	}
	if afterCreateExclusiveTempHook != nil {
		afterCreateExclusiveTempHook(dirFD, tmpName)
	}
	f := os.NewFile(uintptr(fd), tmpName)
	if err := writeFileDataFunc(f, data); err != nil {
		_ = f.Close()
		return "", syscall.Stat_t{}, unlinkOrRetain(dirFD, tmpName, fmt.Errorf("write temp %s: %w", tmpName, err))
	}
	if err := f.Close(); err != nil {
		return "", syscall.Stat_t{}, unlinkOrRetain(dirFD, tmpName, fmt.Errorf("close temp %s: %w", tmpName, err))
	}
	return tmpName, st, nil
}

func writeFullAndSync(f *os.File, data []byte) error {
	if len(data) > 0 {
		if _, err := f.Write(data); err != nil {
			return err
		}
	}
	return f.Sync()
}

func validateSingleName(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
		return rejectPath("invalid path component %q", name)
	}
	return nil
}

// listDirNamesAt returns the entry names (excluding "." and "..") inside an
// already-opened directory fd. Because Dup shares the open file description,
// each call rewinds to offset 0 before reading and leaves the shared offset
// advanced while keeping dirFD open after f.Close.
func listDirNamesAt(dirFD int) ([]string, error) {
	dupFD, err := syscall.Dup(dirFD)
	if err != nil {
		return nil, err
	}
	syscall.CloseOnExec(dupFD)
	if _, err := syscall.Seek(dupFD, 0, io.SeekStart); err != nil {
		_ = syscall.Close(dupFD)
		return nil, err
	}
	f := os.NewFile(uintptr(dupFD), "dir")
	defer f.Close()
	entries, err := f.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	return entries, nil
}

// checkGenerationEntryPrunableAt performs a read-only check mirroring
// removeGenerationEntryAt's safety invariants (same device, private 0700 owner
// on generation root, readable subdirs) without unlinking or modifying anything.
func checkGenerationEntryPrunableAt(parentFD int, name string, gensDevice uint64, generationRoot bool) error {
	fd, err := openPruneDirAt(parentFD, name)
	if errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ELOOP) {
		return nil
	}
	if err != nil {
		return err
	}
	defer syscall.Close(fd)

	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return err
	}
	if uint64(st.Dev) != gensDevice {
		return syscall.EXDEV
	}
	if generationRoot {
		if err := validatePrivateDirStat(name, st, uint32(os.Geteuid())); err != nil {
			return err
		}
	}
	names, err := listDirNamesAt(fd)
	if err != nil {
		return err
	}
	var checkErr error
	for _, child := range names {
		if err := checkGenerationEntryPrunableAt(fd, child, gensDevice, false); err != nil && !errors.Is(err, os.ErrNotExist) {
			checkErr = errors.Join(checkErr, fmt.Errorf("%s: %w", child, err))
		}
	}
	return checkErr
}

// removeGenerationEntryAt removes a single entry relative to an open directory.
// The top-level directory must satisfy the workspace's private mode and owner
// checks. Nested directories can contain tool-created state with other modes.
func removeGenerationEntryAt(parentFD int, name string, gensDevice uint64, generationRoot bool) error {
	fd, err := openPruneDirAt(parentFD, name)
	if errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ELOOP) {
		// unlinkat without AT_REMOVEDIR deletes a link itself, even if its
		// target is a directory. It cannot remove a mounted file.
		return unix.Unlinkat(parentFD, name, 0)
	}
	if err != nil {
		return err
	}
	defer syscall.Close(fd)

	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return err
	}
	if uint64(st.Dev) != gensDevice {
		return syscall.EXDEV
	}
	if generationRoot {
		if err := validatePrivateDirStat(name, st, uint32(os.Geteuid())); err != nil {
			return err
		}
	}
	names, err := listDirNamesAt(fd)
	if err != nil {
		return err
	}
	var removeErr error
	for _, child := range names {
		if err := removeGenerationEntryAt(fd, child, gensDevice, false); err != nil && !errors.Is(err, os.ErrNotExist) {
			removeErr = errors.Join(removeErr, fmt.Errorf("%s: %w", child, err))
		}
	}
	if removeErr != nil {
		return removeErr
	}
	return unix.Unlinkat(parentFD, name, unix.AT_REMOVEDIR)
}
