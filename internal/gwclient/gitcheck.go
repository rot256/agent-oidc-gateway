package gwclient

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	gitCheckTimeout      = 10 * time.Second
	workspaceGitignore   = ".gitignore"
	workspaceIgnoreRules = "*\n"
	maxCommonDirBytes    = 4096
)

// defaultTrustedGitPaths are the only fixed system locations consulted when
// GW_GIT is unset. PATH is never consulted so a repository cannot supply its
// own git binary. Tests may override this slice.
var defaultTrustedGitPaths = []string{
	"/usr/bin/git",
	"/bin/git",
	"/usr/local/bin/git",
}

// findTrustedGit resolves a trusted git binary strictly from GW_GIT (when set)
// or fixed system locations, never from PATH.
func findTrustedGit(getenv GetenvFunc) (string, error) {
	getenv = defaultGetenv(getenv)
	if custom := getenv(EnvGit); custom != "" {
		if err := validateCleanAbsPath(custom); err != nil {
			return "", fmt.Errorf("%s: %w", EnvGit, err)
		}
		if err := verifyTrustedExecutable(custom, true); err != nil {
			return "", fmt.Errorf("%s: %w", EnvGit, err)
		}
		return custom, nil
	}

	for _, candidate := range defaultTrustedGitPaths {
		if verifyTrustedExecutable(candidate, false) == nil {
			return candidate, nil
		}
	}
	return "", exec.ErrNotFound
}

func verifyTrustedExecutable(absPath string, checkNoFollowAncestors bool) error {
	euid := uint32(os.Geteuid())
	if checkNoFollowAncestors {
		parentFD, _, err := openDirPathNoFollow(filepath.Dir(absPath))
		if err != nil {
			return err
		}
		defer syscall.Close(parentFD)

		fd, err := syscall.Openat(parentFD, filepath.Base(absPath), syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
		if err != nil {
			return rejectPath("trusted git %s: %v", absPath, err)
		}
		defer syscall.Close(fd)
		var st syscall.Stat_t
		if err := syscall.Fstat(fd, &st); err != nil {
			return rejectPath("stat trusted git %s: %v", absPath, err)
		}
		return validateExecutableStat(absPath, st, euid)
	}

	// Fixed system paths (e.g. /bin/git on merged-usr distros where /bin -> /usr/bin):
	// open nonblocking and verify regular executable owned by root/euid and not
	// writable by group/others.
	fd, err := syscall.Open(absPath, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return err
	}
	return validateExecutableStat(absPath, st, euid)
}

func validateExecutableStat(path string, st syscall.Stat_t, euid uint32) error {
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return rejectPath("%s is not a regular file", path)
	}
	if !rootOwned(st.Uid) && st.Uid != euid {
		return rejectPath("%s is owned by uid %d (expected root or %d)", path, st.Uid, euid)
	}
	if st.Mode&0o022 != 0 {
		return rejectPath("%s is writable by group or others", path)
	}
	if st.Mode&0o111 == 0 {
		return rejectPath("%s is not executable", path)
	}
	if selfInfo := SelfExecutableInfo(); selfInfo != nil {
		if selfSt, ok := selfInfo.Sys().(*syscall.Stat_t); ok &&
			st.Dev == selfSt.Dev && st.Ino == selfSt.Ino {
			return rejectPath("%s resolves to the running gw executable", path)
		}
	}
	return nil
}

// minimalSanitizedGitEnv constructs a minimal child environment for trusted git
// probes, stripping all caller environment variables (including GIT_* and
// bootstrap tokens).
func minimalSanitizedGitEnv() []string {
	return []string{
		"PATH=/usr/bin:/bin",
		"HOME=/dev/null",
		"LC_ALL=C",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_OPTIONAL_LOCKS=0",
		"GIT_NO_LAZY_FETCH=1",
	}
}

func runSanitizedGit(ctx context.Context, gitBin, dir string, args ...string) (stdout, stderr []byte, err error) {
	runCtx, cancel := context.WithTimeout(ctx, gitCheckTimeout)
	defer cancel()

	fullArgs := make([]string, 0, len(args)+11)
	fullArgs = append(fullArgs,
		"--no-lazy-fetch",
		"-C", dir,
		"-c", "core.fsmonitor=false",
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.untrackedCache=false",
		"-c", "core.quotePath=false",
	)
	fullArgs = append(fullArgs, args...)

	cmd := exec.CommandContext(runCtx, gitBin, fullArgs...)
	cmd.Env = minimalSanitizedGitEnv()
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err = cmd.Run()
	if err != nil && runCtx.Err() != nil && !errors.Is(err, runCtx.Err()) {
		err = fmt.Errorf("%w: %w", runCtx.Err(), err)
	}
	return outBuf.Bytes(), errBuf.Bytes(), err
}

// hasEnclosingDotGit checks whether any directory from startDir up to "/"
// contains a ".git" entry that Git would treat as a repository or fail on.
//
// Git's repository discovery (setup.c:is_git_directory) treats a ".git"
// directory as a repository only when it has a HEAD entry together with
// objects and refs directories (resolving commondir for linked worktrees),
// and otherwise ignores it and continues walking upward. Mirroring that rule
// lets sandbox placeholder ".git" directories pass without weakening Git
// detection: valid git directories, ".git" files (gitdir pointers, which make
// Git fail even when empty or invalid), symlinks, and unreadable ".git"
// directories all fail closed.
func hasEnclosingDotGit(startDir string) (bool, error) {
	dir := filepath.Clean(startDir)
	for {
		marker := filepath.Join(dir, ".git")
		isGit, err := inspectDotGitMarker(marker)
		if err != nil {
			return false, err
		}
		if isGit {
			return true, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false, nil
		}
		dir = parent
	}
}

// inspectDotGitMarker inspects a ".git" path without following symlinks.
// It returns (false, nil) only when marker does not exist or is a real,
// readable directory that is not a git directory under Git's is_git_directory
// rules. A ".git" file, symlink, or special file returns (true, nil), and any
// unexpected open/stat/read error returns a non-nil error so callers fail
// closed.
func inspectDotGitMarker(marker string) (bool, error) {
	fd, err := syscall.Open(marker, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return false, nil
		}
		// On Linux, O_DIRECTORY|O_NOFOLLOW returns ENOTDIR (or ELOOP) for
		// regular files (.git gitdir pointers), symlinks, and special files.
		if errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ELOOP) {
			return true, nil
		}
		return false, err
	}
	defer syscall.Close(fd)
	return isGitDirFD(fd, marker)
}

// isGitDirFD mirrors Git's setup.c:is_git_directory on an already-opened
// directory fd: a directory is a git directory if it has HEAD and (in itself
// or in the directory named by commondir) both objects and refs directories.
// Symlinks, unreadable entries, and invalid commondir files fail closed.
func isGitDirFD(dirFD int, dirPath string) (bool, error) {
	var headSt unix.Stat_t
	if err := unix.Fstatat(dirFD, "HEAD", &headSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return false, nil
		}
		return false, err
	}
	switch headSt.Mode & syscall.S_IFMT {
	case syscall.S_IFREG:
		// Regular HEAD file; continue checking objects and refs.
	case syscall.S_IFDIR:
		// Git's validate_headref rejects a directory named HEAD.
		return false, nil
	default:
		// Symlink (legacy symref) or special file: fail closed.
		return true, nil
	}

	commonFD := dirFD
	commonPath, hasCommonDir, err := readCommonDirAt(dirFD, dirPath)
	if err != nil {
		return false, err
	}
	if hasCommonDir {
		fd, err := syscall.Open(commonPath, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if err != nil {
			return false, err
		}
		defer syscall.Close(fd)
		commonFD = fd
	}

	hasObjects, err := hasGitSubdirAt(commonFD, "objects")
	if err != nil || !hasObjects {
		return false, err
	}
	hasRefs, err := hasGitSubdirAt(commonFD, "refs")
	if err != nil || !hasRefs {
		return false, err
	}
	return true, nil
}

func readCommonDirAt(dirFD int, dirPath string) (string, bool, error) {
	fd, err := syscall.Openat(dirFD, "commondir", syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return "", false, nil
		}
		return "", false, err
	}
	f := os.NewFile(uintptr(fd), "commondir")
	defer f.Close()

	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return "", false, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return "", false, fmt.Errorf("commondir is not a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxCommonDirBytes+1))
	if err != nil {
		return "", false, err
	}
	if len(data) > maxCommonDirBytes {
		return "", false, fmt.Errorf("commondir exceeds %d bytes", maxCommonDirBytes)
	}
	target := strings.TrimRight(string(data), "\r\n")
	if target == "" || strings.ContainsRune(target, 0) {
		return "", false, fmt.Errorf("commondir is empty or invalid")
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(dirPath, target)
	}
	return filepath.Clean(target), true, nil
}

func hasGitSubdirAt(dirFD int, name string) (bool, error) {
	var st unix.Stat_t
	if err := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return false, nil
		}
		return false, err
	}
	switch st.Mode & syscall.S_IFMT {
	case syscall.S_IFDIR:
		return true, nil
	case syscall.S_IFLNK:
		return false, fmt.Errorf("%s is a symlink", name)
	default:
		return false, nil
	}
}

// checkGitState verifies that stateDir is not inside a .git directory, is not
// tracked in the enclosing Git repository's index (using :(literal) on the
// actual worktree-relative path, including nested, custom, and linked
// worktrees), and—when verifyIgnored is true and stateDir is inside a
// worktree—that Git effectively ignores both stateDir/.gitignore and files
// beneath stateDir (such as stateDir/gens/key.pem).
//
// Whenever trusted git is unavailable or rev-parse reports an inconclusive
// outside-worktree/not-a-repo outcome, it reconciles against enclosing .git
// markers and fails closed if any enclosing .git exists (skipping readable
// ".git" directories that are not valid git directories under Git's
// is_git_directory rules).
func checkGitState(ctx context.Context, stateDir string, getenv GetenvFunc, verifyIgnored bool) error {
	if err := validateCleanAbsPath(stateDir); err != nil {
		return err
	}
	// Unconditionally reject stateDir being named .git or lying beneath any .git
	// path component (even when .git is a placeholder directory inside an outer
	// repository).
	for _, comp := range splitAbsComponents(stateDir) {
		if comp == ".git" {
			return rejectPath("%s cannot be or lie inside a .git directory", stateDir)
		}
	}
	probeDir := filepath.Dir(stateDir)

	// Reject stateDir containing a .git entry.
	if _, err := os.Lstat(filepath.Join(stateDir, ".git")); err == nil {
		return rejectPath("%s contains a .git entry", stateDir)
	} else if !errors.Is(err, os.ErrNotExist) {
		return rejectPath("inspect %s/.git: %v", stateDir, err)
	}

	gitBin, err := findTrustedGit(getenv)
	if err != nil {
		// If GW_GIT was explicitly set and invalid, always fail closed even outside a repo.
		if defaultGetenv(getenv)(EnvGit) != "" {
			return rejectPath("invalid %s: %v", EnvGit, err)
		}
		enclosed, statErr := hasEnclosingDotGit(probeDir)
		if statErr != nil {
			return rejectPath("inspect enclosing git metadata without git: %v", statErr)
		}
		if enclosed {
			return rejectPath("trusted git is not available to verify that %s is untracked inside a git repository (set %s or use an external %s)", stateDir, EnvGit, EnvDir)
		}
		return nil
	}

	// Walk every enclosing Git worktree (innermost to outermost) so a nested
	// repository cannot hide files under stateDir that are tracked in an outer
	// repository's index, while preserving linked worktrees and submodules whose
	// parent tracks only the gitlink.
	searchDir := probeDir
	innermostChecked := false
	for {
		out, errOut, err := runSanitizedGit(ctx, gitBin, searchDir, "rev-parse", "--is-inside-work-tree", "--is-inside-git-dir")
		if err != nil {
			// Never trust a "not a git repository" error if an enclosing .git marker
			// exists (e.g. broken linked worktree or corrupted .git file).
			enclosed, statErr := hasEnclosingDotGit(searchDir)
			if statErr != nil {
				return rejectPath("inspect enclosing git metadata: %v", statErr)
			}
			if enclosed {
				return rejectPath("git repository check failed inside enclosing .git metadata for %s; use an external %s", stateDir, EnvDir)
			}
			if strings.Contains(string(errOut), "not a git repository") {
				return nil
			}
			return rejectPath("git repository check failed for %s: %v", stateDir, err)
		}

		lines := strings.Split(strings.TrimRight(string(out), "\r\n"), "\n")
		if len(lines) != 2 {
			return rejectPath("unexpected git rev-parse output for %s", stateDir)
		}
		inWorkTree := strings.TrimSpace(lines[0]) == "true"
		inGitDir := strings.TrimSpace(lines[1]) == "true"
		if inGitDir {
			return rejectPath("%s cannot be inside a .git directory", stateDir)
		}
		if !inWorkTree {
			// Reconcile against local .git markers so an ambiguous outside-worktree
			// result never bypasses the index check.
			enclosed, statErr := hasEnclosingDotGit(searchDir)
			if statErr != nil || enclosed {
				return rejectPath("%s is inside ambiguous git metadata; choose an external %s", stateDir, EnvDir)
			}
			return nil
		}

		topOut, _, err := runSanitizedGit(ctx, gitBin, searchDir, "rev-parse", "--show-toplevel")
		if err != nil {
			return rejectPath("git rev-parse --show-toplevel failed for %s: %v", stateDir, err)
		}
		topLevel := filepath.Clean(strings.TrimRight(string(topOut), "\r\n"))

		rel, err := filepath.Rel(topLevel, stateDir)
		if err != nil {
			return rejectPath("resolve worktree-relative path for %s: %v", stateDir, err)
		}
		if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return rejectPath("%s is not a strict subpath of git worktree %s", stateDir, topLevel)
		}
		relSlash := filepath.ToSlash(rel)

		// Literal tracked-index check using :(literal) pathspec magic so glob
		// characters in directory names are matched literally.
		lsOut, _, err := runSanitizedGit(ctx, gitBin, topLevel, "ls-files", "-z", "--", ":(literal)"+relSlash)
		if err != nil {
			return rejectPath("git tracked-file check failed for %s: %v", relSlash, err)
		}
		if len(lsOut) > 0 {
			return rejectPath("%s is tracked by git; remove it from the git index or choose a different %s", relSlash, EnvDir)
		}

		if verifyIgnored && !innermostChecked {
			// Verify Git's effective ignore decision on both the workspace .gitignore
			// itself and a nested private key path so ordinary `git add -A` cannot stage
			// anything under stateDir.
			for _, probeRel := range []string{
				relSlash + "/" + workspaceGitignore,
				relSlash + "/" + gensDirName + "/" + keyFilename,
			} {
				if _, _, ignoreErr := runSanitizedGit(ctx, gitBin, topLevel, "check-ignore", "-q", "--no-index", "--", probeRel); ignoreErr != nil {
					return rejectPath("%s is not effectively ignored by git; check .gitignore rules or set %s outside the repository", relSlash, EnvDir)
				}
			}
			innermostChecked = true
		}

		nextSearch := filepath.Dir(topLevel)
		if nextSearch == topLevel {
			return nil
		}
		searchDir = nextSearch
	}
}
