package gwclient

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

const trustedGitTimeout = 10 * time.Second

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
	runCtx, cancel := context.WithTimeout(ctx, trustedGitTimeout)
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
