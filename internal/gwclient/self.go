package gwclient

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// SelfExecutableInfo returns the os.FileInfo of the resolved running
// executable, or nil if it cannot be determined.
func SelfExecutableInfo() os.FileInfo {
	if exe, err := os.Executable(); err == nil {
		if resolved, err := filepath.EvalSymlinks(exe); err == nil {
			if st, err := os.Stat(resolved); err == nil {
				return st
			}
		}
		if st, err := os.Stat(exe); err == nil {
			return st
		}
	}
	if st, err := os.Stat("/proc/self/exe"); err == nil {
		return st
	}
	return nil
}

// IsSameFileAs reports whether path resolves (after following symlinks) to the
// same file as target.
func IsSameFileAs(path string, target os.FileInfo) bool {
	if target == nil || path == "" {
		return false
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		if st, err := os.Stat(resolved); err == nil {
			return os.SameFile(target, st)
		}
	}
	st, err := os.Stat(path)
	if err != nil {
		return false
	}
	return os.SameFile(target, st)
}

// lookPathExcludingSelf finds name in PATH while skipping any entry that
// resolves to the running executable. Relative PATH entries are resolved
// like cmd/gw native tool lookup; empty segments resolve to "./<name>" so
// os/exec runs them directly instead of re-searching PATH.
func lookPathExcludingSelf(name string, getenv GetenvFunc) (string, error) {
	if name == "" || strings.ContainsRune(name, '/') {
		return "", exec.ErrNotFound
	}
	getenv = defaultGetenv(getenv)
	pathEnv := getenv("PATH")
	if pathEnv == "" {
		return "", exec.ErrNotFound
	}
	selfInfo := SelfExecutableInfo()
	for dir := range strings.SplitSeq(pathEnv, ":") {
		candidate := "./" + name
		if dir != "" {
			candidate = dir + "/" + name
		}
		st, err := os.Stat(candidate)
		if err != nil || !st.Mode().IsRegular() ||
			unix.Faccessat(unix.AT_FDCWD, candidate, unix.X_OK, unix.AT_EACCESS) != nil {
			continue
		}
		if IsSameFileAs(candidate, selfInfo) {
			continue
		}
		return candidate, nil
	}
	return "", exec.ErrNotFound
}
