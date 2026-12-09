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
// resolves to the running executable. Relative and empty PATH entries match
// cmd/gw native tool lookup and /bin/sh: an empty PATH or empty segment
// resolves to "./<name>" so os/exec runs it directly instead of re-searching
// PATH, while an unset PATH (with nil getenv) falls back to /bin:/usr/bin.
func lookPathExcludingSelf(name string, getenv GetenvFunc) (string, error) {
	if name == "" || strings.ContainsRune(name, '/') {
		return "", exec.ErrNotFound
	}
	var pathEnv string
	if getenv != nil {
		pathEnv = getenv("PATH")
	} else if v, ok := os.LookupEnv("PATH"); ok {
		pathEnv = v
	} else {
		pathEnv = "/bin:/usr/bin"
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
