//go:build linux

package gwclient

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// isolatedOfflineHome is an existing read-only kernel pseudo-directory used as
// HOME / XDG_CONFIG_HOME when isolating native CLIs in offline mode so they
// cannot read ambient user config or persist writes.
const isolatedOfflineHome = "/proc/self/fd"

func fallbackSelfExecutableInfo() os.FileInfo {
	if st, err := os.Stat("/proc/self/exe"); err == nil {
		return st
	}
	return nil
}

// dirOpenFlags returns open flags for a directory on the walk: O_PATH when
// only fstat and *at lookups are needed (ancestors, or search-only callers)
// and O_RDONLY when the caller will read entries or fsync the directory.
func dirOpenFlags(read bool) int {
	if read {
		return syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_CLOEXEC
	}
	return unix.O_PATH | syscall.O_DIRECTORY | syscall.O_CLOEXEC
}

// renameNoReplaceAt invokes Linux renameat2(..., RENAME_NOREPLACE) for single-
// syscall atomic no-clobber publication of files or directories (returns
// syscall.EEXIST if newName already exists, never leaving Nlink == 2).
func renameNoReplaceAt(oldDirFD int, oldName string, newDirFD int, newName string) error {
	return unix.Renameat2(oldDirFD, oldName, newDirFD, newName, unix.RENAME_NOREPLACE)
}

// openPruneDirAt opens one directory component without following a symlink
// or crossing a mount. RESOLVE_NO_XDEV also catches same-device bind mounts.
func openPruneDirAt(parentFD int, name string) (int, error) {
	return unix.Openat2(parentFD, name, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_XDEV,
	})
}
