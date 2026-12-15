//go:build darwin

package gwclient

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// isolatedOfflineHome is macOS's standard SIP-protected, root-owned, mode 0555
// empty directory (/var/empty), used as HOME / XDG_CONFIG_HOME when isolating
// native CLIs in offline mode so they cannot read ambient user config or
// persist writes.
const isolatedOfflineHome = "/var/empty"

// fallbackSelfExecutableInfo is a no-op on darwin because os.Executable uses
// _NSGetExecutablePath directly and /proc does not exist.
func fallbackSelfExecutableInfo() os.FileInfo {
	return nil
}

// dirOpenFlags returns open flags for a directory on the walk: O_SEARCH when
// only fstat and *at lookups are needed (ancestors, or search-only callers)
// and O_RDONLY when the caller will read entries or fsync the directory.
func dirOpenFlags(read bool) int {
	if read {
		return syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_CLOEXEC
	}
	return unix.O_SEARCH | syscall.O_DIRECTORY | syscall.O_CLOEXEC
}

// renameNoReplaceAt invokes Darwin renameatx_np(..., RENAME_EXCL) for single-
// syscall atomic no-clobber publication of files or directories.
func renameNoReplaceAt(oldDirFD int, oldName string, newDirFD int, newName string) error {
	return unix.RenameatxNp(oldDirFD, oldName, newDirFD, newName, unix.RENAME_EXCL)
}

// openPruneDirAt opens one directory component without following a symlink.
// removeGenerationEntryAt verifies st.Dev stays on the same filesystem.
func openPruneDirAt(parentFD int, name string) (int, error) {
	return unix.Openat(parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
}
