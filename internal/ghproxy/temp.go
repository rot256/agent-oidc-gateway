package ghproxy

import (
	"crypto/x509"
	"encoding/pem"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	proxyTempPrefix       = "bx-github-proxy-"
	legacyProxyTempPrefix = "gw-github-proxy-"
	lockedTempPrefix      = proxyTempPrefix + "locked-"
	rootPEM               = "root.pem"
	dirOpenFlags          = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
)

// Hold a lock on the directory for the invocation's lifetime. The lock
// disappears even if the process exits without running Close.
func lockProxyDir(path string) (*os.File, error) {
	fd, err := unix.Open(path, dirOpenFlags, 0)
	if err != nil {
		return nil, err
	}
	dir := os.NewFile(uintptr(fd), path)
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = dir.Close()
		return nil, err
	}
	return dir, nil
}

func reapStaleProxyDirs(tempRoot string) {
	fd, err := unix.Open(tempRoot, dirOpenFlags, 0)
	if err != nil {
		return
	}
	dir := os.NewFile(uintptr(fd), tempRoot)
	defer dir.Close()
	uid := uint32(os.Geteuid())
	var st unix.Stat_t
	// A sticky directory protects the names of other users' entries.
	if unix.Fstat(fd, &st) != nil || (st.Uid != uid && st.Uid != 0) ||
		(st.Mode&0022 != 0 && st.Mode&unix.S_ISVTX == 0) {
		return
	}
	now := time.Now()
	for {
		entries, err := dir.ReadDir(128)
		for _, entry := range entries {
			name := entry.Name()
			suffix, ok := strings.CutPrefix(name, proxyTempPrefix)
			if !ok {
				suffix, ok = strings.CutPrefix(name, legacyProxyTempPrefix)
			}
			if !ok || !entry.IsDir() {
				continue
			}
			suffix, locked := strings.CutPrefix(suffix, "locked-")
			if _, err := strconv.ParseUint(suffix, 10, 64); err == nil {
				reapProxyDir(fd, uid, name, locked, now)
			}
		}
		if err != nil {
			return
		}
	}
}

func reapProxyDir(parent int, uid uint32, name string, locked bool, now time.Time) {
	fd, err := unix.Openat(parent, name, dirOpenFlags, 0)
	if err != nil {
		return
	}
	dir := os.NewFile(uintptr(fd), name)
	defer dir.Close()
	var current, bundle unix.Stat_t
	if unix.Fstat(fd, &current) != nil || current.Uid != uid || current.Mode&0777 != 0700 ||
		unix.Fstatat(fd, rootPEM, &bundle, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		bundle.Mode&unix.S_IFMT != unix.S_IFREG || bundle.Uid != uid || bundle.Nlink != 1 ||
		unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return
	}
	names, err := dir.Readdirnames(2)
	if (err != nil && err != io.EOF) || len(names) != 1 || names[0] != rootPEM {
		return
	}
	// Older launchers did not lock their directories. Their trust must
	// have expired before we can tell that the bundle is stale.
	if !locked && !expiredProxyRoot(fd, now) {
		return
	}
	var named unix.Stat_t
	if unix.Fstatat(parent, name, &named, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		named.Dev != current.Dev || named.Ino != current.Ino {
		return
	}
	if unix.Unlinkat(fd, rootPEM, 0) == nil {
		_ = unix.Unlinkat(parent, name, unix.AT_REMOVEDIR)
	}
}

func expiredProxyRoot(dir int, now time.Time) bool {
	fd, err := unix.Openat(dir, rootPEM, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	f := os.NewFile(uintptr(fd), rootPEM)
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 16<<10))
	if err != nil {
		return false
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
		return false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	return err == nil && cert.IsCA && !now.Before(cert.NotAfter)
}
