//go:build linux

package gitgw

import (
	"math"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

func defaultStatfsAvailableBytes(dir string) (int64, bool) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil || st.Blocks == 0 {
		return 0, false
	}
	blockSize := uint64(st.Frsize)
	if st.Frsize <= 0 {
		if st.Bsize <= 0 {
			return 0, false
		}
		blockSize = uint64(st.Bsize)
	}
	if st.Bavail > uint64(math.MaxInt64)/blockSize {
		return math.MaxInt64, true
	}
	return int64(st.Bavail * blockSize), true
}

// SameFilesystem reports whether pathA and pathB reside on the same underlying
// OS filesystem device (resolving the nearest existing ancestor directory when
// a leaf directory has not been created yet).
func SameFilesystem(pathA, pathB string) bool {
	infoA, errA := statNearestExisting(pathA)
	infoB, errB := statNearestExisting(pathB)
	if errA != nil || errB != nil {
		return false
	}
	stA, okA := infoA.Sys().(*syscall.Stat_t)
	stB, okB := infoB.Sys().(*syscall.Stat_t)
	return okA && okB && stA.Dev == stB.Dev
}

func statNearestExisting(p string) (os.FileInfo, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return nil, err
	}
	for {
		info, err := os.Stat(abs)
		if err == nil {
			return info, nil
		}
		parent := filepath.Dir(abs)
		if parent == abs {
			return nil, err
		}
		abs = parent
	}
}
