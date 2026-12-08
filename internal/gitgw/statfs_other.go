//go:build !linux

package gitgw

func defaultStatfsAvailableBytes(string) (int64, bool) {
	return 0, false
}

// SameFilesystem reports whether pathA and pathB reside on the same underlying
// OS filesystem device.
func SameFilesystem(string, string) bool {
	return false
}
