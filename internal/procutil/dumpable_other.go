//go:build !linux

package procutil

// DisableCoreDumps is a no-op on platforms without Linux PR_SET_DUMPABLE.
func DisableCoreDumps() error {
	return nil
}

// CoreDumpsDisabled reports false on platforms without Linux PR_GET_DUMPABLE.
func CoreDumpsDisabled() (bool, error) {
	return false, nil
}
