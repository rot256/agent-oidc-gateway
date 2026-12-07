//go:build !(linux || darwin || freebsd || openbsd || netbsd || dragonfly)

package gitgw

import "os"

// Platforms without flock rely on the in-process canonical data-dir registry;
// cross-process data-dir exclusivity and inherited lock descriptors are not
// enforced by the OS on this target.
func tryFlockExclusive(string) (*os.File, func(), error) {
	return nil, func() {}, nil
}
