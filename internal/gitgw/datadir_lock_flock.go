//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly

package gitgw

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// tryFlockExclusive takes a non-blocking exclusive OS flock on lockPath and
// returns the open lock file together with a release function. Callers pass
// the returned *os.File to Git children via cmd.ExtraFiles (without CLOEXEC)
// so every Git worker and descendant shares the open file description.
// Releasing only closes the parent's descriptor (never LOCK_UN), so the OS
// keeps the flock held until both the gateway and every descendant exit.
func tryFlockExclusive(lockPath string) (*os.File, func(), error) {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return nil, nil, fmt.Errorf("create data dir lock directory: %w", err)
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, nil, fmt.Errorf("open data dir lock file: %w", err)
	}
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, nil, errDataDirLocked
		}
		return nil, nil, fmt.Errorf("lock data dir: %w", err)
	}
	return f, func() {
		_ = f.Close()
	}, nil
}
