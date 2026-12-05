package main

import (
	"crypto/sha256"
	"os"
	"time"
)

// Poll the path since an atomic rename or symlink replacement can change its
// inode. Two equal observations debounce writes without tying reload to a
// platform-specific watcher or relying on timestamp granularity.
func (g *runningGateway) watchConfig(path string, initial []byte) {
	type observation struct {
		digest     [sha256.Size]byte
		unreadable bool
	}
	applied := observation{digest: sha256.Sum256(initial)}
	previous := applied
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		force := false
		select {
		case <-g.doneCh:
			return
		case <-g.reloadCh:
			force = true
		case <-ticker.C:
		}
		if g.svc.IsLocked() {
			continue
		}
		raw, err := os.ReadFile(path)
		current := observation{digest: sha256.Sum256(raw), unreadable: err != nil}
		if force || (current == previous && current != applied) {
			if current.unreadable {
				_ = g.svc.ReloadFile(path)
			} else {
				_ = g.svc.Reload(raw)
			}
			applied = current
		}
		previous = current
	}
}
