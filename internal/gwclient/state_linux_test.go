//go:build linux

package gwclient

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestPruneRefusesNestedBindMount(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "source")
	target := filepath.Join(dir, "retired", "mount")
	for _, path := range []string{source, target} {
		if err := os.MkdirAll(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	key := filepath.Join(source, keyFilename)
	if err := os.WriteFile(key, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mount(source, target, "", unix.MS_BIND, ""); err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.ENOSYS) {
			t.Skipf("bind mount unavailable: %v", err)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := unix.Unmount(target, 0); err != nil {
			t.Errorf("unmount: %v", err)
		}
	})

	fd, st, err := openDirNoFollow(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	if err := removeGenerationEntryAt(fd, "retired", uint64(st.Dev), true); !errors.Is(err, syscall.EXDEV) {
		t.Fatalf("prune with same-device bind mount = %v, want EXDEV", err)
	}
	if _, err := os.Stat(key); err != nil {
		t.Fatalf("prune touched the bind mount source: %v", err)
	}
}
