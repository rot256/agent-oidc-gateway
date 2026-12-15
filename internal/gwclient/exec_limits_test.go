package gwclient

import (
	"os"
	"runtime"
	"testing"
)

func TestLinuxExecLimits(t *testing.T) {
	for _, tc := range []struct {
		name      string
		stackCur  uint64
		pageSize  int
		wantTotal uint64
		wantStr   int
	}{
		{"default-8MiB-4KiB", 8 << 20, 4096, 2 << 20, 128 << 10},
		{"floor-small-stack", 64 << 10, 4096, 128 << 10, 128 << 10},
		{"ceiling-huge-stack", 64 << 20, 4096, 6 << 20, 128 << 10},
		{"arm64-64KiB-page", 8 << 20, 65536, 2 << 20, 2 << 20},
		{"zero-stack-fallback", 0, 4096, 128 << 10, 128 << 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotTotal, gotStr := linuxExecLimits(tc.stackCur, tc.pageSize)
			if gotTotal != tc.wantTotal || gotStr != tc.wantStr {
				t.Fatalf("linuxExecLimits(%d, %d) = (%d, %d), want (%d, %d)",
					tc.stackCur, tc.pageSize, gotTotal, gotStr, tc.wantTotal, tc.wantStr)
			}
		})
	}
}

func TestDarwinExecLimits(t *testing.T) {
	for _, tc := range []struct {
		name      string
		argMax    uint32
		wantTotal uint64
		wantStr   int
	}{
		{"modern-1MiB", 1 << 20, (1 << 20) - 4096, (1 << 20) - 4096},
		{"legacy-256KiB", 256 << 10, (256 << 10) - 4096, (256 << 10) - 4096},
		{"zero-fallback", 0, (256 << 10) - 4096, (256 << 10) - 4096},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotTotal, gotStr := darwinExecLimits(tc.argMax)
			if gotTotal != tc.wantTotal || gotStr != tc.wantStr {
				t.Fatalf("darwinExecLimits(%d) = (%d, %d), want (%d, %d)",
					tc.argMax, gotTotal, gotStr, tc.wantTotal, tc.wantStr)
			}
		})
	}
}

func TestPlatformIsolatedOfflineHomeAndExecLimits(t *testing.T) {
	home := IsolatedOfflineHome()
	switch runtime.GOOS {
	case "linux":
		if home != "/proc/self/fd" {
			t.Fatalf("IsolatedOfflineHome() on linux = %q, want /proc/self/fd", home)
		}
	case "darwin":
		if home != "/var/empty" {
			t.Fatalf("IsolatedOfflineHome() on darwin = %q, want /var/empty", home)
		}
		info, err := os.Stat(home)
		if err != nil || !info.IsDir() {
			t.Fatalf("stat %q on darwin: info=%v err=%v", home, info, err)
		}
	}
	total, maxStr := platformExecLimits()
	if total < 128<<10 || maxStr < 64<<10 {
		t.Fatalf("platformExecLimits() = (%d, %d), want sensible positive limits", total, maxStr)
	}
}
