//go:build linux

package gwclient

import (
	"errors"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestDisableCoreDumps(t *testing.T) {
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 1, 0, 0, 0); err != nil {
		t.Fatalf("reset PR_SET_DUMPABLE=1: %v", err)
	}
	if err := DisableCoreDumps(); err != nil {
		t.Fatalf("DisableCoreDumps: %v", err)
	}
	disabled, err := CoreDumpsDisabled()
	if err != nil || !disabled {
		t.Fatalf("CoreDumpsDisabled = (%v, %v), want (true, nil)", disabled, err)
	}

	orig := setDumpable
	t.Cleanup(func() { setDumpable = orig })
	setDumpable = func() error { return errors.New("prctl denied") }
	if err := DisableCoreDumps(); err == nil || !strings.Contains(err.Error(), "disable core dumps") {
		t.Fatalf("expected failure when prctl fails, got %v", err)
	}
}
