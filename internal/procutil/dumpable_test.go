//go:build linux

package procutil

import "testing"

func TestDisableCoreDumps(t *testing.T) {
	if err := DisableCoreDumps(); err != nil {
		t.Fatalf("DisableCoreDumps: %v", err)
	}
	disabled, err := CoreDumpsDisabled()
	if err != nil || !disabled {
		t.Fatalf("CoreDumpsDisabled = (%v, %v), want (true, nil)", disabled, err)
	}
}
