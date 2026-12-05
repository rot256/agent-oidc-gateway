package sshpolicy

import (
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

func TestWidePair(t *testing.T) {
	target := grantval.Target{Kind: grantval.TargetBox, Box: "dev"}
	for _, perm := range []string{"ssh:dev:agent:exec", "ssh:dev:agent:sftp"} {
		wide, ok := WidePair(grantval.Pair{Permission: perm, Target: target})
		if !ok || wide.Permission != "ssh:dev:agent" || wide.Target != target {
			t.Fatalf("WidePair(%q) = %v, %v", perm, wide, ok)
		}
		if _, ok := WidePair(wide); ok {
			t.Fatal("base box pair should have no broader pair")
		}
	}
}
