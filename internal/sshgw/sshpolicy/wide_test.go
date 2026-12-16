package sshpolicy

import (
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

func TestWidePair(t *testing.T) {
	target := grantval.Target{Kind: grantval.TargetBox, Box: "dev"}
	wide, ok := WidePair(grantval.Pair{Permission: "ssh:dev:agent:exec", Target: target})
	if !ok || wide.Permission != "ssh:dev:agent" || wide.Target != target {
		t.Fatalf("WidePair(exec) = %v, %v", wide, ok)
	}
	if _, ok := WidePair(wide); ok {
		t.Fatal("base box pair should have no broader pair")
	}
	sftp := grantval.Pair{Permission: "ssh:dev:agent:sftp", Target: target}
	if base, ok := WidePair(sftp); !ok || base != wide {
		t.Fatalf("WidePair(sftp) = %v, %v", base, ok)
	}
	if !MatchesBox("ssh:dev:agent:sftp", "", sftp) || MatchesBox("ssh:dev:agent:exec", "", sftp) {
		t.Fatal("SFTP must match only the transfer or wider rules")
	}
}

func TestSSHModeRules(t *testing.T) {
	for _, mode := range []string{"exec", "sftp", "unknown"} {
		valid := mode != "unknown"
		perm := "ssh:box1:agent:" + mode
		if _, _, _, err := ParsePermission(perm, nil); (err == nil) != valid {
			t.Errorf("parse %s: %v", perm, err)
		}
		for _, rule := range []string{perm, "ssh:*:*:" + mode} {
			if err := ValidateRule(rule); (err == nil) != valid {
				t.Errorf("validate %s: %v", rule, err)
			}
		}
	}
}
