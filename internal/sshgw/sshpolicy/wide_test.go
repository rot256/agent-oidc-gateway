package sshpolicy

import (
	"strings"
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
	if _, ok := WidePair(grantval.Pair{Permission: "ssh:dev:agent:sftp", Target: target}); ok {
		t.Fatal("WidePair must not accept removed :sftp mode")
	}
}

func TestSFTPModeRejected(t *testing.T) {
	if _, _, _, err := ParsePermission("ssh:box1:agent:sftp", nil); err == nil || !strings.Contains(err.Error(), "sftp mode is no longer supported") {
		t.Fatalf("ParsePermission(:sftp) = %v, want unsupported sftp error", err)
	}
	if err := ValidateRule("ssh:box1:agent:sftp"); err == nil || !strings.Contains(err.Error(), "sftp mode is no longer supported") {
		t.Fatalf("ValidateRule(:sftp) = %v, want unsupported sftp error", err)
	}
	if err := ValidateRule("ssh:*:*:sftp"); err == nil || !strings.Contains(err.Error(), "sftp mode is no longer supported") {
		t.Fatalf("ValidateRule(wildcard :sftp) = %v, want unsupported sftp error", err)
	}
}
