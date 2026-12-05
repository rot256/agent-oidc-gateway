package secretpolicy

import (
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

func TestPermissionCapabilities(t *testing.T) {
	want := grantval.PermissionCapability{
		Permission:   "token:use",
		Description:  "Use a registered tokenized secret bound to an approved destination",
		TargetFormat: "https://host[:port] or <secret>@https://host[:port]",
	}
	if got := PermissionCapabilities(); len(got) != 1 || got[0] != want {
		t.Fatalf("PermissionCapabilities = %v", got)
	}
}
