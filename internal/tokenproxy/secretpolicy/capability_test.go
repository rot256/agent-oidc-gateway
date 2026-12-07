package secretpolicy

import (
	"slices"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

func TestPermissionCapabilities(t *testing.T) {
	want := []grantval.PermissionCapability{{
		Permission:   "token:use",
		Description:  "Use a registered tokenized secret bound to an approved destination",
		TargetFormat: "https://host[:port] or <secret>@https://host[:port]",
	}, {
		Permission:   "token:raw",
		Description:  "Receive a raw-enabled secret value.",
		TargetFormat: "SECRET",
	}}
	if got := PermissionCapabilities(); !slices.Equal(got, want) {
		t.Fatalf("PermissionCapabilities = %v", got)
	}
}
