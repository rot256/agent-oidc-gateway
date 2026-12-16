package secretpolicy

import (
	"reflect"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

func TestPermissionCapabilities(t *testing.T) {
	want := []grantval.PermissionCapability{{
		Permission:   "token:use",
		Description:  "Use a registered tokenized secret bound to an approved destination",
		TargetFormat: "https://host[:port] or <secret>@https://host[:port]",
		TargetKind:   grantval.CapabilityTargetKindRequired,
		TargetSyntax: "<secret>@https://<host>",
		TargetNote:   "https://host[:port] or <secret>@https://host[:port]",
	}, {
		Permission:   "token:raw",
		Description:  "Receive a raw-enabled secret value.",
		TargetFormat: "SECRET",
		TargetKind:   grantval.CapabilityTargetKindRequired,
		TargetSyntax: "<secret>",
	}, {
		Permission:   "token:redeem",
		Description:  "Receive the value of a secret stored with bx tokenize.",
		TargetFormat: "bxref:stored/<id>",
		TargetKind:   grantval.CapabilityTargetKindRequired,
		TargetSyntax: "bxref:stored/<stored-secret-id>",
	}, {
		Permission:   "token:delete",
		Description:  "Delete a secret stored with bx tokenize.",
		TargetFormat: "bxref:stored/<id>",
		TargetKind:   grantval.CapabilityTargetKindRequired,
		TargetSyntax: "bxref:stored/<stored-secret-id>",
	}}
	if got := PermissionCapabilities(); !reflect.DeepEqual(got, want) {
		t.Fatalf("PermissionCapabilities = %#v, want %#v", got, want)
	}
}
