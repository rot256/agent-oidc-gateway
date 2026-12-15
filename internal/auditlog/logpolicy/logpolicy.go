// Package logpolicy defines the gateway:logs permission, which lets an agent
// read Bxtion's log of the last 24 hours.
package logpolicy

import (
	"fmt"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

// PermLogs is the permission to read Bxtion's log of the last 24 hours:
// every entry, for all agents and repositories. It takes no target and is
// never standing access: reading needs a grant even where an approval-free
// rule covers the permission (see grants.ClassifyStanding).
const PermLogs = "gateway:logs"

// Pair is the only gateway:logs pair.
func Pair() grantval.Pair {
	return grantval.Pair{Permission: PermLogs, Target: grantval.Target{Kind: grantval.TargetNone}}
}

// PermissionCapabilities describes gateway:logs for the capabilities
// permission list. Each call returns a new slice.
func PermissionCapabilities() []grantval.PermissionCapability {
	return []grantval.PermissionCapability{
		{
			Permission:   PermLogs,
			Description:  "Read Bxtion's log of the last 24 hours (all agents and repositories) with bx logs",
			TargetFormat: `"" (empty)`,
			TargetKind:   grantval.CapabilityTargetKindNone,
			TargetNote:   "no target",
		},
	}
}

// ParsePair parses the gateway:logs permission, which takes no target.
func ParsePair(permission, rawTarget string) (grantval.Pair, error) {
	if rawTarget != "" {
		return grantval.Pair{}, fmt.Errorf("permission %q does not take a target (got %q)", permission, rawTarget)
	}
	return Pair(), nil
}
