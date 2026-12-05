package sshpolicy

import (
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

// BoxPermissionCapabilities describes the ssh:<box>:<account> permissions
// for the capabilities permission list. Each call returns a new slice.
func BoxPermissionCapabilities() []grantval.PermissionCapability {
	return []grantval.PermissionCapability{
		{Permission: "ssh:<box>:<account>", Description: "Run commands (exec) and transfer files (sftp) on a configured box as that account; no interactive shell (also :exec and :sftp variants)", TargetFormat: "<box>"},
	}
}

// SigningPermissionCapabilities describes the sign:commit permission for
// the capabilities permission list. Each call returns a new slice.
func SigningPermissionCapabilities() []grantval.PermissionCapability {
	return []grantval.PermissionCapability{
		{Permission: "sign:commit", Description: "Sign git commits as the owner", TargetFormat: `"" (empty)`},
	}
}
