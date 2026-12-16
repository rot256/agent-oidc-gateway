package sshpolicy

import (
	"github.com/rot256/agent-oidc-gateway/internal/gitident"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

// BoxPermissionCapabilities describes the ssh:<box>:<account> permissions
// for the capabilities permission list. Each call returns a new slice.
func BoxPermissionCapabilities() []grantval.PermissionCapability {
	return []grantval.PermissionCapability{
		{
			Permission:   "ssh:<box>:<account>",
			Description:  "Run a command on a configured box as that account. The :exec form restricts the grant to command execution.",
			TargetFormat: "<box>",
			TargetKind:   grantval.CapabilityTargetKindRequired,
			TargetSyntax: "<box>",
		},
	}
}

// SigningPermissionCapabilities describes the sign:commit and sign:tag
// permissions for the capabilities permission list. Each call returns a new
// slice.
func SigningPermissionCapabilities() []grantval.PermissionCapability {
	return []grantval.PermissionCapability{
		{
			Permission:   PermSignCommit,
			Description:  "Sign git commits as the owner",
			TargetFormat: `"" (empty)`,
			TargetKind:   grantval.CapabilityTargetKindNone,
			TargetNote:   "no target",
		},
		{
			Permission:   PermSignTag,
			Description:  "Sign git tags as the owner",
			TargetFormat: `"" (empty)`,
			TargetKind:   grantval.CapabilityTargetKindNone,
			TargetNote:   "no target",
		},
	}
}

// CommitIdentityCapability is the identity Baxter requires on both the
// author and the committer of every commit it signs (github.identity, §7).
// It is a deployment fact, not a secret: it ends up in every signed commit.
type CommitIdentityCapability struct {
	Name  string `json:"name"`
	Email string `json:"email"`
}

// NewCommitIdentityCapability returns the identity agents must commit as, or
// nil when commit signing is not usable: no signing public key, or an
// identity the signer would never accept (see gitident.Valid).
func NewCommitIdentityCapability(signingPublicKey, name, email string) *CommitIdentityCapability {
	if signingPublicKey == "" || gitident.Valid(name, email) != nil {
		return nil
	}
	return &CommitIdentityCapability{Name: name, Email: email}
}
