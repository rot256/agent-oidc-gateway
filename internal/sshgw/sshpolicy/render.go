package sshpolicy

import (
	"fmt"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

// RenderBoxes writes the configured boxes section of the capabilities text,
// if there are any boxes. writeDescription writes a multi-line description
// with the given indent.
func RenderBoxes(b *strings.Builder, boxes []BoxCapability, writeDescription func(b *strings.Builder, desc, indent string)) {
	if len(boxes) > 0 {
		b.WriteString("\nConfigured boxes:\n")
		for _, box := range boxes {
			if box.Host != "" {
				fmt.Fprintf(b, "  - %s -> %s (accounts: %s)\n", box.Name, box.Host, strings.Join(box.Accounts, ", "))
			} else {
				fmt.Fprintf(b, "  - %s (accounts: %s)\n", box.Name, strings.Join(box.Accounts, ", "))
			}
			writeDescription(b, box.Description, "    ")
		}
	}
}

// RenderSigningPublicKey writes the commit signing section of the
// capabilities text, if signing is configured: the public key and, when
// known, the identity every commit's author and committer must carry.
func RenderSigningPublicKey(b *strings.Builder, signingPublicKey string, identity *CommitIdentityCapability) {
	if signingPublicKey != "" {
		fmt.Fprintf(b, "\nCommit signing public key:\n  %s\n", signingPublicKey)
	}
	if identity != nil {
		fmt.Fprintf(b, "\nCommit identity (the gateway signs only commits whose author and committer are both exactly this):\n  name: %s\n  email: %s\n", identity.Name, identity.Email)
	}
}

// UILogEvents are the SSH listener, bastion, certificate and commit signing
// audit event names allowlisted on the status page's /log. The refusal
// events the git transport shares (ssh_channel_refused,
// ssh_global_request_refused, ssh_request_refused) stay in the core list.
var UILogEvents = []string{
	"commit_signed",
	"ssh_auth_rejected",
	"ssh_bastion_channel",
	"ssh_certificate_issued",
	"ssh_exec_denied",
	"ssh_listener_started",
	"ssh_sftp_denied",
	"ssh_sign_command_refused",
	"ssh_sign_denied",
	"ssh_sign_failed",
	"ssh_sign_rejected",
	"ssh_upstream_failed",
	"ssh_upstream_request_rejected",
}

// ApproveRow returns the approve-page target of a box target (the box name)
// or of the target-less sign:commit permission ("commit signing"). The
// detail is empty; the account of an ssh permission comes from PermLabel.
func ApproveRow(t grantval.Target) (target, detail string) {
	switch t.Kind {
	case grantval.TargetBox:
		target = t.Box
	case grantval.TargetNone:
		target = "commit signing"
	}
	return target, detail
}

// SignCommitLabel is the approve-page label of PermSignCommit.
const SignCommitLabel = "sign commits"

// PermLabel returns the approve-page label of an ssh:<box>:<account>[:mode]
// permission ("ssh", or "ssh <mode>" with a mode) and its account, if the
// permission has one.
func PermLabel(perm string) (label, account string, hasAccount bool) {
	parts := strings.Split(perm, ":")
	label = "ssh"
	if len(parts) >= 3 {
		account, hasAccount = parts[2], true
	}
	if len(parts) == 4 {
		label = "ssh " + parts[3]
	}
	return label, account, hasAccount
}
