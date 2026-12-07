package sshpolicy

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
