package sshpolicy

// UILogFields maps SSH listener, box relay, certificate, and commit-signing
// audit event names allowlisted on the status page's /log to their safe,
// non-target UI attributes. The refusal events shared with the git transport
// (ssh_channel_refused, ssh_global_request_refused, ssh_request_refused) stay
// in the core list.
var UILogFields = map[string][]string{
	"commit_signed":                 {"session", "grant"},
	"tag_signed":                    {"session", "grant"},
	"ssh_auth_rejected":             {"session", "reason"},
	"ssh_box_channel":               {"session", "grant", "operation", "exit_status", "reason"},
	"ssh_certificate_issued":        {"session", "valid_before"},
	"ssh_exec_denied":               {"session", "operation"},
	"ssh_listener_started":          {},
	"ssh_channel_denied":            {"session", "operation"},
	"ssh_sign_command_refused":      {"session", "reason"},
	"ssh_sign_denied":               {"session", "reason"},
	"ssh_sign_failed":               {"session", "reason"},
	"ssh_sign_rejected":             {"session", "reason"},
	"ssh_upstream_failed":           {"session", "grant", "operation", "stage"},
	"ssh_upstream_request_rejected": {"session", "grant", "operation"},
}
