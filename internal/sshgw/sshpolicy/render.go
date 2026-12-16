package sshpolicy

// UILogFields lists safe fields for Git signing and the SSH relay.
var UILogFields = map[string][]string{
	"commit_signed":                 {"session", "grant"},
	"tag_signed":                    {"session", "grant"},
	"ssh_auth_rejected":             {"session", "reason"},
	"ssh_box_channel":               {"session", "grant", "operation", "exit_status", "reason"},
	"ssh_certificate_issued":        {"session", "valid_before"},
	"ssh_channel_denied":            {"session", "operation"},
	"ssh_upstream_failed":           {"session", "grant", "operation", "stage"},
	"ssh_upstream_request_rejected": {"session", "grant", "operation"},
}
