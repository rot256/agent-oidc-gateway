package gitpolicy

// UILogFields maps git gateway audit event names allowlisted on the status
// page's /log to their safe, non-target UI attributes. The SSH refusal events
// the git transport shares with the bastion stay in the core list.
var UILogFields = map[string][]string{
	"git_hook_rejected":           {"reason"},
	"git_op":                      {"session", "grant", "direction", "result", "exit_status", "reason"},
	"git_upstream_channel_failed": {},
	"git_upstream_dial_failed":    {},
	"git_upstream_exec_rejected":  {},
	"git_upstream_op_rejected":    {"reason"},
	"git_upstream_push_failed":    {"session"},
}
