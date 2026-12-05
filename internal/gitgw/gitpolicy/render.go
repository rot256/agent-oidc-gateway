package gitpolicy

// UILogEvents are the git gateway audit event names allowlisted on the
// status page's /log. The SSH refusal events the git transport shares with
// the bastion (ssh_channel_refused, ssh_global_request_refused,
// ssh_request_refused) stay in the core list.
var UILogEvents = []string{
	"git_hook_rejected",
	"git_op",
	"git_upstream_channel_failed",
	"git_upstream_dial_failed",
	"git_upstream_exec_rejected",
	"git_upstream_op_rejected",
	"git_upstream_push_failed",
}
