package gitpolicy

// UILogFields maps git Bastion audit event names allowlisted on the status
// page's /log to their safe, non-target UI attributes. The SSH refusal events
// the git transport shares with Bastion stay in the core list.
var UILogFields = map[string][]string{
	"git_op":           {"session", "grant", "direction", "result", "exit_status", "reason"},
	"git_relay_failed": {"session", "grant", "direction", "exit_status", "reason"},
}
