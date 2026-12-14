package gitpolicy

// UILogFields maps git gateway audit event names allowlisted on the status
// page's /log to their safe, non-target UI attributes. The SSH refusal events
// the git transport shares with the bastion stay in the core list.
var UILogFields = map[string][]string{
	"git_op":           {"session", "grant", "direction", "result", "exit_status", "reason"},
	"git_relay_failed": {"session", "grant", "direction", "exit_status", "reason"},
}
