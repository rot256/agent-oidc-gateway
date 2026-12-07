package githubpolicy

// BranchPrefix returns the branch namespace used by the in-process Git transport.
func BranchPrefix(sessionID string) string {
	return "agent/" + sessionID + "/"
}
