package githubpolicy

import "strings"

// BranchPrefix returns the branch namespace `agent/<sessionID>/` that a
// session pushes to and opens pull requests from. The capabilities listing
// and request_access show it to the agent, and the GitHub tools and the git
// gateway enforce it.
func BranchPrefix(sessionID string) string {
	return "agent/" + sessionID + "/"
}

// SessionFromBranchPrefix returns the session ID of a BranchPrefix result.
// It reports false when prefix does not start with `agent/` or names an
// empty session ID.
func SessionFromBranchPrefix(prefix string) (string, bool) {
	sid, ok := strings.CutPrefix(prefix, "agent/")
	sid = strings.TrimSuffix(sid, "/")
	return sid, ok && sid != ""
}
