package githubpolicy

// UILogFields maps GitHub audit event names allowlisted on the status page's
// /log to their safe, non-target UI attributes.
var UILogFields = map[string][]string{
	"github_proxy_request":          {"request", "session", "grant", "method", "host", "status", "outcome"},
	"github_graphql_error":          {"session", "grant", "tool"},
	"github_repo_check_failed":      {"principal_id", "reason"},
	"github_repo_identity_mismatch": {"session"},
	"github_tool_call":              {"session", "grant", "tool", "status", "code"},
	"github_tool_denied":            {"session", "grant", "tool", "reason"},
}
