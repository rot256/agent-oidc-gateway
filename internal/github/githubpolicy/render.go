package githubpolicy

// UILogEvents are the GitHub tool audit event names allowlisted on the
// status page's /log.
var UILogEvents = []string{
	"github_tool_call",
	"github_tool_denied",
}
