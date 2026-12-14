package statuspage

import (
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

func TestGitHubTokenApprovalWarning(t *testing.T) {
	row, ok := newPermissionRow(grants.Pair{Permission: githubpolicy.PermToken}, "", nil)
	if !ok || row.Action != "GitHub:Token" || row.Target != "" || !row.Dangerous || !row.GitHubToken {
		t.Fatalf("incorrect approval presentation for GitHub token: %+v", row)
	}
}
