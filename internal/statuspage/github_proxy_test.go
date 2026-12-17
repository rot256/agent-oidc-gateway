package statuspage

import (
	"io"
	"net/http"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

func TestGitHubTokenApprovalWarning(t *testing.T) {
	row, ok := newPermissionRow(grants.Pair{Permission: githubpolicy.PermFull}, "", nil)
	if !ok || row.Action != "GitHub:Full" || row.Target != "" || !row.Dangerous || row.FullAccessWarning != githubpolicy.TokenWarning {
		t.Fatalf("incorrect approval presentation for GitHub token: %+v", row)
	}
}

func TestGitHubProxyLogDistinguishesDeliveryResult(t *testing.T) {
	log := auditlog.New(io.Discard, 10)
	get := renderTestUI(t, &reviewRenderService{}, log)
	for _, result := range []string{"complete", "revoked"} {
		log.Info("github_proxy_request", "request", "private-correlation", "session", "fixture-session", "grant", "fixture-grant",
			"method", "GET", "host", "api.github.com", "path", "/repos/private/fixture", "status", 200, "result", result)
	}
	expectPage(t, get(http.MethodGet, "/log", nil), http.StatusOK,
		[]string{"GitHub Proxy Request", "<dt>Status</dt><dd><bdi>200</bdi>", "<dt>Result</dt><dd><bdi>complete</bdi>", "<dt>Result</dt><dd><bdi>revoked</bdi>"},
		[]string{"private-correlation", "api.github.com", "/repos/private/fixture"})
}
