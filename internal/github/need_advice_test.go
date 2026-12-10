package github

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

// A GitHub operation without its grant names the missing pair as the agent
// spelled it, marked refused when no rule lets anyone approve it, so gw
// prints no gw add command for a pair policy refuses.
func TestGitHubNeedCarriesPolicyAdvice(t *testing.T) {
	cfg := &config.Config{
		Instance:         "gw1",
		CredentialGroups: map[string][]string{"issues": {"github:issues:write *"}},
		Access: map[string]*config.AccessEntry{
			config.BuiltinPermRevoke: {Principals: []string{"user:" + liveApprover}},
			"issues":                 {Principals: []string{"user:" + liveApprover}},
		},
		Lifetimes: config.LifetimesConfig{Access: config.Duration(12 * time.Hour)},
		GitHub:    githubpolicy.GitHubConfig{Token: secret.New(liveGitHubToken)},
		LoadedAt:  time.Now().UTC(),
	}
	mgr, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), auditlog.New(&bytes.Buffer{}, 50), credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Close() })
	peer, _ := reviewAgent(t, mgr)
	h := mgr.AgentHandler(NewService(mgr, auditlog.New(&bytes.Buffer{}, 50), WithBaseURL(liveAPIBase)).AgentOperations())

	for _, tc := range []struct {
		name, operation, body, need string
	}{
		{
			name: "refused", operation: api.PRReview, body: `{"repo":"Acme/Widgets","number":7,"event":"APPROVE"}`,
			need: `{"permission":"github:pull-requests:write","target":"Acme/Widgets","refused":true}`,
		},
		{
			name: "requestable", operation: api.IssueComment, body: `{"repo":"Acme/Widgets","number":7,"body":"hi"}`,
			need: `{"permission":"github:issues:write","target":"Acme/Widgets"}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := reviewCall(t, h, peer, tc.operation, tc.body)
			body := w.Body.String()
			if w.Code != http.StatusForbidden || !strings.Contains(body, `"code":"grant_missing"`) ||
				!strings.Contains(body, `"need":[`+tc.need+`]`) {
				t.Fatalf("%s without grant = %d %s\nwant need [%s]", tc.operation, w.Code, body, tc.need)
			}
		})
	}
}
