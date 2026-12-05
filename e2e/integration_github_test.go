//go:build e2e

package e2e_test

import (
	"io"
	"net/http"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/mcpserver"
)

func configureIntegrationGitHub(t *testing.T, f *integration) integrationScenario {
	f.git = startIntegrationGit(t, f)
	return integrationScenario{
		config: map[string]any{"github": startIntegrationGitHub(t, f)},
		automatic: []mcpserver.PairArg{
			{Permission: "github:read", Target: integrationRepo},
			{Permission: "github:write", Target: integrationRepo},
		},
		probe: func(t *testing.T, s *integrationSession, allowed bool) {
			f.checkRepository(t, s, allowed)
			f.git.check(t, f, s, allowed)
		},
	}
}

func startIntegrationGitHub(t *testing.T, f *integration) githubpolicy.GitHubConfig {
	t.Helper()
	const token = "integration-github-upstream-0123456789"
	f.private = append(f.private, token)
	origin := integrationTLS(t, f, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "wrong GitHub authorization", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + r.URL.Path {
		case "GET /repos/" + integrationRepo + "/issues/1":
			_, _ = io.WriteString(w, `{"number":1,"title":"Fixture issue","state":"open","user":{"login":"fixture"},"author_association":"OWNER"}`)
		case "GET /repos/" + integrationRepo:
			_, _ = io.WriteString(w, `{"id":123,"full_name":"`+integrationRepo+`","default_branch":"main","private":true}`)
		default:
			http.NotFound(w, r)
		}
	}))
	return githubpolicy.GitHubConfig{
		Token: token, APIBaseURL: origin, SSHUpstreamAddr: integrationEnv(t, "INTEGRATION_GIT_LISTEN"), SSHKey: f.git.owner.private, HostKeys: []string{f.git.host.public},
		Identity: githubpolicy.GitIdentity{Name: "Fixture Owner", Email: "owner@example.com"},
	}
}

func (f *integration) checkRepository(t *testing.T, s *integrationSession, allowed bool) {
	t.Helper()
	args := map[string]any{"session_key": s.key, "repo": integrationRepo, "number": 1}
	if !allowed {
		f.expectToolError(t, s.client, "issue_view", args)
		return
	}
	out := integrationTool[struct {
		Number int    `json:"number"`
		Title  string `json:"title"`
	}](t, f, s.client, "issue_view", args)
	if out.Number != 1 || out.Title != "Fixture issue" {
		t.Errorf("issue_view did not return the fixture issue (number %d)", out.Number)
	}
}
