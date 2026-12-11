package github

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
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
		Lifetimes: config.LifetimesConfig{LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(12 * time.Hour))}},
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

// A merge needs Contents write on the PR's base branch. When policy refuses
// it, the need names no alternative branch: Contents write on the agent's
// own branches would not merge the PR.
func TestMergeBaseNeedNamesNoAlternative(t *testing.T) {
	const headSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	cfg := &config.Config{
		Instance: "gw1",
		CredentialGroups: map[string][]string{
			"prs": {"github:pull-requests:write acme/*"},
			"own": {"github:contents:write acme/*@agent/{agent}/*"},
		},
		Access: map[string]*config.AccessEntry{
			"prs": {Principals: []string{"user:" + liveApprover}},
			"own": {Principals: []string{"user:" + liveApprover}},
		},
		Lifetimes: config.LifetimesConfig{LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(time.Hour))}},
		GitHub:    githubpolicy.GitHubConfig{Token: secret.New(liveGitHubToken)},
	}
	mgr, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), nil, credservice.WithGitHubRepoResolver(func(context.Context, string) (int64, error) {
		return 1001, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Close() })
	g := grantLive(t, mgr, credservice.Identity{}, [2]string{"github:pull-requests:write", "acme/widgets"})

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + r.URL.Path {
		case "POST /graphql":
			_ = json.NewEncoder(w).Encode(graphMergeResponseWithDefault(42, 1001, "main", "agent/x/work", "main", headSHA, false))
		default:
			t.Errorf("unexpected upstream route: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	svc := NewService(mgr, nil, WithBaseURL(srv.URL), WithHTTPClient(srv.Client()))

	_, err = svc.PRMerge(context.Background(), PRMergeInput{Identity: g.identity, Repo: "acme/widgets", Number: 42, Method: "squash", ExpectedHeadSHA: headSHA})
	var missing *credservice.MissingGrantError
	if !errors.As(err, &missing) || missing.Pair.Target.String() != "acme/widgets@main" {
		t.Fatalf("PRMerge into main = %v, want a missing grant for acme/widgets@main", err)
	}
	need := missing.Needs()[0]
	if !need.Refused || need.Alternative != nil {
		t.Fatalf("merge base need = %+v, want refused with no alternative", need)
	}
}
