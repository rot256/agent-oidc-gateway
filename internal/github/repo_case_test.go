package github

import (
	"bytes"
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

// mixedCaseRepo is GitHub's canonical spelling of a repository whose owner
// and name contain capitals. GitHub matches names case-insensitively and
// answers with this spelling; grant targets are lowercased.
const mixedCaseRepo = "Acme/Widgets"

// mixedCaseGitHub answers like GitHub for mixedCaseRepo under any spelling,
// always with the canonical spelling, and 404 for anything else.
func mixedCaseGitHub(t *testing.T) http.RoundTripper {
	id := githubrepo.ID(mixedCaseRepo)
	repoRef := map[string]any{"id": id, "full_name": mixedCaseRepo}
	return roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch path := r.URL.Path; {
		case r.Method == http.MethodGet && strings.EqualFold(path, "/repos/"+mixedCaseRepo):
			return jsonResponse(r, http.StatusOK, map[string]any{"id": id, "full_name": mixedCaseRepo, "default_branch": "main"}), nil
		case path == "/graphql":
			resp := graphViewResponse(testGraphRequest(r), id)
			resp["data"].(map[string]any)["repository"].(map[string]any)["nameWithOwner"] = mixedCaseRepo
			return jsonResponse(r, http.StatusOK, resp), nil
		case r.Method == http.MethodGet && path == "/repositories/"+strconv.FormatInt(id, 10)+"/actions/runs":
			return jsonResponse(r, http.StatusOK, map[string]any{"total_count": 1, "workflow_runs": []any{map[string]any{
				"id": 9, "workflow_id": 3, "run_number": 1, "name": "ci", "status": "completed", "conclusion": "success",
				"event": "push", "head_branch": "main", "head_sha": concHeadSHA, "created_at": fixtureDate, "updated_at": fixtureDate,
				"repository": repoRef, "head_repository": repoRef,
			}}}), nil
		case r.Method == http.MethodGet && path == "/repositories/"+strconv.FormatInt(id, 10)+"/actions/workflows":
			return jsonResponse(r, http.StatusOK, map[string]any{"total_count": 1, "workflows": []any{map[string]any{"id": 3, "name": "ci"}}}), nil
		default:
			t.Errorf("unexpected GitHub call %s %s", r.Method, path)
			return jsonResponse(r, http.StatusNotFound, map[string]any{"message": "Not Found"}), nil
		}
	})
}

// TestMixedCaseRepository runs gw gh reads against a repository with
// capitals in its owner and name, resolved by the gateway's real repository
// resolver against a GitHub that answers in its canonical spelling, under a
// grant approved for the canonical spelling and under standing access, with
// the agent spelling the repository either way.
func TestMixedCaseRepository(t *testing.T) {
	for _, standing := range []bool{false, true} {
		name := "approved grant"
		if standing {
			name = "standing access"
		}
		t.Run(name, func(t *testing.T) {
			upstream := mixedCaseGitHub(t)
			gh := githubpolicy.GitHubConfig{Token: secret.New(liveGitHubToken), APIBaseURL: liveAPIBase}
			access := &config.AccessEntry{Principals: []string{"user:" + liveApprover}}
			if standing {
				access = &config.AccessEntry{None: true}
			}
			cfg := &config.Config{
				Instance:         "gw1",
				CredentialGroups: map[string][]string{"reads": {"github:contents:read " + mixedCaseRepo, "github:pull-requests:read " + mixedCaseRepo, "github:issues:read " + mixedCaseRepo, "github:actions:read " + mixedCaseRepo}},
				Access: map[string]*config.AccessEntry{
					config.BuiltinPermRevoke: {Principals: []string{"user:" + liveApprover}},
					"reads":                  access,
				},
				Lifetimes: config.LifetimesConfig{LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(12 * time.Hour))}},
				GitHub:    gh,
				LoadedAt:  time.Now().UTC(),
			}
			mgr, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), auditlog.New(&bytes.Buffer{}, 50),
				credservice.WithGitHubRepoIdentityResolver(githubpolicy.NewRepoIdentityResolverTransport(gh, upstream, nil)))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = mgr.Close() })
			identity := enrollGitHub(t, mgr)
			if !standing {
				grantLive(t, mgr, identity, readPairs(mixedCaseRepo)...)
			}
			svc := NewService(mgr, nil, WithBaseURL(liveAPIBase), WithHTTPClient(&http.Client{Transport: upstream}))
			for _, spelling := range []string{mixedCaseRepo, strings.ToLower(mixedCaseRepo), "ACME/widgets"} {
				ctx := context.Background()
				if _, err := svc.IssueView(ctx, IssueViewInput{Identity: identity, Repo: spelling, Number: 7}); err != nil {
					t.Errorf("issue view %s: %v", spelling, err)
				}
				if _, err := svc.PRView(ctx, IssueViewInput{Identity: identity, Repo: spelling, Number: 7}); err != nil {
					t.Errorf("pr view %s: %v", spelling, err)
				}
				if res, err := svc.CIRuns(ctx, CIRunsInput{Identity: identity, Repo: spelling}); err != nil || len(res.Runs) != 1 {
					t.Errorf("run list %s: %+v, %v", spelling, res, err)
				}
			}
		})
	}
}
