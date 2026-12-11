package github

import (
	"errors"
	"net/http"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
)

// A PR view or list that asks for checks the credential cannot read fails
// with the typed checks_forbidden refusal, not a retryable 502.
func TestChecksForbiddenIsTyped(t *testing.T) {
	mgr := newLiveManager(t)
	g := grantLive(t, mgr, credservice.Identity{}, [2]string{"github:pull-requests:read", "acme/widgets"})
	var queries []string
	svc := reviewProvider(mgr, nil, forbiddenChecksGitHub(t, &queries))

	_, viewErr := svc.PRView(t.Context(), IssueViewInput{Identity: g.identity, Repo: "acme/widgets", Number: 7, IncludeChecks: true})
	_, listErr := svc.PRList(t.Context(), g.identity, api.PRListInput{Repo: "acme/widgets", Limit: 1, Fields: []string{"number", "statusCheckRollup"}})
	for name, err := range map[string]error{"view": viewErr, "list": listErr} {
		if !errors.Is(err, errChecksForbidden) {
			t.Fatalf("%s: error %v, want errChecksForbidden", name, err)
		}
		p := githubProblem(err, "github:pull-requests:read", "acme/widgets", "")
		if p.Code != errcode.ChecksForbidden || p.Status != http.StatusBadGateway {
			t.Fatalf("%s: problem %+v, want 502 checks_forbidden", name, p)
		}
	}
	if _, err := svc.IssueView(t.Context(), IssueViewInput{Identity: g.identity, Repo: "acme/widgets", Number: 7, IncludeChecks: true}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("issue view with checks: %v, want ErrInvalidInput", err)
	}
}

// Other GraphQL errors, and FORBIDDEN anywhere but at the checks
// selection's statusCheckRollup field, stay upstream errors.
func TestGraphQLErrorClassification(t *testing.T) {
	checks := GraphQLErrorEntry{Type: "FORBIDDEN", Path: []string{"repository", "item", "checks", "nodes", "0", "commit", "statusCheckRollup"}}
	for _, tc := range []struct {
		name   string
		err    *GraphQLError
		checks bool
	}{
		{"checks only", &GraphQLError{Errors: []GraphQLErrorEntry{checks}}, true},
		{"checks twice", &GraphQLError{Errors: []GraphQLErrorEntry{checks, checks}}, true},
		{"forbidden elsewhere", &GraphQLError{Errors: []GraphQLErrorEntry{{Type: "FORBIDDEN", Path: []string{"repository", "item", "projectPage"}}}}, false},
		{"checks and elsewhere", &GraphQLError{Errors: []GraphQLErrorEntry{checks, {Type: "FORBIDDEN", Path: []string{"repository"}}}}, false},
		{"other type at checks", &GraphQLError{Errors: []GraphQLErrorEntry{{Type: "INTERNAL", Path: checks.Path}}}, false},
		{"list checks", &GraphQLError{Errors: []GraphQLErrorEntry{{Type: "FORBIDDEN", Path: []string{"repository", "pullRequests", "nodes", "3", "checks", "nodes", "0", "commit", "statusCheckRollup"}}}}, true},
		{"checks page", &GraphQLError{Errors: []GraphQLErrorEntry{{Type: "FORBIDDEN", Path: []string{"node", "checks", "nodes", "0", "commit", "statusCheckRollup"}}}}, true},
		{"checks alias only", &GraphQLError{Errors: []GraphQLErrorEntry{{Type: "FORBIDDEN", Path: []string{"repository", "item", "checks"}}}}, false},
		{"checks commit", &GraphQLError{Errors: []GraphQLErrorEntry{{Type: "FORBIDDEN", Path: []string{"repository", "item", "checks", "nodes", "0", "commit"}}}}, false},
		{"below the rollup", &GraphQLError{Errors: []GraphQLErrorEntry{{Type: "FORBIDDEN", Path: []string{"repository", "item", "checks", "nodes", "0", "commit", "statusCheckRollup", "page"}}}}, false},
		{"rollup outside checks", &GraphQLError{Errors: []GraphQLErrorEntry{{Type: "FORBIDDEN", Path: []string{"repository", "item", "commits", "nodes", "0", "commit", "statusCheckRollup"}}}}, false},
		{"checks above other field", &GraphQLError{Errors: []GraphQLErrorEntry{{Type: "FORBIDDEN", Path: []string{"checks", "nodes", "0", "commit", "statusCheckRollup", "x", "projectPage"}}}}, false},
		{"other index", &GraphQLError{Errors: []GraphQLErrorEntry{{Type: "FORBIDDEN", Path: []string{"repository", "item", "checks", "nodes", "other", "commit", "statusCheckRollup"}}}}, false},
		{"no errors", &GraphQLError{}, false},
	} {
		if got := errors.Is(tc.err, errChecksForbidden); got != tc.checks {
			t.Errorf("%s: checks forbidden = %v, want %v", tc.name, got, tc.checks)
		}
		if !errors.Is(tc.err, ErrUpstream) {
			t.Errorf("%s: not an upstream error", tc.name)
		}
	}
}
