package github

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
)

// tokenScopeCheckTimeout bounds the scope check at startup and reload.
const tokenScopeCheckTimeout = 15 * time.Second

// tokenScope is a classic-token scope the gateway's GitHub reads and writes
// need, and what degrades without it.
type tokenScope struct {
	scope string
	// coveredBy are the scopes that include this one (GitHub's scope
	// hierarchy).
	coveredBy []string
	// recommended scopes are warned about; optional ones are noted.
	recommended bool
	effect      string
}

// tokenScopes are the classic-token scopes docs/deploy.md documents.
var tokenScopes = []tokenScope{
	{scope: "repo", recommended: true,
		effect: "GitHub shows the gateway no private repository, so every GitHub read and write on one fails"},
	{scope: "read:org", coveredBy: []string{"write:org", "admin:org"}, recommended: true,
		effect: "gw gh pr view and pr view --json reviewRequests fail: GitHub refuses the team reviewers of review requests"},
	{scope: "read:project", coveredBy: []string{"project"},
		effect: "issue and pull request views show no projects"},
	{scope: "workflow",
		effect: "GitHub refuses to merge pull requests that change workflow files"},
}

// TokenScopeReport is what the scope check found: a classic token's scopes
// and the documented scopes it lacks. Classic is false for a token GitHub
// reports no scopes for (a fine-grained token or a GitHub App token).
type TokenScopeReport struct {
	Classic            bool
	Scopes             []string
	MissingRecommended []string
	MissingOptional    []string
}

// errScopeLookup: GitHub did not answer the scope lookup.
var errScopeLookup = errors.New("github: token scope lookup failed")

// CheckTokenScopes reads the GitHub token's OAuth scopes with one request
// that does not count against the rate limit (GET /rate_limit; GitHub sends
// X-OAuth-Scopes on every response to a classic token, and no such header
// for other tokens) and logs the documented scopes the token lacks with
// what degrades. It does nothing while the gateway is locked or GitHub is
// not configured. The scopes are GitHub's own answer, safe to log.
func (s *Service) CheckTokenScopes(ctx context.Context) (*TokenScopeReport, error) {
	ghCfg, baseURL, err := s.githubConfig()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, tokenScopeCheckTimeout)
	defer cancel()
	endpoint, err := s.buildEndpointURL(baseURL, []string{"rate_limit"}, nil)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(ghCfg.Token.Reveal()))
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", githubAPIVersion)
	req.Header.Set("User-Agent", userAgent)
	resp, err := s.apiClient.Do(req)
	if err != nil {
		s.logWarn("", "github_token_scopes_unchecked", "reason", "transport")
		return nil, errScopeLookup
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		s.logWarn("", "github_token_scopes_unchecked", "reason", "status", "status", resp.StatusCode)
		return nil, errScopeLookup
	}
	header, classic := resp.Header[http.CanonicalHeaderKey("X-OAuth-Scopes")]
	report := &TokenScopeReport{Classic: classic}
	if !classic {
		s.logInfo("", "github_token_scopes", "classic", false)
		return report, nil
	}
	for _, part := range strings.Split(strings.Join(header, ","), ",") {
		if part = strings.TrimSpace(part); part != "" && !slices.Contains(report.Scopes, part) {
			report.Scopes = append(report.Scopes, part)
		}
	}
	for _, ts := range tokenScopes {
		if slices.Contains(report.Scopes, ts.scope) || slices.ContainsFunc(ts.coveredBy, func(c string) bool { return slices.Contains(report.Scopes, c) }) {
			continue
		}
		if ts.recommended {
			report.MissingRecommended = append(report.MissingRecommended, ts.scope)
			s.logWarn("", "github_token_scope_missing", "scope", ts.scope, "effect", ts.effect)
		} else {
			report.MissingOptional = append(report.MissingOptional, ts.scope)
			s.logInfo("", "github_token_scope_missing", "scope", ts.scope, "optional", true, "effect", ts.effect)
		}
	}
	s.logInfo("", "github_token_scopes", "classic", true, "scopes", strings.Join(report.Scopes, ","))
	return report, nil
}
