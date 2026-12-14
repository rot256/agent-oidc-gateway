package github

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
)

const (
	// tokenScopeCheckTimeout bounds the scope check HTTP request.
	tokenScopeCheckTimeout = 15 * time.Second
	// tokenScopeStopTimeout bounds how long StopTokenScopeChecks waits for
	// in-flight background checks to return after canceling their contexts.
	tokenScopeStopTimeout = 2 * time.Second
	// githubTokenCredentialName matches githubpolicy.CredentialSummaries so
	// every scope-check log record identifies the configured credential
	// without ever logging the token or any hash of it.
	githubTokenCredentialName = "github_token"
)

// tokenScope is a classic-token scope the gateway's GitHub reads and writes
// need, and what degrades without it.
type tokenScope struct {
	scope   string
	covered func([]string) bool
	// recommended scopes are warned about; optional ones are noted.
	recommended bool
	effect      string
}

// tokenScopes are the classic-token scopes docs/deploy.md documents.
var tokenScopes = []tokenScope{
	{scope: "repo", covered: githubpolicy.ClassicTokenCoversRepo, recommended: true,
		effect: "GitHub shows the gateway no private repository, so every GitHub read and write on one fails"},
	{scope: "read:org", covered: githubpolicy.ClassicTokenCoversTeamReviewers, recommended: true,
		effect: "gw gh pr view and pr view --json reviewRequests fail: GitHub refuses the team reviewers of review requests"},
	{scope: "read:project", covered: githubpolicy.ClassicTokenCoversProject,
		effect: "issue and pull request views show no projects, and explicit list --json projectItems selections fail"},
	{scope: "workflow", covered: githubpolicy.ClassicTokenCoversWorkflow,
		effect: "GitHub refuses to merge pull requests that change workflow files"},
}

// TokenScopeReport is what the scope check found: a classic token's recognized
// scopes and the documented scopes it lacks. Classic is false for a token
// GitHub reports no scopes for (a fine-grained token or a GitHub App token).
type TokenScopeReport struct {
	Classic            bool
	Scopes             []string
	MissingRecommended []string
	MissingOptional    []string
}

// errScopeLookup: GitHub did not answer the scope lookup.
var errScopeLookup = errors.New("github: token scope lookup failed")

// StartTokenScopeCheck starts an asynchronous classic-token scope check for
// the active GitHub config, canceling any older in-flight check. Reloads
// return immediately without waiting for any in-flight HTTP request or log
// write. Does nothing after StopTokenScopeChecks has been called.
func (s *Service) StartTokenScopeCheck() {
	s.scopeMu.Lock()
	if s.scopeClosed {
		s.scopeMu.Unlock()
		return
	}
	if s.scopeCancel != nil {
		s.scopeCancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.scopeCancel = cancel
	s.scopeWG.Add(1)
	s.scopeMu.Unlock()

	go func() {
		defer s.scopeWG.Done()
		defer cancel()
		_, _ = s.CheckTokenScopes(ctx)
	}()
}

// StopTokenScopeChecks cancels in-flight background scope checks, prevents new
// background checks from starting, and waits up to tokenScopeStopTimeout (2s)
// for in-flight background checks to return. If a check is blocked in an
// uninterruptible log sink write beyond that bound, StopTokenScopeChecks
// returns once the bound expires; any record written later remains attributed
// to the credential name and config_generation that check inspected.
func (s *Service) StopTokenScopeChecks() {
	s.stopTokenScopeChecks(tokenScopeStopTimeout)
}

func (s *Service) stopTokenScopeChecks(wait time.Duration) {
	s.scopeMu.Lock()
	s.scopeClosed = true
	cancel := s.scopeCancel
	s.scopeCancel = nil
	s.scopeMu.Unlock()
	if cancel != nil {
		cancel()
	}
	done := make(chan struct{})
	go func() {
		s.scopeWG.Wait()
		close(done)
	}()
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
}

// CheckTokenScopes reads the GitHub token's OAuth scopes with one request
// that does not count against the rate limit (GET /rate_limit; GitHub sends
// X-OAuth-Scopes on every response to a classic token, and no such header
// for other tokens) and logs the documented scopes the token lacks directly
// in the caller's goroutine without holding any lock during sink I/O. Every
// log record is self-describing with credential ("github_token") and the
// config_generation of the configuration snapshot inspected, never the token
// or any hash of it. If ctx is canceled before or between log writes,
// CheckTokenScopes stops logging and returns ctx.Err().
func (s *Service) CheckTokenScopes(ctx context.Context) (*TokenScopeReport, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ghCfg, baseURL, gen, err := s.githubConfigWithGeneration()
	if err != nil {
		return nil, err
	}
	token := strings.TrimSpace(ghCfg.Token.Reveal())
	reqCtx, cancel := context.WithTimeout(ctx, tokenScopeCheckTimeout)
	defer cancel()
	endpoint, err := s.buildEndpointURL(baseURL, []string{"rate_limit"}, nil)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", githubAPIVersion)
	req.Header.Set("User-Agent", userAgent)
	resp, err := s.apiClient.Do(req)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		s.logWarn("", "github_token_scopes_unchecked",
			"credential", githubTokenCredentialName,
			"config_generation", gen,
			"reason", "transport",
		)
		return nil, errScopeLookup
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()

	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	if resp.StatusCode != http.StatusOK {
		s.logWarn("", "github_token_scopes_unchecked",
			"credential", githubTokenCredentialName,
			"config_generation", gen,
			"reason", "status",
			"status", resp.StatusCode,
		)
		return nil, errScopeLookup
	}
	header, classic := resp.Header[http.CanonicalHeaderKey("X-OAuth-Scopes")]
	report := &TokenScopeReport{Classic: classic}
	if !classic {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		s.logInfo("", "github_token_scopes",
			"credential", githubTokenCredentialName,
			"config_generation", gen,
			"classic", false,
		)
		return report, nil
	}
	parsed := githubpolicy.ParseClassicScopesHeader(header)
	report.Scopes = githubpolicy.RecognizedClassicScopes(parsed)
	var missing []tokenScope
	for _, ts := range tokenScopes {
		if ts.covered(parsed) {
			continue
		}
		missing = append(missing, ts)
		if ts.recommended {
			report.MissingRecommended = append(report.MissingRecommended, ts.scope)
		} else {
			report.MissingOptional = append(report.MissingOptional, ts.scope)
		}
	}
	for _, ts := range missing {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		if ts.recommended {
			s.logWarn("", "github_token_scope_missing",
				"credential", githubTokenCredentialName,
				"config_generation", gen,
				"scope", ts.scope,
				"effect", ts.effect,
			)
		} else {
			s.logInfo("", "github_token_scope_missing",
				"credential", githubTokenCredentialName,
				"config_generation", gen,
				"scope", ts.scope,
				"optional", true,
				"effect", ts.effect,
			)
		}
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	s.logInfo("", "github_token_scopes",
		"credential", githubTokenCredentialName,
		"config_generation", gen,
		"classic", true,
		"scopes", strings.Join(report.Scopes, ","),
	)
	return report, nil
}
