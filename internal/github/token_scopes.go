package github

import (
	"context"
	"crypto/subtle"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
)

// tokenScopeCheckTimeout bounds the scope check at startup and reload.
const tokenScopeCheckTimeout = 15 * time.Second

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
// the active GitHub config, canceling any older in-flight check so a late
// response for a previous token cannot emit stale warnings after rotation.
// Does nothing after StopTokenScopeChecks has been called.
func (s *Service) StartTokenScopeCheck() {
	s.scopeMu.Lock()
	if s.scopeClosed {
		s.scopeMu.Unlock()
		return
	}
	if s.scopeCancel != nil {
		s.scopeCancel()
	}
	s.scopeSeq++
	seq := s.scopeSeq
	ctx, cancel := context.WithCancel(context.Background())
	s.scopeCancel = cancel
	s.scopeMu.Unlock()

	go func() {
		defer cancel()
		_, _ = s.checkTokenScopes(ctx, seq)
	}()
}

// StopTokenScopeChecks cancels any in-flight startup or reload scope check and
// prevents new background checks from starting (called on gateway shutdown).
func (s *Service) StopTokenScopeChecks() {
	s.scopeMu.Lock()
	s.scopeClosed = true
	cancel := s.scopeCancel
	s.scopeCancel = nil
	s.scopeMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// CheckTokenScopes reads the GitHub token's OAuth scopes with one request
// that does not count against the rate limit (GET /rate_limit; GitHub sends
// X-OAuth-Scopes on every response to a classic token, and no such header
// for other tokens) and logs the documented scopes the token lacks with
// what degrades. It does nothing while the gateway is locked or GitHub is
// not configured. Only recognized classic scope names are logged so unexpected
// header values can never echo into logs.
func (s *Service) CheckTokenScopes(ctx context.Context) (*TokenScopeReport, error) {
	return s.checkTokenScopes(ctx, 0)
}

func (s *Service) checkTokenScopes(ctx context.Context, seq uint64) (*TokenScopeReport, error) {
	ghCfg, baseURL, err := s.githubConfig()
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
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if !s.emitScopeEvents(ctx, seq, baseURL, token, []scopeLogEvent{
			{warn: true, msg: "github_token_scopes_unchecked", args: []any{"reason", "transport"}},
		}) {
			return nil, context.Canceled
		}
		return nil, errScopeLookup
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		if !s.emitScopeEvents(ctx, seq, baseURL, token, []scopeLogEvent{
			{warn: true, msg: "github_token_scopes_unchecked", args: []any{"reason", "status", "status", resp.StatusCode}},
		}) {
			return nil, context.Canceled
		}
		return nil, errScopeLookup
	}
	header, classic := resp.Header[http.CanonicalHeaderKey("X-OAuth-Scopes")]
	report := &TokenScopeReport{Classic: classic}
	var events []scopeLogEvent
	if !classic {
		events = append(events, scopeLogEvent{
			msg:  "github_token_scopes",
			args: []any{"classic", false},
		})
	} else {
		parsed := githubpolicy.ParseClassicScopesHeader(header)
		report.Scopes = githubpolicy.RecognizedClassicScopes(parsed)
		for _, ts := range tokenScopes {
			if ts.covered(parsed) {
				continue
			}
			if ts.recommended {
				report.MissingRecommended = append(report.MissingRecommended, ts.scope)
				events = append(events, scopeLogEvent{
					warn: true,
					msg:  "github_token_scope_missing",
					args: []any{"scope", ts.scope, "effect", ts.effect},
				})
			} else {
				report.MissingOptional = append(report.MissingOptional, ts.scope)
				events = append(events, scopeLogEvent{
					msg:  "github_token_scope_missing",
					args: []any{"scope", ts.scope, "optional", true, "effect", ts.effect},
				})
			}
		}
		events = append(events, scopeLogEvent{
			msg:  "github_token_scopes",
			args: []any{"classic", true, "scopes", strings.Join(report.Scopes, ",")},
		})
	}
	if !s.emitScopeEvents(ctx, seq, baseURL, token, events) {
		return nil, context.Canceled
	}
	return report, nil
}

type scopeLogEvent struct {
	warn bool
	msg  string
	args []any
}

// emitScopeEvents writes each event only while the check is still active,
// dropping obsolete events before dispatch and never holding s.scopeMu across
// log sink I/O so reload and shutdown cannot block on a slow writer.
func (s *Service) emitScopeEvents(ctx context.Context, seq uint64, baseURL, token string, events []scopeLogEvent) bool {
	for _, ev := range events {
		if !s.isScopeCheckActive(ctx, seq, baseURL, token) {
			return false
		}
		if ev.warn {
			s.logWarn("", ev.msg, ev.args...)
		} else {
			s.logInfo("", ev.msg, ev.args...)
		}
	}
	return true
}

// isScopeCheckActive reports whether a check started for (seq, baseURL, token)
// still matches the active gateway configuration and has not been superseded
// or canceled.
func (s *Service) isScopeCheckActive(ctx context.Context, seq uint64, baseURL, token string) bool {
	if ctx.Err() != nil {
		return false
	}
	s.scopeMu.Lock()
	stale := seq != 0 && (s.scopeClosed || s.scopeSeq != seq)
	s.scopeMu.Unlock()
	if stale {
		return false
	}
	curCfg, curBase, err := s.githubConfig()
	if err != nil || curBase != baseURL {
		return false
	}
	curToken := strings.TrimSpace(curCfg.Token.Reveal())
	return subtle.ConstantTimeCompare([]byte(curToken), []byte(token)) == 1
}
