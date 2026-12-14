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
	s.purgeScopeQueueLocked(seq)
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
	s.purgeScopeQueueLocked(0)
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
	var startSeq uint64
	if seq == 0 {
		s.scopeMu.Lock()
		if s.scopeClosed {
			s.scopeMu.Unlock()
			return nil, context.Canceled
		}
		startSeq = s.scopeSeq
		s.scopeMu.Unlock()
	}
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
		if !s.emitScopeEvents(ctx, seq, startSeq, baseURL, token, []scopeLogEntry{
			{kind: scopeLogUncheckedTransport},
		}) {
			return nil, context.Canceled
		}
		return nil, errScopeLookup
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		if !s.emitScopeEvents(ctx, seq, startSeq, baseURL, token, []scopeLogEntry{
			{kind: scopeLogUncheckedStatus, status: resp.StatusCode},
		}) {
			return nil, context.Canceled
		}
		return nil, errScopeLookup
	}
	header, classic := resp.Header[http.CanonicalHeaderKey("X-OAuth-Scopes")]
	report := &TokenScopeReport{Classic: classic}
	var entries []scopeLogEntry
	if !classic {
		entries = append(entries, scopeLogEntry{kind: scopeLogSummaryNonClassic})
	} else {
		parsed := githubpolicy.ParseClassicScopesHeader(header)
		report.Scopes = githubpolicy.RecognizedClassicScopes(parsed)
		for _, ts := range tokenScopes {
			if ts.covered(parsed) {
				continue
			}
			if ts.recommended {
				report.MissingRecommended = append(report.MissingRecommended, ts.scope)
				entries = append(entries, scopeLogEntry{
					kind:   scopeLogMissingRecommended,
					scope:  ts.scope,
					effect: ts.effect,
				})
			} else {
				report.MissingOptional = append(report.MissingOptional, ts.scope)
				entries = append(entries, scopeLogEntry{
					kind:   scopeLogMissingOptional,
					scope:  ts.scope,
					effect: ts.effect,
				})
			}
		}
		entries = append(entries, scopeLogEntry{
			kind:   scopeLogSummaryClassic,
			scopes: strings.Join(report.Scopes, ","),
		})
	}
	if !s.emitScopeEvents(ctx, seq, startSeq, baseURL, token, entries) {
		return nil, context.Canceled
	}
	return report, nil
}

type scopeLogKind uint8

const (
	scopeLogUncheckedTransport scopeLogKind = iota + 1
	scopeLogUncheckedStatus
	scopeLogMissingRecommended
	scopeLogMissingOptional
	scopeLogSummaryClassic
	scopeLogSummaryNonClassic
)

type scopeLogEntry struct {
	seq    uint64
	kind   scopeLogKind
	status int
	scope  string
	effect string
	scopes string
	done   chan struct{}
}

// purgeScopeQueueLocked drops queued scope-check events superseded by a newer
// generation or shutdown, closing any synchronous wait channels. Caller must
// hold s.scopeMu.
func (s *Service) purgeScopeQueueLocked(keepSeq uint64) {
	kept := s.scopeQueue[:0]
	for _, entry := range s.scopeQueue {
		if s.scopeClosed || (entry.seq != 0 && entry.seq != keepSeq) {
			if entry.done != nil {
				close(entry.done)
			}
			continue
		}
		kept = append(kept, entry)
	}
	clear(s.scopeQueue[len(kept):])
	if len(kept) == 0 {
		s.scopeQueue = nil
	} else {
		s.scopeQueue = kept
	}
}

// emitScopeEvents verifies the active config outside s.scopeMu, then rechecks
// cancellation, shutdown, and generation under s.scopeMu before enqueuing the
// batch onto the ordered scope log dispatcher. Log sink I/O always runs
// outside s.scopeMu in a single drainer goroutine so reloads and shutdown never
// wait on a slow writer and obsolete events can never follow a newer token's
// summary or start after StopTokenScopeChecks returns.
func (s *Service) emitScopeEvents(ctx context.Context, seq, startSeq uint64, baseURL, token string, entries []scopeLogEntry) bool {
	if ctx.Err() != nil {
		return false
	}
	curCfg, curBase, err := s.githubConfig()
	if err != nil || curBase != baseURL {
		return false
	}
	curToken := strings.TrimSpace(curCfg.Token.Reveal())
	if subtle.ConstantTimeCompare([]byte(curToken), []byte(token)) != 1 {
		return false
	}

	s.scopeMu.Lock()
	if ctx.Err() != nil || s.scopeClosed || (seq != 0 && s.scopeSeq != seq) || (seq == 0 && s.scopeSeq != startSeq) {
		s.scopeMu.Unlock()
		return false
	}
	var waitCh chan struct{}
	if seq == 0 && len(entries) > 0 {
		waitCh = make(chan struct{})
		entries[len(entries)-1].done = waitCh
	}
	for i := range entries {
		entries[i].seq = seq
	}
	s.scopeQueue = append(s.scopeQueue, entries...)
	if !s.scopeDraining {
		s.scopeDraining = true
		go s.drainScopeLog()
	}
	s.scopeMu.Unlock()

	if waitCh != nil {
		<-waitCh
	}
	return true
}

func (s *Service) drainScopeLog() {
	for {
		s.scopeMu.Lock()
		var next scopeLogEntry
		found := false
		for len(s.scopeQueue) > 0 {
			cand := s.scopeQueue[0]
			s.scopeQueue[0] = scopeLogEntry{}
			s.scopeQueue = s.scopeQueue[1:]
			if s.scopeClosed || (cand.seq != 0 && s.scopeSeq != cand.seq) {
				if cand.done != nil {
					close(cand.done)
				}
				continue
			}
			next = cand
			found = true
			break
		}
		if !found {
			s.scopeQueue = nil
			s.scopeDraining = false
			s.scopeMu.Unlock()
			return
		}
		s.scopeMu.Unlock()

		s.writeScopeLogEntry(next)
		if next.done != nil {
			close(next.done)
		}
	}
}

func (s *Service) writeScopeLogEntry(entry scopeLogEntry) {
	switch entry.kind {
	case scopeLogUncheckedTransport:
		s.logWarn("", "github_token_scopes_unchecked", "reason", "transport")
	case scopeLogUncheckedStatus:
		s.logWarn("", "github_token_scopes_unchecked", "reason", "status", "status", entry.status)
	case scopeLogMissingRecommended:
		s.logWarn("", "github_token_scope_missing", "scope", entry.scope, "effect", entry.effect)
	case scopeLogMissingOptional:
		s.logInfo("", "github_token_scope_missing", "scope", entry.scope, "optional", true, "effect", entry.effect)
	case scopeLogSummaryClassic:
		s.logInfo("", "github_token_scopes", "classic", true, "scopes", entry.scopes)
	case scopeLogSummaryNonClassic:
		s.logInfo("", "github_token_scopes", "classic", false)
	}
}
