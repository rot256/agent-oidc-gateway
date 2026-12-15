package githubpolicy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
	"github.com/rot256/agent-oidc-gateway/internal/strictjson"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

// ErrRepoNotFound marks a repository GitHub does not show under the
// requested name: it does not exist, the credential cannot see it, or it
// moved to another name.
var ErrRepoNotFound = errors.New("repository not found under the requested name")

// ErrRepoMoved marks a repository GitHub redirects to a new location: it
// was renamed or transferred. It comes wrapped with ErrRepoNotFound.
var ErrRepoMoved = errors.New("GitHub reports the repository was renamed or transferred")

// ErrInvalidRepoResponse marks a malformed or invalid GitHub repository lookup response.
var ErrInvalidRepoResponse = errors.New("invalid GitHub repository response")

// ErrRepoLookupUnconfigured marks a repository lookup attempted without valid
// GitHub REST credentials or API origin configuration.
var ErrRepoLookupUnconfigured = errors.New("GitHub repository lookup is not configured")

// ErrRepoLookupFailed marks a transport or upstream HTTP failure during GitHub
// repository lookup.
var ErrRepoLookupFailed = errors.New("GitHub repository lookup failed")

// LookupFailureKind classifies a GitHub repository lookup failure for audit
// logs without exposing requested names or response bodies.
type LookupFailureKind string

const (
	LookupFailureNone            LookupFailureKind = "none"
	LookupFailureRateLimited     LookupFailureKind = "rate_limited"
	LookupFailureMoved           LookupFailureKind = "moved"
	LookupFailureNotFound        LookupFailureKind = "not_found"
	LookupFailureStatus          LookupFailureKind = "status"
	LookupFailureUnconfigured    LookupFailureKind = "unconfigured"
	LookupFailureInvalidResponse LookupFailureKind = "invalid_response"
	LookupFailureTransport       LookupFailureKind = "transport"
	LookupFailureInterrupted     LookupFailureKind = "interrupted"
	LookupFailureOther           LookupFailureKind = "other"
)

// LookupFailure classifies a repository lookup failure for logs: a closed
// kind and, for an unexpected HTTP status, the status. Nothing of the
// requested name or of the response body is returned.
func LookupFailure(err error) (kind LookupFailureKind, status int) {
	var statusErr *RepoLookupStatusError
	var limited *RateLimitError
	switch {
	case err == nil:
		return LookupFailureNone, 0
	case errors.As(err, &limited):
		return LookupFailureRateLimited, 0
	case errors.Is(err, ErrRepoMoved):
		return LookupFailureMoved, 0
	case errors.Is(err, ErrRepoNotFound):
		return LookupFailureNotFound, 0
	case errors.As(err, &statusErr):
		return LookupFailureStatus, statusErr.StatusCode
	case errors.Is(err, ErrRepoLookupUnconfigured):
		return LookupFailureUnconfigured, 0
	case errors.Is(err, ErrInvalidRepoResponse):
		return LookupFailureInvalidResponse, 0
	case errors.Is(err, ErrRepoLookupFailed):
		return LookupFailureTransport, 0
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return LookupFailureInterrupted, 0
	default:
		return LookupFailureOther, 0
	}
}

// RepoLookupStatusError reports a non-200 HTTP status returned by GitHub during
// repository identity resolution.
type RepoLookupStatusError struct {
	StatusCode int
}

func (e *RepoLookupStatusError) Error() string {
	return fmt.Sprintf("GitHub repository lookup returned HTTP %d", e.StatusCode)
}

func (e *RepoLookupStatusError) Unwrap() error {
	return ErrRepoLookupFailed
}

// ErrRepoLookupRefused marks a repository lookup GitHub refused with 403
// for a reason other than a rate limit: Bxtion's credential lacks
// access, or GitHub applies a secondary limit it signals without headers.
// Retrying at once does not help. A RepoLookupStatusError for status 403
// matches it.
var ErrRepoLookupRefused = errors.New("GitHub refused the repository lookup")

func (e *RepoLookupStatusError) Is(target error) bool {
	return target == ErrRepoLookupRefused && e.StatusCode == http.StatusForbidden
}

// RepoResolver resolves an exact, case-preserving owner/name to its immutable ID.
type RepoResolver func(context.Context, string) (int64, error)

// RepoIdentity holds the immutable repository ID and (when available) default
// branch name returned by GitHub's GET /repos/{owner}/{repo} endpoint.
type RepoIdentity struct {
	ID            int64
	DefaultBranch string
}

// RepoIdentityResolver resolves an owner/name, matched case-insensitively as
// GitHub does, to its immutable ID and optional default branch name.
type RepoIdentityResolver func(context.Context, string) (RepoIdentity, error)

// NewRepoResolver uses Bxtion's GitHub REST credentials and never follows
// redirects. A moved repository is not the requested resource.
func NewRepoResolver(cfg GitHubConfig) RepoResolver {
	resolve := NewRepoIdentityResolver(cfg, nil)
	return func(ctx context.Context, slug string) (int64, error) {
		id, err := resolve(ctx, slug)
		return id.ID, err
	}
}

// NewRepoIdentityResolver resolves a repository's immutable ID and default
// branch in a single GET /repos/{owner}/{repo} call.
func NewRepoIdentityResolver(cfg GitHubConfig, log *auditlog.Logger) RepoIdentityResolver {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsutil.OutboundClientConfig()
	return NewRepoIdentityResolverTransport(cfg, transport, log)
}

func newRepoResolver(cfg GitHubConfig, transport http.RoundTripper) RepoResolver {
	resolve := NewRepoIdentityResolverTransport(cfg, transport, nil)
	return func(ctx context.Context, slug string) (int64, error) {
		id, err := resolve(ctx, slug)
		return id.ID, err
	}
}

// NewRepoIdentityResolverTransport is NewRepoIdentityResolver over the given
// transport, such as one that trusts a test server.
func NewRepoIdentityResolverTransport(cfg GitHubConfig, transport http.RoundTripper, log *auditlog.Logger) RepoIdentityResolver {
	client := &http.Client{
		Transport: transport,
		Timeout:   15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	baseURL := cfg.EffectiveAPIBaseURL()
	token := strings.TrimSpace(cfg.Token.Reveal())
	return func(ctx context.Context, slug string) (RepoIdentity, error) {
		target, err := ParseRepoTarget(slug)
		if err != nil {
			return RepoIdentity{}, err
		}
		if target.Kind != grantval.TargetRepo {
			return RepoIdentity{}, &TargetError{Reason: TargetReasonInvalid, Value: slug}
		}
		if token == "" || cfgval.ValidateHTTPSOrigin("github.api-base-url", baseURL) != nil {
			return RepoIdentity{}, ErrRepoLookupUnconfigured
		}
		owner, repo, _ := strings.Cut(slug, "/")
		req, err := http.NewRequestWithContext(ctx, http.MethodGet,
			baseURL+"/repos/"+url.PathEscape(owner)+"/"+url.PathEscape(repo), nil)
		if err != nil {
			return RepoIdentity{}, err
		}
		// Never log request headers or credentials injected here.
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		req.Header.Set("User-Agent", "agent-oidc-gateway")
		resp, err := client.Do(req)
		if err != nil {
			return RepoIdentity{}, ErrRepoLookupFailed
		}
		defer resp.Body.Close()
		switch resp.StatusCode {
		case http.StatusNotFound, http.StatusGone:
			return RepoIdentity{}, ErrRepoNotFound
		case http.StatusMovedPermanently, http.StatusPermanentRedirect:
			// GitHub permanently redirects a renamed or transferred
			// repository to its new location
			// (https://docs.github.com/en/rest/using-the-rest-api/best-practices-for-using-the-rest-api#follow-redirects).
			// The redirect is not followed: the new name is not the
			// requested resource.
			return RepoIdentity{}, fmt.Errorf("%w: %w", ErrRepoNotFound, ErrRepoMoved)
		}
		if wait, limited := RateLimitWait(resp.StatusCode, resp.Header, time.Now()); limited {
			return RepoIdentity{}, &RateLimitError{RetryAfter: wait}
		}
		if resp.StatusCode != http.StatusOK {
			return RepoIdentity{}, &RepoLookupStatusError{StatusCode: resp.StatusCode}
		}

		const maxResponse = 1 << 20
		raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
		if err != nil || len(raw) > maxResponse {
			return RepoIdentity{}, fmt.Errorf("%w: could not read GitHub repository identity", ErrInvalidRepoResponse)
		}
		var result struct {
			ID            int64  `json:"id"`
			FullName      string `json:"full_name"`
			DefaultBranch string `json:"default_branch"`
		}
		if err := strictjson.Unmarshal(raw, &result); err != nil {
			return RepoIdentity{}, fmt.Errorf("%w: %w", ErrInvalidRepoResponse, err)
		}
		if result.ID <= 0 {
			return RepoIdentity{}, fmt.Errorf("%w: GitHub response lacks a repository ID", ErrInvalidRepoResponse)
		}
		// GitHub matches owner and repository names case-insensitively and
		// answers with its own spelling; grant targets are lowercased. The
		// repository ID, not the spelling, is the identity bound to grants.
		if !strings.EqualFold(result.FullName, slug) {
			return RepoIdentity{}, ErrRepoNotFound
		}
		defaultBranch := result.DefaultBranch
		if defaultBranch != "" && ValidateBranchName(defaultBranch) != nil {
			if log != nil {
				log.Warn("github_invalid_default_branch", "repo", slug, "repo_id", result.ID)
			}
			defaultBranch = ""
		}
		return RepoIdentity{ID: result.ID, DefaultBranch: defaultBranch}, nil
	}
}
