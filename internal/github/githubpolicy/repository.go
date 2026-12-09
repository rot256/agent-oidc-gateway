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

// ErrRepoNotFound marks a repository that does not match the requested name.
var ErrRepoNotFound = errors.New("repository does not match the requested name")

// ErrInvalidRepoResponse marks a malformed or invalid GitHub repository lookup response.
var ErrInvalidRepoResponse = errors.New("invalid GitHub repository response")

// RepoResolver resolves an exact, case-preserving owner/name to its immutable ID.
type RepoResolver func(context.Context, string) (int64, error)

// RepoIdentity holds the immutable repository ID and (when available) default
// branch name returned by GitHub's GET /repos/{owner}/{repo} endpoint.
type RepoIdentity struct {
	ID            int64
	DefaultBranch string
}

// RepoIdentityResolver resolves an exact, case-preserving owner/name to its
// immutable ID and optional default branch name.
type RepoIdentityResolver func(context.Context, string) (RepoIdentity, error)

// NewRepoResolver uses the gateway's GitHub REST credentials and never follows
// redirects. A moved or mis-cased repository is not the requested resource.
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
	return newRepoIdentityResolver(cfg, transport, log)
}

func newRepoResolver(cfg GitHubConfig, transport http.RoundTripper) RepoResolver {
	resolve := newRepoIdentityResolver(cfg, transport, nil)
	return func(ctx context.Context, slug string) (int64, error) {
		id, err := resolve(ctx, slug)
		return id.ID, err
	}
}

func newRepoIdentityResolver(cfg GitHubConfig, transport http.RoundTripper, log *auditlog.Logger) RepoIdentityResolver {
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
		if err != nil || target.Kind != grantval.TargetRepo {
			return RepoIdentity{}, errors.New("invalid GitHub repository name")
		}
		if token == "" || cfgval.ValidateHTTPSOrigin("github.api_base_url", baseURL) != nil {
			return RepoIdentity{}, errors.New("GitHub repository lookup is not configured")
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
			return RepoIdentity{}, errors.New("GitHub repository lookup failed")
		}
		defer resp.Body.Close()
		switch resp.StatusCode {
		case http.StatusNotFound, http.StatusGone, http.StatusMovedPermanently, http.StatusFound,
			http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
			return RepoIdentity{}, ErrRepoNotFound
		}
		if resp.StatusCode != http.StatusOK {
			return RepoIdentity{}, fmt.Errorf("GitHub repository lookup returned HTTP %d", resp.StatusCode)
		}

		const maxResponse = 1 << 20
		raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
		if err != nil || len(raw) > maxResponse {
			return RepoIdentity{}, errors.New("could not read GitHub repository identity")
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
		if result.FullName != slug {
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
