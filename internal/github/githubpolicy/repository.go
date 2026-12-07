package githubpolicy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

// ErrRepoNotFound marks a repository that does not match the requested name.
var ErrRepoNotFound = errors.New("repository does not match the requested name")

// RepoResolver resolves an exact, case-preserving owner/name to its immutable ID.
type RepoResolver func(context.Context, string) (int64, error)

// NewRepoResolver uses the gateway's GitHub REST credentials and never follows
// redirects. A moved or mis-cased repository is not the requested resource.
func NewRepoResolver(cfg GitHubConfig) RepoResolver {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsutil.OutboundClientConfig()
	return newRepoResolver(cfg, transport)
}

func newRepoResolver(cfg GitHubConfig, transport http.RoundTripper) RepoResolver {
	client := &http.Client{
		Transport: transport,
		Timeout:   15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	baseURL := cfg.EffectiveAPIBaseURL()
	token := strings.TrimSpace(cfg.Token)
	return func(ctx context.Context, slug string) (int64, error) {
		target, err := ParseRepoTarget(slug)
		if err != nil || target.Kind != grantval.TargetRepo {
			return 0, errors.New("invalid GitHub repository name")
		}
		if token == "" || cfgval.ValidateHTTPSOrigin("github.api_base_url", baseURL) != nil {
			return 0, errors.New("GitHub repository lookup is not configured")
		}
		owner, repo, _ := strings.Cut(slug, "/")
		req, err := http.NewRequestWithContext(ctx, http.MethodGet,
			baseURL+"/repos/"+url.PathEscape(owner)+"/"+url.PathEscape(repo), nil)
		if err != nil {
			return 0, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		req.Header.Set("User-Agent", "agent-oidc-gateway")
		resp, err := client.Do(req)
		if err != nil {
			return 0, errors.New("GitHub repository lookup failed")
		}
		defer resp.Body.Close()
		switch resp.StatusCode {
		case http.StatusNotFound, http.StatusGone, http.StatusMovedPermanently, http.StatusFound,
			http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
			return 0, ErrRepoNotFound
		}
		if resp.StatusCode != http.StatusOK {
			return 0, fmt.Errorf("GitHub repository lookup returned HTTP %d", resp.StatusCode)
		}

		const maxResponse = 1 << 20
		raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
		if err != nil || len(raw) > maxResponse {
			return 0, errors.New("could not read GitHub repository identity")
		}
		var result struct {
			ID       int64  `json:"id"`
			FullName string `json:"full_name"`
		}
		if err := json.Unmarshal(raw, &result); err != nil || result.ID <= 0 {
			return 0, errors.New("GitHub response lacks a repository ID")
		}
		if result.FullName != slug {
			return 0, ErrRepoNotFound
		}
		return result.ID, nil
	}
}
