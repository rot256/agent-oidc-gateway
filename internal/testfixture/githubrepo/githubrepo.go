// Package githubrepo provides fixture GitHub repositories for tests that
// exercise gateway behavior without a GitHub API server of their own.
//
// Resolve runs the gateway's real repository resolver against an in-process
// GitHub that behaves like GitHub's GET /repos/{owner}/{repo}: names match
// case-insensitively, the answer carries GitHub's canonical spelling (which
// differs from the lowercase spelling of grant targets), and repositories
// that do not exist answer 404.
package githubrepo

import (
	"context"
	"encoding/json"
	"hash/fnv"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

// ID returns a stable, positive ID per fixture repository, the same for
// every spelling of its name.
func ID(slug string) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(strings.ToLower(slug)))
	return int64(h.Sum64()>>1) + 1
}

// Canonical is GitHub's spelling of a fixture repository: each of owner and
// name starts with a capital, so it never equals the lowercase spelling the
// gateway uses for grant targets.
func Canonical(slug string) string {
	owner, repo, _ := strings.Cut(strings.ToLower(slug), "/")
	return capitalize(owner) + "/" + capitalize(repo)
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// Exists reports whether a fixture repository exists: every name exists
// except owners or repositories whose name starts with "missing".
func Exists(slug string) bool {
	owner, repo, _ := strings.Cut(strings.ToLower(slug), "/")
	return !strings.HasPrefix(owner, "missing") && !strings.HasPrefix(repo, "missing")
}

// Transport answers GET /repos/{owner}/{repo} as GitHub does for the
// fixture repositories.
var Transport http.RoundTripper = roundTripper{}

type roundTripper struct{}

func (roundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Body != nil {
		_ = r.Body.Close()
	}
	respond := func(status int, v any) (*http.Response, error) {
		body, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		return &http.Response{
			StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}},
			Body: io.NopCloser(strings.NewReader(string(body))), ContentLength: int64(len(body)), Request: r,
		}, nil
	}
	path, err := url.PathUnescape(r.URL.EscapedPath())
	slug, ok := strings.CutPrefix(path, "/repos/")
	if err != nil || !ok || r.Method != http.MethodGet || strings.Count(slug, "/") != 1 || !Exists(slug) {
		return respond(http.StatusNotFound, map[string]string{"message": "Not Found"})
	}
	return respond(http.StatusOK, map[string]any{"id": ID(slug), "full_name": Canonical(slug), "default_branch": "main"})
}

var resolve = githubpolicy.NewRepoIdentityResolverTransport(githubpolicy.GitHubConfig{
	Token:      secret.New("fixture-github-token"),
	APIBaseURL: "https://api.github.invalid",
}, Transport, nil)

// Resolve resolves a fixture repository with the gateway's real resolver.
func Resolve(ctx context.Context, slug string) (int64, error) {
	id, err := resolve(ctx, slug)
	return id.ID, err
}
