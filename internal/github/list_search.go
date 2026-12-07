package github

import "github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"

func scopedListSearch(slug string, f listFilters, pr bool) (string, error) {
	q, err := githubpolicy.ScopedListSearch(slug, f.policyFilters(), pr)
	if err != nil {
		return "", ErrInvalidInput
	}
	return q, nil
}
