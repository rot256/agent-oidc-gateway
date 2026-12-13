package statuspage

import (
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
)

// TestRepoProblemTextPerCause: the approval page says what happened for
// each reason a repository failed its decision-time check. Only a
// confirmed different repository is reported as one, and a rate limit
// names GitHub's wait.
func TestRepoProblemTextPerCause(t *testing.T) {
	const different = "leads to a different repository"
	for _, tc := range []struct {
		cause credservice.RepositoryCause
		err   error
		want  string
	}{
		{credservice.RepositoryNotFound, githubpolicy.ErrRepoNotFound, "GitHub does not show this repository"},
		{credservice.RepositoryLookupFailed, githubpolicy.ErrRepoLookupFailed, "could not check this repository with GitHub"},
		{credservice.RepositoryRateLimited, &githubpolicy.RateLimitError{RetryAfter: 42 * time.Second}, "GitHub is rate limiting the gateway's GitHub credential, so the gateway could not check this repository. Try again after 42s."},
		{credservice.RepositoryMoved, githubpolicy.ErrRepoMoved, "GitHub reports that this repository was renamed or transferred."},
		{credservice.RepositoryLookupRefused, githubpolicy.ErrRepoLookupRefused, "GitHub refused the gateway's lookup of this repository"},
		{credservice.RepositoryIdentityChanged, nil, different},
	} {
		t.Run(string(tc.cause), func(t *testing.T) {
			err := &credservice.ApprovalEvidenceError{Repository: "example/changes",
				Cause: &credservice.RepositoryError{Repository: "example/changes", Cause: tc.cause, Err: tc.err}}
			got := repoProblemText(err.Cause)
			if !strings.Contains(got, tc.want) {
				t.Fatalf("repoProblemText(%s) = %q, want it to contain %q", tc.cause, got, tc.want)
			}
			if tc.cause != credservice.RepositoryIdentityChanged && strings.Contains(got, different) {
				t.Fatalf("repoProblemText(%s) = %q reports a different repository", tc.cause, got)
			}
		})
	}
}
