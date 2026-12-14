package credservice

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

// TestRepositoryCheckCauses: each reason a repository lookup can refuse a
// use (not found, lookup failed, identity changed) reaches the caller as its
// own cause, under a grant and under standing access, and is logged as a
// closed code without the caller's repository name.
func TestRepositoryCheckCauses(t *testing.T) {
	type answer struct {
		id  int64
		err error
	}
	var mu sync.Mutex
	current := answer{id: 11}
	set := func(a answer) { mu.Lock(); current = a; mu.Unlock() }
	resolver := func(context.Context, string) (githubpolicy.RepoIdentity, error) {
		mu.Lock()
		defer mu.Unlock()
		return githubpolicy.RepoIdentity{ID: current.id}, current.err
	}
	cfg := testConfig()
	cfg.CredentialGroups["standing"] = []string{"github:contents:read standing-owner/*"}
	cfg.Access["standing"] = &config.AccessEntry{None: true}
	var logs bytes.Buffer
	mgr, err := newTestManager(t, cfg, auditlog.New(&logs, 100), WithGitHubRepoIdentityResolver(resolver))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Close() })
	identity := newTestIdentity(t, mgr)
	req, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Identity: identity, Pairs: []PairInput{
		{Permission: "github:contents:read", Target: "granted-owner/granted-repo"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	approveRequest(t, mgr, req.RequestID)

	pair := func(owner, repo string) grants.Pair {
		return grants.Pair{Permission: "github:contents:read", Target: grants.Target{Kind: grants.TargetRepo, Owner: owner, Repo: repo}}
	}
	for _, tc := range []struct {
		name     string
		answer   answer
		cause    RepositoryCause
		upstream string
	}{
		{"not found", answer{err: githubpolicy.ErrRepoNotFound}, RepositoryNotFound, `"upstream":"not_found","upstream_status":0`},
		{"unexpected status", answer{err: &githubpolicy.RepoLookupStatusError{StatusCode: 503}}, RepositoryLookupFailed, `"upstream":"status","upstream_status":503`},
		{"transport failure", answer{err: githubpolicy.ErrRepoLookupFailed}, RepositoryLookupFailed, `"upstream":"transport"`},
		{"no repository ID", answer{}, RepositoryLookupFailed, `"upstream":"invalid_response"`},
	} {
		for _, target := range []grants.Pair{pair("granted-owner", "granted-repo"), pair("standing-owner", "standing-repo")} {
			t.Run(tc.name+" "+target.Target.Owner, func(t *testing.T) {
				logs.Reset()
				set(tc.answer)
				defer set(answer{id: 11})
				_, err := mgr.Authorize(t.Context(), identity, target)
				if got, ok := RepositoryCauseOf(err); !ok || got != tc.cause {
					t.Fatalf("Authorize = %v, want cause %s", err, tc.cause)
				}
				line := logs.String()
				if !strings.Contains(line, `"msg":"github_repo_check_failed"`) || !strings.Contains(line, `"reason":"`+string(tc.cause)+`"`) ||
					!strings.Contains(line, tc.upstream) || strings.Contains(line, target.Target.Owner) {
					t.Fatalf("audit = %s", line)
				}
			})
		}
	}

	t.Run("identity changed under a grant", func(t *testing.T) {
		set(answer{id: 22})
		defer set(answer{id: 11})
		_, err := mgr.Authorize(t.Context(), identity, pair("granted-owner", "granted-repo"))
		var missing *MissingGrantError
		if !errors.Is(err, &RepositoryError{Cause: RepositoryIdentityChanged}) || !errors.As(err, &missing) {
			t.Fatalf("Authorize = %v, want identity_changed with the pair to grant again", err)
		}
	})
	t.Run("standing access follows a replaced repository", func(t *testing.T) {
		if _, err := mgr.Authorize(t.Context(), identity, pair("standing-owner", "standing-repo")); err != nil {
			t.Fatal(err)
		}
		set(answer{id: 22})
		defer set(answer{id: 11})
		if _, err := mgr.Authorize(t.Context(), identity, pair("standing-owner", "standing-repo")); err != nil {
			t.Fatalf("standing access after the repository was replaced: %v", err)
		}
	})
}
