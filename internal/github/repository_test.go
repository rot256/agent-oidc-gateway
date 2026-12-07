package github

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
)

func TestRepositoryReplacementNeedsNewGrant(t *testing.T) {
	var repoID atomic.Int64
	repoID.Store(100)
	mgr := newLiveManager(t, credservice.WithGitHubRepoResolver(func(context.Context, string) (int64, error) {
		return repoID.Load(), nil
	}))
	g := grantLive(t, mgr, credservice.Identity{}, [2]string{"github:read", "acme/widgets"}, [2]string{"github:pr", "acme/widgets"})
	var requests int
	s := NewService(mgr, nil, WithBaseURL(liveAPIBase), WithAllowInsecureHTTP(), WithHTTPClient(&http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			requests++
			return jsonResponse(r, http.StatusOK, ghIssue{Number: 1}), nil
		}),
	}))
	in := IssueViewInput{Identity: g.identity, Repo: "acme/widgets", Number: 1}
	if _, err := s.IssueView(liveCtx(), in); err != nil {
		t.Fatal(err)
	}
	s.recordOwnedPR(g.sessionID, "acme/widgets", 1, g.identity.BranchPrefix().String()+"branch", 100)

	repoID.Store(101)
	if _, err := s.IssueView(liveCtx(), in); !errors.Is(err, credservice.ErrRepositoryIdentity) {
		t.Fatalf("expected identity error for old grant, got %v", err)
	}
	if requests != 1 {
		t.Fatalf("old grant reached the replacement: %d REST requests", requests)
	}

	// Explicit approval in the same session gives access to the new ID,
	// without inheriting the old identity's PR ownership.
	grantLive(t, mgr, g.identity, [2]string{"github:read", "acme/widgets"}, [2]string{"github:pr", "acme/widgets"})
	if _, err := s.IssueView(liveCtx(), in); err != nil {
		t.Fatalf("replacement grant unusable: %v", err)
	}
	if _, err := s.authorizeOwnedPR(liveCtx(), g.identity, "pr_edit", "acme", "widgets", 1); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("old PR ownership carried over to replacement: %v", err)
	}
	if requests != 2 {
		t.Fatalf("unexpected REST requests: %d", requests)
	}
}
