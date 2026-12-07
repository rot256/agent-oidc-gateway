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
			if r.URL.Path == "/repos/acme/widgets" {
				return jsonResponse(r, http.StatusOK, ghRepo{
					ID:            repoID.Load(),
					FullName:      "acme/widgets",
					DefaultBranch: "main",
				}), nil
			}
			if r.URL.Path == "/repos/acme/widgets/pulls/1" {
				oldRepo := &struct {
					ID       int64  `json:"id"`
					FullName string `json:"full_name"`
				}{ID: 100, FullName: "acme/widgets"}
				return jsonResponse(r, http.StatusOK, ghPullRequest{
					Number: 1,
					Head:   ghPRRef{Ref: g.identity.BranchPrefix().String() + "branch", Repo: oldRepo},
					Base:   ghPRRef{Ref: "main", Repo: oldRepo},
				}), nil
			}
			return jsonResponse(r, http.StatusOK, graphViewResponse(testGraphRequest(r), repoID.Load())), nil
		}),
	}))
	in := IssueViewInput{Identity: g.identity, Repo: "acme/widgets", Number: 1}
	if _, err := s.IssueView(liveCtx(), in); err != nil {
		t.Fatal(err)
	}

	repoID.Store(101)
	if _, err := s.IssueView(liveCtx(), in); !errors.Is(err, credservice.ErrRepositoryIdentity) {
		t.Fatalf("expected identity error for old grant, got %v", err)
	}
	if requests != 1 {
		t.Fatalf("old grant reached the replacement: %d upstream requests", requests)
	}

	// Explicit approval in the same session gives access to the new ID,
	// without accepting a PR whose head/base repo ID belongs to the old repository.
	grantLive(t, mgr, g.identity, [2]string{"github:read", "acme/widgets"}, [2]string{"github:pr", "acme/widgets"})
	if _, err := s.IssueView(liveCtx(), in); err != nil {
		t.Fatalf("replacement grant unusable: %v", err)
	}
	if _, _, err := s.authorizeOwnedPR(liveCtx(), g.identity, "pr_edit", "acme", "widgets", 1); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("old PR repo ID carried over to replacement: %v", err)
	}
	if requests != 4 {
		t.Fatalf("unexpected upstream requests: %d", requests)
	}
}
