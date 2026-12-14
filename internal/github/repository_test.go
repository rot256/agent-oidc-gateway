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
	g := grantLive(t, mgr, credservice.Identity{}, [2]string{"github:issues:read", "acme/widgets"}, [2]string{"github:pull-requests:write", "acme/widgets"})
	var requests int
	s := NewService(mgr, nil, WithBaseURL(liveAPIBase), WithHTTPClient(&http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			requests++
			if r.URL.Path == "/repositories/101" {
				return jsonResponse(r, http.StatusOK, ghRepo{
					ID:            repoID.Load(),
					FullName:      "acme/widgets",
					DefaultBranch: "main",
				}), nil
			}
			if r.URL.Path == "/repositories/101/pulls/1" {
				oldRepo := &ghRunRepo{ID: 100, FullName: "acme/widgets"}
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
	if _, err := s.IssueView(liveCtx(), in); !errors.Is(err, &credservice.RepositoryError{Cause: credservice.RepositoryIdentityChanged}) {
		t.Fatalf("expected identity error for old grant, got %v", err)
	}
	if requests != 1 {
		t.Fatalf("old grant reached the replacement: %d upstream requests", requests)
	}

	// While the old repo-ID grants remain live, requesting the same slug under a
	// different repository ID is refused with RepositoryIdentityChangedError.
	_, err := mgr.RequestAccess(t.Context(), credservice.RequestAccessInput{
		Identity: g.identity,
		Pairs:    []credservice.PairInput{{Permission: "github:contents:read", Target: "acme/widgets"}},
	})
	var repoChanged *credservice.RepositoryIdentityChangedError
	if !errors.As(err, &repoChanged) || repoChanged.ExpectedID != 100 || repoChanged.ActualID != 101 {
		t.Fatalf("expected RepositoryIdentityChangedError(100->101), got %v", err)
	}
	for _, gid := range g.grantIDs {
		if err := mgr.RevokeGrant(t.Context(), g.sessionID, gid, "alice", nil); err != nil {
			t.Fatalf("RevokeGrant(%s): %v", gid, err)
		}
	}

	// Explicit approval after releasing the old grants gives access to the new ID,
	// without accepting a PR whose head/base repo ID belongs to the old repository.
	grantLive(t, mgr, g.identity, [2]string{"github:issues:read", "acme/widgets"}, [2]string{"github:pull-requests:write", "acme/widgets"})
	if _, err := s.IssueView(liveCtx(), in); err != nil {
		t.Fatalf("replacement grant unusable: %v", err)
	}
	if _, _, err := s.authorizePRWrite(liveCtx(), g.identity, "pr_edit", "acme", "widgets", 1); err != nil {
		t.Fatalf("replacement PR write grant unusable: %v", err)
	}
	if requests != 3 {
		t.Fatalf("unexpected upstream requests: %d", requests)
	}
}
