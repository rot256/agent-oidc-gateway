package credservice

import (
	"context"
	"errors"
	"testing"
)

func TestPendingGitHubRequestPinsIdentity(t *testing.T) {
	for _, initialID := range []int64{0, 100} {
		id := initialID
		mgr, err := NewUnlocked(testConfig(), nil, WithGitHubRepoResolver(func(_ context.Context, slug string) (int64, error) {
			if slug != "Acme/Widgets" {
				t.Fatalf("lost exact spelling: %q", slug)
			}
			if id == 0 {
				return 0, errors.New("not found")
			}
			return id, nil
		}))
		if err != nil {
			t.Fatal(err)
		}
		ctx := t.Context()
		req, err := mgr.RequestAccess(ctx, RequestAccessInput{Client: "test", Pairs: []PairInput{
			{Permission: "github:read", Target: "Acme/Widgets"},
		}})
		if err != nil || req.Status != RequestPending || req.RequestID == "" {
			t.Fatalf("lookup outcome must still yield a pending request: %+v, %v", req, err)
		}
		view, err := mgr.ApprovePageView(ctx, req.RequestID)
		if err != nil || len(view.PairViews) != 1 || view.PairViews[0].RepoFullName != "Acme/Widgets" ||
			(initialID > 0 && view.PairViews[0].RepoID != initialID) ||
			(initialID == 0 && view.PairViews[0].RepoID > 0) {
			t.Fatalf("unexpected approval identity: %+v, %v", view, err)
		}
		id = 101
		if _, err := mgr.ApproveRequest(ctx, req.RequestID, "approver-1", nil); !errors.Is(err, ErrRepositoryIdentity) {
			t.Fatalf("approval accepted an unverified or replaced repository: %v", err)
		}
		if err := mgr.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestGitHubApprovalRechecksUsernameAfterRepositoryLookup(t *testing.T) {
	cfg := testConfig()
	issuer, subject := cfg.IDP.Issuer, "stable-subject"
	var rename func()
	mgr, err := NewUnlocked(cfg, nil, WithGitHubRepoResolver(func(context.Context, string) (int64, error) {
		if rename != nil {
			rename()
		}
		return 100, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	ctx := WithActorIdentity(t.Context(), issuer, subject)
	mgr.RecordUserIdentity(issuer, subject, "approver-1", nil)
	req, err := mgr.RequestAccess(ctx, RequestAccessInput{Pairs: []PairInput{
		{Permission: "github:read", Target: "Acme/Widgets"},
	}})
	if err != nil {
		t.Fatal(err)
	}

	// Simulate the next verified login during the approval's repository lookup.
	rename = func() {
		mgr.RecordUserIdentity(issuer, subject, "renamed", nil)
	}
	if _, err := mgr.ApproveRequest(ctx, req.RequestID, "approver-1", nil); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("approval after rename during repository lookup = %v, want ErrNotAuthorized", err)
	}
}
