package credservice

import (
	"context"
	"errors"
	"testing"
)

func TestPendingGitHubRequestPinsIdentity(t *testing.T) {
	for _, initialID := range []int64{0, 100} {
		id := initialID
		mgr, err := newTestManager(t, testConfig(), nil, WithGitHubRepoResolver(func(_ context.Context, slug string) (int64, error) {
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
		req, err := mgr.RequestAccess(ctx, RequestAccessInput{Identity: newTestIdentity(t, mgr), Pairs: []PairInput{
			{Permission: "github:read", Target: "Acme/Widgets"},
		}})
		if initialID == 0 {
			var bad *batchError
			if req != nil || !errors.As(err, &bad) || len(bad.issues) != 1 || bad.issues[0].Code != "upstream_unavailable" {
				t.Fatalf("unverified repository must not create a request: %+v, %v", req, err)
			}
			mgr.Close()
			continue
		}
		if err != nil || req.Status != RequestPending || req.RequestID == "" {
			t.Fatalf("verified repository must yield a pending request: %+v, %v", req, err)
		}
		view, err := mgr.ApprovePageView(ctx, req.RequestID)
		if err != nil || len(view.PairViews) != 1 || view.PairViews[0].RepoFullName != "Acme/Widgets" ||
			view.PairViews[0].RepoID != initialID {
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

func TestGitHubApprovalRechecksIdentityAfterRepositoryLookup(t *testing.T) {
	tests := []struct {
		name      string
		principal string
		username  string
		groups    []string
	}{
		{name: "username changed", principal: "user:approver-1", username: "renamed", groups: []string{"repo-approvers"}},
		{name: "group removed", principal: "idp:repo-approvers", username: "approver-1"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := testConfig()
			cfg.Access["all-github"].Principals = []string{test.principal}
			issuer, subject := cfg.IDP.Issuer, "stable-subject"
			var nextLogin func()
			mgr := newTimingManager(t, cfg, WithGitHubRepoResolver(func(context.Context, string) (int64, error) {
				if nextLogin != nil {
					nextLogin()
				}
				return 100, nil
			}))
			defer mgr.Close()

			ctx := WithActorIdentity(t.Context(), issuer, subject)
			groups := []string{"repo-approvers"}
			mgr.RecordUserIdentity(issuer, subject, "approver-1", groups)
			req := timingRequest(t, mgr, newTestIdentity(t, mgr), "", nil)

			// Complete a verified login while approval is checking the repository.
			loginRecorded := false
			nextLogin = func() {
				mgr.RecordUserIdentity(issuer, subject, test.username, test.groups)
				loginRecorded = true
			}
			if _, err := mgr.ApproveRequest(ctx, req.RequestID, "approver-1", groups); !errors.Is(err, ErrNotAuthorized) {
				t.Fatalf("approval after login during repository lookup = %v, want ErrNotAuthorized", err)
			}
			if !loginRecorded {
				t.Fatal("repository lookup did not record the new identity")
			}
			if state, ok := pendingState(t, mgr, req.RequestID); !ok || state != RequestPending {
				t.Fatalf("denied approval left request state %q, want pending", state)
			}
			if got := sessionGrants(t, mgr, req.SessionID); len(got) != 0 {
				t.Fatalf("denied approval installed %d grants", len(got))
			}
		})
	}
}
