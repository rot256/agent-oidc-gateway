package githubpolicy

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

func TestLookupFailureKinds(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name       string
		err        error
		wantKind   LookupFailureKind
		wantStatus int
	}{
		{"nil", nil, LookupFailureNone, 0},
		{"rate_limited", &RateLimitError{}, LookupFailureRateLimited, 0},
		{"moved", fmt.Errorf("wrap: %w", ErrRepoMoved), LookupFailureMoved, 0},
		{"not_found", fmt.Errorf("wrap: %w", ErrRepoNotFound), LookupFailureNotFound, 0},
		{"status", &RepoLookupStatusError{StatusCode: 503}, LookupFailureStatus, 503},
		{"unconfigured", ErrRepoLookupUnconfigured, LookupFailureUnconfigured, 0},
		{"invalid_response", ErrInvalidRepoResponse, LookupFailureInvalidResponse, 0},
		{"transport", ErrRepoLookupFailed, LookupFailureTransport, 0},
		{"canceled", context.Canceled, LookupFailureInterrupted, 0},
		{"deadline", context.DeadlineExceeded, LookupFailureInterrupted, 0},
		{"other", errors.New("boom"), LookupFailureOther, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotKind, gotStatus := LookupFailure(tc.err)
			if gotKind != tc.wantKind || gotStatus != tc.wantStatus {
				t.Fatalf("LookupFailure(%v) = (%q, %d), want (%q, %d)", tc.err, gotKind, gotStatus, tc.wantKind, tc.wantStatus)
			}
		})
	}
}
