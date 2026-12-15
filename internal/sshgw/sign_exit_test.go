package sshgw

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
)

func TestSignExitCodeMapping(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want sshpolicy.SignExit
	}{
		{"missing_grant", &credservice.MissingGrantError{Pair: grants.Pair{Permission: sshpolicy.PermSignCommit}}, sshpolicy.SignExitGrantMissing},
		{"access_denied", credservice.ErrAccessDenied, sshpolicy.SignExitGrantMissing},
		{"rate_limited", &credservice.AutoDecideRateLimitError{RetryAfter: 5 * time.Second}, sshpolicy.SignExitRateLimited},
		{"commit_identity_mismatch", sshpolicy.ErrCommitIdentityMismatch, sshpolicy.SignExitIdentityMismatch},
		{"tag_identity_mismatch", sshpolicy.ErrTagIdentityMismatch, sshpolicy.SignExitIdentityMismatch},
		{"not_configured", sshpolicy.ErrSigningNotConfigured, sshpolicy.SignExitNotConfigured},
		{"invalid_commit", sshpolicy.ErrInvalidCommit, sshpolicy.SignExitInvalidPayload},
		{"invalid_tag", sshpolicy.ErrInvalidTag, sshpolicy.SignExitInvalidPayload},
		{"payload_too_large", sshpolicy.ErrPayloadTooLarge, sshpolicy.SignExitInvalidPayload},
		{"invalid_session", credservice.ErrInvalidSession, sshpolicy.SignExitRefused},
		{"closed", credservice.ErrClosed, sshpolicy.SignExitRefused},
		{"config_changed", credservice.ErrConfigChanged, sshpolicy.SignExitRefused},
		{"standing_limit", credservice.ErrStandingLimit, sshpolicy.SignExitRefused},
		{"active_identity_limit", credservice.ErrActiveIdentityLimit, sshpolicy.SignExitRefused},
		{"context_canceled", context.Canceled, sshpolicy.SignExitRefused},
		{"generic_error", errors.New("unexpected failure"), sshpolicy.SignExitRefused},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := signExitCode(tc.err); got != tc.want {
				t.Fatalf("signExitCode(%v) = %s (%d), want %s (%d)", tc.err, got, uint32(got), tc.want, uint32(tc.want))
			}
		})
	}
}
