package gwclient

import (
	"fmt"
	"os/exec"
	"testing"
)

// TestFormatClientErrorShowsGitSigningErrors checks that the typed errors of
// gw git signing reach the agent with their own guidance instead of collapsing
// to a generic category.
func TestFormatClientErrorShowsGitSigningErrors(t *testing.T) {
	cases := []struct {
		name string
		err  error
	}{
		{"missing_grant", &MissingSignCommitGrantError{Operation: "commit signing"}},
		{"identity_mismatch", &CommitIdentityMismatchError{WantName: "Gateway Signer", WantEmail: "signer@example.com"}},
		{"not_configured", &SigningNotConfiguredError{}},
		{"invalid_key", &InvalidGatewaySigningKeyError{}},
		{"tag_payload", &UnsupportedSignPayloadError{Kind: SignPayloadTag}},
		{"invalid_payload", &UnsupportedSignPayloadError{Kind: SignPayloadInvalid}},
		{"unexpected_args", &UnexpectedSignHelperArgsError{Args: []string{"-Y", "verify"}}},
		{"program_lookup_not_found", &SignProgramLookupError{Cause: &exec.Error{Name: "git", Err: exec.ErrNotFound}}},
		{"program_lookup_exit", &SignProgramLookupError{ExitCode: 3}},
		{"git_bin_missing", &InvalidGitBinError{Reason: GitBinReasonMissing}},
		{"git_bin_self", &InvalidGitBinError{Reason: GitBinReasonResolvesToSelf}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want := SanitizeDisplayText(tc.err.Error())
			if got := FormatClientError(tc.err); got != want {
				t.Fatalf("FormatClientError = %q, want %q", got, want)
			}
			wrapped := fmt.Errorf("gw git: %w", tc.err)
			if got := FormatClientError(wrapped); got != want {
				t.Fatalf("FormatClientError(wrapped) = %q, want %q", got, want)
			}
		})
	}
}

func TestFormatClientErrorShowsGitSigningSentinels(t *testing.T) {
	for _, sentinel := range []error{
		ErrSignatureFileExists,
		ErrTagSigningUnsupported,
		ErrMissingSignCommitGrant,
		ErrInvalidGatewaySigningKey,
		ErrUnexpectedSignHelperArgs,
		ErrSignProgramLookup,
		ErrInvalidGitBin,
	} {
		if got := FormatClientError(sentinel); got != sentinel.Error() {
			t.Errorf("FormatClientError(%v) = %q", sentinel, got)
		}
	}
}

func TestFormatClientErrorShowsWaitProtocolErrors(t *testing.T) {
	protoErr := fmt.Errorf("wait: %w", &ProtocolError{Problem: "pending request is missing pending_id"})
	if got, want := FormatClientError(protoErr), "invalid gateway response: pending request is missing pending_id"; got != want {
		t.Fatalf("FormatClientError(protocol) = %q, want %q", got, want)
	}
	gone := fmt.Errorf("wait: %w", ErrPendingRequestGone)
	if got := FormatClientError(gone); got != ErrPendingRequestGone.Error() {
		t.Fatalf("FormatClientError(gone) = %q, want %q", got, ErrPendingRequestGone.Error())
	}
}
