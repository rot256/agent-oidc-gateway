package gwclient

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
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
		{"missing_tag_grant", &MissingSignTagGrantError{Operation: "tag signing"}},
		{"identity_mismatch", &CommitIdentityMismatchError{WantName: "Bastion Signer", WantEmail: "signer@example.com"}},
		{"tag_identity_mismatch", &TagIdentityMismatchError{WantName: "Bastion Signer", WantEmail: "signer@example.com"}},
		{"not_configured", &SigningNotConfiguredError{}},
		{"not_configured_tag", &SigningNotConfiguredError{Tag: true}},
		{"invalid_key", &InvalidGatewaySigningKeyError{}},
		{"invalid_tag_payload", &UnsupportedSignPayloadError{Kind: SignPayloadInvalidTag}},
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
		ErrMissingSignCommitGrant,
		ErrMissingSignTagGrant,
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
	if got, want := FormatClientError(protoErr), "invalid Bastion response: pending request is missing pending_id"; got != want {
		t.Fatalf("FormatClientError(protocol) = %q, want %q", got, want)
	}
	gone := fmt.Errorf("wait: %w", ErrPendingRequestGone)
	if got := FormatClientError(gone); got != ErrPendingRequestGone.Error() {
		t.Fatalf("FormatClientError(gone) = %q, want %q", got, ErrPendingRequestGone.Error())
	}
}

func TestSignProgramLookupUsesFixedErrorCategories(t *testing.T) {
	const prefix = "look up user gpg.ssh.program: "
	for _, tc := range []struct {
		name string
		err  *SignProgramLookupError
		want string
	}{
		{"fork_exec", &SignProgramLookupError{Cause: &os.PathError{Op: "fork/exec", Path: "/private/tools/git", Err: syscall.EACCES}}, "local file operation failed"},
		{"exec", &SignProgramLookupError{Cause: &exec.Error{Name: "/private/tools/git", Err: syscall.EACCES}}, "could not execute program"},
		{"system", &SignProgramLookupError{Cause: syscall.EIO}, "local system operation failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := fmt.Errorf("gw git: %w", tc.err)
			if got := FormatClientError(err); got != prefix+tc.want {
				t.Fatalf("FormatClientError = %q, want %q", got, prefix+tc.want)
			}
		})
	}
}
