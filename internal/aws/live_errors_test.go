//go:build awslive

package aws

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"

	"github.com/aws/smithy-go"
)

// Do not format the original error or include service messages, which can
// contain a canonical request with the session token in its signed headers.
// Even the code is response data, so only emit known codes.
func awsLiveError(err error) string {
	switch {
	case err == nil:
		return "none"
	case errors.Is(err, context.Canceled):
		return "context (canceled)"
	case errors.Is(err, context.DeadlineExceeded):
		return "context (deadline exceeded)"
	}
	var api smithy.APIError
	if errors.As(err, &api) {
		switch code := api.ErrorCode(); code {
		case "AccessDenied", "AccessDeniedException", "ExpiredToken", "ExpiredTokenException",
			"IncorrectEndpoint", "InsufficientSessionLifetime", "InvalidClientTokenId",
			"InvalidIdentityToken", "InvalidInput", "InvalidToken", "MalformedPolicyDocument",
			"NoSuchBucket", "NoSuchKey", "PackedPolicyTooLarge", "PermanentRedirect",
			"RegionDisabled", "RequestExpired", "ServiceFailure", "SignatureDoesNotMatch",
			"Throttling", "ThrottlingException", "ValidationError", "ValidationException":
			return "AWS API (" + code + ")"
		default:
			return "AWS API (unknown code)"
		}
	}
	var networkErr net.Error
	if errors.As(err, &networkErr) {
		return "network"
	}
	return "local or SDK error"
}

func TestAWSLiveErrorSummary(t *testing.T) {
	const token = "secret-session-token-do-not-log"
	serviceError := &smithy.OperationError{ServiceID: "STS", OperationName: "GetScopedCredentials", Err: &smithy.GenericAPIError{
		Code: "SignatureDoesNotMatch", Message: "canonical request: X-Amz-Security-Token:" + token,
	}}
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"signed-headers", serviceError, "AWS API (SignatureDoesNotMatch)"},
		{"untrusted-code", &smithy.GenericAPIError{Code: token, Message: token}, "AWS API (unknown code)"},
		{"wrapped-context", fmt.Errorf("%s: %w", token, context.DeadlineExceeded), "context (deadline exceeded)"},
		{"unknown-error", errors.New(token), "local or SDK error"},
		{"no-error", nil, "none"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := awsLiveError(tc.err); got != tc.want {
				t.Fatalf("unexpected error summary %q, want %q", got, tc.want)
			}
		})
	}
}
