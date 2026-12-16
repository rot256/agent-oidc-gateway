package gwclient

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
)

var (
	// ErrGitHubRequestTooLarge indicates the JSON-encoded request body exceeds
	// Bxtion's 256 KiB limit (including JSON escaping).
	ErrGitHubRequestTooLarge = errors.New("encoded request exceeds 256 KiB limit")
	// ErrInvalidUTF8 indicates a JSON request payload contains invalid UTF-8 bytes.
	ErrInvalidUTF8 = errors.New("request contains invalid UTF-8")
	// ErrInvalidJSON indicates a JSON request payload contains malformed JSON
	// syntax (such as duplicate object member names or truncated input).
	ErrInvalidJSON = errors.New("request contains invalid JSON")
)

// IsAuthenticationError reports whether err indicates missing, expired, or
// rejected workspace enrollment authentication (as opposed to a policy or
// grant refusal on an authenticated identity).
func IsAuthenticationError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrWorkspaceNotFound) ||
		errors.Is(err, ErrNotEnrolled) ||
		errors.Is(err, ErrCertificateExpired) ||
		errors.Is(err, ErrCertificateNotYetValid) ||
		errors.Is(err, ErrGenerationRetired) ||
		errors.Is(err, ErrEnrollmentRejected) {
		return true
	}
	var unreadable *UnreadableEnrollmentError
	if errors.As(err, &unreadable) {
		return true
	}
	var apiErr *RemoteAPIError
	if errors.As(err, &apiErr) {
		if apiErr.Status == http.StatusUnauthorized {
			return true
		}
		if apiErr.Status == http.StatusForbidden {
			switch apiErr.Code {
			case errcode.ClientDisabled, errcode.EnrollmentExpired, errcode.IdentityInactive, errcode.CutoffActive:
				return true
			}
		}
	}
	return false
}

// FormatGitHubAPIError formats a safe diagnostic for errors returned by
// /gw/v1/github/* routes, including the `gw add` hint of a missing grant.
func FormatGitHubAPIError(err error) string {
	if err == nil {
		return ""
	}
	var apiErr *RemoteAPIError
	if errors.As(err, &apiErr) {
		msg := apiErr.Error() // safe by construction
		if apiErr.Status == http.StatusNotFound && apiErr.Code == errcode.NotFound {
			msg = "Bxtion error (404 not_found): GitHub target not found"
		}
		if apiErr.Status == http.StatusTooManyRequests && apiErr.RetryAfter > 0 {
			msg = fmt.Sprintf("%s (retry after %ds)", msg, apiErr.RetryAfter)
		}
		return withGrantHint(msg, apiErr)
	}
	return FormatClientError(err)
}

// EncodeGitHubRequest marshals a typed GitHub operation input to JSON,
// rejecting invalid UTF-8 bytes instead of substituting U+FFFD, and verifies
// that the exact encoded wire payload (including JSON escaping such as \u0001)
// fits within githubapi.MaxRequestBytes (256 KiB).
func EncodeGitHubRequest(in any) ([]byte, error) {
	payload, err := marshalStrictRequest(in)
	if err != nil {
		if errors.Is(err, ErrInvalidUTF8) || errors.Is(err, ErrInvalidJSON) {
			return nil, err
		}
		return nil, fmt.Errorf("encode GitHub request: %w", err)
	}
	if len(payload) > githubapi.MaxRequestBytes {
		return nil, ErrGitHubRequestTooLarge
	}
	return payload, nil
}

// CallGitHubRaw sends a pre-encoded typed request body to
// POST /gw/v1/github/{operation} over the session's pinned mTLS connection.
func (s *GatewaySession) CallGitHubRaw(ctx context.Context, operation string, payload []byte, dst any) error {
	if err := s.requireInitialized(); err != nil {
		return err
	}
	if !isSafeSinglePathSegment(operation) {
		return &RemoteAPIError{Status: http.StatusNotFound, Code: errcode.NotFound}
	}
	if len(payload) > githubapi.MaxRequestBytes {
		return ErrGitHubRequestTooLarge
	}
	return doJSONRequest(
		ctx,
		s.HTTPClient,
		http.MethodPost,
		s.Endpoint.Origin.Canonical+githubapi.Prefix+operation,
		"",
		rawJSONBody(payload),
		githubapi.MaxResultBytes,
		dst,
	)
}
