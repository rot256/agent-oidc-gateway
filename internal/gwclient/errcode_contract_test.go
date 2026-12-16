package gwclient

import (
	"net/http"
	"slices"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/errcode"
)

func TestRemoteErrorCodesAllRegistered(t *testing.T) {
	t.Parallel()

	registered := errcode.All()
	remoteCodes := RemoteErrorCodes()
	for _, code := range remoteCodes {
		if !slices.Contains(registered, code) {
			t.Errorf("RemoteErrorCodes() contains unregistered code %q", code)
		}
	}
	if !slices.Contains(remoteCodes, errcode.SourceIPRequired.String()) {
		t.Errorf("RemoteErrorCodes() missing %s", errcode.SourceIPRequired)
	}
	for _, code := range gatewayReasonCodes {
		if !slices.Contains(registered, code.String()) {
			t.Errorf("gatewayReasonCodes contains unregistered code %q", code)
		}
	}
}

func TestParseRemoteAPIErrorLenientUnknownCodes(t *testing.T) {
	t.Parallel()

	body := `{"error":{"code":"future_server_code","message":"new error","pairs":[{"index":0,"code":"future_pair_code","message":"pair rejected"}]}}`
	apiErr := parseRemoteAPIError(&http.Response{StatusCode: http.StatusBadRequest, Header: make(http.Header)}, []byte(body))
	if !apiErr.Code.IsZero() || apiErr.RawCode != "future_server_code" {
		t.Fatalf("got Code=%q RawCode=%q, want zero Code and RawCode=future_server_code", apiErr.Code, apiErr.RawCode)
	}
	if got := apiErr.Error(); got != "Baxter error (400 future_server_code)" {
		t.Fatalf("Error() = %q, want %q", got, "Baxter error (400 future_server_code)")
	}
	if len(apiErr.Pairs) != 1 || !apiErr.Pairs[0].Code.IsZero() || apiErr.Pairs[0].DisplayCode() != "future_pair_code" {
		t.Fatalf("Pairs = %+v, want 1 pair with zero Code and DisplayCode=future_pair_code", apiErr.Pairs)
	}
}

func TestRemoteAPIErrorClassificationUsesErrcodeConstants(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		err  *RemoteAPIError
		want bool
		fn   func(*RemoteAPIError) bool
	}{
		{"locked", &RemoteAPIError{Status: http.StatusServiceUnavailable, Code: errcode.Locked}, true, (*RemoteAPIError).isLocked},
		{"shutting_down", &RemoteAPIError{Status: http.StatusServiceUnavailable, Code: errcode.ShuttingDown}, true, (*RemoteAPIError).isShuttingDown},
		{"pending_request_gone", &RemoteAPIError{Status: http.StatusGone, Code: errcode.PendingRequestGone}, true, (*RemoteAPIError).isPendingRequestGone},
		{"grant_missing", &RemoteAPIError{Status: http.StatusForbidden, Code: errcode.GrantMissing}, true, (*RemoteAPIError).isMissingGrant},
		{"rejects_client_disabled", &RemoteAPIError{Status: http.StatusForbidden, Code: errcode.ClientDisabled}, true, (*RemoteAPIError).rejectsIdentity},
		{"rejects_enrollment_expired", &RemoteAPIError{Status: http.StatusForbidden, Code: errcode.EnrollmentExpired}, true, (*RemoteAPIError).rejectsIdentity},
		{"rejects_cert_expired", &RemoteAPIError{Status: http.StatusUnauthorized, Code: errcode.CertificateExpired}, true, (*RemoteAPIError).rejectsIdentity},
		{"rejects_issuer_changed", &RemoteAPIError{Status: http.StatusUnauthorized, Code: errcode.IssuerChanged}, true, (*RemoteAPIError).rejectsIdentity},
		{"identity_inactive_not_rejected", &RemoteAPIError{Status: http.StatusForbidden, Code: errcode.IdentityInactive}, false, (*RemoteAPIError).rejectsIdentity},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.fn(tc.err); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}

	for _, code := range []errcode.Code{
		errcode.ClientDisabled,
		errcode.EnrollmentExpired,
		errcode.IdentityInactive,
		errcode.CutoffActive,
	} {
		if !IsAuthenticationError(&RemoteAPIError{Status: http.StatusForbidden, Code: code}) {
			t.Errorf("IsAuthenticationError(403 %s) = false, want true", code)
		}
	}
	if IsAuthenticationError(&RemoteAPIError{Status: http.StatusForbidden, Code: errcode.PermissionDenied}) {
		t.Errorf("IsAuthenticationError(403 %s) = true, want false", errcode.PermissionDenied)
	}
}
