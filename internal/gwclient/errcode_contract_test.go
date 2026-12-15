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
	for _, code := range RemoteErrorCodes() {
		if !slices.Contains(registered, code) {
			t.Errorf("RemoteErrorCodes() contains unregistered code %q", code)
		}
	}
	for _, code := range gatewayReasonCodes {
		if !slices.Contains(registered, code) {
			t.Errorf("gatewayReasonCodes contains unregistered code %q", code)
		}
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
		{"locked", &RemoteAPIError{Status: http.StatusServiceUnavailable, Code: errcode.Locked.String()}, true, (*RemoteAPIError).isLocked},
		{"shutting_down", &RemoteAPIError{Status: http.StatusServiceUnavailable, Code: errcode.ShuttingDown.String()}, true, (*RemoteAPIError).isShuttingDown},
		{"pending_request_gone", &RemoteAPIError{Status: http.StatusGone, Code: errcode.PendingRequestGone.String()}, true, (*RemoteAPIError).isPendingRequestGone},
		{"grant_missing", &RemoteAPIError{Status: http.StatusForbidden, Code: errcode.GrantMissing.String()}, true, (*RemoteAPIError).isMissingGrant},
		{"rejects_client_disabled", &RemoteAPIError{Status: http.StatusForbidden, Code: errcode.ClientDisabled.String()}, true, (*RemoteAPIError).rejectsIdentity},
		{"rejects_enrollment_expired", &RemoteAPIError{Status: http.StatusForbidden, Code: errcode.EnrollmentExpired.String()}, true, (*RemoteAPIError).rejectsIdentity},
		{"rejects_cert_expired", &RemoteAPIError{Status: http.StatusUnauthorized, Code: errcode.CertificateExpired.String()}, true, (*RemoteAPIError).rejectsIdentity},
		{"rejects_issuer_changed", &RemoteAPIError{Status: http.StatusUnauthorized, Code: errcode.IssuerChanged.String()}, true, (*RemoteAPIError).rejectsIdentity},
		{"identity_inactive_not_rejected", &RemoteAPIError{Status: http.StatusForbidden, Code: errcode.IdentityInactive.String()}, false, (*RemoteAPIError).rejectsIdentity},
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
		if !IsAuthenticationError(&RemoteAPIError{Status: http.StatusForbidden, Code: code.String()}) {
			t.Errorf("IsAuthenticationError(403 %s) = false, want true", code)
		}
	}
	if IsAuthenticationError(&RemoteAPIError{Status: http.StatusForbidden, Code: errcode.PermissionDenied.String()}) {
		t.Errorf("IsAuthenticationError(403 %s) = true, want false", errcode.PermissionDenied)
	}
}
