package gwclient

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

func TestFormatClientErrorSentinelDoesNotLeakWrappedChain(t *testing.T) {
	const canary = "wrapped-secret-canary-8811"

	cases := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "wrapped_around_sentinel",
			err:  fmt.Errorf("unexpected %s: %w", canary, ErrNotEnrolled),
			want: ErrNotEnrolled.Error(),
		},
		{
			name: "sentinel_wrapping_raw",
			err:  fmt.Errorf("%w: %s", ErrWorkspaceNotFound, canary),
			want: ErrWorkspaceNotFound.Error(),
		},
		{
			name: "multi_wrap_with_sentinel",
			err:  fmt.Errorf("outer %s: %w", canary, fmt.Errorf("%w: inner %s", ErrGenerationRetired, canary)),
			want: ErrGenerationRetired.Error(),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := FormatClientError(tc.err)
			if strings.Contains(got, canary) {
				t.Fatalf("FormatClientError leaked wrapped chain: %q", got)
			}
			if got != tc.want {
				t.Fatalf("FormatClientError = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestFormatClientErrorDistinguishesServerCertFailures(t *testing.T) {
	const canary = "cert-detail-canary-9922"
	const wantCert = "gateway server certificate verification failed"

	certCases := []struct {
		name string
		err  error
	}{
		{"pinned_sentinel", fmt.Errorf("%w: %s", tlsutil.ErrServerCertVerification, canary)},
		{"url_wrapped_pinned", &url.Error{Op: "Get", URL: "https://gw/" + canary, Err: fmt.Errorf("%w: pin mismatch", tlsutil.ErrServerCertVerification)}},
		{"transport_wrapped_pinned", wrapTransportError("could not reach gateway", &url.Error{Op: "Get", URL: "https://gw", Err: tlsutil.ErrServerCertVerification})},
		{"unknown_authority", &url.Error{Op: "Get", URL: "https://gw/" + canary, Err: x509.UnknownAuthorityError{}}},
		{"hostname_error", &url.Error{Op: "Get", URL: "https://gw/" + canary, Err: x509.HostnameError{Host: canary}}},
		{"tls_cert_verification_error", &url.Error{Op: "Get", URL: "https://gw/" + canary, Err: &tls.CertificateVerificationError{Err: errors.New(canary)}}},
	}

	for _, tc := range certCases {
		t.Run(tc.name, func(t *testing.T) {
			got := FormatClientError(tc.err)
			if strings.Contains(got, canary) {
				t.Fatalf("FormatClientError leaked canary: %q", got)
			}
			if got != wantCert {
				t.Fatalf("FormatClientError = %q, want %q", got, wantCert)
			}
		})
	}

	// Non-certificate transport errors still report "could not reach gateway".
	netErr := &url.Error{Op: "Get", URL: "https://gw/" + canary, Err: errors.New("connection refused " + canary)}
	if got := FormatClientError(netErr); got != "could not reach gateway" {
		t.Fatalf("FormatClientError(netErr) = %q, want %q", got, "could not reach gateway")
	}
}

func TestFormatClientErrorShowsUnknownGatewayCode(t *testing.T) {
	apiErr := &RemoteAPIError{Status: http.StatusForbidden, Code: "future_gateway_code"}
	if got := FormatClientError(apiErr); got != "gateway error (403 future_gateway_code)" {
		t.Fatalf("FormatClientError(unknown code) = %q, want %q", got, "gateway error (403 future_gateway_code)")
	}
}
