package gwclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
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

func TestFormatClientErrorClassifiesProxyConfigFailures(t *testing.T) {
	const canary = "proxy-secret-canary-4411"
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{
			name: "url_wrapped_invalid_proxy",
			err:  &url.Error{Op: "Post", URL: "https://gw/" + canary, Err: fmt.Errorf("tlsutil: %w (%s)", tlsutil.ErrInvalidProxyURL, canary)},
			want: tlsutil.ErrInvalidProxyURL.Error(),
		},
		{
			name: "transport_wrapped_invalid_proxy",
			err:  wrapTransportError("could not reach gateway", &url.Error{Op: "Post", URL: "https://gw/" + canary, Err: tlsutil.ErrInvalidProxyURL}),
			want: tlsutil.ErrInvalidProxyURL.Error(),
		},
		{
			name: "ssh_dial_wrapped_invalid_proxy",
			err:  fmt.Errorf("dial gateway SSH: %w", fmt.Errorf("tlsutil: %w", tlsutil.ErrInvalidProxyURL)),
			want: tlsutil.ErrInvalidProxyURL.Error(),
		},
		{
			name: "transport_wrapped_invalid_proxy_ca",
			err:  wrapTransportError("could not reach gateway", &url.Error{Op: "Post", URL: "https://gw/" + canary, Err: fmt.Errorf("tlsutil: %w: %s", tlsutil.ErrInvalidProxyCAFile, canary)}),
			want: tlsutil.ErrInvalidProxyCAFile.Error(),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := FormatClientError(tc.err)
			if strings.Contains(got, canary) {
				t.Fatalf("FormatClientError leaked canary: %q", got)
			}
			if got != tc.want {
				t.Fatalf("FormatClientError = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestFormatClientErrorShowsUnknownGatewayCode(t *testing.T) {
	apiErr := &RemoteAPIError{Status: http.StatusForbidden, Code: "future_gateway_code"}
	if got := FormatClientError(apiErr); got != "gateway error (403 future_gateway_code)" {
		t.Fatalf("FormatClientError(unknown code) = %q, want %q", got, "gateway error (403 future_gateway_code)")
	}
}

func TestFormatClientErrorPreservesConfigAndEnvGuidance(t *testing.T) {
	emptyEnv := func(string) string { return "" }
	envMap := func(m map[string]string) GetenvFunc {
		return func(k string) string { return m[k] }
	}
	missingFile := filepath.Join(t.TempDir(), "does-not-exist-canary")

	cases := []struct {
		name      string
		err       func() error
		wantSub   string
		forbidSub string
	}{
		{
			name:    "bootstrap_token_unset",
			err:     func() error { _, err := LoadBootstrapToken(emptyEnv); return err },
			wantSub: "set GW_CLIENT_TOKEN or GW_CLIENT_TOKEN_FILE to enroll",
		},
		{
			name: "bootstrap_token_both_set",
			err: func() error {
				_, err := LoadBootstrapToken(envMap(map[string]string{
					EnvClientToken:     "gwc_x",
					EnvClientTokenFile: "/tmp/token",
				}))
				return err
			},
			wantSub: "set only one of GW_CLIENT_TOKEN or GW_CLIENT_TOKEN_FILE, not both",
		},
		{
			name: "bootstrap_token_invalid",
			err: func() error {
				_, err := LoadBootstrapToken(envMap(map[string]string{EnvClientToken: "bad-token"}))
				return err
			},
			wantSub:   "bootstrap token must be",
			forbidSub: "bad-token",
		},
		{
			name: "bootstrap_token_file_unreadable",
			err: func() error {
				_, err := LoadBootstrapToken(envMap(map[string]string{EnvClientTokenFile: missingFile}))
				return err
			},
			wantSub:   "could not open GW_CLIENT_TOKEN_FILE",
			forbidSub: "does-not-exist-canary",
		},
		{
			name: "server_cert_unreadable",
			err: func() error {
				_, err := LoadEndpointConfig(envMap(map[string]string{
					EnvOrigin:     "https://gw.example",
					EnvServerCert: missingFile,
				}))
				return err
			},
			wantSub:   "invalid or unreadable GW_SERVER_CERT",
			forbidSub: "does-not-exist-canary",
		},
		{
			name:    "ceiling_dirs_relative",
			err:     func() error { _, err := ParseCeilingDirs("relative/path"); return err },
			wantSub: "GW_CEILING_DIRECTORIES entries must be clean absolute paths",
		},
		{
			name: "gw_dir_relative",
			err: func() error {
				_, err := DiscoverExisting(context.Background(), t.TempDir(), envMap(map[string]string{EnvDir: "relative/gw"}))
				return err
			},
			wantSub:   "GW_DIR must be a clean absolute path",
			forbidSub: "relative/gw",
		},
		{
			name: "ssh_host_invalid",
			err: func() error {
				_, err := gatewaySSHHostSelector(envMap(map[string]string{EnvSSHHost: "bad host name"}))
				return err
			},
			wantSub:   "GW_SSH_HOST is invalid",
			forbidSub: "bad host name",
		},
		{
			name: "ssh_known_hosts_missing",
			err: func() error {
				_, err := ResolveSSHEndpoint(CapabilitiesResponse{
					Agent: &AgentCapability{SSHHost: "ssh.gw.example", SSHPort: 2222},
				}, "", 0, emptyEnv)
				return err
			},
			wantSub: "no SSH known_hosts file configured; set GW_KNOWN_HOSTS_FILE",
		},
		{
			name: "ssh_host_mismatch",
			err: func() error {
				_, err := ResolveSSHEndpoint(CapabilitiesResponse{
					Agent: &AgentCapability{SSHHost: "ssh.gw.example", SSHPort: 2222, KnownHostsPath: "/etc/gw/known_hosts"},
				}, "other.example", 0, emptyEnv)
				return err
			},
			wantSub: "GW_SSH_HOST",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.err()
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			got := FormatClientError(err)
			if !strings.Contains(got, tc.wantSub) {
				t.Fatalf("FormatClientError = %q, want substring %q", got, tc.wantSub)
			}
			if tc.forbidSub != "" && strings.Contains(got, tc.forbidSub) {
				t.Fatalf("FormatClientError leaked %q in %q", tc.forbidSub, got)
			}
		})
	}
}
