package tokenproxy

import (
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

// CopySanitizedResponseHeaders copies non-hop-by-hop headers from src to dst.
func CopySanitizedResponseHeaders(dst, src http.Header) {
	copySanitizedResponseHeaders(dst, src)
}

// NewOutboundTransport builds an HTTPS transport using the gateway's outbound TLS
// policy, public-IP dial guard (unless a custom test/private CA is supplied), and
// disabled auto-decompression so upstream responses and Content-Encoding pass
// through unchanged. Callers invoke RoundTrip directly so redirects are never
// followed.
func NewOutboundTransport(caPEM string, resolver IPResolver) (*http.Transport, error) {
	tlsCfg := tlsutil.OutboundClientConfig()
	allowPrivate := false
	if trimmed := strings.TrimSpace(caPEM); trimmed != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(trimmed)) {
			return nil, errors.New("invalid upstream CA PEM")
		}
		tlsCfg.RootCAs = pool
		allowPrivate = true
	}
	dialer := &net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	return &http.Transport{
		DialContext:           safeDialContext(dialer, resolver, allowPrivate),
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     true,
		DisableCompression:    true,
		MaxIdleConns:          64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}, nil
}
