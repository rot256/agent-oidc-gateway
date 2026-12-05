package tokenproxy

import (
	"compress/gzip"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

// SecretRedactor matches a secret in raw and standard/URL-safe base64 forms
// across all three byte alignments.
type SecretRedactor struct {
	inner *secretRedactor
}

// NewSecretRedactor constructs a SecretRedactor for secret.
func NewSecretRedactor(secret string) *SecretRedactor {
	return &SecretRedactor{inner: newSecretRedactor(secret)}
}

// RedactString replaces all occurrences of secret variants in s with [REDACTED].
func (r *SecretRedactor) RedactString(s string) (string, bool) {
	if r == nil {
		return s, false
	}
	return r.inner.RedactString(s)
}

// RedactHeader scrubs secret variants from header names and values.
func (r *SecretRedactor) RedactHeader(hdr http.Header) bool {
	if r == nil {
		return false
	}
	return r.inner.RedactHeader(hdr)
}

// StreamRedactor incrementally redacts a streamed response body with bounded holdback.
type StreamRedactor struct {
	inner *streamRedactor
}

// NewStreamRedactor constructs a StreamRedactor backed by r.
func NewStreamRedactor(r *SecretRedactor) *StreamRedactor {
	var inner *secretRedactor
	if r != nil {
		inner = r.inner
	}
	return &StreamRedactor{inner: newStreamRedactor(inner)}
}

// Process appends chunk and returns safe redacted bytes ready to emit now.
func (s *StreamRedactor) Process(chunk []byte) ([]byte, bool) {
	return s.inner.Process(chunk)
}

// Flush emits remaining held-back bytes at clean EOF and clears internal
// state. It reports whether it redacted a secret that was still held back,
// which happens when a chunk ended right after a form that a longer form of
// the secret could have extended.
func (s *StreamRedactor) Flush() ([]byte, bool) {
	return s.inner.Flush()
}

// Clear scrubs retained holdback bytes from memory.
func (s *StreamRedactor) Clear() {
	s.inner.Clear()
}

// CopySanitizedRequestHeaders copies request headers, excluding hop-by-hop, credential, and range headers.
func CopySanitizedRequestHeaders(dst, src http.Header) {
	copySanitizedRequestHeaders(dst, src)
}

// CopySanitizedResponseHeaders copies non-hop-by-hop headers from src to dst.
func CopySanitizedResponseHeaders(dst, src http.Header) {
	copySanitizedResponseHeaders(dst, src)
}

// ExtractCandidateToken scans headers and query values for valid-length gwt_ tokens.
// Returns the sole distinct token and distinct count (capped at 2).
func ExtractCandidateToken(hdr http.Header, parsedQuery url.Values, rawQuery string) (string, int) {
	return extractCandidateToken(hdr, parsedQuery, rawQuery)
}

// IsPartialResponse reports whether the upstream marks this response as partial.
func IsPartialResponse(resp *http.Response) bool {
	if resp.StatusCode == http.StatusPartialContent || len(resp.Header.Values("Content-Range")) != 0 {
		return true
	}
	for _, value := range resp.Header.Values("Content-Type") {
		mediaType, _, _ := strings.Cut(value, ";")
		if strings.EqualFold(strings.TrimSpace(mediaType), "multipart/byteranges") {
			return true
		}
	}
	return false
}

// DecodeResponseBody validates the upstream content coding and exposes plain
// bytes for redaction. If decoded is true, drop Content-Encoding and
// Content-Length from the forwarded headers. Close both the returned reader
// and the original response body.
func DecodeResponseBody(method string, resp *http.Response) (body io.ReadCloser, decoded bool, err error) {
	coding, ok := responseCoding(resp.Header)
	if !ok {
		return nil, false, errors.New("unsupported upstream content encoding")
	}
	if coding != "gzip" {
		return io.NopCloser(resp.Body), false, nil
	}
	if !responseHasBody(method, resp.StatusCode) {
		return io.NopCloser(resp.Body), true, nil
	}
	zr, err := gzip.NewReader(resp.Body)
	if err != nil {
		return nil, false, err
	}
	return zr, true, nil
}

// NewOutboundTransport builds an HTTPS transport using the gateway's outbound TLS
// policy, public-IP dial guard (unless a custom test/private CA is supplied), and
// disabled auto-decompression so streaming response redaction sees exact wire bytes.
// Callers invoke RoundTrip directly so redirects are never followed.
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
