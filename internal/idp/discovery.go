package idp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"slices"
	"strings"
	"sync"
	"syscall"
)

// DiscoveryFailureClass classifies OIDC discovery failures using fixed
// gateway-side categories without echoing raw network or upstream text.
type DiscoveryFailureClass string

const (
	DiscoveryFailureDNS             DiscoveryFailureClass = "dns"
	DiscoveryFailureRefused         DiscoveryFailureClass = "refused"
	DiscoveryFailureTimeout         DiscoveryFailureClass = "timeout"
	DiscoveryFailureTLS             DiscoveryFailureClass = "tls"
	DiscoveryFailureRedirect        DiscoveryFailureClass = "redirect"
	DiscoveryFailureHTTPStatus      DiscoveryFailureClass = "http_status"
	DiscoveryFailureIssuerMismatch  DiscoveryFailureClass = "issuer_mismatch"
	DiscoveryFailureInvalidDocument DiscoveryFailureClass = "invalid_document"
	DiscoveryFailureOther           DiscoveryFailureClass = "other"
)

// DiscoveryError reports a classified OIDC discovery failure.
type DiscoveryError struct {
	Class  DiscoveryFailureClass
	Detail string
	Status int // non-zero when Class == DiscoveryFailureHTTPStatus
	cause  error
}

func (e *DiscoveryError) Error() string {
	if e.Detail != "" {
		return fmt.Sprintf("%s (%s): %s", ErrDiscoveryFailed.Error(), e.Class, e.Detail)
	}
	return fmt.Sprintf("%s (%s)", ErrDiscoveryFailed.Error(), e.Class)
}

func (e *DiscoveryError) Unwrap() []error {
	if e.cause != nil {
		return []error{ErrDiscoveryFailed, e.cause}
	}
	return []error{ErrDiscoveryFailed}
}

func classifyDiscoveryTransportError(err, tlsHandshakeErr error) (DiscoveryFailureClass, string) {
	if errors.Is(err, context.DeadlineExceeded) {
		return DiscoveryFailureTimeout, "request timed out"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.Timeout() {
			return DiscoveryFailureTimeout, "DNS lookup timed out"
		}
		return DiscoveryFailureDNS, "DNS lookup failed"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return DiscoveryFailureTimeout, "request timed out"
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return DiscoveryFailureRefused, "connection refused"
	}
	if tlsHandshakeErr != nil && errors.Is(err, tlsHandshakeErr) {
		return DiscoveryFailureTLS, "TLS handshake failed"
	}
	var (
		certVerifyErr *tls.CertificateVerificationError
		recordHdrErr  tls.RecordHeaderError
		alertErr      tls.AlertError
		echErr        *tls.ECHRejectionError
		unknownAuth   x509.UnknownAuthorityError
		certInvalid   x509.CertificateInvalidError
		hostErr       x509.HostnameError
		sysRootsErr   x509.SystemRootsError
	)
	if errors.As(err, &certVerifyErr) ||
		errors.As(err, &recordHdrErr) ||
		errors.As(err, &alertErr) ||
		errors.As(err, &echErr) ||
		errors.As(err, &unknownAuth) ||
		errors.As(err, &certInvalid) ||
		errors.As(err, &hostErr) ||
		errors.As(err, &sysRootsErr) {
		return DiscoveryFailureTLS, "TLS handshake failed"
	}
	return DiscoveryFailureOther, "transport error"
}

const (
	discoveryWellKnownPath = "/.well-known/openid-configuration"
	maxResponseBodyBytes   = 1 << 20 // 1 MiB
)

// DiscoveryMetadata holds the OpenID Connect Discovery 1.0 metadata fields
// required by the gateway (§5.6). All endpoints come from discovery rather than
// hardcoded provider paths.
type DiscoveryMetadata struct {
	Issuer                        string   `json:"issuer"`
	AuthorizationEndpoint         string   `json:"authorization_endpoint"`
	TokenEndpoint                 string   `json:"token_endpoint"`
	JWKSURI                       string   `json:"jwks_uri"`
	CodeChallengeMethodsSupported []string `json:"code_challenge_methods_supported"`
	ScopesSupported               []string `json:"scopes_supported"`
}

type discoveryFlight struct {
	done    chan struct{}
	meta    DiscoveryMetadata
	err     error
	cancel  context.CancelFunc
	waiters int
}

type discoverer struct {
	issuer       string
	discoveryURL string
	httpClient   *http.Client

	mu       sync.Mutex
	inFlight *discoveryFlight
}

func newDiscoverer(issuer string, httpClient *http.Client) (*discoverer, error) {
	exactIssuer, discURL, err := validateIssuerURL(issuer)
	if err != nil {
		return nil, err
	}
	return &discoverer{
		issuer:       exactIssuer,
		discoveryURL: discURL,
		httpClient:   cloneWithNoRedirects(httpClient),
	}, nil
}

func validateIssuerURL(raw string) (issuer string, discoveryURL string, err error) {
	if raw == "" {
		return "", "", fmt.Errorf("%w: issuer URL is required", ErrInvalidIssuerURL)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", "", ErrInvalidIssuerURL
	}
	if u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Scheme != "https" {
		return "", "", fmt.Errorf("%w: issuer must be https://host[/path]", ErrInvalidIssuerURL)
	}
	discURL := strings.TrimRight(raw, "/") + discoveryWellKnownPath
	return raw, discURL, nil
}

func (d *discoverer) validateEndpointURL(name, raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return &DiscoveryError{Class: DiscoveryFailureInvalidDocument, Detail: "missing " + name}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Scheme != "https" {
		return &DiscoveryError{Class: DiscoveryFailureInvalidDocument, Detail: "invalid " + name}
	}
	return nil
}

func (d *discoverer) discover(ctx context.Context) (DiscoveryMetadata, error) {
	if err := ctx.Err(); err != nil {
		return DiscoveryMetadata{}, fmt.Errorf("%w: request error: %w", ErrDiscoveryFailed, err)
	}

	d.mu.Lock()
	flight := d.inFlight
	if flight == nil {
		flightCtx, cancel := context.WithCancel(context.Background())
		flight = &discoveryFlight{
			done:    make(chan struct{}),
			cancel:  cancel,
			waiters: 1,
		}
		d.inFlight = flight
		d.mu.Unlock()

		go func() {
			meta, err := d.fetch(flightCtx)
			d.mu.Lock()
			flight.meta, flight.err = meta, err
			if d.inFlight == flight {
				d.inFlight = nil
			}
			d.mu.Unlock()
			cancel()
			close(flight.done)
		}()
	} else {
		flight.waiters++
		d.mu.Unlock()
	}

	select {
	case <-flight.done:
		return flight.meta, flight.err
	case <-ctx.Done():
		d.mu.Lock()
		flight.waiters--
		if flight.waiters == 0 {
			if d.inFlight == flight {
				d.inFlight = nil
			}
			flight.cancel()
		}
		d.mu.Unlock()
		return DiscoveryMetadata{}, fmt.Errorf("%w: request error: %w", ErrDiscoveryFailed, ctx.Err())
	}
}

func (d *discoverer) fetch(ctx context.Context) (DiscoveryMetadata, error) {
	var (
		tlsErrMu sync.Mutex
		tlsErr   error
	)
	reqCtx := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			tlsErrMu.Lock()
			tlsErr = err
			tlsErrMu.Unlock()
		},
	})
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, d.discoveryURL, nil)
	if err != nil {
		return DiscoveryMetadata{}, &DiscoveryError{Class: DiscoveryFailureOther, Detail: "invalid request"}
	}
	req.Header.Set("Accept", "application/json")

	resp, err := d.httpClient.Do(req)
	if err != nil {
		if errors.Is(err, ErrRedirectBlocked) {
			return DiscoveryMetadata{}, &DiscoveryError{
				Class:  DiscoveryFailureRedirect,
				Detail: "redirects are forbidden",
				cause:  ErrRedirectBlocked,
			}
		}
		tlsErrMu.Lock()
		handshakeErr := tlsErr
		tlsErrMu.Unlock()
		class, detail := classifyDiscoveryTransportError(err, handshakeErr)
		return DiscoveryMetadata{}, &DiscoveryError{Class: class, Detail: detail}
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes+1))
	if err != nil {
		class, detail := classifyDiscoveryTransportError(err, nil)
		if class == DiscoveryFailureOther {
			detail = "read error"
		}
		return DiscoveryMetadata{}, &DiscoveryError{Class: class, Detail: detail}
	}
	if len(body) > maxResponseBodyBytes {
		return DiscoveryMetadata{}, &DiscoveryError{Class: DiscoveryFailureInvalidDocument, Detail: "response exceeded size limit"}
	}
	if resp.StatusCode != http.StatusOK {
		return DiscoveryMetadata{}, &DiscoveryError{
			Class:  DiscoveryFailureHTTPStatus,
			Status: resp.StatusCode,
			Detail: fmt.Sprintf("status %d", resp.StatusCode),
		}
	}

	var meta DiscoveryMetadata
	if err := json.Unmarshal(body, &meta); err != nil {
		return DiscoveryMetadata{}, &DiscoveryError{Class: DiscoveryFailureInvalidDocument, Detail: "invalid metadata JSON"}
	}
	if meta.Issuer != d.issuer {
		return DiscoveryMetadata{}, &DiscoveryError{Class: DiscoveryFailureIssuerMismatch, Detail: "issuer mismatch"}
	}
	if err := d.validateEndpointURL("authorization_endpoint", meta.AuthorizationEndpoint); err != nil {
		return DiscoveryMetadata{}, err
	}
	if err := d.validateEndpointURL("token_endpoint", meta.TokenEndpoint); err != nil {
		return DiscoveryMetadata{}, err
	}
	if err := d.validateEndpointURL("jwks_uri", meta.JWKSURI); err != nil {
		return DiscoveryMetadata{}, err
	}
	if !slices.Contains(meta.CodeChallengeMethodsSupported, "S256") {
		return DiscoveryMetadata{}, &DiscoveryError{
			Class:  DiscoveryFailureInvalidDocument,
			Detail: "provider does not advertise PKCE S256 in code_challenge_methods_supported",
		}
	}

	return meta, nil
}

// scopeForUsernameClaim returns the OIDC Core §5.4 scope needed for the
// provider to include the configured username claim in the ID token.
func scopeForUsernameClaim(claim string) string {
	switch strings.TrimSpace(claim) {
	case "email":
		return "email"
	case "preferred_username", "name", "nickname", "family_name", "given_name":
		return "profile"
	default:
		return ""
	}
}

func resolveLoginScope(meta DiscoveryMetadata, groupsScope, usernameClaim string) string {
	scopes := []string{"openid"}
	add := func(s string) {
		for _, tok := range strings.Fields(s) {
			if !slices.Contains(scopes, tok) {
				scopes = append(scopes, tok)
			}
		}
	}
	if us := scopeForUsernameClaim(usernameClaim); us != "" {
		if len(meta.ScopesSupported) == 0 || slices.Contains(meta.ScopesSupported, us) {
			add(us)
		}
	}
	// The profile scope supplies a display name for the UI. Request it only
	// when advertised, since some providers reject unknown scopes.
	if slices.Contains(meta.ScopesSupported, "profile") {
		add("profile")
	}
	if gs := strings.TrimSpace(groupsScope); gs != "" {
		add(gs)
	} else if len(meta.ScopesSupported) == 0 || slices.Contains(meta.ScopesSupported, "groups") {
		add("groups")
	}
	return strings.Join(scopes, " ")
}

func appendQuery(endpoint string, q url.Values) string {
	sep := "?"
	if strings.Contains(endpoint, "?") {
		sep = "&"
	}
	return endpoint + sep + q.Encode()
}
