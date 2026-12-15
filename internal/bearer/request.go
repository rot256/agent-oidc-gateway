// Package bearer defines gateway credential formats and the TLS transport peer.
package bearer

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/netip"
	"net/textproto"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
)

var (
	// ErrMissingToken reports that none of the configured injection headers
	// carried a forward bearer token.
	ErrMissingToken = errors.New("missing forward bearer token")
	// ErrMultipleTokens reports that more than one forward bearer token
	// appeared across the configured injection headers.
	ErrMultipleTokens = errors.New("multiple forward bearer tokens")
)

const (
	ForwardPrefix = "gwd_"
	ForwardLength = 47
	HetznerPrefix = "gwh_"
	HetznerLength = 64
)

const (
	bootstrapBytes  = 32
	BootstrapPrefix = "gwc_"
	BootstrapLength = len(BootstrapPrefix) + (bootstrapBytes*8+5)/6
)

// ValidBootstrap reports whether token is the canonical encoding of a
// 32-byte bootstrap value.
func ValidBootstrap(token string) bool {
	if len(token) != BootstrapLength || !strings.HasPrefix(token, BootstrapPrefix) {
		return false
	}
	var raw [bootstrapBytes]byte
	n, err := base64.RawURLEncoding.Strict().Decode(raw[:], []byte(token[len(BootstrapPrefix):]))
	return err == nil && n == len(raw)
}

func isTokenChar(c byte) bool {
	return ('A' <= c && c <= 'Z') || ('a' <= c && c <= 'z') || ('0' <= c && c <= '9') || c == '-' || c == '_'
}

func isTokenSuffix(s string) bool {
	for i := range len(s) {
		if !isTokenChar(s[i]) {
			return false
		}
	}
	return true
}

// ExtractAuthorizationBearer returns the bearer token from a single
// "Authorization: Bearer <token>" header.
func ExtractAuthorizationBearer(r *http.Request) (token string, reason auditlog.DenialCode) {
	vals := r.Header["Authorization"]
	if len(vals) == 0 {
		return "", auditlog.DenialMissingToken
	}
	if len(vals) != 1 {
		return "", auditlog.DenialTokenMisplaced
	}
	tok, ok := strings.CutPrefix(vals[0], "Bearer ")
	if !ok || tok == "" {
		return "", auditlog.DenialMissingToken
	}
	return tok, auditlog.DenialCode{}
}

// HeaderTemplate describes one configured secret-injection header:
// the canonical HTTP header name plus the exact literal prefix and suffix
// surrounding the single {} placeholder.
type HeaderTemplate struct {
	Header string
	Prefix string
	Suffix string
}

func matchTemplate(v string, t HeaderTemplate) (string, bool) {
	if len(v) != len(t.Prefix)+ForwardLength+len(t.Suffix) {
		return "", false
	}
	if !strings.HasPrefix(v, t.Prefix) || !strings.HasSuffix(v, t.Suffix) {
		return "", false
	}
	cand := v[len(t.Prefix) : len(v)-len(t.Suffix)]
	if !strings.HasPrefix(cand, ForwardPrefix) || !isTokenSuffix(cand[len(ForwardPrefix):]) {
		return "", false
	}
	return cand, true
}

// ExtractForwardHeader locates the sole forward bearer (ForwardPrefix) in
// the configured injection headers by matching each header's configured
// template exactly (literal prefix and suffix around the single placeholder).
// Header values that do not match a configured template for their field are
// not forward tokens, and headers outside templates are never inspected.
func ExtractForwardHeader(r *http.Request, templates []HeaderTemplate) (string, error) {
	var (
		token string
		count int
		seen  map[HeaderTemplate]struct{}
	)
	if len(templates) > 1 {
		seen = make(map[HeaderTemplate]struct{}, len(templates))
	}
	for _, tmpl := range templates {
		tmpl.Header = textproto.CanonicalMIMEHeaderKey(tmpl.Header)
		if seen != nil {
			if _, dup := seen[tmpl]; dup {
				continue
			}
			seen[tmpl] = struct{}{}
		}
		for _, v := range r.Header[tmpl.Header] {
			cand, ok := matchTemplate(v, tmpl)
			if !ok {
				continue
			}
			count++
			if count > 1 {
				return "", ErrMultipleTokens
			}
			token = cand
		}
	}
	if token == "" {
		return "", ErrMissingToken
	}
	return token, nil
}

// CheckPlacement requires an exact single value for the authorized header.
func CheckPlacement(r *http.Request, header, value string) bool {
	vals := r.Header[header]
	return len(vals) == 1 && vals[0] == value
}

type peerKey struct{}

// RequestContext captures the TLS transport peer for authorization and all
// later rechecks. Forwarding headers carry no authority.
func RequestContext(r *http.Request) context.Context {
	var peer netip.Addr
	if r.TLS != nil {
		if addr, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
			peer = addr.Addr().Unmap()
		}
	}
	return context.WithValue(r.Context(), peerKey{}, peer)
}

// PeerIP returns the normalized TLS transport peer, or an invalid address if
// the request arrived without a parseable TLS peer.
func PeerIP(ctx context.Context) netip.Addr {
	addr, _ := ctx.Value(peerKey{}).(netip.Addr)
	return addr
}
