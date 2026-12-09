// Package bearer defines gateway credential formats and the TLS transport peer.
package bearer

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/netip"
	"strings"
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
func ExtractAuthorizationBearer(r *http.Request) (token, reason string) {
	vals := r.Header["Authorization"]
	if len(vals) == 0 {
		return "", "missing_token"
	}
	if len(vals) != 1 {
		return "", "token_misplaced"
	}
	tok, ok := strings.CutPrefix(vals[0], "Bearer ")
	if !ok || tok == "" {
		return "", "missing_token"
	}
	return tok, ""
}

// ExtractForwardHeader locates the sole forward bearer (ForwardPrefix) in
// request header values so the forwarding proxy can look up the secret and
// verify its configured injection header with CheckPlacement.
func ExtractForwardHeader(r *http.Request) (token, reason string) {
	count := 0
	for _, values := range r.Header {
		for _, v := range values {
			for rest := v; ; {
				idx := strings.Index(rest, ForwardPrefix)
				if idx < 0 {
					break
				}
				cand := rest[idx:]
				if len(cand) >= ForwardLength && isTokenSuffix(cand[len(ForwardPrefix):ForwardLength]) {
					count++
					if count > 1 {
						return "", "multiple_tokens"
					}
					token = cand[:ForwardLength]
					rest = cand[ForwardLength:]
				} else {
					rest = cand[len(ForwardPrefix):]
				}
			}
		}
	}
	if token == "" {
		return "", "missing_token"
	}
	return token, ""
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
