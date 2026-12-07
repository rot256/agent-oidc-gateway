// Package bearer defines gateway credential formats and the TLS transport peer.
package bearer

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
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
	MaxLength       = HetznerLength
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

func pattern(prefix string, length int) string {
	return prefix + "[A-Za-z0-9_-]{" + strconv.Itoa(length-len(prefix)) + "}"
}

var credential = regexp.MustCompile(pattern(BootstrapPrefix, BootstrapLength) + "|" +
	pattern(ForwardPrefix, ForwardLength) + "|" + pattern(HetznerPrefix, HetznerLength))

// Contains reports whether data contains a gateway credential in wire form.
func Contains(data []byte) bool { return credential.Match(data) }

func contains(s string) bool { return credential.MatchString(s) }

// ExtractHeader rejects gateway credentials in the method, URL, and header names
// before returning the sole candidate from header values. The caller still
// has to check the exact header and value allowed for that candidate.
func ExtractHeader(r *http.Request, query url.Values, prefix string) (token, reason string) {
	if contains(r.Method) || contains(r.URL.Path) || contains(r.URL.RawPath) || contains(r.URL.RawQuery) {
		return "", "token_leakage"
	}
	for key, values := range query {
		if contains(key) {
			return "", "token_leakage"
		}
		for _, v := range values {
			if contains(v) {
				return "", "token_leakage"
			}
		}
	}
	count := 0
	for key, values := range r.Header {
		// net/http canonicalizes header names before exposing them.
		if contains(strings.ToLower(key)) {
			return "", "token_leakage"
		}
		for _, v := range values {
			for _, candidate := range credential.FindAllString(v, 2) {
				count++
				if count > 1 {
					return "", "multiple_tokens"
				}
				if strings.HasPrefix(candidate, prefix) {
					token = candidate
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
