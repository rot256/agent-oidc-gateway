// Package bearer defines the wire formats and transport peer for derived credentials.
package bearer

import (
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
)

const (
	ForwardPrefix = "gwd_"
	ForwardLength = 47
	HetznerPrefix = "gwh_"
	HetznerLength = 64
)

// Extract finds the sole candidate of the requested family in headers and
// query parameters. CheckPlacement must validate its exact location and value.
func Extract(prefix string, length int, headers http.Header, query url.Values, rawQuery string) (string, int) {
	n := length - len(prefix)
	if prefix == "" || n <= 0 {
		return "", 0
	}
	found := ""
	scan := func(s string) bool {
		for {
			_, tail, ok := strings.Cut(s, prefix)
			if !ok {
				return true
			}
			if len(tail) >= n && isBase64URL(tail[:n]) {
				candidate := prefix + tail[:n]
				if found != "" && candidate != found {
					return false
				}
				found = candidate
			}
			s = tail
		}
	}
	scanValues := func(values map[string][]string) bool {
		for key, vals := range values {
			if !scan(key) {
				return false
			}
			for _, value := range vals {
				if !scan(value) {
					return false
				}
			}
		}
		return true
	}
	if !scanValues(headers) || !scan(rawQuery) || !scanValues(query) {
		return "", 2
	}
	if found == "" {
		return "", 0
	}
	return found, 1
}

func isBase64URL(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

// CheckPlacement requires an exact single header value and rules out copies
// of the credential in other headers or in raw and decoded URL components.
func CheckPlacement(r *http.Request, query url.Values, token, header, value string) string {
	if strings.Contains(r.URL.Path, token) || strings.Contains(r.URL.RawPath, token) {
		return "token_leakage"
	}
	if vals := r.Header[header]; len(vals) != 1 || vals[0] != value {
		return "token_misplaced"
	}
	for key, values := range r.Header {
		if strings.Contains(key, token) {
			return "token_leakage"
		}
		for i, v := range values {
			if key == header && i == 0 {
				continue
			}
			if strings.Contains(v, token) {
				return "token_leakage"
			}
		}
	}
	if strings.Contains(r.URL.RawQuery, token) {
		return "token_leakage"
	}
	for key, values := range query {
		if strings.Contains(key, token) {
			return "token_leakage"
		}
		for _, v := range values {
			if strings.Contains(v, token) {
				return "token_leakage"
			}
		}
	}
	return ""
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
