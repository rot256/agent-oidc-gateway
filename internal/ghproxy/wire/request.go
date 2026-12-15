package wire

import (
	"net/http"
	"strings"
)

// CopyHeaders transfers end-to-end fields without authentication, routing or
// framing metadata. In particular Connection tokens can nominate additional
// fields for removal.
func CopyHeaders(dst, src http.Header) {
	drop := make(map[string]bool)
	for _, values := range src.Values("Connection") {
		for token := range strings.SplitSeq(values, ",") {
			drop[strings.ToLower(strings.TrimSpace(token))] = true
		}
	}
	for name, values := range src {
		lower := strings.ToLower(name)
		if drop[lower] || strings.HasPrefix(lower, "x-gateway-") ||
			strings.HasPrefix(lower, "x-forwarded-") {
			continue
		}
		switch lower {
		case "authorization", "proxy-authorization", "proxy-authenticate", "connection",
			"proxy-connection", "keep-alive", "transfer-encoding", "te", "trailer", "upgrade",
			"host", "content-length", "forwarded", "cookie", "set-cookie":
			continue
		}
		for _, value := range values {
			dst.Add(name, value)
		}
	}
}
