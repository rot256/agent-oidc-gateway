package tokenproxy

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

func TestForwardAuditLogsOnlyKnownMethods(t *testing.T) {
	for _, tc := range []struct{ method, want string }{
		{"UNCONFIRMED-METHOD", "other"},
		{http.MethodGet, http.MethodGet},
	} {
		t.Run(tc.method, func(t *testing.T) {
			var out bytes.Buffer
			h := NewHandler(&staticAuth{}, auditlog.New(&out, 10))
			req := httptest.NewRequest(tc.method, "/fwd/https/example.com/v1/check", nil)
			rec := httptest.NewRecorder()
			enrolled.WithTLSPeer(h).ServeHTTP(rec, req)
			got := out.String()
			if rec.Code != http.StatusUnauthorized || !strings.Contains(got, `"reason":"missing_token"`) ||
				!strings.Contains(got, `"method":"`+tc.want+`"`) {
				t.Fatalf("forward method denial status=%d audit=%s", rec.Code, got)
			}
		})
	}
}

// Requests refused before they present a valid bearer are written to the
// output stream but kept out of the gateway log window, so anyone who can
// reach the listener cannot push out its entries.
func TestForwardUnauthenticatedDenialsStayOutOfWindow(t *testing.T) {
	var out bytes.Buffer
	log := auditlog.New(&out, 10)
	h := enrolled.WithTLSPeer(NewHandler(&staticAuth{}, log))
	for _, tc := range []struct {
		method, path, token, reason string
	}{
		{http.MethodGet, "/fwd/https/example.com/v1/check", "", "missing_token"},
		{http.MethodGet, "/fwd/https/example.com/v1/check", "gwd_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", "invalid_token"},
		{http.MethodGet, "/fwd/ftp/example.com/", "", "invalid_path"},
		{http.MethodTrace, "/fwd/https/example.com/", "", "method_not_allowed"},
		{http.MethodGet, "/fwd/https/example.com/v1/check?a;b", "", "invalid_query"},
		{http.MethodGet, "/fwd/https/example.com/v1/check?bad=%zz", "", "invalid_query"},
		{http.MethodGet, "/fwd/https/example.com/v1/check", "", "tls_peer_required"},
	} {
		out.Reset()
		req := httptest.NewRequest(tc.method, tc.path, nil)
		if tc.token != "" {
			req.Header.Set("Authorization", "Bearer "+tc.token)
		}
		if tc.reason == "tls_peer_required" {
			// No TLS peer: the request did not come through the listener.
			NewHandler(&staticAuth{}, log).ServeHTTP(httptest.NewRecorder(), req)
		} else {
			h.ServeHTTP(httptest.NewRecorder(), req)
		}
		if !strings.Contains(out.String(), `"reason":"`+tc.reason+`"`) || strings.Contains(out.String(), "unauthenticated") {
			t.Fatalf("%s: output stream = %s, want the denial without the window marker", tc.reason, out.String())
		}
	}
	if got := log.Window(); len(got.Lines) != 0 {
		t.Fatalf("unauthenticated denials entered the log window: %q", got.Lines)
	}
}
