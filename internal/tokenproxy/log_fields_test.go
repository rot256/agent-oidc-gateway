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
