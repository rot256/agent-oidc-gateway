package hcloudproxy

import (
	"net/http"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
)

func TestHCloudMismatchAuditLogsOnlyKnownMethods(t *testing.T) {
	h := newTestHarness(t)
	tok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:read", Target: "staging"})
	const method = "UNCONFIRMED-METHOD"
	rec := h.do(method, "/hcloud/prod/v1/servers", tok, "")
	got := h.logBuf.String()
	if rec.Code != http.StatusForbidden || strings.Contains(got, method) ||
		!strings.Contains(got, `"reason":"project_mismatch"`) || !strings.Contains(got, `"method":"other"`) {
		t.Fatalf("Hetzner project mismatch status=%d audit=%s", rec.Code, got)
	}
}
