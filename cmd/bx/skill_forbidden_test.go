package main

import (
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

// The skill's upstream_forbidden row says what gw prints for it: each
// possible cause, hedged as gw hedges it (Bxtion cannot tell a
// refusal from a secondary rate limit without headers), and that an
// immediate retry will not help.
func TestSkillUpstreamForbiddenMatchesGW(t *testing.T) {
	page := skillPageNamed(t, loadSkill(t), "references/requests.md")
	var row string
	for line := range strings.SplitSeq(page.text, "\n") {
		if strings.HasPrefix(line, "| `upstream_forbidden` |") {
			row = strings.ToLower(line)
		}
	}
	if row == "" {
		t.Fatal("requests.md has no upstream_forbidden row")
	}
	printed := (&gwclient.RemoteAPIError{Status: http.StatusForbidden, Code: errcode.UpstreamForbidden}).Error()
	_, desc, ok := strings.Cut(printed, "): ")
	if !ok {
		t.Fatalf("gw prints %q, without a description", printed)
	}
	for _, clause := range regexp.MustCompile(`[;,]\s*(?:or\s+)?`).Split(strings.ToLower(desc), -1) {
		if !strings.Contains(row, clause) {
			t.Errorf("requests.md upstream_forbidden row does not say %q, as gw prints it", clause)
		}
	}
}
