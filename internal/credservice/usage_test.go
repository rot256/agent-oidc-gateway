package credservice

import (
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
)

func TestCredentialUsageIsBoundedAndSurvivesReload(t *testing.T) {
	var usage credentialUsage
	usage.configure([]cfgval.CredentialSummary{{Name: "github_token"}, {Name: "secret:old"}})
	now := time.Now().UTC()
	usage.record("github_token", now)
	usage.record("github_token", now.Add(-time.Hour))
	usage.record("secret:old", now)
	usage.record("unknown", now)
	snap := usage.snapshot()
	if len(snap) != 2 || !snap["github_token"].Equal(now) {
		t.Fatal(snap)
	}
	delete(snap, "github_token")
	usage.configure([]cfgval.CredentialSummary{{Name: "github_token"}, {Name: "box:build:agent"}})
	snap = usage.snapshot()
	if len(snap) != 2 || !snap["github_token"].Equal(now) || !snap["box:build:agent"].IsZero() {
		t.Fatal(snap)
	}
}
