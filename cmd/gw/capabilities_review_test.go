package main

import (
	"encoding/json/v2"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

func TestCapabilitiesReviewEmptyOutputAndStanding(t *testing.T) {
	c := gwclient.CapabilitiesResponse{
		CommitIdentity:   &gwclient.CommitIdentityCapability{Name: "A", Email: "a@example.com"},
		SigningPublicKey: "example",
		Standing:         []gwclient.RuleSummary{{Permission: "sign:commit"}},
	}
	var s, f strings.Builder
	printCapabilitySummary(&s, c)
	printCapabilities(&f, c)
	if strings.Contains(f.String(), `run "gw caps --full"`) {
		t.Errorf("full output suggests running itself:\n%s", f.String())
	}
	if strings.Contains(s.String(), "access: none") {
		t.Errorf("summary output contradicts standing access:\n%s", s.String())
	}
	// Verify documented signing pipeline fields appear in gw caps --full output.
	if !strings.Contains(f.String(), "commit_identity: A <a@example.com>") ||
		!strings.Contains(f.String(), "git_signing_config: ") ||
		!strings.Contains(f.String(), "signing_public_key: example") {
		t.Errorf("full output missing signing setup fields:\n%s", f.String())
	}
}

func TestCapabilitiesReviewSummaryJSONRetainsUnrepresentedGrant(t *testing.T) {
	c := gwclient.CapabilitiesResponse{
		Name:   "worker",
		Client: "hermes",
		LiveGrants: []gwclient.RequestPairResult{
			{
				GrantID:    "gr_live1",
				Permission: "gateway:logs",
				Capability: &gwclient.CapabilityRef{Name: "tool"},
			},
		},
		CapabilityAccess: []gwclient.CapabilityAccess{
			{
				Name: "tool",
				Pairs: []gwclient.CapabilityAccessPair{
					{Permission: "sign:commit", Live: true, Standing: true},
				},
			},
		},
	}
	sum := summarizeCapabilities(c)
	raw, err := json.Marshal(sum)
	if err != nil {
		t.Fatal(err)
	}
	if len(sum.LiveGrants) != 1 || sum.LiveGrants[0].GrantID != "gr_live1" || !strings.Contains(string(raw), "gr_live1") {
		t.Fatalf("summary JSON dropped unrepresented live grant: %s", raw)
	}
}

func TestCapabilitiesReviewAutoIPFlag(t *testing.T) {
	for _, s := range []string{"deploy", "aws:assume=role"} {
		c, msg, ok := parseAddArgs([]string{s, "--source-ip", "auto"})
		if !ok {
			t.Fatal(msg)
		}
		if !c.lookupSourceIP {
			t.Errorf("%q: automatic IP lookup skipped", s)
		}
	}
}

func TestCapabilitiesReviewStatusUsage(t *testing.T) {
	var out strings.Builder
	code := runStatus(t.Context(), []string{"--full", "deadbeef"}, cliOptions{
		cwd:    t.TempDir(),
		getenv: func(string) string { return "" },
		stdout: &out,
		stderr: &out,
	})
	if code != exitUsage {
		t.Errorf("want usage (%d), got %d: %s", exitUsage, code, out.String())
	}
}
