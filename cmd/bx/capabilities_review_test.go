package main

import (
	"encoding/json/v2"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/strictjson"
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
	if strings.Contains(f.String(), `run "bx caps --full"`) {
		t.Errorf("full output suggests running itself:\n%s", f.String())
	}
	if strings.Contains(s.String(), "access: none") {
		t.Errorf("summary output contradicts standing access:\n%s", s.String())
	}
	// Verify documented signing pipeline fields appear in bx caps --full output.
	if !strings.Contains(f.String(), "commit_identity: A <a@example.com>") ||
		!strings.Contains(f.String(), "git_signing_config: ") ||
		!strings.Contains(f.String(), "signing_public_key: example") {
		t.Errorf("full output missing signing setup fields:\n%s", f.String())
	}
}

func TestCapabilitiesReviewSummaryJSONRetainsUnrepresentedGrant(t *testing.T) {
	c := gwclient.CapabilitiesResponse{
		Name:   "worker",
		Client: "alpha",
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

func TestCapabilitiesReviewRenderer(t *testing.T) {
	for _, args := range [][]string{{"--full", "deadbeef"}, {"deadbeef", "--full"}} {
		var o strings.Builder
		if n := runStatus(t.Context(), args, cliOptions{cwd: t.TempDir(), getenv: func(string) string { return "" }, stdout: &o, stderr: &o}); n != exitUsage {
			t.Errorf("status exit=%d", n)
		}
	}
	c := gwclient.CapabilitiesResponse{
		Name:                "worker",
		BranchPrefix:        "agent/worker/",
		SigningPublicKey:    "key",
		EnrollmentExpiresAt: time.Now(),
		CommitIdentity:      &gwclient.CommitIdentityCapability{Name: "A", Email: "a@example.com"},
		LiveGrants: []gwclient.RequestPairResult{
			{Permission: "token:raw", Target: "deploy", GrantID: "gr_1", RemainingRedemptions: new(2), Capability: &gwclient.CapabilityRef{Name: "kit"}},
		},
		CapabilityAccess: []gwclient.CapabilityAccess{
			{Name: "kit", Pairs: []gwclient.CapabilityAccessPair{{Permission: "token:raw", Target: "deploy", Live: true, GrantID: "gr_1"}}},
		},
	}
	var full, summary strings.Builder
	printCapabilities(&full, c)
	printCapabilitySummary(&summary, c)
	for _, key := range []string{"commit_identity:", "git_signing_config:", "signing_public_key:", "enrollment_expires_at:", "remaining_redemptions=2", "branch_prefix:"} {
		if !strings.Contains(full.String(), key) || strings.Contains(summary.String(), key) {
			t.Errorf("key %q full=%v summary=%v", key, strings.Contains(full.String(), key), strings.Contains(summary.String(), key))
		}
	}
	for _, b := range []struct{ body, want string }{{summary.String(), ""}, {full.String(), "agent/worker/\n"}} {
		cmd := exec.Command("awk", "/^branch_prefix: / { print $2; exit }")
		cmd.Stdin = strings.NewReader(b.body)
		out, e := cmd.Output()
		if e != nil || string(out) != b.want {
			t.Fatalf("awk output = %q (err=%v), want %q", string(out), e, b.want)
		}
	}
}

func TestCapabilitiesReviewSetupDocAwkExpression(t *testing.T) {
	raw, err := os.ReadFile("../../docs/setup.md")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`PREFIX=\$\(bx caps --full \| awk '([^']+)'\)`)
	match := re.FindStringSubmatch(string(raw))
	if len(match) != 2 {
		t.Fatalf("docs/setup.md missing expected `PREFIX=$(bx caps --full | awk '...')` command")
	}
	var full strings.Builder
	printCapabilities(&full, gwclient.CapabilitiesResponse{
		Name:         "worker",
		BranchPrefix: "agent/worker/",
	})
	cmd := exec.Command("awk", match[1])
	cmd.Stdin = strings.NewReader(full.String())
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("awk %q failed: %v", match[1], err)
	}
	if string(out) != "agent/worker/\n" {
		t.Fatalf("documented awk output = %q, want %q", string(out), "agent/worker/\n")
	}
}

func TestCapabilitiesReviewInstant(t *testing.T) {
	c := gwclient.CapabilitiesResponse{
		Instant: []gwclient.RuleSummary{{Permission: "gateway:logs"}},
		Capabilities: []gwclient.CapabilityDescription{
			{Name: "complex", Description: "Complex set", TargetFormat: "OWNER/REPO", Pairs: []string{"github:contents:read={repo}"}, AvailabilityUnverified: true},
		},
	}
	var s, f strings.Builder
	printCapabilitySummary(&s, c)
	printCapabilities(&f, c)
	if strings.Contains(s.String(), "instant:") || !strings.Contains(f.String(), "instant: 1") {
		t.Fatalf("instant summary=%q full=%q", s.String(), f.String())
	}
	if strings.Contains(s.String(), "availability not verified") || !strings.Contains(f.String(), "availability not verified") {
		t.Fatalf("availability not verified must appear only in full mode:\nsummary:\n%s\nfull:\n%s", s.String(), f.String())
	}
	sum := summarizeCapabilities(c)
	if len(sum.Capabilities) != 1 || sum.Capabilities[0].AvailabilityUnverified {
		t.Fatalf("plain JSON summary must omit availability_unverified: %+v", sum.Capabilities)
	}
}

func TestCapabilitiesReviewUnverifiedJSONEncoding(t *testing.T) {
	var c gwclient.CapabilitiesResponse
	if err := json.Unmarshal([]byte(`{"capabilities":[{"name":"work","availability_unverified":true},{"name":"home"}]}`), &c); err != nil {
		t.Fatal(err)
	}
	var s, f strings.Builder
	printCapabilitySummary(&s, c)
	printCapabilities(&f, c)
	sb, err := strictjson.Marshal(summarizeCapabilities(c))
	if err != nil {
		t.Fatal(err)
	}
	fb, err := strictjson.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(s.String(), "work") ||
		strings.Contains(s.String(), "availability not verified") ||
		strings.Count(f.String(), "(availability not verified)") != 1 ||
		strings.Contains(string(sb), "availability_unverified") ||
		strings.Count(string(fb), `"availability_unverified":true`) != 1 {
		t.Fatalf("unverified rendering/JSON mismatch:\nsummary:\n%s\nfull:\n%s\nplainJSON: %s\nfullJSON: %s", s.String(), f.String(), string(sb), string(fb))
	}
}
