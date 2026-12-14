package main

import (
	"encoding/json/v2"
	"os"
	"os/exec"
	"regexp"
	"slices"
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

func TestCapabilitiesReviewCLILookupAndRenderer(t *testing.T) {
	tmpl := []gwclient.AWSTemplateCapability{{Name: "agent", SourceIPFromAgent: true}, {Name: "fixed"}}
	caps := []gwclient.CapabilityDescription{
		{Name: "bundle", Pairs: []string{"gateway:logs", "aws:assume=fixed", "aws:assume=agent"}},
		{Name: "simple", Pairs: []string{"aws:assume=fixed", "gateway:logs"}},
	}
	for _, x := range []struct {
		args []string
		want []int
	}{
		{[]string{"bundle"}, []int{0}},
		{[]string{"bundle", "--source-ip", "auto"}, []int{0}},
		{[]string{"bundle", "--source-ip", "93.184.216.34"}, nil},
		{[]string{"simple"}, nil},
		{[]string{"simple", "bundle", "aws:assume=agent", "gateway:logs"}, []int{1, 2}},
	} {
		cmd, msg, ok := parseAddArgs(x.args)
		if !ok {
			t.Fatal(msg)
		}
		var got []int
		if cmd.lookupSourceIP {
			got = awsAutoSourceIPIndices(cmd.input.Pairs, tmpl, caps)
		}
		if !slices.Equal(got, x.want) {
			t.Errorf("%v got %v expected %v", x.args, got, x.want)
		}
	}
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

func TestCapabilitiesReviewDynamicAgentAWSAutoIP(t *testing.T) {
	tmpl := []gwclient.AWSTemplateCapability{{Name: "example-role", SourceIPFromAgent: true}, {Name: "other-role"}}
	caps := []gwclient.CapabilityDescription{
		{Name: "role-cap", Pairs: []string{"aws:assume={agent}-role"}},
	}
	cmd, msg, ok := parseAddArgs([]string{"role-cap"})
	if !ok {
		t.Fatal(msg)
	}
	if !cmd.lookupSourceIP {
		t.Fatal("expected lookupSourceIP=true for capability")
	}
	if got := awsAutoSourceIPIndicesForAgent(cmd.input.Pairs, tmpl, caps, "example"); !slices.Equal(got, []int{0}) {
		t.Fatalf("example indices = %v, want [0]", got)
	}
	if got := awsAutoSourceIPIndicesForAgent(cmd.input.Pairs, tmpl, caps, "other"); len(got) != 0 {
		t.Fatalf("other indices = %v, want empty", got)
	}
}

func TestCapabilitiesReviewSetupDocAwkExpression(t *testing.T) {
	raw, err := os.ReadFile("../../docs/setup.md")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`PREFIX=\$\(gw caps --full \| awk '([^']+)'\)`)
	match := re.FindStringSubmatch(string(raw))
	if len(match) != 2 {
		t.Fatalf("docs/setup.md missing expected `PREFIX=$(gw caps --full | awk '...')` command")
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

func TestCapabilitiesReviewDynamicAgentAWSIPAndInstant(t *testing.T) {
	caps := []gwclient.CapabilityDescription{{Name: "deploy", Pairs: []string{"gateway:logs", "aws:assume={agent}-role@arn:aws:s3:::{agent}-bucket"}}}
	tmpls := []gwclient.AWSTemplateCapability{{Name: "worker-role"}, {Name: "worker-2-role", SourceIPFromAgent: true}}
	for _, x := range []struct {
		name string
		want []int
	}{{"worker", nil}, {"worker-2", []int{1}}, {"other", nil}} {
		for _, flags := range [][]string{nil, {"--source-ip", "auto"}} {
			cmd, msg, ok := parseAddArgs(append([]string{"gateway:logs", "deploy"}, flags...))
			if !ok || !cmd.lookupSourceIP {
				t.Fatal(msg)
			}
			got := awsAutoSourceIPIndicesForAgent(cmd.input.Pairs, tmpls, caps, x.name)
			if !slices.Equal(got, x.want) {
				t.Errorf("agent=%s got=%v want=%v", x.name, got, x.want)
			}
		}
	}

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
