package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

// A grant under a maximum lifetime shows its idle timeout, the maximum and,
// once approved, when it ends at the latest.
func TestGrantLineShowsMaximumLifetime(t *testing.T) {
	exp := time.Date(2026, 5, 1, 12, 30, 0, 0, time.UTC)
	deadline := exp.Add(30 * time.Minute)
	pending := gwclient.RequestPairResult{
		Permission: "aws:ec2:DescribeInstances", Target: "us-west-2",
		Lifetime: "default", AccessDuration: "30m", MaxLifetime: "1h", Refresh: true,
	}
	if got, want := formatPairOutcomeLine(pending, gwclient.RequestStatePending),
		"grant aws:ec2:DescribeInstances us-west-2 pending lifetime=default duration=30m refresh=true max_lifetime=1h"; got != want {
		t.Fatalf("pending line = %q, want %q", got, want)
	}
	live := pending
	live.GrantID, live.ExpiresAt, live.Deadline = "gr_1", &exp, &deadline
	if got, want := formatLiveGrantLine(live),
		"gr_1 aws:ec2:DescribeInstances us-west-2 lifetime=default duration=30m refresh=true max_lifetime=1h expires_at=2026-05-01T12:30:00Z deadline=2026-05-01T13:00:00Z"; got != want {
		t.Fatalf("live line = %q, want %q", got, want)
	}
	// An explicit lifetime is not repeated as a duration; a deadline equal
	// to the expiry is not repeated either.
	live.Lifetime, live.AccessDuration, live.Deadline = "1h", "1h", &exp
	if got := formatLiveGrantLine(live); strings.Contains(got, "duration=") || strings.Contains(got, "deadline=") {
		t.Fatalf("live line repeats terms: %q", got)
	}
}

// The refusal of a lifetime beyond the maximum names the maximum and gives
// the plain bx add, without --lifetime.
func TestLifetimeRefusalPrintsPlainAdd(t *testing.T) {
	var stderr bytes.Buffer
	printControlAPIError(&stderr, "bx add", &gwclient.RemoteAPIError{
		Status: 400, Code: errcode.InvalidPairs,
		Pairs: []gwclient.PairIssue{{
			Index: 0, Code: errcode.LifetimeExceedsMaximum,
			Message:     "The requested lifetime exceeds this pair's maximum lifetime of 1h.",
			Suggestion:  "Add the pair without --lifetime to get the idle timeout of 15m.",
			Alternative: &gwclient.GrantNeed{Permission: "aws:ec2:DescribeInstances", Target: "us-west-2"},
		}},
	}, true)
	got := stderr.String()
	for _, want := range []string{
		"pair[0] (lifetime_exceeds_maximum): The requested lifetime exceeds this pair's maximum lifetime of 1h.\n",
		"  suggestion: Add the pair without --lifetime to get the idle timeout of 15m.\n",
		"  alternative: run: bx add 'aws:ec2:DescribeInstances=us-west-2'\n",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("stderr:\n%s\nwant %q", got, want)
		}
	}
}

func TestCapabilitiesPrintLifetimes(t *testing.T) {
	var out bytes.Buffer
	printCapabilities(&out, gwclient.CapabilitiesResponse{
		Name: "agent", Lifetimes: gwclient.LifetimesCapability{
			Idle: "12h", Max: "7d",
			Rules: []gwclient.RuleLifetimeTerm{
				{Permission: "aws:ec2:DescribeInstances", Target: "us-west-2", Idle: "15m", Max: "1h"},
				{Permission: "aws:ec2:DescribeInstances", Target: "us-east-1", Max: "2h"},
			},
		},
	})
	got := out.String()
	for _, want := range []string{
		"lifetimes: idle=12h max=7d\n",
		"rule_lifetimes: 2\n  aws:ec2:DescribeInstances us-west-2 idle=15m max=1h\n  aws:ec2:DescribeInstances us-east-1 fixed max=2h\n",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("caps output:\n%s\nwant %q", got, want)
		}
	}
}
