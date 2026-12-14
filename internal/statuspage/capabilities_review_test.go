package statuspage

import (
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

func TestCapabilitiesReviewApprovalSummaryWarningsAndLifetime(t *testing.T) {
	ref := config.CapabilityRef{Name: "work & QA"}
	for _, v := range []struct {
		p, target, warn string
	}{
		{"aws:assume", "deploy", "Agent-reported IP"},
		{"token:raw", "deploy", "Unlimited"},
		{"token:use", "deploy@https://example.com", "This secret can also be shared"},
		{"sign:commit", "", "maximum lifetime of 2h"},
	} {
		t.Run(v.p, func(t *testing.T) {
			pair, err := grants.ParsePair(v.p, v.target, nil)
			if err != nil {
				t.Fatal(err)
			}
			other, _ := grants.ParsePair("gateway:logs", "", nil)
			pv := credservice.ApprovePairView{
				Pair:           pair,
				Capability:     ref,
				AccessDuration: time.Hour,
				Refresh:        true,
				MaxLifetime:    2 * time.Hour,
			}
			if v.p == "aws:assume" {
				pv.AWSSourceIP = "192.0.2.1"
				pv.AWSIPLocked = true
			}
			if v.p == "token:use" {
				pv.RawDeliverable = true
			}
			view := credservice.ApprovePageView{
				RequestID:    "deadbeef",
				RequestNonce: "11223344",
				Terms:        "abcd",
				State:        credservice.RequestPending,
				Identity:     testReviewIdentity(),
				Pairs:        []grants.Pair{pair, other},
				PairViews:    []credservice.ApprovePairView{pv, {Pair: other, AccessDuration: time.Minute}},
				Capabilities: []credservice.CapabilityDescription{{Name: ref.Name, Description: "Design <QA> & test"}},
			}
			body := renderTestUI(t, &reviewRenderService{view: view}, nil)("GET", "/approve/deadbeef", nil).Body.String()
			pre, _, found := strings.Cut(body, `<details class="capability-details">`)
			if !found || !strings.Contains(pre, "work &amp; QA") || !strings.Contains(pre, "Design &lt;QA&gt; &amp; test") {
				t.Fatal("missing or unescaped description")
			}
			if !strings.Contains(pre, v.warn) {
				t.Errorf("missing from summary: %q\nsummary:\n%s", v.warn, pre)
			}
		})
	}

	// Verify two affected targets with equal warning text both appear in the
	// collapsed summary (not deduplicated across targets) and No Expiry keeps
	// its warning pill and note in a mixed request.
	t.Run("two_targets_and_no_expiry", func(t *testing.T) {
		p1, _ := grants.ParsePair("token:raw", "secret-a", nil)
		p2, _ := grants.ParsePair("token:raw", "secret-b", nil)
		other, _ := grants.ParsePair("gateway:logs", "", nil)
		view := credservice.ApprovePageView{
			RequestID:    "deadbeef",
			RequestNonce: "11223344",
			Terms:        "abcd",
			State:        credservice.RequestPending,
			Identity:     testReviewIdentity(),
			Pairs:        []grants.Pair{p1, p2, other},
			PairViews: []credservice.ApprovePairView{
				{Pair: p1, Capability: ref, Lifetime: "never"},
				{Pair: p2, Capability: ref, Lifetime: "never"},
				{Pair: other, AccessDuration: time.Minute},
			},
			Capabilities: []credservice.CapabilityDescription{{Name: ref.Name, Description: "Raw bundle"}},
		}
		body := renderTestUI(t, &reviewRenderService{view: view}, nil)("GET", "/approve/deadbeef", nil).Body.String()
		pre, _, found := strings.Cut(body, `<details class="capability-details">`)
		if !found {
			t.Fatal("missing collapsed capability details")
		}
		for _, want := range []string{
			`<span class="pill danger">No Expiry</span>`,
			`Ends on revocation, restart, or loss of enrollment access.`,
			`<code><bdi>secret-a</bdi></code>: When the agent redeems this grant`,
			`<code><bdi>secret-b</bdi></code>: When the agent redeems this grant`,
			`<code><bdi>secret-a</bdi></code>: Redemption Limit <strong class="warning-text">Unlimited</strong>`,
			`<code><bdi>secret-b</bdi></code>: Redemption Limit <strong class="warning-text">Unlimited</strong>`,
		} {
			if !strings.Contains(pre, want) {
				t.Errorf("collapsed summary missing %q:\n%s", want, pre)
			}
		}
	})
}
