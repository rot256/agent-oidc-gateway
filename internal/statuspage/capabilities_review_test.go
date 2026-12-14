package statuspage

import (
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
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
		{"token:redeem", "gwref:stored/0123456789abcdef0123456789abcdef", "The agent receives the secret value through gw run."},
		{githubpolicy.PermToken, "", githubpolicy.TokenWarning},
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
			if v.p == "token:redeem" {
				pv.StoredBy = "storer"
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

func TestCapabilitiesReviewBoundedRawSummaryPerTarget(t *testing.T) {
	ref := config.CapabilityRef{Name: "run"}
	v := credservice.ApprovePageView{
		RequestID:    "deadbeef",
		RequestNonce: "11223344",
		Terms:        "abcd",
		State:        credservice.RequestPending,
		Identity:     testReviewIdentity(),
		Capabilities: []credservice.CapabilityDescription{{Name: ref.Name, Description: "Run & review"}},
	}
	for _, p := range []string{"first", "second"} {
		pair, e := grants.ParsePair("token:raw", p, nil)
		if e != nil {
			t.Fatal(e)
		}
		v.Pairs = append(v.Pairs, pair)
		v.PairViews = append(v.PairViews, credservice.ApprovePairView{
			Pair: pair, Capability: ref, AccessDuration: time.Hour, Refresh: true, MaxLifetime: 3 * time.Hour, MaxRedemptions: 3,
		})
	}
	other, _ := grants.ParsePair("gateway:logs", "", nil)
	v.Pairs = append(v.Pairs, other)
	v.PairViews = append(v.PairViews, credservice.ApprovePairView{Pair: other, AccessDuration: time.Minute})
	b := renderTestUI(t, &reviewRenderService{view: v}, nil)("GET", "/approve/deadbeef", nil).Body.String()
	pre, _, ok := strings.Cut(b, `<details class="capability-details">`)
	if !ok {
		t.Fatal("no details")
	}
	for _, s := range []string{
		"first</bdi></code>: Redemption Limit 3",
		"second</bdi></code>: Redemption Limit 3",
		"Run &amp; review",
		"maximum lifetime of 3h",
	} {
		if !strings.Contains(pre, s) {
			t.Error(s)
		}
	}
	if strings.Count(pre, "Revoking access cannot recall copies.") != 2 {
		t.Error("expected copy warning per target")
	}
}

func TestCapabilitiesReviewSeparateGenerationsAndPendingDescription(t *testing.T) {
	t.Run("pending_uses_recorded_description", func(t *testing.T) {
		ref := config.CapabilityRef{Name: "kit"}
		pair, err := grants.ParsePair("gateway:logs", "", nil)
		if err != nil {
			t.Fatal(err)
		}
		view := credservice.ApprovePageView{
			RequestID:    "deadbeef",
			RequestNonce: "11223344",
			Terms:        "abcd",
			State:        credservice.RequestPending,
			Identity:     testReviewIdentity(),
			Pairs:        []grants.Pair{pair},
			PairViews: []credservice.ApprovePairView{{
				Pair:                  pair,
				Capability:            ref,
				CapabilityDescription: "Logs",
				CapabilityDefID:       "def-logs",
				AccessDuration:        time.Hour,
			}},
			// Even if the top-level Capabilities list has a replacement description,
			// the pair's recorded description must win.
			Capabilities: []credservice.CapabilityDescription{{Name: "kit", Description: "Issues"}},
		}
		body := renderTestUI(t, &reviewRenderService{view: view}, nil)("GET", "/approve/deadbeef", nil).Body.String()
		pre, _, ok := strings.Cut(body, `<details class="capability-details">`)
		if !ok {
			t.Fatal("missing capability details")
		}
		if !strings.Contains(pre, "Logs") || strings.Contains(pre, "Issues") {
			t.Fatalf("expected recorded description Logs without Issues:\n%s", pre)
		}
	})

	t.Run("agents_page_separates_generations", func(t *testing.T) {
		logsPair, err := grants.ParsePair("gateway:logs", "", nil)
		if err != nil {
			t.Fatal(err)
		}
		issuesPair, err := grants.ParsePair("github:issues:read", "acme/app", nil)
		if err != nil {
			t.Fatal(err)
		}
		ref := config.CapabilityRef{Name: "kit"}
		exp := time.Now().Add(time.Hour)
		snap := credservice.StatusSnapshot{
			Sessions: []credservice.SessionView{{
				ID:       "auth_1",
				Identity: testReviewIdentity(),
				Grants: []credservice.GrantView{
					{
						ID:                    "gr_logs",
						Capability:            ref,
						CapabilityDescription: "Logs",
						CapabilityDefID:       "def-logs",
						Lifetime:              "1h",
						AccessDuration:        time.Hour,
						ExpiresAt:             exp,
						ReviewPairs: []credservice.ApprovePairView{{
							Pair:                  logsPair,
							Capability:            ref,
							CapabilityDescription: "Logs",
							CapabilityDefID:       "def-logs",
							AccessDuration:        time.Hour,
						}},
					},
					{
						ID:                    "gr_issues",
						Capability:            ref,
						CapabilityDescription: "Issues",
						CapabilityDefID:       "def-issues",
						Lifetime:              "1h",
						AccessDuration:        time.Hour,
						ExpiresAt:             exp,
						ReviewPairs: []credservice.ApprovePairView{{
							Pair:                  issuesPair,
							RepoID:                42,
							RepoFullName:          "acme/app",
							Capability:            ref,
							CapabilityDescription: "Issues",
							CapabilityDefID:       "def-issues",
							AccessDuration:        time.Hour,
						}},
					},
				},
				Capabilities: []credservice.CapabilityAccess{
					{
						Name:        "kit",
						Description: "Logs",
						ExpiresAt:   &exp,
						Pairs:       []credservice.CapabilityAccessPair{{Permission: "gateway:logs", Live: true, GrantID: "gr_logs"}},
					},
					{
						Name:        "kit",
						Description: "Issues",
						ExpiresAt:   &exp,
						Pairs:       []credservice.CapabilityAccessPair{{Permission: "github:issues:read", Target: "acme/app", Live: true, GrantID: "gr_issues"}},
					},
				},
			}},
		}
		body := renderTestUI(t, &reviewRenderService{snapshot: snap}, nil)("GET", "/", nil).Body.String()
		if got := strings.Count(body, `<li class="permission-row capability-group">`); got != 2 {
			t.Fatalf("expected 2 separate capability-group cards for two live generations, got %d:\n%s", got, body)
		}
		if !strings.Contains(body, "Logs") || !strings.Contains(body, "Issues") {
			t.Fatalf("expected both generation descriptions Logs and Issues in Agents page:\n%s", body)
		}
	})
}

func TestCapabilitiesReviewOverlapViewDescriptions(t *testing.T) {
	ref := config.CapabilityRef{Name: "kit", Target: "acme/app"}
	var v credservice.SessionView
	v.Identity = testReviewIdentity()
	v.ID = "auth_1"
	for i, desc := range []string{"First dataset", "Second dataset"} {
		perm := []string{"github:contents:read", "github:issues:read"}[i]
		pair, e := grants.ParsePair(perm, "acme/app", nil)
		if e != nil {
			t.Fatal(e)
		}
		gid, def := []string{"gr_first", "gr_second"}[i], []string{"def-first", "def-second"}[i]
		exp := time.Now().Add(time.Hour)
		pv := credservice.ApprovePairView{
			Pair: pair, RepoID: 42, RepoFullName: "acme/app",
			Capability: ref, CapabilityDescription: desc, CapabilityDefID: def, AccessDuration: time.Hour,
		}
		v.Grants = append(v.Grants, credservice.GrantView{
			ID: gid, Capability: ref, CapabilityDescription: desc, CapabilityDefID: def,
			Lifetime: "1h", AccessDuration: time.Hour, ExpiresAt: exp,
			ReviewPairs: []credservice.ApprovePairView{pv},
		})
		ap := credservice.CapabilityAccessPair{Permission: perm, Target: "acme/app", Live: true, GrantID: gid}
		v.Capabilities = append(v.Capabilities, credservice.CapabilityAccess{
			Name: "kit", Target: ref.Target, Description: desc, ExpiresAt: &exp,
			GrantIDs: []string{gid}, Pairs: []credservice.CapabilityAccessPair{ap},
		})
	}
	for _, overlap := range []bool{false, true} {
		if overlap {
			v.Capabilities[0].Pairs = append(v.Capabilities[0].Pairs, v.Capabilities[1].Pairs[0])
		}
		snap := credservice.StatusSnapshot{Sessions: []credservice.SessionView{v}}
		html := renderTestUI(t, &reviewRenderService{snapshot: snap}, nil)("GET", "/", nil).Body.String()
		a, b := strings.Count(html, "First dataset"), strings.Count(html, "Second dataset")
		if a != 1 || b != 1 {
			t.Errorf("overlap=%t first descriptions=%d second descriptions=%d", overlap, a, b)
		}
	}
}

func TestCapabilitiesReviewDefinitionIDLookup(t *testing.T) {
	ref := config.CapabilityRef{Name: "kit", Target: "acme/app"}
	var v credservice.SessionView
	v.Identity = testReviewIdentity()
	v.ID = "auth_1"
	for i, desc := range []string{"First dataset", "Second dataset"} {
		perm := []string{"github:contents:read", "github:issues:read"}[i]
		pair, e := grants.ParsePair(perm, "acme/app", nil)
		if e != nil {
			t.Fatal(e)
		}
		gid, def := []string{"gr_first", "gr_second"}[i], []string{"def-first", "def-second"}[i]
		exp := time.Now().Add(time.Hour)
		pv := credservice.ApprovePairView{
			Pair: pair, RepoID: 42, RepoFullName: "acme/app",
			Capability: ref, CapabilityDescription: desc, CapabilityDefID: def, AccessDuration: time.Hour,
		}
		v.Grants = append(v.Grants, credservice.GrantView{
			ID: gid, Capability: ref, CapabilityDescription: desc, CapabilityDefID: def,
			Lifetime: "1h", AccessDuration: time.Hour, ExpiresAt: exp,
			ReviewPairs: []credservice.ApprovePairView{pv},
		})
		ap := credservice.CapabilityAccessPair{Permission: perm, Target: "acme/app", Live: true, GrantID: gid}
		v.Capabilities = append(v.Capabilities, credservice.CapabilityAccess{
			Name: "kit", Target: ref.Target, Description: desc, ExpiresAt: &exp,
			DefID: def, Pairs: []credservice.CapabilityAccessPair{ap},
		})
	}
	for _, overlap := range []bool{false, true} {
		if overlap {
			v.Capabilities[1].Pairs = append(v.Capabilities[1].Pairs, v.Capabilities[0].Pairs[0])
		}
		v.Capabilities[0], v.Capabilities[1] = v.Capabilities[1], v.Capabilities[0]
		for _, grant := range v.Grants {
			access := sessionCapability(v, capabilityGroupKey{Ref: grant.Capability, DefID: grant.CapabilityDefID}, nil)
			if access.DefID != grant.CapabilityDefID || access.Description != grant.CapabilityDescription {
				t.Errorf("wrong definition: got (%q, %q), want (%q, %q)", access.DefID, access.Description, grant.CapabilityDefID, grant.CapabilityDescription)
			}
		}
		snap := credservice.StatusSnapshot{Sessions: []credservice.SessionView{v}}
		html := renderTestUI(t, &reviewRenderService{snapshot: snap}, nil)("GET", "/", nil).Body.String()
		a, b := strings.Count(html, "First dataset"), strings.Count(html, "Second dataset")
		if a != 1 || b != 1 {
			t.Errorf("overlap=%t first descriptions=%d second descriptions=%d", overlap, a, b)
		}
	}
}
