package config

import (
	"errors"
	"path"
	"slices"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

func TestCapabilitiesReviewDistinctTemplatesValidation(t *testing.T) {
	for _, pairs := range [][]string{
		{"github:contents:read={repo}", "github:contents:read=owner/repo"},
		{"github:contents:write={repo}@agent/{agent}/*", "github:contents:write={repo}@agent/agent/*"},
	} {
		cfg := &Config{Capabilities: map[string]CapabilityConfig{"dev": {Description: "Dev", Pairs: pairs}}}
		if err := cfg.validateACL(); err != nil {
			t.Errorf("%v: %v", pairs, err)
		}
	}
}

func TestCapabilitiesReviewTargetGrammar(t *testing.T) {
	c := Capability{
		UsesRepo: true,
		Pairs: []CapabilityPair{
			{Permission: "github:contents:write", Target: "{repo}@agent/{agent}/*"},
			{Permission: "sign:commit"},
		},
	}
	for _, s := range []string{"*", "acme/*", "acme/widget@main", "acme/widget#1", "acme/widget/docs", "a/b/c", "acme/", "/widget"} {
		if _, err := c.ParseTarget(s); !errors.Is(err, ErrCapabilityTarget) {
			t.Errorf("ParseTarget(%q) = %v, want ErrCapabilityTarget", s, err)
		}
	}
	for _, owner := range []string{"acme", "widgets"} {
		for _, a := range []string{"alex", "alex-2", "agent"} {
			r, err := c.ParseTarget(owner + "/Repo")
			if err != nil {
				t.Fatal(err)
			}
			want := []CapabilityPair{
				{Permission: "github:contents:write", Target: owner + "/repo@agent/" + a + "/*"},
				{Permission: "sign:commit"},
			}
			if got := c.Expand(r, a); !slices.Equal(got, want) {
				t.Errorf("Expand(%s/Repo, %s) = %v, want %v", owner, a, got, want)
			}
		}
	}
}

func TestCapabilitiesReviewOverlapPrecedence(t *testing.T) {
	a := AccessEntry{Clients: []string{"hermes"}, Principals: []string{"user:alice"}}
	b := AccessEntry{None: true}
	for _, maps := range [][]AccessEntry{{a, b}, {b, a}} {
		cfg := &Config{
			Clients:          testClientsMap("hermes", "t3"),
			CredentialGroups: map[string][]string{"g": {"sign:commit"}},
			Access:           map[string]*AccessEntry{"g": {Mappings: maps}},
		}
		if err := cfg.validateACL(); err != nil {
			t.Fatal(err)
		}
		var terms ApprovalPair
		terms.Pair.Permission = "sign:commit"
		terms.Client = "hermes"
		if !cfg.IsAutoApproved(terms) {
			t.Error("expected documented approval-free precedence")
		}
	}
}

func TestCapabilitiesReviewStrictDiagnosticsAndCatalog(t *testing.T) {
	raw := string(loadFilledExampleGatewayYAML(t))
	for _, v := range []struct {
		name     string
		from, to string
		wantDiag string
	}{
		{"old_rule_shorthand", "github:contents:read *", "github:read *", "permission"},
		{"old_capability_member", "github:contents:read={repo}", "github:read={repo}", "permission"},
		{"missing_aws_template", "github:contents:read={repo}", "aws:assume=missing-example", ""},
	} {
		t.Run(v.name, func(t *testing.T) {
			input := strings.Replace(raw, v.from, v.to, 1)
			if raw == input {
				t.Fatalf("fixture did not contain %q", v.from)
			}
			_, err := ParseStrict([]byte(input))
			if err == nil {
				t.Fatalf("%s unexpectedly accepted", v.to)
			}
			diag := cfgval.Diagnostic(err, "fallback")
			if v.wantDiag != "" && !strings.Contains(strings.ToLower(diag.Error()), v.wantDiag) {
				t.Errorf("diagnostic = %q, want substring %q (err=%v)", diag.Error(), v.wantDiag, err)
			}
		})
	}
}

func TestCapabilitiesReviewGlobIntersection(t *testing.T) {
	a, b := strings.Repeat("a", 34), strings.Repeat("b", 34)
	for _, x := range []struct {
		name, p, q, w string
		owner         bool
	}{
		{"exact", "lib", "lib", "lib", false},
		{"exact-disjoint", "lib", "libs", "", false},
		{"prefix-suffix", "foo*", "*bar", "foobar", false},
		{"overlap", "foo*", "*ood", "food", false},
		{"internal", "a*bc*d", "ab*c*d", "abcd", false},
		{"multi-star", "a**b*", "*a*b", "ab", false},
		{"disjoint-prefix", "a*", "b*", "", false},
		{"disjoint-suffix", "*x", "*y", "", false},
		{"wildcards", "*", "*", "x", false},
		{"dot", "*.", "*.*", "a.", false},
		{"git-suffix", "abc*", "*.git*", "abc.gita", false},
		{"git-only", "*.git", "*it", "", false},
		{"long", b + "*", "*" + a, b + a, false},
		{"over-limit", b + b + "*", "*" + a + a, "", false},
		{"owner", "team*", "*hub", "teamhub", true},
		{"managed", "team_*", "*m", "team_abm", true},
		{"dash", "*-team", "*-t*", "a-team", true},
		{"owner-too-long", b + "*", "*" + a, "", true},
	} {
		t.Run(x.name, func(t *testing.T) {
			valid := validRepoSegment
			if x.owner {
				valid = validOwnerSegment
			}
			check := func(s string) bool { p, _ := path.Match(x.p, s); q, _ := path.Match(x.q, s); return valid(s) && p && q }
			if x.w != "" && !check(x.w) {
				t.Fatal("broken witness", x.w)
			}
			for _, z := range [][2]string{{x.p, x.q}, {x.q, x.p}} {
				w, ok := intersectTwoGlobs(z[0], z[1], valid)
				if ok != (x.w != "") || ok && !check(w) {
					t.Errorf("%v returned (%q,%v), example %q", z, w, ok, x.w)
				}
			}
		})
	}

	// All 6 permutations of the three-pattern repo intersection must produce
	// a valid matching witness, independent of order.
	three := [][3]string{
		{"*api*", "team-*", "*-prod"},
		{"*api*", "*-prod", "team-*"},
		{"team-*", "*api*", "*-prod"},
		{"team-*", "*-prod", "*api*"},
		{"*-prod", "*api*", "team-*"},
		{"*-prod", "team-*", "*api*"},
	}
	for _, perm := range three {
		w, st := intersectGlobs(perm[:], segmentRepo)
		if st != globMatched || !validRepoSegment(w) {
			t.Fatalf("perm %v = (%q, %v), want matched valid repo", perm, w, st)
		}
		for _, p := range perm {
			if ok, _ := path.Match(p, w); !ok {
				t.Fatalf("witness %q does not match %q (perm %v)", w, p, perm)
			}
		}
	}

	// Proven empty returns globEmpty, distinct from globBudgetExhausted.
	if _, st := intersectGlobs([]string{"*.git", "*it"}, segmentRepo); st != globEmpty {
		t.Fatalf("proven empty returned status %v, want globEmpty", st)
	}
	if _, st := intersectGlobsWithBudget([]string{"*api*", "team-*", "*-prod"}, segmentRepo, 1); st != globBudgetExhausted {
		t.Fatalf("budget exhaustion returned status %v, want globBudgetExhausted", st)
	}
}

func TestCapabilitiesReviewCatalogDynamicAgent(t *testing.T) {
	raw := string(loadFilledExampleGatewayYAML(t))
	original, err := ParseStrict([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		pair, agent string
		ok          bool
	}{
		{"aws:assume=example-role", "example", true},
		{"token:raw=deploy-key", "deploy", true},
		{"aws:assume={agent}-role", "example", true},
		{"token:raw={agent}-key", "deploy", true},
		{"token:raw=absent-key", "deploy", false},
		{"aws:assume=absent-role", "example", false},
	} {
		t.Run(x.pair, func(t *testing.T) {
			perm, target, _ := strings.Cut(strings.ReplaceAll(x.pair, "{agent}", x.agent), "=")
			_, e := grants.ParsePair(perm, target, original.Catalog())
			if (e == nil) != x.ok {
				t.Fatal("fixture", e)
			}
			input := strings.Replace(raw, "github:contents:read={repo}", x.pair, 1)
			_, e = ParseStrict([]byte(input))
			if (e == nil) != x.ok {
				t.Errorf("%s for %s expected accepted=%t got %v", x.pair, x.agent, x.ok, e)
			}
		})
	}
	start, end := strings.Index(raw, "\nsigning:"), strings.Index(raw, "\nboxes:")
	if start < 0 || end <= start {
		t.Fatal("fixture")
	}
	if _, err := ParseStrict([]byte(raw[:start] + raw[end:])); err != nil {
		t.Fatalf("config without optional signing: %v", err)
	}
}
