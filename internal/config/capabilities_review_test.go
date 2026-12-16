package config

import (
	"errors"
	"fmt"
	"path"
	"regexp"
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
	a := AccessEntry{Clients: []string{"alpha"}, Principals: []string{"user:alice"}}
	b := AccessEntry{None: true}
	for _, maps := range [][]AccessEntry{{a, b}, {b, a}} {
		cfg := &Config{
			Clients:          testClientsMap("alpha", "sigma"),
			CredentialGroups: map[string][]string{"g": {"sign:commit"}},
			Access:           map[string]*AccessEntry{"g": {Mappings: maps}},
		}
		if err := cfg.validateACL(); err != nil {
			t.Fatal(err)
		}
		var terms ApprovalPair
		terms.Pair.Permission = "sign:commit"
		terms.Client = "alpha"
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
		{"invalid_aws_region", "github:contents:read={repo}", "aws:ec2:DescribeInstances=missing-example", ""},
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
		{"aws:ec2:DescribeInstances=us-east-1", "example", true},
		{"token:raw=deploy-key", "deploy", true},
		{"aws:s3:GetObject=us-east-1@arn:aws:s3:::example-bucket/{agent}/file", "example", true},
		{"token:raw={agent}-key", "deploy", true},
		{"token:raw=absent-key", "deploy", false},
		{"aws:ec2:DescribeInstances=absent-role", "example", false},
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

var (
	reviewOwnerRE = regexp.MustCompile("^[a-z0-9][a-z0-9-]*(_[a-z0-9]{3,8})?$")
	reviewRepoRE  = regexp.MustCompile("^[a-z0-9._-]{1,100}$")
)

func reviewSegmentValid(s string, k globSegmentKind) bool {
	if k == segmentOwner {
		return len(s) <= 39 && reviewOwnerRE.MatchString(s)
	}
	return reviewRepoRE.MatchString(s) && s != "." && s != ".." && !strings.HasSuffix(s, ".git")
}

func reviewSegmentMatchesAll(s string, ps []string, k globSegmentKind) bool {
	if !reviewSegmentValid(s, k) {
		return false
	}
	for _, p := range ps {
		if ok, _ := path.Match(strings.ToLower(p), s); !ok {
			return false
		}
	}
	return true
}

func reviewPermutations(ps []string, fn func([]string)) {
	var walk func(int)
	walk = func(i int) {
		if i == len(ps) {
			fn(ps)
			return
		}
		for j := i; j < len(ps); j++ {
			ps[i], ps[j] = ps[j], ps[i]
			walk(i + 1)
			ps[i], ps[j] = ps[j], ps[i]
		}
	}
	walk(0)
}

func TestCapabilitiesReviewGlobExhaustive(t *testing.T) {
	pool := []string{"*", "a", "b", "a*", "*b", "**a**", "*a*b", "a*b*", "*bb*", "ab", "b*a", "*ba", "aa*", "b**b"}
	var words []string
	var generate func(string)
	generate = func(w string) {
		if w != "" {
			words = append(words, w)
		}
		if len(w) < 8 {
			generate(w + "a")
			generate(w + "b")
		}
	}
	generate("")
	matches := map[string]map[string]bool{}
	for _, p := range pool {
		matches[p] = map[string]bool{}
		for _, w := range words {
			matches[p][w], _ = path.Match(p, w)
		}
	}
	sets, calls, yes := 0, 0, 0
	var choose func(int, []string)
	choose = func(i int, ps []string) {
		if len(ps) >= 3 {
			exists := slices.ContainsFunc(words, func(w string) bool {
				for _, p := range ps {
					if !matches[p][w] {
						return false
					}
				}
				return true
			})
			sets++
			if exists {
				yes++
			}
			for _, kind := range []globSegmentKind{segmentOwner, segmentRepo} {
				first := ""
				seen := false
				reviewPermutations(ps, func(q []string) {
					w, st := intersectGlobs(q, kind)
					calls++
					if st == globBudgetExhausted || exists != (st == globMatched) || exists && !reviewSegmentMatchesAll(w, q, kind) || seen && first != w {
						t.Fatalf("%v kind=%d exists=%t got %q %v first %q", q, kind, exists, w, st, first)
					}
					first = w
					seen = true
				})
			}
		}
		if len(ps) < 4 {
			for j := i; j < len(pool); j++ {
				choose(j+1, append(ps, pool[j]))
			}
		}
	}
	choose(0, nil)
	t.Logf("sets=%d positive=%d words=%d ordered checks=%d", sets, yes, len(words), calls)
}

func TestCapabilitiesReviewGlobLimits(t *testing.T) {
	rep := strings.Repeat
	for _, x := range []struct {
		name string
		k    globSegmentKind
		ps   []string
		w    string
	}{
		{"dot", segmentRepo, []string{".", "*", "*."}, ""},
		{"two-dots", segmentRepo, []string{"..", "*.", ".*"}, ""},
		{"three-dots", segmentRepo, []string{"...", "*.", ".*"}, "..."},
		{"git", segmentRepo, []string{"*.GIT", "*it", "a*"}, ""},
		{"git-plus", segmentRepo, []string{"*.git*", "*t*", "a*"}, "a.gita"},
		{"100", segmentRepo, []string{rep("a", 50) + "*", "*" + rep("b", 50), "*ab*"}, rep("a", 50) + rep("b", 50)},
		{"101", segmentRepo, []string{rep("a", 51) + "*", "*" + rep("b", 50), "*ab*"}, ""},
		{"100-plus-star", segmentRepo, []string{rep("a", 100) + "*", "*a", "a*"}, rep("a", 100)},
		{"100-git", segmentRepo, []string{rep("a", 96) + ".git*", "*t*", "a*"}, ""},
		{"39", segmentOwner, []string{rep("a", 35) + "_*", "*abc", "*_*"}, rep("a", 35) + "_abc"},
		{"40", segmentOwner, []string{rep("a", 36) + "_*", "*abc", "*_*"}, ""},
		{"dash", segmentOwner, []string{"-a*", "*a", "*"}, ""},
		{"managed-short", segmentOwner, []string{"a_ab", "a*", "*b"}, ""},
		{"managed-eight", segmentOwner, []string{"a_12345678", "a*", "*8"}, "a_12345678"},
		{"managed-nine", segmentOwner, []string{"a_123456789", "a*", "*9"}, ""},
		{"star-127", segmentRepo, []string{rep("a*", 63) + "a", "a*", "*a"}, rep("a", 64)},
		{"star-128", segmentRepo, []string{rep("a*", 64), "a*", "*a"}, rep("a", 64)},
		{"star-199", segmentRepo, []string{rep("a*", 99) + "a", "a*", "*a"}, rep("a", 100)},
		{"star-201", segmentRepo, []string{"*" + rep("a*", 100), "a*", "*a"}, rep("a", 100)},
	} {
		t.Run(x.name, func(t *testing.T) {
			if x.w != "" && !reviewSegmentMatchesAll(x.w, x.ps, x.k) {
				t.Fatal("fixture")
			}
			var first string
			reviewPermutations(x.ps, func(q []string) {
				w, st := intersectGlobs(q, x.k)
				if st == globBudgetExhausted || (st == globMatched) != (x.w != "") || st == globMatched && !reviewSegmentMatchesAll(w, q, x.k) || first != "" && w != first {
					t.Fatalf("status=%d got %q example %q", st, w, x.w)
				}
				first = w
			})
		})
	}
}

func TestCapabilitiesReviewGlobBudget(t *testing.T) {
	for _, p := range [][]string{
		{"team-*", "*api*", "*-prod"},
		{"*payments*", "*web*", "*prod*", "*region*"},
		{"*team*catalog*", "*deploy*prod*", "*service*app*", "*infra*eu*"},
		{"*acme*api*v1*", "*svc*prod*eu*", "*go*team*dev*", "*data*ops*qa*"},
	} {
		for _, b := range []int{0, 1, maxGlobSearchStates} {
			w, st := intersectGlobsWithBudget(p, segmentRepo, b)
			if b <= 1 && st != globBudgetExhausted || b > 1 && (st != globMatched || !reviewSegmentMatchesAll(w, p, segmentRepo)) {
				t.Errorf("budget=%d patterns=%v status=%d witness=%q", b, p, st, w)
			}
		}
	}
}

func TestCapabilitiesReviewCoverageAndLimits(t *testing.T) {
	allPerms := []string{
		"github:contents:read", "github:issues:read", "github:actions:read", "github:pull-requests:read",
		"github:issues:write", "github:actions:write", "github:pull-requests:write", "github:contents:write",
	}
	buildCfg := func(t *testing.T, groups map[string][]string, perms []string) *Config {
		t.Helper()
		var pairs []string
		for _, p := range perms {
			pairs = append(pairs, p+"={repo}")
		}
		cfg := &Config{
			Capabilities:     map[string]CapabilityConfig{"work": {Description: "Work", Pairs: pairs}},
			CredentialGroups: groups,
			Access:           map[string]*AccessEntry{},
		}
		for g := range groups {
			u := "alice"
			if g == "bob" {
				u = "bob"
			}
			cfg.Access[g] = &AccessEntry{Principals: []string{"user:" + u}}
		}
		if err := cfg.validateACL(); err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	checkVisible := func(t *testing.T, c *Config, slug string) {
		t.Helper()
		cap, _ := c.CapabilityFor("work", "")
		eligible := c.capabilityRequestableForTarget(cap, "", "worker", slug, true, c.Catalog())
		visible := c.CapabilityVisibleFor(cap, "", "worker", true)
		if !eligible || !visible {
			t.Errorf("target=%s eligible=%t visible=%t, want both true", slug, eligible, visible)
		}
	}
	t.Run("mask", func(t *testing.T) {
		c := buildCfg(t, map[string][]string{"tools": {"github:contents:read acme/" + strings.Repeat("a*", 64)}}, allPerms[:1])
		checkVisible(t, c, "acme/"+strings.Repeat("a", 64))
	})
	t.Run("states", func(t *testing.T) {
		pats := []string{"*app*dev*", "*ops*eu*", "*web*qa*", "*api*prod*", "*team*db*", "*svc*go*", "*data*ci*"}
		var rules []string
		for i, p := range pats {
			rules = append(rules, allPerms[i]+" acme/"+p)
		}
		w := "app-dev-ops-eu-web-qa-api-prod-team-db-svc-go-data-ci"
		if !reviewSegmentMatchesAll(w, pats, segmentRepo) {
			t.Fatal("fixture")
		}
		_, st := intersectGlobs(pats, segmentRepo)
		if st == globEmpty {
			t.Fatal("reported empty")
		}
		c := buildCfg(t, map[string][]string{"tools": rules}, allPerms[:len(pats)])
		checkVisible(t, c, "acme/"+w)
		cap, _ := c.CapabilityFor("work", "")
		if got := c.CapabilityAvailabilityFor(cap, "", "worker", true); got != CapabilityUnverified {
			t.Errorf("CapabilityAvailabilityFor(states) = %v, want CapabilityUnverified", got)
		}
	})
	for _, extra := range []string{"aa-common", "zz-common"} {
		t.Run(extra, func(t *testing.T) {
			groups := map[string][]string{extra: {"work team/app"}}
			for i, p := range allPerms[:6] {
				name := "alice"
				if i == 0 {
					name = "bob"
				}
				for _, rp := range []string{"acme/*", "acme/a*", "acme/*b", "acme/*c*"} {
					groups[name] = append(groups[name], p+" "+rp)
				}
			}
			c := buildCfg(t, groups, allPerms[:6])
			checkVisible(t, c, "team/app")
		})
	}
}

func TestCapabilitiesReviewTemplateCatalogValidation(t *testing.T) {
	raw := string(loadFilledExampleGatewayYAML(t))
	cfg, err := ParseStrict([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		pair, agent string
		valid       bool
	}{
		{"token:use={agent}-api@https://search.example.com", "search", true},
		{"token:use=search-api@https://{agent}.example.com", "search", true},
		{"token:use=https://{agent}.example.com", "search", true},
		{"token:use=absent@https://{agent}.example.com", "search", false},
		{"hcloud:dns=staging/example.com/{agent}", "worker", true},
		{"hcloud:dns=absent/example.com/{agent}", "worker", false},
		{"hcloud:dns=absent/{agent}.example.com", "worker", false},
		{"hcloud:dns={agent}/example.com", "staging", true},
		{"aws:s3:ListBucket=us-east-1@arn:aws:s3:::{agent}", "worker", true},
		{"aws:s3:ListBucket=absent@arn:aws:s3:::{agent}", "worker", false},
	} {
		t.Run(x.pair, func(t *testing.T) {
			perm, target, _ := strings.Cut(strings.ReplaceAll(x.pair, "{agent}", x.agent), "=")
			_, e := grants.ParsePair(perm, target, cfg.Catalog())
			if (e == nil) != x.valid {
				t.Fatalf("fixture %s: %v", x.pair, e)
			}
			changed := strings.Replace(raw, "github:contents:read={repo}", x.pair, 1)
			_, e = ParseStrict([]byte(changed))
			if (e == nil) != x.valid {
				t.Errorf("%s for %s expected valid=%t got %v", x.pair, x.agent, x.valid, e)
			}
		})
	}

	// Conflicting fixed repository spellings (case-differing) in one capability
	// definition are rejected at config load.
	t.Run("conflicting_fixed_repo_case", func(t *testing.T) {
		bad := &Config{
			Capabilities: map[string]CapabilityConfig{
				"work": {
					Description: "Work",
					Pairs:       []string{"github:contents:read=Acme/App", "github:issues:read=acme/app"},
				},
			},
		}
		if err := bad.validateACL(); err == nil {
			t.Fatal("expected config error for case-conflicting fixed repo spellings")
		}
		good := &Config{
			Capabilities: map[string]CapabilityConfig{
				"work": {
					Description: "Work",
					Pairs:       []string{"github:contents:read=acme/app", "github:issues:read=acme/app"},
				},
			},
		}
		if err := good.validateACL(); err != nil {
			t.Fatalf("same-case fixed repo spellings unexpectedly failed: %v", err)
		}
	})
}

func TestCapabilitiesReviewGlobMasksFullRange(t *testing.T) {
	for pos := 128; pos <= 202; pos++ {
		p := strings.Repeat("*a", 101)[:pos-1]
		minLen := strings.Count(p, "a")
		w := strings.Repeat("a", minLen)
		for _, q := range [][]string{{p}, {p, "a*", "*a", w}, {w, "*a", p, "a*"}} {
			got, st := intersectGlobs(q, segmentRepo)
			if st != globMatched || got != w || !reviewSegmentMatchesAll(got, q, segmentRepo) {
				t.Fatalf("pos=%d got %q %d", pos, got, st)
			}
		}
		if _, st := intersectGlobs([]string{p, w[1:]}, segmentRepo); st != globEmpty {
			t.Fatalf("pos=%d negative control got status %d, want globEmpty", pos, st)
		}
	}
}

func TestCapabilitiesReviewGroupOrderingAvailability(t *testing.T) {
	allPerms := []string{
		"github:contents:read", "github:issues:read", "github:actions:read",
		"github:pull-requests:read", "github:issues:write", "github:actions:write",
	}
	buildCfg := func(t *testing.T, groups map[string][]string, perms []string) *Config {
		t.Helper()
		var pairs []string
		for _, p := range perms {
			pairs = append(pairs, p+"={repo}")
		}
		cfg := &Config{
			Capabilities:     map[string]CapabilityConfig{"work": {Description: "Work", Pairs: pairs}},
			CredentialGroups: groups,
			Access:           map[string]*AccessEntry{},
		}
		for g := range groups {
			u := "alice"
			if g == "bob" {
				u = "bob"
			}
			cfg.Access[g] = &AccessEntry{Principals: []string{"user:" + u}}
		}
		if err := cfg.validateACL(); err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	for _, named := range []bool{false, true} {
		for _, extra := range []string{"aa-common", "zz-common"} {
			t.Run(fmt.Sprintf("%t-%s", named, extra), func(t *testing.T) {
				groups := map[string][]string{}
				for i, perm := range allPerms {
					g := "alice"
					if i == 0 {
						g = "bob"
					}
					for _, p := range []string{"acme/*", "acme/a*", "acme/*b", "acme/*c*"} {
						groups[g] = append(groups[g], perm+" "+p)
					}
					groups[extra] = append(groups[extra], perm+" team/app")
				}
				if named {
					groups[extra] = []string{"work team/app"}
				}
				c := buildCfg(t, groups, allPerms)
				cap, _ := c.CapabilityFor("work", "")
				if !c.capabilityRequestableForTarget(cap, "", "worker", "team/app", true, c.Catalog()) ||
					c.capabilityRequestableForTarget(cap, "", "worker", "acme/acb", true, c.Catalog()) {
					t.Fatal("fixture")
				}
				v := c.VisibleCapabilitiesDetailedFor("", "worker", true)
				if len(v) != 1 {
					t.Fatal("hidden")
				}
				if v[0].AvailabilityUnverified != (!named && extra == "zz-common") {
					t.Errorf("unverified=%t, want %t", v[0].AvailabilityUnverified, !named && extra == "zz-common")
				}
			})
		}
	}
}

func TestCapabilitiesReviewStrictTemplatesAndCaseConflicts(t *testing.T) {
	raw := string(loadFilledExampleGatewayYAML(t))
	makeConfig := func(pairs string) (*Config, error) {
		s := strings.Replace(raw, "\ncapabilities:\n", "\ncapabilities:\n  custom:\n    description: My set\n    pairs: ["+pairs+"]\n", 1)
		s = strings.Replace(s, "\ncredential-groups:\n", "\ncredential-groups:\n  my-set: [custom]\n", 1)
		s = strings.Replace(s, "\naccess:\n", "\naccess:\n  my-set: [\"user:alice\"]\n", 1)
		return ParseStrict([]byte(s))
	}
	for _, p := range []string{
		"token:use=search-api@https://{agent}.example.com",
		"token:use=https://{agent}.example.com",
		"token:use={agent}-api@https://{agent}.example.com",
		"hcloud:dns=staging/{agent}.example.com/{agent}",
		"hcloud:dns={agent}/example.com/{agent}",
	} {
		c, e := makeConfig(fmt.Sprintf("%q", p))
		if e != nil {
			t.Errorf("%s: %v", p, e)
			continue
		}
		cap, ok := c.CapabilityFor("custom", "claude")
		if !ok {
			t.Fatal("fixture")
		}
		for _, name := range []string{"search", "staging", "other"} {
			want := name == "search"
			if strings.HasPrefix(p, "hcloud:") {
				want = strings.Contains(p, "=staging/") || name == "staging"
			}
			got := c.CapabilityAvailabilityFor(cap, "claude", name, true)
			if (got == CapabilityAvailable) != want {
				t.Errorf("%s name=%s got=%d want=%t", p, name, got, want)
			}
		}
	}
	for _, p := range []string{
		"hcloud:dns=absent/{agent}.example.com/{agent}",
		"token:use=absent@https://{agent}.example.com",
	} {
		if _, e := makeConfig(fmt.Sprintf("%q", p)); e == nil {
			t.Errorf("accepted absent resource %s", p)
		}
	}
	for _, pair := range []string{"github:contents:write=Acme/App@agent/{agent}/*", "github:contents:read=Acme/App"} {
		for _, slug := range []string{"Acme/App", "acme/App", "Acme/app", "acme/app"} {
			_, err := makeConfig(fmt.Sprintf("%q, %q", pair, "github:issues:read="+slug))
			if (err == nil) != (slug == "Acme/App") || err != nil && !strings.Contains(err.Error(), "invalid pair in capabilities configuration") {
				t.Errorf("%s %s: %v", pair, slug, err)
			}
		}
	}
}

func TestCapabilitiesReviewLimitThenMatch(t *testing.T) {
	allPerms := []string{
		"github:contents:read", "github:issues:read", "github:actions:read", "github:pull-requests:read",
		"github:issues:write", "github:actions:write", "github:pull-requests:write",
	}
	pats := []string{"*app*dev*", "*ops*eu*", "*web*qa*", "*api*prod*", "*team*db*", "*svc*go*", "*data*ci*"}
	groups := map[string][]string{}
	for i, p := range pats {
		groups["acme"] = append(groups["acme"], allPerms[i]+" acme/"+p)
		groups["team"] = append(groups["team"], allPerms[i]+" team/app")
	}
	for _, onlyHard := range []bool{true, false} {
		t.Run(fmt.Sprintf("onlyHard=%t", onlyHard), func(t *testing.T) {
			g := map[string][]string{"acme": groups["acme"]}
			if !onlyHard {
				g["team"] = groups["team"]
			}
			var pairs []string
			for _, p := range allPerms {
				pairs = append(pairs, p+"={repo}")
			}
			cfg := &Config{
				Capabilities:     map[string]CapabilityConfig{"work": {Description: "Work", Pairs: pairs}},
				CredentialGroups: g,
				Access:           map[string]*AccessEntry{},
			}
			for name := range g {
				cfg.Access[name] = &AccessEntry{Principals: []string{"user:alice"}}
			}
			if err := cfg.validateACL(); err != nil {
				t.Fatal(err)
			}
			v := cfg.VisibleCapabilitiesDetailedFor("", "worker", true)
			if len(v) != 1 {
				t.Fatal("hidden")
			}
			// Once a real witness is found, availability is verified and the flag is cleared.
			if v[0].AvailabilityUnverified != onlyHard {
				t.Errorf("onlyHard=%t unverified=%t, want %t", onlyHard, v[0].AvailabilityUnverified, onlyHard)
			}
		})
	}
}
