package githubpolicy

import (
	"errors"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

func TestParseRepoCreateTarget(t *testing.T) {
	valid := []struct {
		raw  string
		want string
	}{
		{"Acme/Widgets", "acme/widgets private"},
		{"acme/widgets private", "acme/widgets private"},
		{"acme/widgets public", "acme/widgets public"},
		{"acme/widgets internal", "acme/widgets internal"},
		{"acme/widgets init", "acme/widgets private init"},
		{"acme/widgets init public", "acme/widgets public init"},
		{"acme/widgets template=Acme/Template", "acme/widgets private template=acme/template"},
		{"acme/widgets public template=acme/t", "acme/widgets public template=acme/t"},
		{"acme/w.e_b-1", "acme/w.e_b-1 private"},
	}
	for _, tc := range valid {
		got, err := ParsePairTarget(PermReposCreate, tc.raw)
		if err != nil {
			t.Errorf("ParsePairTarget(repos:create, %q): %v", tc.raw, err)
			continue
		}
		if got.Kind != grantval.TargetRepoCreate || got.String() != tc.want {
			t.Errorf("ParsePairTarget(repos:create, %q) = %v %q, want %q", tc.raw, got.Kind, got.String(), tc.want)
		}
		// The canonical form parses to the same target.
		again, err := ParsePairTarget(PermReposCreate, got.String())
		if err != nil || again != got {
			t.Errorf("canonical %q reparses to %+v, %v", got.String(), again, err)
		}
	}

	invalid := []struct {
		raw  string
		want error
	}{
		{"acme", ErrInvalidTarget},
		{"acme/widgets@main", ErrInvalidTarget},
		{"acme/widgets.git", ErrInvalidTarget},
		{"acme/my widgets", ErrInvalidCreateOption},
		{"acme/widgets  public", ErrInvalidTarget},
		{"acme/widgets public private", ErrInvalidCreateOption},
		{"acme/widgets public public", ErrInvalidCreateOption},
		{"acme/widgets init init", ErrInvalidCreateOption},
		{"acme/widgets delete", ErrInvalidCreateOption},
		{"acme/widgets template=acme", ErrInvalidCreateOption},
		{"acme/widgets template=", ErrInvalidCreateOption},
		{"acme/widgets template=a/b template=a/c", ErrInvalidCreateOption},
		{"acme/widgets template=a/b init", ErrInvalidCreateOption},
		{"acme/widgets init template=a/b", ErrInvalidCreateOption},
		{"*/widgets", ErrInvalidTarget},
		{"acme/*", ErrInvalidTarget},
	}
	for _, tc := range invalid {
		if _, err := ParsePairTarget(PermReposCreate, tc.raw); !errors.Is(err, tc.want) {
			t.Errorf("ParsePairTarget(repos:create, %q) = %v, want %v", tc.raw, err, tc.want)
		}
	}
}

func TestReposCreateIsNotARepositoryPermission(t *testing.T) {
	if !IsPermission(PermReposCreate) || IsRepositoryPermission(PermReposCreate) || IsConcretePermission(PermReposCreate) {
		t.Fatal("github:repos:create must be a GitHub permission that pins no existing repository")
	}
	for _, perm := range RulePermissions(ruleWildcard) {
		if perm == PermReposCreate {
			t.Fatal("the github:* wildcard must not include github:repos:create")
		}
	}
}

func TestParseCreateRule(t *testing.T) {
	valid := []struct {
		target string
		opts   []string
		want   string
	}{
		{"", nil, "*"},
		{"*", nil, "*"},
		{"Acme", nil, "acme/*"},
		{"Acme/*", nil, "acme/*"},
		{"Acme/Agent-*", nil, "acme/agent-*"},
		{"acme/{agent}-*", []string{"public"}, "acme/{agent}-* public"},
		{"acme/exact", []string{"template", "internal", "public"}, "acme/exact public internal template"},
		{"*/scratch-*", nil, "*/scratch-*"},
	}
	for _, tc := range valid {
		got, rr, err := ParseRule(PermReposCreate, tc.target, tc.opts)
		if err != nil {
			t.Errorf("ParseRule(repos:create, %q, %v): %v", tc.target, tc.opts, err)
			continue
		}
		if got != tc.want || !rr.IsCreate {
			t.Errorf("ParseRule(repos:create, %q, %v) = %q, want %q", tc.target, tc.opts, got, tc.want)
		}
	}

	invalid := []struct {
		target string
		opts   []string
	}{
		{"acme/app@main", nil},
		{"acme/a*b", nil},
		{"acme/**", nil},
		{"acme/{agents}-*", nil},
		{"acme/a b", nil},
		{"acme/x.git", nil},
		{"ac*me/x", nil},
		{"{agent}/x", nil},
		{"acme/x", []string{"delete"}},
		{"acme/x", []string{"private"}},
		{"acme/x", []string{"public", "public"}},
	}
	for _, tc := range invalid {
		if _, _, err := ParseRule(PermReposCreate, tc.target, tc.opts); err == nil {
			t.Errorf("ParseRule(repos:create, %q, %v) = nil, want error", tc.target, tc.opts)
		}
	}
}

func TestCreateRuleMatching(t *testing.T) {
	pair := func(raw string) grantval.Pair {
		t.Helper()
		target, err := ParsePairTarget(PermReposCreate, raw)
		if err != nil {
			t.Fatal(err)
		}
		return grantval.Pair{Permission: PermReposCreate, Target: target}
	}
	rule := func(target string, opts ...string) RepoRule {
		t.Helper()
		_, rr, err := ParseRule(PermReposCreate, target, opts)
		if err != nil {
			t.Fatal(err)
		}
		return rr
	}
	cases := []struct {
		rule  RepoRule
		pair  string
		agent string
		want  bool
	}{
		{rule("acme"), "Acme/Anything", "", true},
		{rule("acme"), "other/anything", "", false},
		{rule("*"), "other/anything", "", true},
		{rule("acme/agent-*"), "acme/Agent-Tool", "", true},
		{rule("acme/agent-*"), "acme/tool", "", false},
		{rule("acme/exact"), "acme/exact", "", true},
		{rule("acme/exact"), "acme/exact2", "", false},
		{rule("acme/{agent}-*"), "acme/bot-x", "bot", true},
		{rule("acme/{agent}-*"), "acme/bot2-x", "bot", false},
		{rule("acme/{agent}-*"), "acme/bot-x", "", false},
		// Without options only private, template-free repositories.
		{rule("acme"), "acme/x public", "", false},
		{rule("acme"), "acme/x internal", "", false},
		{rule("acme"), "acme/x template=acme/t", "", false},
		{rule("acme"), "acme/x init", "", true},
		{rule("acme", "public"), "acme/x public", "", true},
		{rule("acme", "public"), "acme/x internal", "", false},
		{rule("acme", "internal"), "acme/x internal", "", true},
		{rule("acme", "template"), "acme/x template=acme/t", "", true},
	}
	for _, tc := range cases {
		if got := tc.rule.MatchesRepo(PermReposCreate, tc.agent, pair(tc.pair)); got != tc.want {
			t.Errorf("rule %q matches %q (agent %q) = %v, want %v", tc.rule.createRuleTarget(), tc.pair, tc.agent, got, tc.want)
		}
		standing, ok := tc.rule.StandingPair(PermReposCreate, tc.agent, pair(tc.pair))
		if ok != tc.want || ok && standing != pair(tc.pair) {
			t.Errorf("rule %q standing pair for %q = %v %v", tc.rule.createRuleTarget(), tc.pair, standing, ok)
		}
	}

	// Rules for other permissions never cover creation, and a creation rule
	// covers nothing else.
	_, wildcard, _ := ParseRule(ruleWildcard, "*", nil)
	if wildcard.MatchesRepo(ruleWildcard, "", pair("acme/x")) {
		t.Error("github:* * covers github:repos:create")
	}
	_, contents, _ := ParseRule(PermContentsWrite, "*", nil)
	if contents.MatchesRepo(PermContentsWrite, "", pair("acme/x")) {
		t.Error("github:contents:write * covers github:repos:create")
	}
	repoPair := grantval.Pair{Permission: PermContentsRead, Target: grantval.Target{Kind: grantval.TargetRepo, Owner: "acme", Repo: "x"}}
	if rule("*").MatchesRepo(PermReposCreate, "", repoPair) {
		t.Error("github:repos:create * covers github:contents:read")
	}
}

func TestCreateCovers(t *testing.T) {
	a, _ := ParsePairTarget(PermReposCreate, "acme/x")
	b, _ := ParsePairTarget(PermReposCreate, "acme/x public")
	held := grantval.Pair{Permission: PermReposCreate, Target: a}
	if Covers(held, grantval.Pair{Permission: PermReposCreate, Target: b}) {
		t.Error("a private creation grant covers a public creation")
	}
	read := grantval.Pair{Permission: PermContentsRead, Target: grantval.Target{Kind: grantval.TargetRepo, Owner: "acme", Repo: "x"}}
	if Covers(held, read) {
		t.Error("a creation grant covers reading the repository")
	}
}
