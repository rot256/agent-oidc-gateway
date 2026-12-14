package githubpolicy

import (
	"errors"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

func TestParseProjectTarget(t *testing.T) {
	good := map[string]grantval.Target{
		"Acme/1":            {Kind: grantval.TargetProject, Owner: "acme", ProjectNumber: 1},
		"octo-cat/42":       {Kind: grantval.TargetProject, Owner: "octo-cat", ProjectNumber: 42},
		"a/2147483647":      {Kind: grantval.TargetProject, Owner: "a", ProjectNumber: 2147483647},
		"ACME-ORG/12345678": {Kind: grantval.TargetProject, Owner: "acme-org", ProjectNumber: 12345678},
	}
	for raw, want := range good {
		got, err := ParsePairTarget(PermProjectsRead, raw)
		if err != nil || got != want {
			t.Errorf("ParsePairTarget(%q) = %+v, %v; want %+v", raw, got, err, want)
		}
		if got.String() != want.String() {
			t.Errorf("String(%q) = %q", raw, got.String())
		}
	}
	bad := map[string]TargetReason{
		"":                TargetReasonInvalid,
		"acme":            TargetReasonProjectFormat,
		"acme/1/2":        TargetReasonProjectFormat,
		"acme/0":          TargetReasonInvalidProjectNumber,
		"acme/01":         TargetReasonInvalidProjectNumber,
		"acme/-1":         TargetReasonInvalidProjectNumber,
		"acme/+1":         TargetReasonInvalidProjectNumber,
		"acme/*":          TargetReasonInvalidProjectNumber,
		"acme/x":          TargetReasonInvalidProjectNumber,
		"acme/2147483648": TargetReasonInvalidProjectNumber,
		"-acme/1":         TargetReasonInvalidOwner,
		"ac_me/1":         TargetReasonInvalidOwner,
		"acme/1@main":     TargetReasonInvalidProjectNumber,
		"acme/1 x":        TargetReasonInvalid,
	}
	for raw, reason := range bad {
		_, err := ParsePairTarget(PermProjectsWrite, raw)
		var te *TargetError
		if !errors.As(err, &te) || te.Reason != reason || !errors.Is(err, ErrInvalidTarget) {
			t.Errorf("ParsePairTarget(%q) error = %v; want reason %s", raw, err, reason)
		}
	}
}

func TestProjectPermissionsAreNotRepositoryPermissions(t *testing.T) {
	for _, perm := range []string{PermProjectsRead, PermProjectsWrite} {
		if IsPermission(perm) || IsConcretePermission(perm) || IsReadPermission(perm) {
			t.Errorf("%s is treated as a repository permission", perm)
		}
		if !IsProjectPermission(perm) {
			t.Errorf("%s is not a project permission", perm)
		}
	}
	// A repository target is not a project target.
	if _, err := ParsePairTarget(PermProjectsRead, "acme/widgets"); err == nil {
		t.Fatal("a repository name parsed as a project target")
	}
}

func TestCoversProjects(t *testing.T) {
	pair := func(perm, target string) grantval.Pair {
		t.Helper()
		tg, err := ParsePairTarget(perm, target)
		if err != nil {
			t.Fatal(err)
		}
		return grantval.Pair{Permission: perm, Target: tg}
	}
	cases := []struct {
		held, req grantval.Pair
		want      bool
	}{
		{pair(PermProjectsWrite, "acme/1"), pair(PermProjectsRead, "acme/1"), true},
		{pair(PermProjectsWrite, "acme/1"), pair(PermProjectsWrite, "Acme/1"), true},
		{pair(PermProjectsRead, "acme/1"), pair(PermProjectsRead, "acme/1"), true},
		{pair(PermProjectsRead, "acme/1"), pair(PermProjectsWrite, "acme/1"), false},
		{pair(PermProjectsWrite, "acme/1"), pair(PermProjectsRead, "acme/2"), false},
		{pair(PermProjectsWrite, "acme/1"), pair(PermProjectsRead, "other/1"), false},
		// A repository grant never covers a project, nor the reverse.
		{pair(PermIssuesWrite, "acme/widgets"), pair(PermProjectsRead, "acme/1"), false},
		{pair(PermProjectsWrite, "acme/1"), pair(PermIssuesRead, "acme/widgets"), false},
	}
	for _, tc := range cases {
		if got := Covers(tc.held, tc.req); got != tc.want {
			t.Errorf("Covers(%s, %s) = %v, want %v", tc.held, tc.req, got, tc.want)
		}
	}
}

func TestProjectRules(t *testing.T) {
	pair := func(perm, target string) grantval.Pair {
		t.Helper()
		tg, err := ParsePairTarget(perm, target)
		if err != nil {
			t.Fatal(err)
		}
		return grantval.Pair{Permission: perm, Target: tg}
	}
	cases := []struct {
		rulePerm, ruleTarget string
		canon                string
		match, miss          []grantval.Pair
	}{
		{
			rulePerm: PermProjectsRead, ruleTarget: "Acme/*", canon: "acme/*",
			match: []grantval.Pair{pair(PermProjectsRead, "acme/1"), pair(PermProjectsRead, "ACME/77")},
			miss:  []grantval.Pair{pair(PermProjectsRead, "acme-x/1"), pair(PermProjectsWrite, "acme/1"), pair(PermIssuesRead, "acme/widgets")},
		},
		{
			rulePerm: PermProjectsWrite, ruleTarget: "acme/3", canon: "acme/3",
			match: []grantval.Pair{pair(PermProjectsWrite, "acme/3")},
			miss:  []grantval.Pair{pair(PermProjectsWrite, "acme/30"), pair(PermProjectsWrite, "acme/4"), pair(PermProjectsRead, "acme/3")},
		},
		{
			rulePerm: PermProjectsRead, ruleTarget: "*", canon: "*",
			match: []grantval.Pair{pair(PermProjectsRead, "anyone/9")},
			miss:  []grantval.Pair{pair(PermContentsRead, "anyone/repo")},
		},
		{
			rulePerm: PermProjectsWrite, ruleTarget: "acme-*/*", canon: "acme-*/*",
			match: []grantval.Pair{pair(PermProjectsWrite, "acme-labs/2")},
			miss:  []grantval.Pair{pair(PermProjectsWrite, "acme/2")},
		},
	}
	for _, tc := range cases {
		canon, rr, err := ParseRule(tc.rulePerm, tc.ruleTarget, nil)
		if err != nil || canon != tc.canon {
			t.Fatalf("ParseRule(%s %s) = %q, %v", tc.rulePerm, tc.ruleTarget, canon, err)
		}
		for _, p := range tc.match {
			if !rr.MatchesRepo(tc.rulePerm, "agent", p) {
				t.Errorf("rule %s %s does not match %s", tc.rulePerm, tc.ruleTarget, p)
			}
		}
		for _, p := range tc.miss {
			if rr.MatchesRepo(tc.rulePerm, "agent", p) {
				t.Errorf("rule %s %s matches %s", tc.rulePerm, tc.ruleTarget, p)
			}
		}
	}

	// The repository rules do not reach projects.
	for _, rulePerm := range []string{"github:*", PermContentsRead, PermPullRequestsRead, PermIssuesRead, PermActionsRead} {
		_, rr, err := ParseRule(rulePerm, "*", nil)
		if err != nil {
			t.Fatal(err)
		}
		if rr.MatchesRepo(rulePerm, "agent", pair(PermProjectsRead, "acme/1")) {
			t.Errorf("%s * matches a project", rulePerm)
		}
	}

	for _, bad := range []struct {
		target string
		opts   []string
		reason RuleReason
	}{
		{"acme", nil, RuleReasonProjectPatternFormat},
		{"acme/1/2", nil, RuleReasonProjectPatternFormat},
		{"acme/0", nil, RuleReasonInvalidProjectPattern},
		{"acme/1*", nil, RuleReasonInvalidProjectPattern},
		{"acme/2147483648", nil, RuleReasonInvalidProjectPattern},
		{"ac_me/*", nil, RuleReasonInvalidOwnerPattern},
		{"acme/{agent}", nil, RuleReasonPlaceholderDisallowed},
		{"acme/1@main", nil, RuleReasonRefUnsupported},
		{"acme/1", []string{"delete"}, RuleReasonOptionsUnsupported},
	} {
		_, _, err := ParseRule(PermProjectsWrite, bad.target, bad.opts)
		var re *RuleError
		if !errors.As(err, &re) || re.Reason != bad.reason {
			t.Errorf("ParseRule(%q, %v) = %v, want %s", bad.target, bad.opts, err, bad.reason)
		}
	}
}

func TestProjectStandingPair(t *testing.T) {
	read, _ := ParsePairTarget(PermProjectsRead, "acme/5")
	readPair := grantval.Pair{Permission: PermProjectsRead, Target: read}
	_, writeRule, err := ParseRule(PermProjectsWrite, "acme/*", nil)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := writeRule.StandingPair(PermProjectsWrite, "agent", readPair)
	if !ok || got.Permission != PermProjectsWrite || got.Target != read {
		t.Fatalf("read under a standing write rule = %s, %v", got, ok)
	}
	_, readRule, err := ParseRule(PermProjectsRead, "acme/*", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := readRule.StandingPair(PermProjectsRead, "agent", grantval.Pair{Permission: PermProjectsWrite, Target: read}); ok {
		t.Fatal("a standing read rule gives write")
	}
}

func TestProjectRuleCoversOwner(t *testing.T) {
	for _, tc := range []struct {
		target, owner string
		want          bool
	}{
		{"*", "acme", true},
		{"", "acme", true},
		{"acme/*", "acme", true},
		{"acme/3", "acme", true},
		{"acme-*/*", "acme-labs", true},
		{"acme-*/*", "acme", false},
		{"other/*", "acme", false},
	} {
		if got := ProjectRuleCoversOwner(tc.target, tc.owner); got != tc.want {
			t.Errorf("ProjectRuleCoversOwner(%q, %q) = %v", tc.target, tc.owner, got)
		}
	}
}
