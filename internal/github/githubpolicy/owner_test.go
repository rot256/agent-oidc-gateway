package githubpolicy

import (
	"strings"
	"testing"
)

// TestEnterpriseManagedUserOwners: GitHub appends "_<shortcode>" (3 to 8
// alphanumerics) to Enterprise Managed User logins, so repositories they
// own are named "<handle>_<shortcode>/<repo>". Grants, rules and parsing
// accept them; other underscores stay invalid.
func TestEnterpriseManagedUserOwners(t *testing.T) {
	for _, tc := range []struct {
		owner string
		valid bool
	}{
		{"octocat", true},
		{"mona-cat", true},
		{"mona-cat_octo", true},
		{"Mona-Cat_ACME1234", true},
		{"a_abc", true},
		{strings.Repeat("a", 39), true},
		{strings.Repeat("a", 34) + "_octo", true},
		{strings.Repeat("a", 35) + "_octo", false}, // 40 characters
		{strings.Repeat("a", 40), false},
		{"mona_ab", false},        // shortcode too short
		{"mona_abcdefghi", false}, // shortcode too long
		{"mona_oc-to", false},
		{"mona__octo", false},
		{"_octo", false},
		{"mona_", false},
		{"mona_octo_acme", false},
		{"-mona", false},
		{"", false},
	} {
		if got := ValidOwner(tc.owner); got != tc.valid {
			t.Errorf("ValidOwner(%q) = %v, want %v", tc.owner, got, tc.valid)
		}
		target, err := ParseRepoTarget(tc.owner + "/widgets")
		if (err == nil) != tc.valid {
			t.Errorf("ParseRepoTarget(%q/widgets) = %+v, %v", tc.owner, target, err)
		} else if tc.valid && target.Owner != strings.ToLower(tc.owner) {
			t.Errorf("ParseRepoTarget(%q/widgets) owner = %q", tc.owner, target.Owner)
		}
	}
	for _, pattern := range []string{"mona-cat_octo/*", "*_octo/widgets", "mona-cat_octo/widgets"} {
		if _, err := validateRuleRepoPattern(pattern); err != nil {
			t.Errorf("rule pattern %q: %v", pattern, err)
		}
	}
	if _, err := validateRuleRepoPattern("mona_ab/widgets"); err == nil {
		t.Error("rule pattern with a two-character shortcode accepted")
	}
}
