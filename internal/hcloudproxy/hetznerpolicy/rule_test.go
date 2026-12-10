package hetznerpolicy

import (
	"slices"
	"testing"
)

// GrantsOn names the grants a rule allows on one project, with wildcard
// permissions expanded to the members the rule's target can name, and a
// label rule only with the project's scope label keys its key pattern
// matches.
func TestGrantsOn(t *testing.T) {
	for _, tc := range []struct {
		perm, target, project string
		scopeKeys             []string
		want                  []string
	}{
		{"hcloud:dns", "dnsonly/example.com", "dnsonly", nil, []string{"hcloud:dns=dnsonly/example.com"}},
		{"hcloud:dns", "dns*/*.example.com/www", "dnsonly", nil, []string{"hcloud:dns=dnsonly/*.example.com/www"}},
		{"hcloud:dns", "dnsonly", "dnsonly", nil, []string{"hcloud:dns=dnsonly/<zone>"}},
		{"hcloud:dns", "dnsonly/example.com", "other", nil, nil},
		{"hcloud:write", "writeonly", "writeonly", nil, []string{"hcloud:write=writeonly"}},
		{"hcloud:write", "stag*[env=dev]", "staging", []string{"env"}, []string{"hcloud:write=staging[env=dev]"}},
		{"hcloud:write", "staging[env=dev]", "staging", nil, nil},
		{"hcloud:write", "staging[env=dev]", "staging", []string{"team"}, nil},
		{"hcloud:write", "staging[*=dev]", "staging", []string{"env", "team"}, []string{"hcloud:write=staging[env=dev]", "hcloud:write=staging[team=dev]"}},
		{"hcloud:*", "staging[env=dev]", "staging", []string{"env", "team"}, []string{"hcloud:write=staging[env=dev]", "hcloud:dangerous=staging[env=dev]"}},
		{"hcloud:*", "*", "staging", []string{"env"}, []string{"hcloud:read=staging", "hcloud:write=staging", "hcloud:dangerous=staging", "hcloud:dns=staging/<zone>"}},
		{"hetzner:storage:*", "", "box", nil, []string{"hetzner:storage:read=box", "hetzner:storage:write=box", "hetzner:storage:dangerous=box"}},
	} {
		target, rule, err := ParseRule(tc.perm, tc.target)
		if err != nil {
			t.Fatalf("ParseRule(%q, %q): %v", tc.perm, tc.target, err)
		}
		if got := rule.GrantsOn(tc.perm, target, tc.project, tc.scopeKeys); !slices.Equal(got, tc.want) {
			t.Errorf("%s %s on %s = %q, want %q", tc.perm, tc.target, tc.project, got, tc.want)
		}
	}
}
