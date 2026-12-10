package hetznerpolicy

import (
	"slices"
	"testing"
)

// GrantsOn names the grants a rule allows on one project, with wildcard
// permissions expanded to the members the rule's target can name.
func TestGrantsOn(t *testing.T) {
	for _, tc := range []struct {
		perm, target, project string
		want                  []string
	}{
		{"hcloud:dns", "dnsonly/example.com", "dnsonly", []string{"hcloud:dns=dnsonly/example.com"}},
		{"hcloud:dns", "dns*/*.example.com/www", "dnsonly", []string{"hcloud:dns=dnsonly/*.example.com/www"}},
		{"hcloud:dns", "dnsonly", "dnsonly", []string{"hcloud:dns=dnsonly/<zone>"}},
		{"hcloud:dns", "dnsonly/example.com", "other", nil},
		{"hcloud:write", "writeonly", "writeonly", []string{"hcloud:write=writeonly"}},
		{"hcloud:write", "stag*[env=dev]", "staging", []string{"hcloud:write=staging[env=dev]"}},
		{"hcloud:*", "staging[env=dev]", "staging", []string{"hcloud:write=staging[env=dev]", "hcloud:dangerous=staging[env=dev]"}},
		{"hcloud:*", "*", "staging", []string{"hcloud:read=staging", "hcloud:write=staging", "hcloud:dangerous=staging", "hcloud:dns=staging/<zone>"}},
		{"hetzner:storage:*", "", "box", []string{"hetzner:storage:read=box", "hetzner:storage:write=box", "hetzner:storage:dangerous=box"}},
	} {
		target, rule, err := ParseRule(tc.perm, tc.target)
		if err != nil {
			t.Fatalf("ParseRule(%q, %q): %v", tc.perm, tc.target, err)
		}
		if got := rule.GrantsOn(tc.perm, target, tc.project); !slices.Equal(got, tc.want) {
			t.Errorf("%s %s on %s = %q, want %q", tc.perm, tc.target, tc.project, got, tc.want)
		}
	}
}
