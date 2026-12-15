package gwclient

import (
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
)

// The hint for a missing Hetzner grant is the same quoted command as every
// other missing grant.
func TestHCloudGrantMissingQuotedHint(t *testing.T) {
	_, err := matchHCloudProject("staging", nil, []HetznerProjectCapability{{Name: "staging"}}, time.Now())
	want := `; run: bx add 'hcloud:read=staging' or run: bx add 'hetzner:storage:read=staging'`
	if got := FormatClientError(err); !strings.HasSuffix(got, want) {
		t.Fatalf("FormatClientError = %q, want suffix %q", got, want)
	}
}

// A Hetzner project policy refuses the agent gets ask the human, not a gw
// add command; without a selected project, gw names the projects it may
// request instead of a PROJECT placeholder.
func TestHCloudGrantMissingFollowsPolicy(t *testing.T) {
	projects := []HetznerProjectCapability{{Name: "prod", RefusedPermissions: hetznerpolicy.ProjectPermissions()}, {Name: "staging"}, {Name: "test"}}
	for _, tc := range []struct {
		name, project string
		projects      []HetznerProjectCapability
		want          string
	}{
		{"refused", "prod", projects, "no matching Hetzner grant; Bastion policy does not allow a Hetzner grant on prod: ask the human"},
		{"filtered_out", "hidden", projects, "no matching Hetzner grant; Bastion policy does not allow a Hetzner grant on hidden: ask the human"},
		{"choose", "", projects, "no matching Hetzner grant; set BX_HCLOUD_PROJECT to one of the projects staging, test to see the grant to add"},
		{"one_allowed", "", projects[:2], "no matching Hetzner grant; run: bx add 'hcloud:read=staging' or run: bx add 'hetzner:storage:read=staging'"},
		{"all_refused", "", projects[:1], "no matching Hetzner grant; Bastion policy does not allow a Hetzner grant: ask the human"},
		{"none_visible", "", nil, "no matching Hetzner grant; Bastion policy allows no Hetzner grant, or no Hetzner projects are configured"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := matchHCloudProject(tc.project, nil, tc.projects, time.Now())
			if got := FormatClientError(err); got != tc.want {
				t.Fatalf("FormatClientError = %q, want %q", got, tc.want)
			}
		})
	}
}
