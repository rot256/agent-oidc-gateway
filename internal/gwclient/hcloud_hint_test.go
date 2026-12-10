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
	_, err := matchHCloudProject("staging", nil, nil, time.Now())
	want := `; run: gw add 'hcloud:read=staging' or run: gw add 'hetzner:storage:read=staging'`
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
		{"refused", "prod", projects, "no matching Hetzner grant; gateway policy does not allow a Hetzner grant on prod: ask the human"},
		{"choose", "", projects, "no matching Hetzner grant; set GW_HCLOUD_PROJECT to one of the projects staging, test to see the grant to add"},
		{"one_allowed", "", projects[:2], "no matching Hetzner grant; run: gw add 'hcloud:read=staging' or run: gw add 'hetzner:storage:read=staging'"},
		{"all_refused", "", projects[:1], "no matching Hetzner grant; gateway policy does not allow a Hetzner grant: ask the human"},
		{"none_configured", "", nil, "no matching Hetzner grant; the gateway has no Hetzner projects configured"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := matchHCloudProject(tc.project, nil, tc.projects, time.Now())
			if got := FormatClientError(err); got != tc.want {
				t.Fatalf("FormatClientError = %q, want %q", got, tc.want)
			}
		})
	}
}
