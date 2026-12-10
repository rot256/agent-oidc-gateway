package gwclient

import (
	"strings"
	"testing"
	"time"
)

// The hint for a missing Hetzner grant is the same quoted command as every
// other missing grant.
func TestHCloudGrantMissingQuotedHint(t *testing.T) {
	_, err := matchHCloudProject("staging", nil, time.Now())
	want := `; run: gw add 'hcloud:read=staging' or run: gw add 'hetzner:storage:read=staging'`
	if got := FormatClientError(err); !strings.HasSuffix(got, want) {
		t.Fatalf("FormatClientError = %q, want suffix %q", got, want)
	}
}
