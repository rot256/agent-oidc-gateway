package gwclient

import (
	"errors"
	"testing"
	"time"
)

// Standing access is not a live grant, so the project choice also follows
// the projects that capabilities mark with standing access.
func TestHCloudProjectFromStandingAccess(t *testing.T) {
	now := time.Now()
	standing := []HetznerProjectCapability{{Name: "staging", Standing: []string{"hcloud:read=staging"}}, {Name: "prod"}}
	if got, err := matchHCloudProject("", nil, standing, now); err != nil || got != "staging" {
		t.Fatalf("implicit project = %q, %v", got, err)
	}
	if got, err := matchHCloudProject("staging", nil, standing, now); err != nil || got != "staging" {
		t.Fatalf("explicit project = %q, %v", got, err)
	}
	if _, err := matchHCloudProject("prod", nil, standing, now); !errors.Is(err, ErrHCloudGrant) {
		t.Fatalf("project without access: %v", err)
	}
}
