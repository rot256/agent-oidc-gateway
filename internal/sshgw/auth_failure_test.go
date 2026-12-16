package sshgw

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
)

func TestSSHAuthorizationRefusalsAreTyped(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"standing limit", credservice.ErrStandingLimit, "Baxter: standing access limit reached"},
		{"auto decide rate limit", &credservice.AutoDecideRateLimitError{RetryAfter: 15 * time.Second}, "Baxter: Automatic decider is rate limited, retry after 15 s."},
		{"max sessions", credservice.ErrActiveIdentityLimit, "Baxter: this client has too many active identities"},
		{"config changed", credservice.ErrConfigChanged, "Baxter: configuration changed; retry"},
		{"interrupted", context.DeadlineExceeded, "Baxter: access check interrupted; retry"},
		{"missing grant", &credservice.MissingGrantError{}, "Baxter: access denied: missing "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pair := sshBoxPair("build", "alice", "exec")
			msg := authFailureStderr(tc.err, pair)
			if !strings.HasPrefix(msg, tc.want) {
				t.Fatalf("stderr %q, want prefix %q", msg, tc.want)
			}
			if tc.name != "missing grant" && strings.Contains(msg, "bx add") {
				t.Fatalf("unrelated grant request: %q", msg)
			}
		})
	}
}
