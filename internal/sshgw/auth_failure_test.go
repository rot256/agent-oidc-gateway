package sshgw_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
)

// refusingAuthority refuses every authorization with err once it is set.
type refusingAuthority struct {
	*credservice.Manager
	err *atomic.Pointer[error]
}

func (a refusingAuthority) AuthorizeSession(ctx context.Context, sessionID string, pair grants.Pair) (*credservice.AuthorizationResult, error) {
	if err := a.err.Load(); err != nil {
		return nil, *err
	}
	return a.Manager.AuthorizeSession(ctx, sessionID, pair)
}

// An SSH exec or signing refusal names the pair to add only when a grant is
// missing; other authorization errors get their own message.
func TestSSHAuthorizationRefusalsAreTyped(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"standing limit", credservice.ErrStandingLimit, "Bastion: standing access limit reached"},
		{"auto decide rate limit", &credservice.AutoDecideRateLimitError{RetryAfter: 15 * time.Second}, "Bastion: Automatic decider is rate limited, retry after 15 s."},
		{"max sessions", credservice.ErrActiveIdentityLimit, "Bastion: this client has too many active identities"},
		{"config changed", credservice.ErrConfigChanged, "Bastion: configuration changed; retry"},
		{"interrupted", context.DeadlineExceeded, "Bastion: access check interrupted; retry"},
		{"missing grant", &credservice.MissingGrantError{}, "Bastion: access denied: missing "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var refuse atomic.Pointer[error]
			env := newConcEnvWith(t, func(m *credservice.Manager) sshgw.Authority {
				return refusingAuthority{Manager: m, err: &refuse}
			})
			env.serve()
			s := env.newSession(t)
			for _, mode := range []struct{ user, command string }{
				{concBox + "+" + concAccount, "cat"},
				{"sign", "sign"},
			} {
				refuse.Store(nil)
				client, err := env.dialAs(mode.user, s)
				if err != nil {
					t.Fatalf("dial %s: %v", mode.user, err)
				}
				refuse.Store(&tc.err)
				sess, err := client.NewSession()
				if err != nil {
					t.Fatal(err)
				}
				var stderr bytes.Buffer
				sess.Stderr = &stderr
				runErr := sess.Run(mode.command)
				_ = client.Close()
				var exit interface{ ExitStatus() int }
				if !errors.As(runErr, &exit) || exit.ExitStatus() != 1 {
					t.Fatalf("%s: %v, want exit status 1", mode.user, runErr)
				}
				if !strings.HasPrefix(stderr.String(), tc.want) {
					t.Fatalf("%s: stderr %q, want prefix %q", mode.user, stderr.String(), tc.want)
				}
				if tc.name != "missing grant" && strings.Contains(stderr.String(), "bx add") {
					t.Fatalf("%s: stderr %q tells the agent to add a pair", mode.user, stderr.String())
				}
			}
		})
	}
}
