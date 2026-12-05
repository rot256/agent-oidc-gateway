package cloudflare

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

// ForwardingHeader is the header template for calls with a minted token.
const ForwardingHeader = "Authorization: Bearer {}"

func scopeOf(pair grantval.Pair) string {
	return strings.TrimPrefix(pair.Permission, PermissionPrefix)
}

// CheckPairs checks Cloudflare scopes and targets before any pairs are granted.
// It may resolve permission groups over the network.
func (m *Manager) CheckPairs(ctx context.Context, pairs []grantval.Pair) error {
	for _, p := range pairs {
		if p.Target.Kind != grantval.TargetCloudflare {
			continue
		}
		if m == nil {
			return fmt.Errorf("%s: %s", p, notConfigured)
		}
		if err := m.CheckTarget(ctx, scopeOf(p), p.Target.Cloudflare); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
	}
	return nil
}

// TokenForPair fetches or mints a token using the grant context and expiry
// captured by the caller.
func (m *Manager) TokenForPair(ctx, grantCtx context.Context, grantID string, pair grantval.Pair, end time.Time) (string, error) {
	return m.Token(ctx, grantCtx, grantID, scopeOf(pair), pair.Target.Cloudflare, end)
}

// RejectionHandler reports upstream rejections of the exact token forwarded.
func (m *Manager) RejectionHandler(grantID string, pair grantval.Pair, token string) func(int) {
	scope, target := scopeOf(pair), pair.Target.Cloudflare
	return func(status int) { m.Rejected(grantID, scope, target, token, status) }
}
