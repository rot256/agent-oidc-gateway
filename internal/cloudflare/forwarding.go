package cloudflare

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

// SelectorHeader names the requested Cloudflare scope and target. The
// enrolled QUIC peer identifies the caller. The proxy consumes this header.
const SelectorHeader = "Baxter-Cloudflare-Grant"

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
		if _, err := m.ResolveGrantTarget(ctx, p); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
	}
	return nil
}

// ResolveGrantTarget validates the scope and resolves the exact account or
// zone backing the grant. It does not mint a token or use the minting cache.
func (m *Manager) ResolveGrantTarget(ctx context.Context, pair grantval.Pair) (string, error) {
	if m == nil {
		return "", scopeError(notConfigured)
	}
	target := pair.Target.Cloudflare
	if err := m.CheckTarget(ctx, scopeOf(pair), target); err != nil {
		return "", err
	}
	if target == AccountTarget {
		return m.cfg.AccountID, nil
	}
	id, err := m.api.zoneID(ctx, target)
	switch {
	case errors.Is(err, errZoneNotFound):
		return "", scopeError("zone is not in the Cloudflare account")
	case err != nil:
		return "", apiFailure("look up the zone", err)
	default:
		return id, nil
	}
}

// TokenForPair uses the exact resource recorded in the grant when creating
// or reusing its upstream token.
func (m *Manager) TokenForPair(ctx, leaseCtx context.Context, grantID, leaseID string, pair grantval.Pair, resource string, end time.Time) (string, error) {
	if !reHexID.MatchString(resource) || (pair.Target.Cloudflare == AccountTarget && resource != m.cfg.AccountID) {
		return "", ErrScope
	}
	return m.token(ctx, leaseCtx, key{grant: grantID, scope: scopeOf(pair), target: pair.Target.Cloudflare, lease: leaseID}, resource, end)
}

// RejectionHandler reports upstream rejections of the exact token forwarded.
func (m *Manager) RejectionHandler(grantID, leaseID string, pair grantval.Pair, token string) func(int) {
	k := key{grant: grantID, scope: scopeOf(pair), target: pair.Target.Cloudflare, lease: leaseID}
	return func(status int) { m.rejected(k, token, status) }
}
