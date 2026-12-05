package credservice

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
)

func parseGrantSpec(lifetime string, refresh *bool, defaultDuration time.Duration) (pairGrantSpec, error) {
	if lifetime == "never" {
		return pairGrantSpec{lifetimeLabel: lifetime}, nil
	}
	duration := defaultDuration
	switch lifetime {
	case "", "default":
		lifetime = "default"
	default:
		var err error
		if days, ok := strings.CutSuffix(lifetime, "d"); ok && !strings.ContainsAny(days, "hmsuµμn") {
			duration, err = time.ParseDuration(days + "h")
			if err == nil && duration > 0 && duration <= config.MaxGrantDuration/24 {
				duration *= 24
			} else {
				duration = 0
			}
		} else {
			duration, err = time.ParseDuration(lifetime)
		}
		if err != nil {
			duration = 0
		}
	}
	if duration <= 0 || duration > config.MaxGrantDuration {
		return pairGrantSpec{}, fmt.Errorf("invalid lifetime %q: use default, never, or a positive duration up to 365d", lifetime)
	}
	return pairGrantSpec{accessDur: duration, lifetimeLabel: lifetime, refresh: refresh == nil || *refresh}, nil
}

func earliestDeadline(a, b time.Time) time.Time {
	if a.IsZero() || (!b.IsZero() && b.Before(a)) {
		return b
	}
	return a
}

func formatGrantExpiry(end time.Time) string {
	if end.IsZero() {
		return "never"
	}
	return end.UTC().Format(time.RFC3339)
}

type recheckKey struct{}

// WithoutGrantActivity marks a liveness check that should not extend an idle
// grant. Connection watchers use it even when the connection is still open.
func WithoutGrantActivity(ctx context.Context) context.Context {
	return context.WithValue(ctx, recheckKey{}, true)
}

func countsAsUse(ctx context.Context) bool {
	recheck, _ := ctx.Value(recheckKey{}).(bool)
	return !recheck
}
