package credservice

import (
	"context"
	"errors"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

var (
	// errInvalidLifetime reports a lifetime that is not default, never or a
	// positive duration of at most 365d.
	errInvalidLifetime = errors.New("invalid lifetime: use default, never, or a positive duration up to 365d")
	// errLifetimeExceedsMax reports an explicit lifetime, or never, beyond
	// the maximum lifetime that applies to the pair.
	errLifetimeExceedsMax = errors.New("lifetime exceeds the maximum lifetime")
)

// parseGrantSpec parses the lifetime an agent asked for ("" or "default",
// "never", or a duration) and its refresh setting under the pair's
// effective lifetimes lt. The default is lt's idle timeout, restarted by
// each use, or without one a fixed grant for lt.Max. An explicit lifetime
// or never must be within lt.Max, which the spec carries as the grant's
// ceiling; it is never lowered to fit: errLifetimeExceedsMax. Without
// --refresh a grant refreshes on use when an idle timeout applies. A grant
// whose lifetime reaches the maximum is fixed: refreshing could not extend
// it.
func parseGrantSpec(lifetime string, refresh *bool, lt config.GrantLifetime) (pairGrantSpec, error) {
	spec := pairGrantSpec{lifetimeLabel: lifetime, maxDur: lt.Max, refreshSet: refresh != nil}
	if refresh != nil {
		spec.refresh, spec.askedRefresh = *refresh, *refresh
	}
	switch lifetime {
	case "never":
	case "", "default":
		spec.lifetimeLabel = "default"
		spec.resolve(lt)
	default:
		d, ok := grantval.ParseLifetime(lifetime)
		if !ok {
			return pairGrantSpec{}, errInvalidLifetime
		}
		spec.accessDur = d
		spec.resolve(lt)
	}
	if spec.lifetimeLabel == "never" {
		spec.refresh = false
		if lt.HasMax() {
			return pairGrantSpec{}, errLifetimeExceedsMax
		}
		return spec, nil
	}
	if spec.accessDur <= 0 {
		return pairGrantSpec{}, errInvalidLifetime
	}
	if !lt.Admits(spec.accessDur) {
		return pairGrantSpec{}, errLifetimeExceedsMax
	}
	return spec, nil
}

// resolve sets the terms of s that come from the pair's effective
// lifetimes lt: the maximum, a default lifetime's duration, and whether the
// grant refreshes on use unless the agent said so. A lifetime at the
// maximum does not refresh: the maximum ends it from approval anyway.
func (s *pairGrantSpec) resolve(lt config.GrantLifetime) {
	s.maxDur = lt.Max
	d, refresh := lt.Default()
	if s.lifetimeLabel == "default" {
		s.accessDur = d
	}
	s.refresh = refresh
	if s.refreshSet {
		s.refresh = s.askedRefresh
	}
	if s.maxDur > 0 && s.accessDur >= s.maxDur {
		s.refresh = false
	}
}

// validLifetime reports whether lifetime is default, never or a positive
// duration of at most 365d, regardless of any pair's maximum.
func validLifetime(lifetime string) bool {
	_, err := parseGrantSpec(lifetime, nil, config.GrantLifetime{Idle: time.Hour})
	return err == nil
}

// defaultTermText describes what a grant gets without --lifetime under lt,
// for advice shown to agents.
func defaultTermText(lt config.GrantLifetime) string {
	if lt.Idle > 0 {
		return "the idle timeout of " + grantval.FormatLifetime(lt.Idle)
	}
	return "a fixed lifetime of " + grantval.FormatLifetime(lt.Max)
}

func earliestDeadline(a, b time.Time) time.Time {
	if a.IsZero() || (!b.IsZero() && b.Before(a)) {
		return b
	}
	return a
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

type withoutAutoDecideKey struct{}

// WithoutAutoDecide marks a passive companion or redaction check that must not
// invoke an automatic decider or mint a new auto-approved grant, while still
// counting as activity on any grant the caller already holds.
func WithoutAutoDecide(ctx context.Context) context.Context {
	return context.WithValue(ctx, withoutAutoDecideKey{}, true)
}

func allowsAutoDecide(ctx context.Context) bool {
	skip, _ := ctx.Value(withoutAutoDecideKey{}).(bool)
	return !skip
}

// termLogArgs are the audit log fields of g's term, from config and fixed
// values only (an agent-chosen duration is never logged): the default
// lifetime's duration, "requested" for a duration the agent chose within
// the maximum, or "never"; whether the grant refreshes on use; and its
// maximum lifetime and hard deadline when it has one.
// capabilityLogArgs names the capability g was requested through. The name
// comes from config, never from the agent.
func (g *grantState) capabilityLogArgs() []any {
	if g.capability.IsZero() {
		return nil
	}
	return []any{"capability", g.capability.Name}
}

func (g *grantState) termLogArgs() []any {
	lifetime := "requested"
	switch {
	case g.accessDuration == 0:
		lifetime = "never"
	case g.lifetime == "default":
		lifetime = grantval.FormatLifetime(g.accessDuration)
	}
	args := []any{"lifetime", lifetime, "refresh", g.refreshable}
	if end := g.hardDeadline(); !end.IsZero() {
		args = append(args, "max_lifetime", grantval.FormatLifetime(g.maxLifetime), "deadline", end.UTC().Format(time.RFC3339))
	}
	return args
}

// lifetimesCapability describes cfg's grant lifetimes for agents: the idle
// timeout (empty for fixed grants) and the maximum lifetime (the 365d limit
// when none is set), Bastion-wide and per rule that sets its own.
func lifetimesCapability(cfg *config.Config, client string) LifetimesCapability {
	idle := func(d time.Duration) string {
		if d == 0 {
			return ""
		}
		return grantval.FormatLifetime(d)
	}
	maximum := func(d time.Duration) string {
		if d == 0 {
			d = grantval.MaxLifetime
		}
		return grantval.FormatLifetime(d)
	}
	global := cfg.GatewayLifetime()
	res := LifetimesCapability{Idle: idle(global.Idle), Max: maximum(global.Max)}
	for _, r := range cfg.RuleLifetimes(client) {
		res.Rules = append(res.Rules, RuleLifetimeTerm{
			Permission: r.Permission, Target: r.Target, Idle: idle(r.Idle), Max: maximum(r.Max),
		})
	}
	return res
}
