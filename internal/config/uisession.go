package config

import (
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
)

const (
	// DefaultUISessionIdle is the owner UI sign-in idle timeout when
	// status-page.session.idle is unset.
	DefaultUISessionIdle = 24 * time.Hour
	// DefaultUISessionMax is the owner UI sign-in maximum lifetime when
	// status-page.session.max is unset.
	DefaultUISessionMax = 30 * 24 * time.Hour

	uiSessionPath = "status-page.session"
)

// UISessionConfig is the owner UI sign-in session lifetime
// (status-page.session), with the same keys as grant lifetimes: idle, the
// idle timeout each authenticated use restarts, and max, the absolute
// ceiling from sign-in. Unset keys take DefaultUISessionIdle and
// DefaultUISessionMax.
type UISessionConfig LifetimeBounds

// UnmarshalYAML decodes status-page.session: only idle and max, each once,
// each a positive lifetime, and an idle that does not exceed the max
// (counting the default max when only idle is set).
func (s *UISessionConfig) UnmarshalYAML(value *yaml.Node) error {
	b, err := decodeRuleLifetimes(value, uiSessionPath)
	if err != nil {
		return cfgval.Check(err.Error(), err)
	}
	if b.Idle != nil && b.Idle.Std() > UISessionConfig(b).Effective().Max {
		err := &LifetimesError{Reason: LifetimesIdleExceedsMax, Path: uiSessionPath}
		return cfgval.Check(err.Error(), err)
	}
	*s = UISessionConfig(b)
	return nil
}

// UISessionLifetime is the effective owner UI sign-in session lifetime:
// a session ends Idle after its last authenticated use or Max after sign-in,
// whichever comes first. Idle never exceeds Max.
type UISessionLifetime struct {
	Idle time.Duration
	Max  time.Duration
}

// Effective returns the lifetime s configures, with defaults for unset keys.
// A default idle timeout above a configured max becomes the max.
func (s UISessionConfig) Effective() UISessionLifetime {
	lt := UISessionLifetime{Idle: DefaultUISessionIdle, Max: DefaultUISessionMax}
	if s.Max != nil {
		lt.Max = s.Max.Std()
	}
	if s.Idle != nil {
		lt.Idle = s.Idle.Std()
	}
	lt.Idle = min(lt.Idle, lt.Max)
	return lt
}
