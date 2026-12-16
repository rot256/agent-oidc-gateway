package config

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

// Lifetime is a grant lifetime in the config: a Go duration ("30m", "12h")
// or days ("7d"), positive and at most 365d.
type Lifetime time.Duration

// ErrInvalidLifetime reports a lifetime value that is not a positive
// duration of at most 365d.
var ErrInvalidLifetime = errors.New("config: a lifetime must be a positive duration of at most 365d, such as 30m, 12h or 7d")

func (l *Lifetime) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.ScalarNode || value.ShortTag() != "!!str" {
		return cfgval.Check(ErrInvalidLifetime.Error(), ErrInvalidLifetime)
	}
	d, ok := grantval.ParseLifetime(strings.TrimSpace(value.Value))
	if !ok {
		return cfgval.Check(ErrInvalidLifetime.Error(), ErrInvalidLifetime)
	}
	*l = Lifetime(d)
	return nil
}

// Std returns l as a time.Duration; zero for a nil l.
func (l *Lifetime) Std() time.Duration {
	if l == nil {
		return 0
	}
	return time.Duration(*l)
}

// LifetimeBounds is an idle timeout and a maximum lifetime for grants. The
// same keys are set Baxter-wide (lifetimes) and per access entry
// (access.<group>.lifetimes), where they override Baxter-wide values
// for the pairs the entry's rules cover.
type LifetimeBounds struct {
	// Idle is the idle timeout: a grant ends after this long without
	// admitted use, and each use restarts it. Unset everywhere (only Max
	// applies), a grant is fixed and ends Max after approval.
	Idle *Lifetime `yaml:"idle,omitempty"`
	// Max is the maximum lifetime: an absolute ceiling measured from
	// approval, however the grant is used. Requests for a longer lifetime
	// or `never` are refused. Unset means only the 365d limit.
	Max *Lifetime `yaml:"max,omitempty"`
}

// LifetimesReason classifies why a lifetimes block failed validation.
type LifetimesReason string

const (
	LifetimesMissingIdleOrMax    LifetimesReason = "missing_idle_or_max"
	LifetimesIdleExceedsMax      LifetimesReason = "idle_exceeds_max"
	LifetimesUnknownField        LifetimesReason = "unknown_field"
	LifetimesDuplicateField      LifetimesReason = "duplicate_field"
	LifetimesInvalidValue        LifetimesReason = "invalid_value"
	LifetimesInvalidType         LifetimesReason = "invalid_type"
	LifetimesOnBuiltinPermission LifetimesReason = "builtin_permission"
)

// ErrInvalidLifetimes is unwrapped by every *LifetimesError.
var ErrInvalidLifetimes = errors.New("invalid lifetimes")

// LifetimesError describes a typed validation failure of a lifetimes block.
// Path is "lifetimes" or "access.<group>.lifetimes"; Field names the key
// for an unknown, duplicate or invalid field.
type LifetimesError struct {
	Reason LifetimesReason
	Path   string
	Field  string
}

func (e *LifetimesError) Error() string {
	switch e.Reason {
	case LifetimesMissingIdleOrMax:
		return fmt.Sprintf("config: %s needs idle (idle timeout), max (maximum lifetime) or both", e.Path)
	case LifetimesIdleExceedsMax:
		return fmt.Sprintf("config: %s.idle (idle timeout) must not exceed %s.max (maximum lifetime)", e.Path, e.Path)
	case LifetimesUnknownField:
		return fmt.Sprintf("config: unknown field %q in %s (allowed: idle, max)", e.Field, e.Path)
	case LifetimesDuplicateField:
		return fmt.Sprintf("config: duplicate field %q in %s", e.Field, e.Path)
	case LifetimesInvalidValue:
		return fmt.Sprintf("config: %s.%s must be a positive duration of at most 365d, such as 30m, 12h or 7d", e.Path, e.Field)
	case LifetimesInvalidType:
		return fmt.Sprintf("config: %s must be a mapping with idle and max", e.Path)
	case LifetimesOnBuiltinPermission:
		return fmt.Sprintf("config: %s cannot be set for a built-in Baxter permission", e.Path)
	default:
		return ErrInvalidLifetimes.Error()
	}
}

func (e *LifetimesError) Unwrap() error { return ErrInvalidLifetimes }

// decodeRuleLifetimes decodes the lifetimes mapping of an access entry at
// path: only idle and max, each once.
func decodeRuleLifetimes(node *yaml.Node, path string) (LifetimeBounds, error) {
	var b LifetimeBounds
	if node.Kind != yaml.MappingNode {
		return b, &LifetimesError{Reason: LifetimesInvalidType, Path: path}
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		field, value := node.Content[i].Value, node.Content[i+1]
		var dst **Lifetime
		switch field {
		case "idle":
			dst = &b.Idle
		case "max":
			dst = &b.Max
		default:
			return b, &LifetimesError{Reason: LifetimesUnknownField, Path: path, Field: field}
		}
		if *dst != nil {
			return b, &LifetimesError{Reason: LifetimesDuplicateField, Path: path, Field: field}
		}
		var l Lifetime
		if err := l.UnmarshalYAML(value); err != nil {
			return b, &LifetimesError{Reason: LifetimesInvalidValue, Path: path, Field: field}
		}
		*dst = &l
	}
	return b, nil
}

// validate checks that an idle timeout set alongside a maximum lifetime
// does not exceed it. Values are range-checked when decoded.
func (b LifetimeBounds) validate(path string) error {
	if b.Idle != nil && b.Max != nil && b.Idle.Std() > b.Max.Std() {
		return &LifetimesError{Reason: LifetimesIdleExceedsMax, Path: path}
	}
	return nil
}

// GrantLifetime is the effective idle timeout and maximum lifetime of a
// grant for one pair. Idle is zero for a fixed grant (only Max applies);
// Max is zero when no maximum applies but the 365d limit. Idle is below a
// nonzero Max: an idle timeout as long as the maximum could never end a
// grant before it, so such a grant is fixed.
type GrantLifetime struct {
	Idle time.Duration
	Max  time.Duration
}

// HasMax reports whether a maximum below the 365d limit applies.
func (g GrantLifetime) HasMax() bool { return g.Max > 0 }

// Admits reports whether a grant of duration d (zero for never) is within
// the maximum.
func (g GrantLifetime) Admits(d time.Duration) bool {
	return !g.HasMax() || d > 0 && d <= g.Max
}

// Default returns the duration and refresh setting of a grant requested
// without --lifetime or --refresh: the idle timeout, restarted by each use,
// or without one a fixed grant for the maximum lifetime.
func (g GrantLifetime) Default() (d time.Duration, refresh bool) {
	if g.Idle > 0 {
		return g.Idle, true
	}
	return g.Max, false
}

// looser reports whether g is a looser choice than than: a larger maximum
// (none counts as the largest), or the same maximum with a longer idle
// timeout (none, a fixed grant for the maximum, counts as the longest).
// Used to pick the tightest of several covering entries.
func (g GrantLifetime) looser(than GrantLifetime) bool {
	inf := grantval.MaxLifetime + 1
	orInf := func(d time.Duration) time.Duration {
		if d == 0 {
			return inf
		}
		return d
	}
	if gm, tm := orInf(g.Max), orInf(than.Max); gm != tm {
		return gm > tm
	}
	return orInf(g.Idle) > orInf(than.Idle)
}

// entryLifetime is the lifetime of grants made by entry: its own idle and
// max where set, Baxter-wide ones otherwise. An idle timeout at or
// above the maximum is dropped: the grant is fixed and ends at the maximum.
func (c *Config) entryLifetime(entry *AccessEntry) GrantLifetime {
	lt := GrantLifetime{Idle: c.Lifetimes.Idle.Std(), Max: c.Lifetimes.Max.Std()}
	if entry != nil {
		if entry.Lifetimes.Idle != nil {
			lt.Idle = entry.Lifetimes.Idle.Std()
		}
		if entry.Lifetimes.Max != nil {
			lt.Max = entry.Lifetimes.Max.Std()
		}
	}
	if lt.HasMax() && lt.Idle >= lt.Max {
		lt.Idle = 0
	}
	return lt
}

// GrantLifetime returns the effective idle timeout and maximum lifetime of
// a grant for terms. Every access entry whose rules cover terms counts,
// with approvers or approval-free: of their lifetimes (each its own values,
// or Baxter-wide ones where unset) the one with the smallest maximum
// applies with its idle timeout, and among equal maximums the shortest
// idle timeout. Without a covering entry Baxter-wide values apply.
func (c *Config) GrantLifetime(terms ApprovalPair) GrantLifetime {
	var best GrantLifetime
	found := false
	for _, p := range c.groupPaths() {
		if !c.matchesAccess(p, terms) {
			continue
		}
		if lt := c.entryLifetime(p.entry); !found || best.looser(lt) {
			best, found = lt, true
		}
	}
	if !found {
		return c.entryLifetime(nil)
	}
	return best
}

// StandingIdle is how long a record of standing access lasts without use:
// Baxter-wide idle timeout, or the maximum lifetime without one.
// Standing access is not a grant, so no rule's lifetimes apply to it.
func (l LifetimesConfig) StandingIdle() time.Duration {
	if d := l.Idle.Std(); d > 0 {
		return d
	}
	return l.Max.Std()
}

// RuleLifetime is a credential rule whose access entry sets its own
// lifetimes, with the entry's effective idle timeout (zero for a fixed
// grant) and maximum lifetime (zero for none). Group names and approvers
// are not included.
type RuleLifetime struct {
	Permission string
	Target     string
	Idle       time.Duration
	Max        time.Duration
}

// RuleLifetimes returns the rules of the access mappings for client that
// set their own lifetimes, sorted by permission, target, then the tighter
// terms first, without duplicates. Every other rule has Baxter-wide
// lifetimes.
func (c *Config) RuleLifetimes(client string) []RuleLifetime {
	var out []RuleLifetime
	for _, p := range c.clientPaths(client) {
		if p.entry.Lifetimes == (LifetimeBounds{}) {
			continue
		}
		lt := c.entryLifetime(p.entry)
		for _, r := range c.rulesForGroup(p.group) {
			out = append(out, RuleLifetime{Permission: r.Permission, Target: r.Target, Idle: lt.Idle, Max: lt.Max})
		}
	}
	slices.SortFunc(out, func(a, b RuleLifetime) int {
		if n := strings.Compare(a.Permission, b.Permission); n != 0 {
			return n
		}
		if n := strings.Compare(a.Target, b.Target); n != 0 {
			return n
		}
		ag, bg := GrantLifetime{a.Idle, a.Max}, GrantLifetime{b.Idle, b.Max}
		switch {
		case ag.looser(bg):
			return 1
		case bg.looser(ag):
			return -1
		}
		return 0
	})
	return slices.Compact(out)
}

// GatewayLifetime returns Baxter-wide idle timeout and maximum
// lifetime, which apply to pairs no entry with its own lifetimes covers.
func (c *Config) GatewayLifetime() GrantLifetime { return c.entryLifetime(nil) }

// IntentLifetime returns the effective idle timeout and maximum lifetime for
// intents created by client. Every auto-enabled access entry available to
// client counts: of their effective lifetimes (each entry's own lifetimes, or
// Baxter-wide values where unset) the tightest applies — smallest maximum
// lifetime, and among equal maximums the shortest idle timeout. When no auto
// entry matches client, Baxter-wide lifetimes apply.
func (c *Config) IntentLifetime(client string) GrantLifetime {
	var best GrantLifetime
	found := false
	for _, p := range c.clientPaths(client) {
		if p.entry == nil || !p.entry.Auto {
			continue
		}
		if lt := c.entryLifetime(p.entry); !found || best.looser(lt) {
			best, found = lt, true
		}
	}
	if !found {
		return c.GatewayLifetime()
	}
	return best
}

// DefaultStoredCreatorIdle is the idle timeout of the grants gw tokenize
// gives the agent that stores a secret, unless tokenize.lifetimes.idle sets
// another: long, so a secret an agent keeps using stays usable, and
// restarted by every redemption, so one it stops using does not keep a
// grant forever.
const DefaultStoredCreatorIdle = 30 * 24 * time.Hour

// TokenizeConfig configures gw tokenize. Lifetimes are the terms of the
// token:redeem and token:delete grants the storing agent gets on its new
// secret without approval: idle defaults to DefaultStoredCreatorIdle and
// max to Baxter-wide lifetimes.max (only the 365d limit when that is
// unset). Every other grant on a stored secret is asked for with gw add and
// approved under an access entry (by its approvers, or at once when they
// are "none"), with that entry's lifetimes.
type TokenizeConfig struct {
	Lifetimes LifetimeBounds `yaml:"lifetimes,omitempty"`
}

// StoredCreatorLifetime returns the effective terms of the grants gw
// tokenize gives the storing agent. An idle timeout at or above the maximum
// is dropped: the grants are fixed and end at the maximum.
func (c *Config) StoredCreatorLifetime() GrantLifetime {
	lt := GrantLifetime{Idle: DefaultStoredCreatorIdle, Max: c.Lifetimes.Max.Std()}
	if c.Tokenize.Lifetimes.Idle != nil {
		lt.Idle = c.Tokenize.Lifetimes.Idle.Std()
	}
	if c.Tokenize.Lifetimes.Max != nil {
		lt.Max = c.Tokenize.Lifetimes.Max.Std()
	}
	if lt.HasMax() && lt.Idle >= lt.Max {
		lt.Idle = 0
	}
	return lt
}
