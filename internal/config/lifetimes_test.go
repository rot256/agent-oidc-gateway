package config

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

func TestTokenizeEncryptionKey(t *testing.T) {
	gh, _ := testSSHPrivateKeyPEM(t)
	sign, _ := testSSHPrivateKeyPEM(t)
	base := string(sampleConfigYAML(t, gh, sign))
	parse := func(key string) (*Config, error) {
		return ParseStrict([]byte(base + "\ntokenize:\n  encryption-key: " + key + "\n"))
	}
	for _, text := range []string{"", "   ", "a", "  arbitrary  key λ !  ", "trailing newline\n"} {
		cfg, err := parse(fmt.Sprintf("%q", text))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Tokenize.StorageKey().Reveal() != strings.TrimSpace(text) {
			t.Fatal("only leading and trailing whitespace should be stripped")
		}
		if strings.Contains(fmt.Sprintf("%+v", cfg.Tokenize), "arbitrary") {
			t.Fatal("configuration exposed the encryption key")
		}
	}
}

func TestLifetimesConfigValidation(t *testing.T) {
	ghKey, _ := testSSHPrivateKeyPEM(t)
	signKey, _ := testSSHPrivateKeyPEM(t)
	base := string(sampleConfigYAML(t, ghKey, signKey))
	const globalBlock = "lifetimes:\n  idle: 12h\n"
	const boxesEntry = "  boxes: [\"user:alice\"]\n"
	if !strings.Contains(base, globalBlock) || !strings.Contains(base, boxesEntry) {
		t.Fatal("sample config lacks the lifetimes block or the boxes access entry")
	}
	global := func(block string) string { return strings.Replace(base, globalBlock, block, 1) }
	boxes := func(entry string) string { return strings.Replace(base, boxesEntry, "  boxes: "+entry+"\n", 1) }
	day := 24 * time.Hour

	for _, tc := range []struct {
		name string
		raw  string
		// reason is the expected LifetimesError reason; with reason empty
		// and invalidValue and strictFail unset the config is valid.
		reason       LifetimesReason
		path         string
		invalidValue bool
		strictFail   bool
		check        func(*Config) error
	}{
		{name: "Baxter-wide idle only", raw: base, check: func(c *Config) error {
			if c.Lifetimes.Idle.Std() != 12*time.Hour || c.Lifetimes.Max != nil {
				return errors.New("want idle 12h and no max")
			}
			return nil
		}},
		{name: "Baxter-wide idle and max in days", raw: global("lifetimes:\n  idle: 1d\n  max: 7d\n"), check: func(c *Config) error {
			if c.Lifetimes.Idle.Std() != day || c.Lifetimes.Max.Std() != 7*day {
				return errors.New("want idle 1d and max 7d")
			}
			return nil
		}},
		{name: "Baxter-wide max only gives fixed grants", raw: global("lifetimes:\n  max: 7d\n"), check: func(c *Config) error {
			if lt := c.GatewayLifetime(); lt != (GrantLifetime{Max: 7 * day}) {
				return errors.New("want a fixed 7d grant")
			}
			return nil
		}},
		{name: "Baxter-wide idle equal to max", raw: global("lifetimes:\n  idle: 2h\n  max: 2h\n")},
		{name: "derived-ttl beside idle and max", raw: global("lifetimes:\n  idle: 2h\n  max: 2h\n  derived-ttl: 1h\n")},
		{name: "old access key is unknown", raw: global("lifetimes:\n  access: 12h\n"), strictFail: true},
		{name: "default key is unknown", raw: global("lifetimes:\n  default: 12h\n"), strictFail: true},
		{name: "neither idle nor max", raw: global("lifetimes:\n  derived-ttl: 1h\n"), reason: LifetimesMissingIdleOrMax, path: "lifetimes"},
		{name: "Baxter-wide idle above max", raw: global("lifetimes:\n  idle: 12h\n  max: 1h\n"), reason: LifetimesIdleExceedsMax, path: "lifetimes"},
		{name: "Baxter-wide max zero", raw: global("lifetimes:\n  idle: 12h\n  max: 0s\n"), invalidValue: true},
		{name: "Baxter-wide max beyond 365d", raw: global("lifetimes:\n  idle: 12h\n  max: 366d\n"), invalidValue: true},
		{name: "Baxter-wide idle negative", raw: global("lifetimes:\n  idle: -1h\n"), invalidValue: true},
		{name: "Baxter-wide max not a duration", raw: global("lifetimes:\n  idle: 12h\n  max: soon\n"), invalidValue: true},
		{name: "Baxter-wide max an integer", raw: global("lifetimes:\n  idle: 12h\n  max: 5\n"), invalidValue: true},

		{name: "rule idle and max", raw: boxes(`{approvers: ["user:alice"], lifetimes: {idle: 15m, max: 1h}}`), check: func(c *Config) error {
			lt := c.Access["boxes"].Lifetimes
			if lt.Idle.Std() != 15*time.Minute || lt.Max.Std() != time.Hour {
				return errors.New("want rule idle 15m and max 1h")
			}
			return nil
		}},
		{name: "rule max only", raw: boxes(`{approvers: ["user:alice"], lifetimes: {max: 1h}}`)},
		{name: "rule idle above Baxter-wide idle", raw: boxes(`{approvers: ["user:alice"], lifetimes: {idle: 30d}}`)},
		{name: "rule idle above Baxter-wide max", raw: strings.Replace(global("lifetimes:\n  idle: 1h\n  max: 2h\n"), boxesEntry,
			"  boxes: {approvers: [\"user:alice\"], lifetimes: {idle: 30d}}\n", 1)},
		{name: "approval-free rule with lifetimes", raw: boxes(`{approvers: none, lifetimes: {idle: 10m, max: 1h}}`)},
		{name: "rule with max-redemptions and lifetimes", raw: strings.Replace(base, "  inference: [\"user:alice\"]\n", "  inference: {approvers: [\"user:alice\"], lifetimes: {max: 1h}}\n", 1)},
		{name: "rule empty lifetimes", raw: boxes(`{approvers: ["user:alice"], lifetimes: {}}`)},
		{name: "rule derived-ttl", raw: boxes(`{approvers: ["user:alice"], lifetimes: {derived-ttl: 1h}}`), reason: LifetimesUnknownField, path: ruleLifetimesPath},
		{name: "rule default key", raw: boxes(`{approvers: ["user:alice"], lifetimes: {default: 1h}}`), reason: LifetimesUnknownField, path: ruleLifetimesPath},
		{name: "rule lifetime outside lifetimes", raw: boxes(`{approvers: ["user:alice"], max_lifetime: 1h}`), strictFail: true},
		{name: "rule idle above rule max", raw: boxes(`{approvers: ["user:alice"], lifetimes: {idle: 2h, max: 1h}}`), reason: LifetimesIdleExceedsMax, path: "access.boxes.lifetimes"},
		{name: "rule invalid max", raw: boxes(`{approvers: ["user:alice"], lifetimes: {max: 0s}}`), reason: LifetimesInvalidValue, path: ruleLifetimesPath},
		{name: "rule max beyond 365d", raw: boxes(`{approvers: ["user:alice"], lifetimes: {max: 8761h}}`), reason: LifetimesInvalidValue, path: ruleLifetimesPath},
		{name: "rule lifetimes scalar", raw: boxes(`{approvers: ["user:alice"], lifetimes: 1h}`), reason: LifetimesInvalidType, path: ruleLifetimesPath},
		{name: "built-in permission", raw: strings.Replace(base, "  \"gateway:sessions\": [\"user:alice\"]\n", "  \"gateway:sessions\": {approvers: [\"user:alice\"], lifetimes: {max: 1h}}\n", 1),
			reason: LifetimesOnBuiltinPermission, path: "access.gateway:sessions.lifetimes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.raw == base && tc.name != "Baxter-wide idle only" {
				t.Fatal("replacement did not apply")
			}
			cfg, err := ParseStrict([]byte(tc.raw))
			switch {
			case tc.strictFail:
				if err == nil {
					t.Fatal("config unexpectedly valid")
				}
			case tc.invalidValue:
				if !errors.Is(err, ErrInvalidLifetime) {
					t.Fatalf("err = %v, want ErrInvalidLifetime", err)
				}
			case tc.reason != "":
				var le *LifetimesError
				if !errors.As(err, &le) || le.Reason != tc.reason || le.Path != tc.path || !errors.Is(err, ErrInvalidLifetimes) {
					t.Fatalf("err = %v (%+v), want %s at %s", err, le, tc.reason, tc.path)
				}
			default:
				if err != nil {
					t.Fatalf("valid config refused: %v", err)
				}
				if tc.check != nil {
					if err := tc.check(cfg); err != nil {
						t.Fatal(err)
					}
				}
				return
			}
			if diag := cfgval.Diagnostic(err, "fallback").Error(); diag == "fallback" {
				t.Fatalf("error %v has no public diagnostic", err)
			}
		})
	}
}

func TestGrantLifetimeCombination(t *testing.T) {
	const (
		m  = time.Minute
		h  = time.Hour
		dd = 24 * time.Hour
	)
	bounds := func(idle, max time.Duration) LifetimeBounds {
		var b LifetimeBounds
		if idle > 0 {
			b.Idle = new(Lifetime(idle))
		}
		if max > 0 {
			b.Max = new(Lifetime(max))
		}
		return b
	}
	approvers := func(b LifetimeBounds) *AccessEntry {
		return &AccessEntry{Principals: []string{"user:alice"}, Lifetimes: b}
	}
	standing := func(b LifetimeBounds) *AccessEntry { return &AccessEntry{None: true, Lifetimes: b} }
	pair, err := grants.ParsePair("aws:ec2:DescribeInstances", "us-east-1", nil)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name       string
		globalIdle time.Duration
		globalMax  time.Duration
		groups     map[string][]string
		access     map[string]*AccessEntry
		want       GrantLifetime
	}{
		{
			name: "no covering entry uses Baxter-wide values", globalIdle: 12 * h,
			groups: map[string][]string{"other": {"aws:ec2:DescribeInstances eu-west-1"}},
			access: map[string]*AccessEntry{"other": approvers(bounds(30*m, h))},
			want:   GrantLifetime{Idle: 12 * h},
		},
		{
			name: "entry without lifetimes uses Baxter-wide values", globalIdle: 12 * h, globalMax: 7 * dd,
			groups: map[string][]string{"admin": {"aws:ec2:DescribeInstances us-east-1"}},
			access: map[string]*AccessEntry{"admin": approvers(LifetimeBounds{})},
			want:   GrantLifetime{Idle: 12 * h, Max: 7 * dd},
		},
		{
			name: "rule values override Baxter-wide ones", globalIdle: 12 * h, globalMax: 7 * dd,
			groups: map[string][]string{"admin": {"aws:ec2:DescribeInstances us-east-1"}},
			access: map[string]*AccessEntry{"admin": approvers(bounds(15*m, h))},
			want:   GrantLifetime{Idle: 15 * m, Max: h},
		},
		{
			// An idle timeout reaching the maximum could never end the
			// grant before it: the grant is fixed.
			name: "rule max below Baxter-wide idle gives a fixed grant", globalIdle: 12 * h,
			groups: map[string][]string{"admin": {"aws:ec2:DescribeInstances us-east-1"}},
			access: map[string]*AccessEntry{"admin": approvers(bounds(0, h))},
			want:   GrantLifetime{Max: h},
		},
		{
			name: "rule idle above Baxter-wide max gives a fixed grant", globalIdle: h, globalMax: dd,
			groups: map[string][]string{"admin": {"aws:ec2:DescribeInstances us-east-1"}},
			access: map[string]*AccessEntry{"admin": approvers(bounds(3*dd, 0))},
			want:   GrantLifetime{Max: dd},
		},
		{
			name: "rule idle equal to its max gives a fixed grant", globalIdle: 12 * h,
			groups: map[string][]string{"admin": {"aws:ec2:DescribeInstances us-east-1"}},
			access: map[string]*AccessEntry{"admin": approvers(bounds(h, h))},
			want:   GrantLifetime{Max: h},
		},
		{
			name: "max only, no idle anywhere: a fixed grant", globalMax: 7 * dd,
			groups: map[string][]string{"admin": {"aws:ec2:DescribeInstances us-east-1"}},
			access: map[string]*AccessEntry{"admin": approvers(bounds(0, h))},
			want:   GrantLifetime{Max: h},
		},
		{
			name: "smallest max wins with its own idle", globalIdle: 12 * h,
			groups: map[string][]string{"a": {"aws:ec2:DescribeInstances us-east-1"}, "b": {"aws:ec2:DescribeInstances us-east-1"}},
			access: map[string]*AccessEntry{"a": approvers(bounds(30*m, h)), "b": approvers(bounds(10*m, 4*h))},
			want:   GrantLifetime{Idle: 30 * m, Max: h},
		},
		{
			name: "an entry without a max never loosens one with a max (fixed)", globalIdle: 12 * h,
			groups: map[string][]string{"a": {"aws:ec2:DescribeInstances us-east-1"}, "b": {"aws:ec2:DescribeInstances us-east-1"}},
			access: map[string]*AccessEntry{"a": approvers(LifetimeBounds{}), "b": approvers(bounds(0, 2*h))},
			want:   GrantLifetime{Max: 2 * h},
		},
		{
			name: "equal maximums take the shorter idle", globalIdle: 12 * h,
			groups: map[string][]string{"a": {"aws:ec2:DescribeInstances us-east-1"}, "b": {"aws:ec2:DescribeInstances us-east-1"}},
			access: map[string]*AccessEntry{"a": approvers(bounds(45*m, h)), "b": approvers(bounds(15*m, h))},
			want:   GrantLifetime{Idle: 15 * m, Max: h},
		},
		{
			name: "equal maximums prefer an idle timeout to a fixed grant", globalMax: dd,
			groups: map[string][]string{"a": {"aws:ec2:DescribeInstances us-east-1"}, "b": {"aws:ec2:DescribeInstances us-east-1"}},
			access: map[string]*AccessEntry{"a": approvers(bounds(0, h)), "b": approvers(bounds(15*m, h))},
			want:   GrantLifetime{Idle: 15 * m, Max: h},
		},
		{
			name: "no maximum anywhere takes the shorter idle", globalIdle: 12 * h,
			groups: map[string][]string{"a": {"aws:ec2:DescribeInstances us-east-1"}, "b": {"aws:ec2:DescribeInstances us-east-1"}},
			access: map[string]*AccessEntry{"a": approvers(bounds(2*h, 0)), "b": approvers(LifetimeBounds{})},
			want:   GrantLifetime{Idle: 2 * h},
		},
		{
			name: "an approval-free entry counts", globalIdle: 12 * h,
			groups: map[string][]string{"free": {"aws:ec2:DescribeInstances us-east-1"}, "manual": {"aws:ec2:DescribeInstances us-east-1"}},
			access: map[string]*AccessEntry{"free": standing(bounds(5*m, 20*m)), "manual": approvers(LifetimeBounds{})},
			want:   GrantLifetime{Idle: 5 * m, Max: 20 * m},
		},
		{
			name: "built-in permissions are ignored", globalIdle: 12 * h,
			groups: map[string][]string{"admin": {"aws:ec2:DescribeInstances us-east-1"}},
			access: map[string]*AccessEntry{"admin": approvers(LifetimeBounds{}), BuiltinPermSessions: approvers(bounds(m, m))},
			want:   GrantLifetime{Idle: 12 * h},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{CredentialGroups: tc.groups, Access: tc.access}
			cfg.Lifetimes.LifetimeBounds = bounds(tc.globalIdle, tc.globalMax)
			// Map iteration order varies: the result must not.
			for range 20 {
				if got := cfg.GrantLifetime(ApprovalPair{Pair: pair}); got != tc.want {
					t.Fatalf("GrantLifetime = %+v, want %+v", got, tc.want)
				}
			}
		})
	}
}

func TestGrantLifetimeDefaultAndAdmits(t *testing.T) {
	idle := GrantLifetime{Idle: 15 * time.Minute, Max: time.Hour}
	fixed := GrantLifetime{Max: time.Hour}
	if d, refresh := idle.Default(); d != 15*time.Minute || !refresh {
		t.Errorf("idle default = %v, %v", d, refresh)
	}
	if d, refresh := fixed.Default(); d != time.Hour || refresh {
		t.Errorf("fixed default = %v, %v", d, refresh)
	}
	for _, tc := range []struct {
		lt   GrantLifetime
		d    time.Duration
		want bool
	}{
		{idle, time.Hour, true},
		{idle, time.Hour + time.Second, false},
		{idle, 0, false}, // never
		{GrantLifetime{Idle: time.Hour}, 0, true},
		{GrantLifetime{Idle: time.Hour}, MaxGrantDuration, true},
	} {
		if got := tc.lt.Admits(tc.d); got != tc.want {
			t.Errorf("%+v.Admits(%v) = %v, want %v", tc.lt, tc.d, got, tc.want)
		}
	}
}

func TestRuleLifetimes(t *testing.T) {
	h := time.Hour
	cfg := &Config{
		CredentialGroups: map[string][]string{
			"admin": {"aws:ec2:DescribeInstances us-east-1", "aws:ec2:DescribeInstances us-west-2"},
			"dup":   {"aws:ec2:DescribeInstances us-east-1"},
			"plain": {"github:contents:read acme/*"},
		},
		Access: map[string]*AccessEntry{
			"admin": {Principals: []string{"user:alice"}, Lifetimes: LifetimeBounds{Max: new(Lifetime(h))}},
			"dup":   {None: true, Lifetimes: LifetimeBounds{Idle: new(Lifetime(10 * time.Minute)), Max: new(Lifetime(4 * h))}},
			"plain": {Principals: []string{"user:alice"}},
		},
	}
	cfg.Lifetimes.Idle = new(Lifetime(12 * h))
	got := cfg.RuleLifetimes("")
	want := []RuleLifetime{
		{Permission: "aws:ec2:DescribeInstances", Target: "us-east-1", Max: h},
		{Permission: "aws:ec2:DescribeInstances", Target: "us-east-1", Idle: 10 * time.Minute, Max: 4 * h},
		{Permission: "aws:ec2:DescribeInstances", Target: "us-west-2", Max: h},
	}
	if len(got) != len(want) {
		t.Fatalf("RuleLifetimes = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("RuleLifetimes = %+v, want %+v", got, want)
		}
	}
}

func TestStandingIdle(t *testing.T) {
	var l LifetimesConfig
	l.Idle = new(Lifetime(time.Hour))
	l.Max = new(Lifetime(2 * time.Hour))
	if got := l.StandingIdle(); got != time.Hour {
		t.Fatalf("StandingIdle with idle = %v", got)
	}
	l.Idle = nil
	if got := l.StandingIdle(); got != 2*time.Hour {
		t.Fatalf("StandingIdle with max only = %v", got)
	}
}

func TestIntentLifetime(t *testing.T) {
	h := time.Hour
	cfg := &Config{
		Lifetimes: LifetimesConfig{
			LifetimeBounds: LifetimeBounds{Idle: new(Lifetime(8 * h)), Max: new(Lifetime(24 * h))},
		},
		CredentialGroups: map[string][]string{
			"auto-broad":   {"github:contents:read acme/*"},
			"auto-tight":   {"github:contents:write acme/*"},
			"human-tight":  {"aws:ec2:DescribeInstances eu-north-1"},
			"other-client": {"github:contents:read other/*"},
		},
		Access: map[string]*AccessEntry{
			"auto-broad":   {Principals: []string{"user:alice"}, Auto: true, Decider: "d"},
			"auto-tight":   {Principals: []string{"user:alice"}, Auto: true, Decider: "d", Clients: []string{"c1"}, Lifetimes: LifetimeBounds{Idle: new(Lifetime(2 * h)), Max: new(Lifetime(6 * h))}},
			"human-tight":  {Principals: []string{"user:alice"}, Lifetimes: LifetimeBounds{Max: new(Lifetime(15 * time.Minute))}},
			"other-client": {Principals: []string{"user:alice"}, Auto: true, Decider: "d", Clients: []string{"c2"}, Lifetimes: LifetimeBounds{Max: new(Lifetime(time.Hour))}},
		},
	}

	// c1 sees auto-broad (8h idle / 24h max) and auto-tight (2h idle / 6h max); human-tight and other-client are ignored.
	if got, want := cfg.IntentLifetime("c1"), (GrantLifetime{Idle: 2 * h, Max: 6 * h}); got != want {
		t.Errorf("IntentLifetime(c1) = %+v, want %+v", got, want)
	}
	// c2 sees auto-broad (8h/24h) and other-client (fixed 1h max); 1h fixed is tighter than 24h max.
	if got, want := cfg.IntentLifetime("c2"), (GrantLifetime{Max: h}); got != want {
		t.Errorf("IntentLifetime(c2) = %+v, want %+v", got, want)
	}
	// c3 sees only auto-broad -> inherits Baxter-wide bounds (8h idle / 24h max).
	if got, want := cfg.IntentLifetime("c3"), (GrantLifetime{Idle: 8 * h, Max: 24 * h}); got != want {
		t.Errorf("IntentLifetime(c3) = %+v, want %+v", got, want)
	}
}
