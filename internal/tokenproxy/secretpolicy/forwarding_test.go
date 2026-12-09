package secretpolicy

import (
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

func TestForwardingChanged(t *testing.T) {
	const (
		a = "https://a.example"
		b = "https://b.example"
	)
	base := func() SecretConfig {
		return SecretConfig{
			Value:        secret.New("v1"),
			Description:  "d1",
			Destinations: []string{a, b},
			Inject:       InjectConfig{Header: "Authorization"},
		}
	}
	with := func(edit func(*SecretConfig)) SecretConfig {
		s := base()
		edit(&s)
		return s
	}
	one := func(s SecretConfig) map[string]SecretConfig { return map[string]SecretConfig{"k": s} }

	tests := []struct {
		name      string
		old, next map[string]SecretConfig
		dest      string
		want      bool
	}{
		{"identical", one(base()), one(base()), a, false},
		{"value rotation keeps", one(base()), one(with(func(s *SecretConfig) { s.Value = secret.New("v2") })), a, false},
		{"description-only keeps", one(base()), one(with(func(s *SecretConfig) { s.Description = "d2" })), a, false},
		{"unrelated sibling destination change keeps", one(base()), one(with(func(s *SecretConfig) {
			s.DestinationCAs = map[string]string{b: "CA-B"}
		})), a, false},
		{"destination order keeps", one(base()), one(with(func(s *SecretConfig) { s.Destinations = []string{b, a} })), a, false},
		{"other secret changes keep", map[string]SecretConfig{"k": base(), "z": base()},
			map[string]SecretConfig{"k": base(), "z": with(func(s *SecretConfig) { s.Inject.Header = "X" })}, a, false},
		{"inject header change revokes", one(base()), one(with(func(s *SecretConfig) { s.Inject.Header = "X-Api-Key" })), a, true},
		{"upgrade enabled revokes", one(base()), one(with(func(s *SecretConfig) { s.Upgrade = true })), a, true},
		{"upgrade disabled revokes", one(with(func(s *SecretConfig) { s.Upgrade = true })), one(base()), a, true},
		{"destination CA added revokes", one(base()), one(with(func(s *SecretConfig) { s.DestinationCAs = map[string]string{a: "CA"} })), a, true},
		{"destination CA changed revokes", one(with(func(s *SecretConfig) { s.DestinationCAs = map[string]string{a: "CA1"} })),
			one(with(func(s *SecretConfig) { s.DestinationCAs = map[string]string{a: "CA2"} })), a, true},
		{"upstream CA fallback added revokes", one(base()), one(with(func(s *SecretConfig) { s.UpstreamCA = "CA" })), a, true},
		{"upstream CA fallback removed revokes", one(with(func(s *SecretConfig) { s.UpstreamCA = "CA" })), one(base()), a, true},
		{"destination CA shadows upstream CA, change keeps",
			one(with(func(s *SecretConfig) { s.DestinationCAs = map[string]string{a: "CA"}; s.UpstreamCA = "U1" })),
			one(with(func(s *SecretConfig) { s.DestinationCAs = map[string]string{a: "CA"}; s.UpstreamCA = "U2" })), a, false},
		{"secret removed revokes", one(base()), map[string]SecretConfig{}, a, true},
		{"secret removed from nil next revokes", one(base()), nil, a, true},
		{"secret added after absent in old revokes", map[string]SecretConfig{}, one(base()), a, true},
		// Only membership differs: the zero-valued old side has the same
		// injection, upgrade and CA as next, so just the presence check fires.
		{"membership-only difference revokes", map[string]SecretConfig{},
			one(SecretConfig{Destinations: []string{a}}), a, true},
		{"destination removed revokes", one(base()), one(with(func(s *SecretConfig) { s.Destinations = []string{b} })), a, true},
		{"destination removed, sibling pair keeps", one(base()), one(with(func(s *SecretConfig) { s.Destinations = []string{b} })), b, false},
		// The old-side Resolve error is ignored: with the destination absent
		// from old, the old CA compares as empty.
		{"old resolve fails, new has no CA keeps", one(with(func(s *SecretConfig) { s.Destinations = []string{b} })), one(base()), a, false},
		{"old resolve fails, new has CA revokes",
			one(with(func(s *SecretConfig) { s.Destinations = []string{b} })),
			one(with(func(s *SecretConfig) { s.DestinationCAs = map[string]string{a: "CA"} })), a, true},
		{"old resolve fails, new has upstream CA revokes",
			one(with(func(s *SecretConfig) { s.Destinations = []string{b} })),
			one(with(func(s *SecretConfig) { s.UpstreamCA = "CA" })), a, true},
		{"old resolve fails, injection also changed revokes",
			one(with(func(s *SecretConfig) { s.Destinations = []string{b} })),
			one(with(func(s *SecretConfig) { s.Inject.Header = "X" })), a, true},
		{"old resolve fails, new destination missing revokes",
			one(with(func(s *SecretConfig) { s.Destinations = []string{b} })),
			one(with(func(s *SecretConfig) { s.Destinations = []string{b} })), a, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ForwardingChanged(tt.old, tt.next, "k", tt.dest); got != tt.want {
				t.Fatalf("ForwardingChanged = %v, want %v", got, tt.want)
			}
		})
	}
}
