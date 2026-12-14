package config

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
)

const statusPageKeyLine = "  key: /etc/bastion/certs/ui.example.internal.key\n"

// TestUISessionConfig checks status-page.session parsing and validation in
// the decrypted config and in the locked bootstrap, which must agree.
func TestUISessionConfig(t *testing.T) {
	ghKey, _ := testSSHPrivateKeyPEM(t)
	signKey, _ := testSSHPrivateKeyPEM(t)
	base := string(sampleConfigYAML(t, ghKey, signKey))
	if !strings.Contains(base, statusPageKeyLine) {
		t.Fatal("sample config lacks the status-page.key line")
	}
	withSession := func(block string) string {
		return strings.Replace(base, statusPageKeyLine, statusPageKeyLine+block, 1)
	}
	day := 24 * time.Hour
	defaults := UISessionLifetime{Idle: 24 * time.Hour, Max: 30 * day}

	for _, tc := range []struct {
		name string
		raw  string
		want UISessionLifetime
		// reason is the expected LifetimesError reason; strictFail expects
		// any error from the decrypted config parser.
		reason     LifetimesReason
		field      string
		strictFail bool
	}{
		{name: "unset gives defaults", raw: base, want: defaults},
		{name: "null gives defaults", raw: withSession("  session:\n"), want: defaults},
		{name: "empty mapping gives defaults", raw: withSession("  session: {}\n"), want: defaults},
		{name: "idle and max", raw: withSession("  session:\n    idle: 8h\n    max: 7d\n"), want: UISessionLifetime{Idle: 8 * time.Hour, Max: 7 * day}},
		{name: "idle only keeps the default max", raw: withSession("  session:\n    idle: 2h\n"), want: UISessionLifetime{Idle: 2 * time.Hour, Max: 30 * day}},
		{name: "max only keeps the default idle", raw: withSession("  session:\n    max: 90d\n"), want: UISessionLifetime{Idle: 24 * time.Hour, Max: 90 * day}},
		{name: "max below the default idle fixes the session", raw: withSession("  session:\n    max: 1h\n"), want: UISessionLifetime{Idle: time.Hour, Max: time.Hour}},
		{name: "idle equal to max", raw: withSession("  session: {idle: 12h, max: 12h}\n"), want: UISessionLifetime{Idle: 12 * time.Hour, Max: 12 * time.Hour}},
		{name: "idle above max", raw: withSession("  session: {idle: 2d, max: 1d}\n"), reason: LifetimesIdleExceedsMax},
		{name: "idle above the default max", raw: withSession("  session: {idle: 31d}\n"), reason: LifetimesIdleExceedsMax},
		{name: "unknown key", raw: withSession("  session: {idle: 1h, lifetime: 2h}\n"), reason: LifetimesUnknownField, field: "lifetime"},
		{name: "derived-ttl is unknown", raw: withSession("  session: {derived-ttl: 1h}\n"), reason: LifetimesUnknownField, field: "derived-ttl"},
		{name: "zero idle", raw: withSession("  session: {idle: 0s}\n"), reason: LifetimesInvalidValue, field: "idle"},
		{name: "negative max", raw: withSession("  session: {max: -1h}\n"), reason: LifetimesInvalidValue, field: "max"},
		{name: "max beyond 365d", raw: withSession("  session: {max: 366d}\n"), reason: LifetimesInvalidValue, field: "max"},
		{name: "integer idle", raw: withSession("  session: {idle: 3600}\n"), reason: LifetimesInvalidValue, field: "idle"},
		{name: "not a duration", raw: withSession("  session: {idle: soon}\n"), reason: LifetimesInvalidValue, field: "idle"},
		{name: "scalar session", raw: withSession("  session: 24h\n"), reason: LifetimesInvalidType},
		{name: "duplicate key", raw: withSession("  session:\n    idle: 1h\n    idle: 2h\n"), strictFail: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.raw == base && tc.name != "unset gives defaults" {
				t.Fatal("replacement did not apply")
			}
			cfg, err := ParseStrict([]byte(tc.raw))
			bs, bsErr := ParseBootstrapStatusPage([]byte(tc.raw))
			switch {
			case tc.strictFail:
				if err == nil || bsErr == nil {
					t.Fatalf("config accepted: ParseStrict err = %v, bootstrap err = %v", err, bsErr)
				}
			case tc.reason != "":
				for name, e := range map[string]error{"ParseStrict": err, "ParseBootstrapStatusPage": bsErr} {
					var le *LifetimesError
					if !errors.As(e, &le) || le.Reason != tc.reason || le.Path != "status-page.session" || le.Field != tc.field || !errors.Is(e, ErrInvalidLifetimes) {
						t.Fatalf("%s err = %v (%+v), want %s on field %q at status-page.session", name, e, le, tc.reason, tc.field)
					}
					if diag := cfgval.Diagnostic(e, "fallback").Error(); diag == "fallback" {
						t.Fatalf("%s error %v has no public diagnostic", name, e)
					}
				}
			default:
				if err != nil || bsErr != nil {
					t.Fatalf("valid config refused: ParseStrict err = %v, bootstrap err = %v", err, bsErr)
				}
				if got := cfg.StatusPage.Session.Effective(); got != tc.want {
					t.Fatalf("decrypted config session = %+v, want %+v", got, tc.want)
				}
				if bs.Session != tc.want {
					t.Fatalf("bootstrap session = %+v, want %+v", bs.Session, tc.want)
				}
			}
		})
	}
}

// TestBootstrapUISessionEncrypted checks that locked startup refuses a
// SOPS-encrypted status-page.session value it cannot read, like every other
// status-page field.
func TestBootstrapUISessionEncrypted(t *testing.T) {
	const enc = "ENC[AES256_GCM,data:abc,iv:def,tag:ghi,type:str]"
	ghKey, _ := testSSHPrivateKeyPEM(t)
	signKey, _ := testSSHPrivateKeyPEM(t)
	base := string(sampleConfigYAML(t, ghKey, signKey))
	for name, block := range map[string]string{
		"encrypted idle":    "  session:\n    idle: " + enc + "\n",
		"encrypted max":     "  session:\n    idle: 1h\n    max: " + enc + "\n",
		"encrypted session": "  session: " + enc + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			raw := strings.Replace(base, statusPageKeyLine, statusPageKeyLine+block, 1)
			_, err := ParseBootstrapStatusPage([]byte(raw))
			if !errors.Is(err, ErrBootstrapSessionEncrypted) {
				t.Fatalf("err = %v, want ErrBootstrapSessionEncrypted", err)
			}
		})
	}
}
