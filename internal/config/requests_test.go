package config

import (
	"errors"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
)

// TestRequestsConfig checks requests.expiry parsing and validation.
func TestRequestsConfig(t *testing.T) {
	ghKey, _ := testSSHPrivateKeyPEM(t)
	signKey, _ := testSSHPrivateKeyPEM(t)
	base := string(sampleConfigYAML(t, ghKey, signKey))
	if strings.Contains(base, "\nrequests:") {
		t.Fatal("sample config already sets requests")
	}
	with := func(block string) string { return base + block }
	for _, tc := range []struct {
		name   string
		raw    string
		want   time.Duration
		reason RequestsReason
		field  string
		strict bool
	}{
		{name: "unset gives 24h", raw: base, want: 24 * time.Hour},
		{name: "null gives 24h", raw: with("requests:\n"), want: 24 * time.Hour},
		{name: "empty mapping gives 24h", raw: with("requests: {}\n"), want: 24 * time.Hour},
		{name: "minutes", raw: with("requests:\n  expiry: 15m\n"), want: 15 * time.Minute},
		{name: "days", raw: with("requests:\n  expiry: 3d\n"), want: 3 * 24 * time.Hour},
		{name: "365d", raw: with("requests: {expiry: 365d}\n"), want: 365 * 24 * time.Hour},
		{name: "unknown key", raw: with("requests: {expiry: 1h, window: 2h}\n"), reason: RequestsUnknownField, field: "window"},
		{name: "old style key", raw: with("requests: {expiry_duration: 1h}\n"), reason: RequestsUnknownField, field: "expiry_duration"},
		{name: "zero", raw: with("requests: {expiry: 0s}\n"), reason: RequestsInvalidValue, field: "expiry"},
		{name: "negative", raw: with("requests: {expiry: -1h}\n"), reason: RequestsInvalidValue, field: "expiry"},
		{name: "beyond 365d", raw: with("requests: {expiry: 366d}\n"), reason: RequestsInvalidValue, field: "expiry"},
		{name: "integer", raw: with("requests: {expiry: 900}\n"), reason: RequestsInvalidValue, field: "expiry"},
		{name: "not a duration", raw: with("requests: {expiry: soon}\n"), reason: RequestsInvalidValue, field: "expiry"},
		{name: "scalar", raw: with("requests: 24h\n"), reason: RequestsInvalidType},
		{name: "duplicate key", raw: with("requests:\n  expiry: 1h\n  expiry: 2h\n"), strict: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := ParseStrict([]byte(tc.raw))
			switch {
			case tc.strict:
				if err == nil {
					t.Fatal("config accepted")
				}
			case tc.reason != "":
				var re *RequestsError
				if !errors.As(err, &re) || re.Reason != tc.reason || re.Field != tc.field || !errors.Is(err, ErrInvalidRequests) {
					t.Fatalf("err = %v (%+v), want %s on field %q", err, re, tc.reason, tc.field)
				}
				if diag := cfgval.Diagnostic(err, "fallback").Error(); diag == "fallback" {
					t.Fatalf("error %v has no public diagnostic", err)
				}
			default:
				if err != nil {
					t.Fatalf("valid config refused: %v", err)
				}
				if got := cfg.Requests.EffectiveExpiry(); got != tc.want {
					t.Fatalf("EffectiveExpiry = %v, want %v", got, tc.want)
				}
			}
		})
	}
}

// TestRequestsConfigDuplicateExpiry checks that the requests decoder itself
// refuses a repeated expiry, without relying on the whole-file duplicate key
// check that runs before it in ParseStrict.
func TestRequestsConfigDuplicateExpiry(t *testing.T) {
	var node yaml.Node
	if err := yaml.Unmarshal([]byte("expiry: 1h\nexpiry: 2h\n"), &node); err != nil {
		t.Fatal(err)
	}
	var r RequestsConfig
	err := r.UnmarshalYAML(node.Content[0])
	var re *RequestsError
	if !errors.As(err, &re) || re.Reason != RequestsDuplicateField || re.Field != "expiry" || !errors.Is(err, ErrInvalidRequests) {
		t.Fatalf("err = %v (%+v), want duplicate_field on expiry", err, re)
	}
}
