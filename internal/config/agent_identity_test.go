package config

import (
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
)

func stripSampleClients(base string) string {
	idx := strings.Index(base, "\nclients:\n")
	if idx < 0 {
		return base
	}
	rest := base[idx+len("\nclients:\n"):]
	lines := strings.Split(rest, "\n")
	skip := 0
	for skip < len(lines) && (lines[skip] == "" || strings.HasPrefix(lines[skip], " ")) {
		skip++
	}
	return base[:idx] + "\n" + strings.Join(lines[skip:], "\n")
}

func TestDuplicateClientTokenHashRejected(t *testing.T) {
	ghKey, _ := testSSHPrivateKeyPEM(t)
	signKey, _ := testSSHPrivateKeyPEM(t)
	baseNoClients := stripSampleClients(string(sampleConfigYAML(t, ghKey, signKey)))

	dupToken := "gwc_shared_secret_token_value_should_never_echA"
	dupHash := HashClientToken(dupToken)
	yamlWithDup := baseNoClients + "\nclients:\n" +
		"  alpha:\n    token_hash: \"" + dupHash + "\"\n" +
		"  beta:\n    token_hash: \"" + dupHash + "\"\n"

	_, err := ParseStrict([]byte(yamlWithDup))
	if err == nil {
		t.Fatal("ParseStrict accepted two clients sharing the same token_hash")
	}
	msg := errCauseText(err)
	if !strings.Contains(msg, "alpha") || !strings.Contains(msg, "beta") {
		t.Fatalf("duplicate digest error must name both clients, got: %v (cause: %s)", err, msg)
	}
	if strings.Contains(msg, dupToken) || strings.Contains(msg, dupHash) || strings.Contains(err.Error(), dupToken) || strings.Contains(err.Error(), dupHash) {
		t.Fatalf("duplicate digest error leaked secret or hash: %v", err)
	}

	rawMap := map[string]ClientConfig{
		"alpha": {TokenHash: dupHash},
		"beta":  {TokenHash: dupHash},
	}
	if name, ok := AuthenticateClientMap(rawMap, dupToken); ok || name != "" {
		t.Fatalf("AuthenticateClientMap matched ambiguous duplicate digest: (%q, %v)", name, ok)
	}
}

func TestClientIdentitiesNotBeforeBoundsAndPrecision(t *testing.T) {
	ghKey, _ := testSSHPrivateKeyPEM(t)
	signKey, _ := testSSHPrivateKeyPEM(t)
	baseNoClients := stripSampleClients(string(sampleConfigYAML(t, ghKey, signKey)))
	sampleHash := HashClientToken("gwc_sample_config_test_token_0123456789")

	parseWithTS := func(raw string) (*Config, error) {
		y := baseNoClients + "\nclients:\n  client-a:\n    token_hash: \"" + sampleHash + "\"\n    identities_not_before: " + raw + "\n"
		return ParseStrict([]byte(y))
	}

	// Exact min and max signed int64 Unix nanosecond boundaries MUST be accepted!
	minT := time.Unix(0, math.MinInt64).UTC()
	maxT := time.Unix(0, math.MaxInt64).UTC()
	for _, tc := range []struct {
		name string
		raw  string
		want time.Time
	}{
		{"normal_ns", `"2026-06-01T12:00:00.123456789Z"`, time.Date(2026, 6, 1, 12, 0, 0, 123456789, time.UTC)},
		{"unquoted_offset", `2026-06-01T14:00:00.500000001+02:00`, time.Date(2026, 6, 1, 12, 0, 0, 500000001, time.UTC)},
		{"min_int64_ns", `"` + minT.Format(time.RFC3339Nano) + `"`, minT},
		{"max_int64_ns", `"` + maxT.Format(time.RFC3339Nano) + `"`, maxT},
	} {
		cfg, err := parseWithTS(tc.raw)
		if err != nil {
			t.Fatalf("%s: ParseStrict unexpected error: %v", tc.name, err)
		}
		got := cfg.Clients["client-a"].IdentitiesNotBefore
		if got == nil || !got.Time().Equal(tc.want) || got.UnixNano() != tc.want.UnixNano() {
			t.Fatalf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}

	// 1 ns outside min/max boundaries, year 2500, year 9999, subnanosecond (10 digits), naive -> ALL rejected!
	minMinus1 := minT.Add(-time.Nanosecond)
	maxPlus1 := maxT.Add(time.Nanosecond)
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"min_minus_1ns", `"` + minMinus1.Format(time.RFC3339Nano) + `"`},
		{"max_plus_1ns", `"` + maxPlus1.Format(time.RFC3339Nano) + `"`},
		{"year_2500", `"2500-01-01T00:00:00Z"`},
		{"year_9999", `"9999-12-31T23:59:59Z"`},
		{"subnanosecond_10_digits", `"2026-06-01T12:00:00.1234567891Z"`},
		{"comma_subnanosecond", `"2026-06-01T12:00:00,1234567891Z"`},
		{"comma_fraction", `"2026-06-01T12:00:00,5Z"`},
		{"naive_no_tz", `"2026-06-01T12:00:00"`},
	} {
		if _, err := parseWithTS(tc.raw); err == nil {
			t.Errorf("%s (%s): ParseStrict accepted invalid/out-of-range cutoff", tc.name, tc.raw)
		}
	}

	// Programmatically supplied out-of-range cutoff MUST also be rejected by ValidateClientMap!
	err := ValidateClientMap(map[string]ClientConfig{
		"client-a": {
			TokenHash:           sampleHash,
			IdentitiesNotBefore: NewUTCTimestamp(time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)),
		},
	})
	if err == nil {
		t.Fatal("ValidateClientMap accepted programmatic year-2500 cutoff")
	}
}

func TestAgentIdentityConfigValidation(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	ca, err := agentpki.GenerateCA("gw client CA", now, 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	otherCA, err := agentpki.GenerateCA("other client CA", now, 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	ghKey, _ := testSSHPrivateKeyPEM(t)
	signKey, _ := testSSHPrivateKeyPEM(t)
	base := string(sampleConfigYAML(t, ghKey, signKey))

	indent4 := func(s string) string {
		lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
		for i := range lines {
			lines[i] = "    " + lines[i]
		}
		return strings.Join(lines, "\n")
	}

	validBlock := "\nagent_identity:\n" +
		"  ca_cert: |\n" + indent4(string(ca.CertPEM)) + "\n" +
		"  ca_key: |\n" + indent4(string(ca.KeyPEM)) + "\n" +
		"  name_state_dir: /var/lib/gateway/names\n" +
		"  namespace_id: ns_0123456789abcdef0123456789abcdef\n" +
		"  cert_lifetime: 168h\n" +
		"  max_identity_age: 720h\n" +
		"  enroll_rate_limit: 12\n"

	cfg, err := ParseStrict([]byte(base + validBlock))
	if err != nil {
		t.Fatalf("ParseStrict with valid agent_identity: %v", err)
	}
	if cfg.AgentIdentity.EffectiveCertLifetime() != 7*24*time.Hour {
		t.Fatalf("cert_lifetime = %v", cfg.AgentIdentity.EffectiveCertLifetime())
	}
	if cfg.AgentIdentity.EffectiveEnrollRateLimit() != 12 {
		t.Fatalf("enroll_rate_limit = %d", cfg.AgentIdentity.EffectiveEnrollRateLimit())
	}
	if cfg.AgentIdentity.SPKIDigest() != ca.SPKIDigest {
		t.Fatalf("SPKIDigest = %q, want %q", cfg.AgentIdentity.SPKIDigest(), ca.SPKIDigest)
	}

	// Concurrent validation, CA parsing, and summary inspection must be race-free.
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := cfg.AgentIdentity.Validate(); err != nil {
				t.Errorf("concurrent Validate: %v", err)
			}
			if _, err := cfg.AgentIdentity.ValidateAndParseCA(); err != nil {
				t.Errorf("concurrent ValidateAndParseCA: %v", err)
			}
			_ = cfg.CredentialSummaries()
		}()
	}
	wg.Wait()

	// Mismatched CA key must fail without leaking key PEM.
	mismatchBlock := strings.Replace(validBlock, indent4(string(ca.KeyPEM)), indent4(string(otherCA.KeyPEM)), 1)
	if _, err := ParseStrict([]byte(base + mismatchBlock)); err == nil {
		t.Fatal("ParseStrict accepted mismatched client CA key")
	} else if strings.Contains(err.Error(), "BEGIN PRIVATE KEY") {
		t.Fatalf("error leaked private key PEM: %v", err)
	}

	// Relative name_state_dir, bad namespace_id, and out-of-range cert_lifetime rejected.
	if _, err := ParseStrict([]byte(base + strings.Replace(validBlock, "/var/lib/gateway/names", "relative/names", 1))); err == nil {
		t.Fatal("ParseStrict accepted relative name_state_dir")
	}
	if _, err := ParseStrict([]byte(base + strings.Replace(validBlock, "ns_0123456789abcdef0123456789abcdef", "bad-ns", 1))); err == nil {
		t.Fatal("ParseStrict accepted malformed namespace_id")
	}
	if _, err := ParseStrict([]byte(base + strings.Replace(validBlock, "cert_lifetime: 168h", "cert_lifetime: 24h", 1))); err == nil {
		t.Fatal("ParseStrict accepted cert_lifetime < 2d")
	}
	if _, err := ParseStrict([]byte(base + strings.Replace(validBlock, "cert_lifetime: 168h", "cert_lifetime: 9000h", 1))); err == nil {
		t.Fatal("ParseStrict accepted cert_lifetime > 365d")
	}
}
