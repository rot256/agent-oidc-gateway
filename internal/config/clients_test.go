package config

import (
	"strings"
	"testing"
)

func TestClientTokenHashParsingAndMatching(t *testing.T) {
	const (
		goodToken  = "gwc_0123456789abcdef0123456789abcdef0123456789a"
		otherToken = "gwc_fedcba9876543210fedcba9876543210fedcba9876543"
	)
	goodHash := HashClientToken(goodToken)
	if !strings.HasPrefix(goodHash, "sha256:") || len(goodHash) != len("sha256:")+64 {
		t.Fatalf("unexpected HashClientToken output: %q", goodHash)
	}

	cfg := &Config{
		Clients: map[string]ClientConfig{
			"claude": {TokenHash: goodHash},
		},
	}
	if err := cfg.validateClients(); err != nil {
		t.Fatalf("validateClients valid hash: %v", err)
	}

	// Valid token matches the configured client name.
	if name, ok := cfg.AuthenticateClient(goodToken); !ok || name != "claude" {
		t.Fatalf("AuthenticateClient(goodToken) = (%q, %v), want (\"claude\", true)", name, ok)
	}

	// Wrong token is refused.
	if name, ok := cfg.AuthenticateClient(otherToken); ok || name != "" {
		t.Fatalf("AuthenticateClient(otherToken) = (%q, %v), want (\"\", false)", name, ok)
	}

	// Token without gwc_ prefix is refused even if its hash were stored.
	noPrefix := strings.TrimPrefix(goodToken, "gwc_")
	cfgNoPrefix := &Config{
		Clients: map[string]ClientConfig{
			"raw": {TokenHash: HashClientToken(noPrefix)},
		},
	}
	if err := cfgNoPrefix.validateClients(); err != nil {
		t.Fatal(err)
	}
	if _, ok := cfgNoPrefix.AuthenticateClient(noPrefix); ok {
		t.Fatalf("token without gwc_ prefix must be refused")
	}

	// Malformed digests and unknown prefixes are refused at startup.
	badCases := []struct {
		name string
		raw  string
	}{
		{"empty", ""},
		{"missing prefix", strings.TrimPrefix(goodHash, "sha256:")},
		{"unknown prefix sha3-256", "sha3-256:" + strings.TrimPrefix(goodHash, "sha256:")},
		{"unknown prefix v1:sha256", "v1:" + goodHash},
		{"unknown prefix argon2id", "$argon2id$v=19$m=8,t=1,p=1$c2FsdA$aGFzaA"},
		{"too short hex", "sha256:abcd"},
		{"too long hex", goodHash + "00"},
		{"uppercase hex", "sha256:" + strings.ToUpper(strings.TrimPrefix(goodHash, "sha256:"))},
		{"non-hex char", "sha256:" + strings.Repeat("g", 64)},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseClientTokenHash(tc.raw); err == nil {
				t.Fatalf("ParseClientTokenHash(%q) succeeded, want error", tc.raw)
			}
		})
	}
}

func TestParseStrict_ClientTokenHashValidation(t *testing.T) {
	ghKey, _ := testSSHPrivateKeyPEM(t)
	signKey, _ := testSSHPrivateKeyPEM(t)
	base := string(sampleConfigYAML(t, ghKey, signKey))
	sampleHash := HashClientToken("gwc_sample_config_test_token_0123456789")
	baseNoClients := strings.Replace(base, "clients:\n  claude:\n    token_hash: \""+sampleHash+"\"\n", "", 1)

	// Missing or empty clients is accepted at startup (bootstrap requests receive 401).
	cfgEmpty, err := ParseStrict([]byte(baseNoClients))
	if err != nil {
		t.Fatalf("ParseStrict without clients: %v", err)
	}
	if _, ok := cfgEmpty.AuthenticateClient("gwc_test_token_value_1234567890"); ok {
		t.Fatalf("AuthenticateClient with no configured clients should fail")
	}

	goodHash := HashClientToken("gwc_test_token_value_1234567890")
	withValid := baseNoClients + "\nclients:\n  claude:\n    token_hash: \"" + goodHash + "\"\n"
	cfg, err := ParseStrict([]byte(withValid))
	if err != nil {
		t.Fatalf("ParseStrict with valid clients: %v", err)
	}
	if name, ok := cfg.AuthenticateClient("gwc_test_token_value_1234567890"); !ok || name != "claude" {
		t.Fatalf("AuthenticateClient after ParseStrict = (%q, %v)", name, ok)
	}

	if limit := cfg.Clients["claude"].SessionLimit(); limit != DefaultMaxClientSessions {
		t.Fatalf("default session limit = %d", limit)
	}
	withLimit, err := ParseStrict([]byte(withValid + "    max_sessions: 3\n"))
	if err != nil || withLimit.Clients["claude"].SessionLimit() != 3 {
		t.Fatalf("validate client cap: %v", err)
	}
	if _, err := ParseStrict([]byte(withValid + "    max_sessions: -1\n")); err == nil || !strings.Contains(err.Error(), "max_sessions must not be negative") {
		t.Fatalf("accepted negative client cap: %v", err)
	}

	withUnknownPrefix := baseNoClients + "\nclients:\n  claude:\n    token_hash: \"sha512:" + strings.Repeat("a", 64) + "\"\n"
	if _, err := ParseStrict([]byte(withUnknownPrefix)); err == nil || !strings.Contains(err.Error(), "sha256:") {
		t.Fatalf("expected unknown prefix error, got %v", err)
	}

	withMalformed := baseNoClients + "\nclients:\n  claude:\n    token_hash: \"sha256:NOTHEX\"\n"
	if _, err := ParseStrict([]byte(withMalformed)); err == nil || !strings.Contains(err.Error(), "64 lowercase hex") {
		t.Fatalf("expected malformed digest error, got %v", err)
	}
}
