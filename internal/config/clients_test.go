package config

import (
	"bytes"
	"crypto/mldsa"
	"encoding/base64"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/namestore"
)

func TestClientTokenHashParsingAndMatching(t *testing.T) {
	const (
		goodToken  = "gwc_0123456789abcdef0123456789abcdef0123456789A"
		otherToken = "gwc_fedcba9876543210fedcba9876543210fedcba9876A"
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
	if _, ok := cfgEmpty.AuthenticateClient("gwc_test_token_value_1234567890_______________A"); ok {
		t.Fatalf("AuthenticateClient with no configured clients should fail")
	}

	goodHash := HashClientToken("gwc_test_token_value_1234567890_______________A")
	withValid := baseNoClients + "\nclients:\n  claude:\n    token_hash: \"" + goodHash + "\"\n"
	cfg, err := ParseStrict([]byte(withValid))
	if err != nil {
		t.Fatalf("ParseStrict with valid clients: %v", err)
	}
	if name, ok := cfg.AuthenticateClient("gwc_test_token_value_1234567890_______________A"); !ok || name != "claude" {
		t.Fatalf("AuthenticateClient after ParseStrict = (%q, %v)", name, ok)
	}

	if limit := cfg.Clients["claude"].SessionLimit(); limit != DefaultMaxClientSessions {
		t.Fatalf("default session limit = %d", limit)
	}
	withLimit, err := ParseStrict([]byte(withValid + "    max_sessions: 3\n"))
	if err != nil || withLimit.Clients["claude"].SessionLimit() != 3 {
		t.Fatalf("validate client cap: %v", err)
	}
	if _, err := ParseStrict([]byte(withValid + "    max_sessions: -1\n")); err == nil || !strings.Contains(errCauseText(err), "max_sessions must not be negative") {
		t.Fatalf("accepted negative client cap: %v", err)
	}

	withUnknownPrefix := baseNoClients + "\nclients:\n  claude:\n    token_hash: \"sha512:" + strings.Repeat("a", 64) + "\"\n"
	if _, err := ParseStrict([]byte(withUnknownPrefix)); err == nil || !strings.Contains(errCauseText(err), "sha256:") {
		t.Fatalf("expected unknown prefix error, got %v", err)
	}

	withMalformed := baseNoClients + "\nclients:\n  claude:\n    token_hash: \"sha256:NOTHEX\"\n"
	if _, err := ParseStrict([]byte(withMalformed)); err == nil || !strings.Contains(errCauseText(err), "64 lowercase hex") {
		t.Fatalf("expected malformed digest error, got %v", err)
	}
}

func TestAuthenticateClientRequiresGeneratedBootstrapFormat(t *testing.T) {
	// Match the deployment command's encoding of 32 bytes.
	generated := bearer.BootstrapPrefix + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0xfc}, 32))
	if len(generated) != bearer.BootstrapLength || !bearer.Contains([]byte(generated)) {
		t.Fatal("generated bootstrap is outside the proxy matcher")
	}
	for _, test := range []struct {
		name, token string
		want        bool
	}{
		{"generated", generated, true},
		{"short", generated[:len(generated)-1], false},
		{"long", generated + "A", false},
		{"padding", generated + "=", false},
		{"wrong alphabet", generated[:4] + "+" + generated[5:], false},
		{"noncanonical trailing bits", generated[:len(generated)-1] + "B", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			clients := map[string]ClientConfig{"client": {TokenHash: HashClientToken(test.token)}}
			if err := ValidateClientMap(clients); err != nil {
				t.Fatal(err)
			}
			if _, ok := AuthenticateClientMap(clients, test.token); ok != test.want {
				t.Errorf("authentication = %t, want %t", ok, test.want)
			}
		})
	}
}

func TestClientNameValidationAcrossBoundaries(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	tokenHash := HashClientToken("gwc_0123456789abcdef0123456789abcdef0123456789A")

	ca, err := agentpki.GenerateCA("test client CA", now.Add(-time.Hour), 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	const enrolledName = "worker"
	_, leaf, err := agentpki.IssueLeaf(ca, agentpki.LeafParams{
		Name:      enrolledName,
		PublicKey: leafKey.PublicKey(),
		NotBefore: now.Add(-time.Minute),
		NotAfter:  now.Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	nonce, err := agentpki.RandomNonce()
	if err != nil {
		t.Fatal(err)
	}
	leafSPKI := agentpki.SPKIDigest(leaf.RawSubjectPublicKeyInfo)

	storeDir := filepath.Join(t.TempDir(), "namestore")
	rep, err := namestore.Init(storeDir)
	if err != nil {
		t.Fatal(err)
	}
	store, err := namestore.Open(storeDir, rep.NamespaceID)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	cases := []struct {
		label string
		name  string
		valid bool
	}{
		{"ascii_simple", "claude", true},
		{"single_char", "a", true},
		{"allowed_punctuation", "Agent_01.prod-eu:main/worker@host+v2~1!#$%&'()*;=?", true},
		{"unicode_letters", "café-β-東京", true},
		{"empty", "", false},
		{"ascii_space_only", " ", false},
		{"leading_space", " client", false},
		{"trailing_space", "client ", false},
		{"interior_space", "my client", false},
		{"interior_tab", "my\tclient", false},
		{"interior_newline", "my\nclient", false},
		{"interior_cr", "my\rclient", false},
		{"interior_vtab", "my\vclient", false},
		{"interior_formfeed", "my\fclient", false},
		{"unicode_nbsp_interior", "my\u00a0client", false},
		{"unicode_nbsp_trailing", "client\u00a0", false},
		{"unicode_ogham_space", "my\u1680client", false},
		{"unicode_em_space_leading", "\u2003client", false},
		{"unicode_narrow_nbsp", "my\u202fclient", false},
		{"unicode_ideographic_space", "my\u3000client", false},
		{"control_nul", "client\x00a", false},
		{"control_bel", "client\x07a", false},
		{"control_esc", "client\x1ba", false},
		{"control_del", "client\x7fa", false},
		{"control_c1_0080", "client\u0080a", false},
		{"control_c1_nel", "client\u0085a", false},
		{"control_c1_009f", "client\u009fa", false},
		{"invalid_utf8_continuation", "client\x80", false},
		{"invalid_utf8_truncated", "client\xc3", false},
		{"invalid_utf8_overlong", "client\xc0\xaf", false},
		{"invalid_utf8_surrogate", "client\xed\xa0\x80", false},
		{"invalid_utf8_ff", "\xff", false},
	}

	step := 0
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			if got := agentpki.ValidClientName(tc.name); got != tc.valid {
				t.Fatalf("ValidClientName(%q) = %v, want %v", tc.name, got, tc.valid)
			}

			cfgErr := ValidateClientMap(map[string]ClientConfig{tc.name: {TokenHash: tokenHash}})
			principal, pkiErr := agentpki.VerifyLeafIdentity(leaf, ca.Cert, agentpki.IdentityClaims{
				Name:               enrolledName,
				Client:             tc.name,
				EnrolledAtUnixNano: now.UnixNano(),
				Nonce:              nonce,
				LeafSPKIDigest:     leafSPKI,
				IssuerSPKIDigest:   ca.SPKIDigest,
			}, now)
			commitErr := store.CommitConfigState(map[string]namestore.ClientCutoffSpec{tc.name: {}})

			step++
			stepNow := now.Add(time.Duration(step) * time.Millisecond)
			var stepNonce [16]byte
			stepNonce[0] = byte(step)
			_, resErr := store.Reserve(namestore.ReserveParams{
				Client:     tc.name,
				Slug:       "worker",
				LeafSPKI:   leafSPKI,
				IssuerSPKI: ca.SPKIDigest,
				Nonce:      stepNonce,
			}, func() time.Time { return stepNow })

			if tc.valid {
				if cfgErr != nil {
					t.Fatalf("ValidateClientMap(%q) unexpected error: %v", tc.name, cfgErr)
				}
				if pkiErr != nil {
					t.Fatalf("VerifyLeafIdentity(%q) unexpected error: %v", tc.name, pkiErr)
				}
				if principal.Client() != tc.name {
					t.Fatalf("principal.Client() = %q, want %q", principal.Client(), tc.name)
				}
				if commitErr != nil {
					t.Fatalf("CommitConfigState(%q) unexpected error: %v", tc.name, commitErr)
				}
				if resErr != nil {
					t.Fatalf("Reserve(%q) unexpected error: %v", tc.name, resErr)
				}
				return
			}

			wantCfg := fmt.Sprintf("config: clients: invalid client name %q", tc.name)
			if cfgErr == nil || cfgErr.Error() != wantCfg {
				t.Fatalf("ValidateClientMap(%q) error = %v, want %q", tc.name, cfgErr, wantCfg)
			}
			wantPKI := fmt.Sprintf("agentpki: invalid client name %q", tc.name)
			if pkiErr == nil || pkiErr.Error() != wantPKI {
				t.Fatalf("VerifyLeafIdentity(%q) error = %v, want %q", tc.name, pkiErr, wantPKI)
			}
			wantStore := fmt.Sprintf("namestore: invalid client name %q", tc.name)
			if commitErr == nil || commitErr.Error() != wantStore {
				t.Fatalf("CommitConfigState(%q) error = %v, want %q", tc.name, commitErr, wantStore)
			}
			if resErr == nil || resErr.Error() != wantStore {
				t.Fatalf("Reserve(%q) error = %v, want %q", tc.name, resErr, wantStore)
			}
		})
	}

	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	reopened, err := namestore.Open(storeDir, rep.NamespaceID)
	if err != nil {
		t.Fatalf("reopen namestore with valid client names: %v", err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatalf("reopened Close: %v", err)
	}
}

func TestClientSummariesSortedByName(t *testing.T) {
	got := ClientSummaries(map[string]ClientConfig{
		"zeta":  {TokenHash: "sha256:" + strings.Repeat("1", 64)},
		"alpha": {TokenHash: "sha256:" + strings.Repeat("2", 64)},
	})
	want := []ClientSummary{
		{Name: "alpha", TokenHash: "sha256:" + strings.Repeat("2", 64)},
		{Name: "zeta", TokenHash: "sha256:" + strings.Repeat("1", 64)},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("ClientSummaries = %+v, want %+v", got, want)
	}
}
