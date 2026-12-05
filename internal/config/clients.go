package config

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// ClientTokenPrefix is the required prefix for MCP client bearer tokens (§3b).
	ClientTokenPrefix = "gwc_"
	// ClientTokenHashPrefix is the OCI-style algorithm prefix for client token hashes (§3b).
	ClientTokenHashPrefix = "sha256:"
)

// ClientConfig configures one authenticated MCP client (§3b).
type ClientConfig struct {
	TokenHash   string `yaml:"token_hash"`
	MaxSessions int    `yaml:"max_sessions,omitempty"`
	digest      [32]byte
	parsed      bool
}

// ParseClientTokenHash strictly validates and decodes an OCI-style SHA-256
// client token digest of the form "sha256:<64 lowercase hex>" (§3b).
func ParseClientTokenHash(raw string) ([32]byte, error) {
	var zero [32]byte
	if !strings.HasPrefix(raw, ClientTokenHashPrefix) {
		return zero, fmt.Errorf("token_hash must start with %q", ClientTokenHashPrefix)
	}
	hexPart := strings.TrimPrefix(raw, ClientTokenHashPrefix)
	if len(hexPart) != 64 {
		return zero, fmt.Errorf("token_hash sha256 digest must be 64 lowercase hex characters (got %d)", len(hexPart))
	}
	for i := 0; i < len(hexPart); i++ {
		c := hexPart[i]
		isDigit := c >= '0' && c <= '9'
		isLowerHex := c >= 'a' && c <= 'f'
		if !isDigit && !isLowerHex {
			return zero, errors.New("token_hash sha256 digest must contain only lowercase hex characters")
		}
	}
	decoded, err := hex.DecodeString(hexPart)
	if err != nil || len(decoded) != 32 {
		return zero, errors.New("token_hash sha256 digest is malformed")
	}
	var out [32]byte
	copy(out[:], decoded)
	return out, nil
}

// HashClientToken returns the canonical "sha256:<64 lowercase hex>" digest of
// the full client token string (including its "gwc_" prefix).
func HashClientToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return ClientTokenHashPrefix + hex.EncodeToString(sum[:])
}

func validateClientName(name string) error {
	if name == "" || !utf8.ValidString(name) || strings.TrimSpace(name) != name {
		return fmt.Errorf("invalid client name %q", name)
	}
	for _, r := range name {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return fmt.Errorf("invalid client name %q", name)
		}
	}
	return nil
}

const DefaultMaxClientSessions = 128

func (c ClientConfig) SessionLimit() int {
	if c.MaxSessions == 0 {
		return DefaultMaxClientSessions
	}
	return c.MaxSessions
}

func (c *Config) validateClients() error {
	for name, client := range c.Clients {
		if err := validateClientName(name); err != nil {
			return fmt.Errorf("config: clients: %w", err)
		}
		if client.MaxSessions < 0 {
			return fmt.Errorf("config: clients.%s.max_sessions must not be negative", name)
		}
		digest, err := ParseClientTokenHash(client.TokenHash)
		if err != nil {
			return fmt.Errorf("config: clients.%s: %w", name, err)
		}
		client.digest = digest
		client.parsed = true
		c.Clients[name] = client
	}
	return nil
}

// AuthenticateClient verifies a presented MCP bearer token against all
// configured clients in constant time and returns the matching client name (§3b).
func AuthenticateClientMap(clients map[string]ClientConfig, token string) (string, bool) {
	if !strings.HasPrefix(token, ClientTokenPrefix) || len(clients) == 0 {
		return "", false
	}
	got := sha256.Sum256([]byte(token))
	var matchedName string
	matched := 0
	for name, client := range clients {
		digest := client.digest
		if !client.parsed {
			parsed, err := ParseClientTokenHash(client.TokenHash)
			if err != nil {
				continue
			}
			digest = parsed
		}
		if subtle.ConstantTimeCompare(got[:], digest[:]) == 1 {
			matchedName = name
			matched = 1
		}
	}
	if matched == 1 {
		return matchedName, true
	}
	return "", false
}

// AuthenticateClient checks token against c.Clients in constant time.
func (c *Config) AuthenticateClient(token string) (string, bool) {
	if c == nil {
		return "", false
	}
	return AuthenticateClientMap(c.Clients, token)
}
