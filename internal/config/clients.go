package config

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/bearer"
)

const (
	// ClientTokenHashPrefix is the OCI-style algorithm prefix for client token hashes.
	ClientTokenHashPrefix = "sha256:"
)

// ValidateUnixNanoTime checks that t is losslessly representable as signed
// 64-bit UTC Unix nanoseconds (1677-09-21T00:12:43.145224192Z through
// 2262-04-11T23:47:16.854775807Z).
func ValidateUnixNanoTime(t time.Time) error {
	u := t.UTC()
	if !time.Unix(0, u.UnixNano()).UTC().Equal(u) {
		return errors.New("timestamp is outside representable signed Unix nanosecond range")
	}
	return nil
}

// UTCTimestamp is a nanosecond-precision UTC timestamp parsed strictly from
// RFC3339 / RFC3339Nano YAML scalars (e.g. clients.<name>.identities_not_before).
type UTCTimestamp struct {
	t time.Time
}

// NewUTCTimestamp wraps t normalized to UTC. Callers validating cutoffs must
// pass the ClientConfig through ValidateClientMap / Config.Validate.
func NewUTCTimestamp(t time.Time) *UTCTimestamp {
	return &UTCTimestamp{t: t.UTC()}
}

// Time returns the UTC timestamp.
func (u UTCTimestamp) Time() time.Time { return u.t }

// UnixNano returns signed UTC Unix nanoseconds.
func (u UTCTimestamp) UnixNano() int64 { return u.t.UnixNano() }

func checkNoSubnanosecondFraction(raw string) error {
	if strings.ContainsRune(raw, ',') {
		return errors.New("timestamp must use '.' rather than ',' for fractional seconds")
	}
	dot := strings.IndexByte(raw, '.')
	if dot < 0 {
		return nil
	}
	rest := raw[dot+1:]
	digits := 0
	for i := 0; i < len(rest); i++ {
		if rest[i] >= '0' && rest[i] <= '9' {
			digits++
			continue
		}
		break
	}
	if digits > 9 {
		return errors.New("timestamp fractional seconds must have at most 9 digits (nanosecond precision)")
	}
	return nil
}

// UnmarshalYAML strictly parses an RFC3339 / RFC3339Nano timestamp with an
// explicit timezone designator, rejecting subnanosecond precision and values
// outside signed 64-bit Unix nanosecond range.
func (u *UTCTimestamp) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.ScalarNode || (value.Tag != "!!str" && value.Tag != "!!timestamp") {
		return errors.New("timestamp must be an RFC3339/RFC3339Nano string")
	}
	raw := strings.TrimSpace(value.Value)
	if raw == "" {
		return errors.New("timestamp must not be empty")
	}
	if err := checkNoSubnanosecondFraction(raw); err != nil {
		return err
	}
	parsed, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return fmt.Errorf("invalid RFC3339Nano timestamp %q: %w", raw, err)
	}
	if err := ValidateUnixNanoTime(parsed); err != nil {
		return fmt.Errorf("invalid timestamp %q: %w", raw, err)
	}
	u.t = parsed.UTC()
	return nil
}

// ClientConfig configures one authenticated agent client.
type ClientConfig struct {
	TokenHash           string        `yaml:"token_hash"`
	MaxSessions         int           `yaml:"max_sessions,omitempty"`
	IdentitiesNotBefore *UTCTimestamp `yaml:"identities_not_before,omitempty"`
	digest              [32]byte
	parsed              bool
}

// ClientSummary is the non-secret status page view of one client: its name
// and the SHA-256 digest of its bootstrap token.
type ClientSummary struct {
	Name      string
	TokenHash string
}

// ClientSummaries returns the configured clients sorted by name.
func ClientSummaries(clients map[string]ClientConfig) []ClientSummary {
	out := make([]ClientSummary, 0, len(clients))
	for name, client := range clients {
		out = append(out, ClientSummary{Name: name, TokenHash: client.TokenHash})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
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

const DefaultMaxClientSessions = 128

func (c ClientConfig) SessionLimit() int {
	if c.MaxSessions == 0 {
		return DefaultMaxClientSessions
	}
	return c.MaxSessions
}

func (c *Config) validateClients() error {
	names := make([]string, 0, len(c.Clients))
	for name := range c.Clients {
		names = append(names, name)
	}
	sort.Strings(names)

	seenDigests := make(map[[32]byte]string, len(names))
	for _, name := range names {
		client := c.Clients[name]
		if !agentpki.ValidClientName(name) {
			return fmt.Errorf("config: clients: invalid client name %q", name)
		}
		if client.MaxSessions < 0 {
			return fmt.Errorf("config: clients.%s.max_sessions must not be negative", name)
		}
		if client.IdentitiesNotBefore != nil {
			if err := ValidateUnixNanoTime(client.IdentitiesNotBefore.Time()); err != nil {
				return fmt.Errorf("config: clients.%s.identities_not_before: %w", name, err)
			}
		}
		digest, err := ParseClientTokenHash(client.TokenHash)
		if err != nil {
			return fmt.Errorf("config: clients.%s: %w", name, err)
		}
		if existing, dup := seenDigests[digest]; dup {
			return fmt.Errorf("config: clients %q and %q must not share the same token_hash", existing, name)
		}
		seenDigests[digest] = name
		client.digest = digest
		client.parsed = true
		c.Clients[name] = client
	}
	return nil
}

// ValidateClientMap validates a standalone client map (including duplicate
// bootstrap-token digest rejection).
func ValidateClientMap(clients map[string]ClientConfig) error {
	tmp := &Config{Clients: clients}
	return tmp.validateClients()
}

// AuthenticateClientMap verifies a presented bootstrap bearer token against all
// configured clients in constant time and returns the unique matching client
// name. The wire format is checked when the plaintext token is presented.
func AuthenticateClientMap(clients map[string]ClientConfig, token string) (string, bool) {
	if !bearer.ValidBootstrap(token) || len(clients) == 0 {
		return "", false
	}
	got := sha256.Sum256([]byte(token))
	var matchedName string
	matchCount := 0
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
			matchCount++
		}
	}
	if matchCount == 1 {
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
