package config

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/namestore"
)

const (
	// DefaultLeafCertLifetime is the default leaf certificate lifetime (7d).
	DefaultLeafCertLifetime = 7 * 24 * time.Hour
	// MinLeafCertLifetime is the minimum configurable leaf lifetime (2d).
	MinLeafCertLifetime = 2 * 24 * time.Hour
	// MaxLeafCertLifetime is the maximum configurable leaf lifetime (365d).
	MaxLeafCertLifetime = 365 * 24 * time.Hour
	// DefaultMaxIdentityAge is the default maximum enrollment age (30d).
	DefaultMaxIdentityAge = 30 * 24 * time.Hour
	// DefaultEnrollRateLimit is the default per-client enrollment admission rate per minute.
	DefaultEnrollRateLimit = 10
)

// AgentIdentityConfig configures the client PKI CA, durable namespace store,
// and enrollment/renewal lifetime policy. All methods are read-only and safe
// for concurrent use without mutating the config struct.
type AgentIdentityConfig struct {
	CACert       string   `yaml:"ca_cert"`
	CAKey        string   `yaml:"ca_key"`
	NameStateDir string   `yaml:"name_state_dir"`
	NamespaceID  string   `yaml:"namespace_id"`
	CertLifetime Duration `yaml:"cert_lifetime,omitempty"`
	// MaxIdentityAge bounds how long an enrolled identity remains valid
	// (default 30d, maximum 365d). Lowering MaxIdentityAge permanently retires
	// identities older than the new limit once namestore compaction runs;
	// raising it later does not restore compacted identities.
	MaxIdentityAge  Duration `yaml:"max_identity_age,omitempty"`
	EnrollRateLimit int      `yaml:"enroll_rate_limit,omitempty"`
}

// EffectiveCertLifetime returns cert_lifetime or the 7d default.
func (a *AgentIdentityConfig) EffectiveCertLifetime() time.Duration {
	if a == nil || a.CertLifetime == 0 {
		return DefaultLeafCertLifetime
	}
	return a.CertLifetime.Std()
}

// EffectiveMaxIdentityAge returns max_identity_age or the 30d default.
func (a *AgentIdentityConfig) EffectiveMaxIdentityAge() time.Duration {
	if a == nil || a.MaxIdentityAge == 0 {
		return DefaultMaxIdentityAge
	}
	return a.MaxIdentityAge.Std()
}

// EffectiveEnrollRateLimit returns enroll_rate_limit or the 10/min default.
func (a *AgentIdentityConfig) EffectiveEnrollRateLimit() int {
	if a == nil || a.EnrollRateLimit == 0 {
		return DefaultEnrollRateLimit
	}
	return a.EnrollRateLimit
}

// SPKIDigest parses the configured public CA certificate read-only and returns
// its SHA-256 SPKI digest, or "" if invalid.
func (a *AgentIdentityConfig) SPKIDigest() string {
	if a == nil {
		return ""
	}
	cert, err := agentpki.ParseAndValidateCACert([]byte(a.CACert))
	if err != nil {
		return ""
	}
	return agentpki.SPKIDigest(cert.RawSubjectPublicKeyInfo)
}

// ValidateAndParseCA strictly validates the full agent_identity block without
// mutating the receiver and returns the parsed immutable ML-DSA-65 client CA.
func (a *AgentIdentityConfig) ValidateAndParseCA() (*agentpki.CA, error) {
	if a == nil {
		return nil, errors.New("config: agent_identity is required")
	}
	if strings.TrimSpace(a.CACert) == "" {
		return nil, errors.New("config: agent_identity.ca_cert is required")
	}
	if strings.TrimSpace(a.CAKey) == "" {
		return nil, errors.New("config: agent_identity.ca_key is required")
	}
	ca, err := agentpki.ParseAndValidateCA([]byte(a.CACert), []byte(a.CAKey))
	if err != nil {
		return nil, fmt.Errorf("config: agent_identity: %w", err)
	}

	dir := a.NameStateDir
	if dir == "" || strings.TrimSpace(dir) != dir || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" {
		return nil, fmt.Errorf("config: agent_identity.name_state_dir must be a clean absolute path (got %q)", dir)
	}
	if err := namestore.ValidateNamespaceID(a.NamespaceID); err != nil {
		return nil, fmt.Errorf("config: agent_identity.namespace_id: %w", err)
	}

	if a.CertLifetime != 0 {
		d := a.CertLifetime.Std()
		if d < MinLeafCertLifetime || d > MaxLeafCertLifetime {
			return nil, fmt.Errorf("config: agent_identity.cert_lifetime must be between 48h (2d) and 8760h (365d) (got %s)", d)
		}
	}
	if a.MaxIdentityAge != 0 {
		d := a.MaxIdentityAge.Std()
		if d <= 0 || d > MaxGrantDuration {
			return nil, fmt.Errorf("config: agent_identity.max_identity_age must be positive and at most 365d (got %s)", d)
		}
	}
	if a.EnrollRateLimit < 0 {
		return nil, errors.New("config: agent_identity.enroll_rate_limit must not be negative")
	}
	return ca, nil
}

// Validate strictly verifies CA cert/key profile and match, state directory
// path, namespace ID grammar, and lifetime/rate bounds without mutating a or
// leaking private key material in errors.
func (a *AgentIdentityConfig) Validate() error {
	_, err := a.ValidateAndParseCA()
	return err
}
