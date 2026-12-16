package config

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

// ErrInvalidDerivedTTL indicates lifetimes.derived-ttl is malformed,
// non-positive, or greater than DefaultDerivedTTL (2h).
var ErrInvalidDerivedTTL = errors.New("config: lifetimes.derived-ttl (how long a derived bearer stays valid after bx issues or reuses it) must be positive and at most 2h")

// Config is the decrypted Baxter instance configuration (§12a).
type Config struct {
	sourceDigest [32]byte

	Instance         string                               `yaml:"instance"`
	Listen           ListenConfig                         `yaml:"listen"`
	SSH              sshpolicy.SSHConfig                  `yaml:"ssh,omitempty"`
	Agent            AgentConfig                          `yaml:"agent,omitempty"`
	AgentIdentity    *AgentIdentityConfig                 `yaml:"agent-identity,omitempty"`
	StatusPage       StatusPageConfig                     `yaml:"status-page"`
	IDP              IDPConfig                            `yaml:"idp"`
	Clients          map[string]ClientConfig              `yaml:"clients,omitempty"`
	AgeIdentity      string                               `yaml:"age-identity,omitempty"`
	Unlock           []string                             `yaml:"unlock,omitempty"`
	CredentialGroups map[string][]string                  `yaml:"credential-groups,omitempty"`
	Capabilities     map[string]CapabilityConfig          `yaml:"capabilities,omitempty"`
	Intents          *bool                                `yaml:"intents,omitempty"`
	Deciders         map[string]DeciderConfig             `yaml:"deciders,omitempty"`
	Access           map[string]*AccessEntry              `yaml:"access,omitempty"`
	Lifetimes        LifetimesConfig                      `yaml:"lifetimes"`
	Requests         RequestsConfig                       `yaml:"requests,omitempty"`
	Tokenize         TokenizeConfig                       `yaml:"tokenize,omitempty"`
	GitHub           githubpolicy.GitHubConfig            `yaml:"github"`
	Signing          sshpolicy.SigningConfig              `yaml:"signing,omitempty"`
	Boxes            map[string]sshpolicy.BoxConfig       `yaml:"boxes"`
	AWS              aws.Config                           `yaml:"aws,omitempty"`
	Secrets          map[string]secretpolicy.SecretConfig `yaml:"secrets"`
	Cloudflare       *cloudflare.Config                   `yaml:"cloudflare,omitempty"`
	Hetzner          hetznerpolicy.HetznerConfig          `yaml:"hetzner,omitempty"`
	LoadedAt         time.Time                            `yaml:"-"`
	Generation       uint64                               `yaml:"-"`
	compiledGroups   map[string][]CredentialRule          `yaml:"-"`
	// compiledCapabilities and catalog are set by Validate.
	compiledCapabilities map[string]Capability `yaml:"-"`
	catalog              *grants.Catalog       `yaml:"-"`
}

// ListenConfig defines the primary agent-facing TLS listener (§3, §12a).
// Cert and Key are file paths outside SOPS encryption so enrollment stays available while
// Baxter is locked and returns the fixed `locked` error.
type ListenConfig struct {
	Addr string        `yaml:"addr"`
	Cert string        `yaml:"cert"`
	Key  secret.String `yaml:"key"`
}

// StatusPageConfig defines the owner-only UI listener (§10b).
// Cert and key are loaded from external TLS certificate files outside SOPS, and
// ui-client-id names the public Pocket ID UI login client so login works while locked.
type StatusPageConfig struct {
	Addr       string `yaml:"addr"`
	Cert       string `yaml:"cert"`
	Key        string `yaml:"key"`
	BaseURL    string `yaml:"base-url,omitempty"`
	UIClientID string `yaml:"ui-client-id,omitempty"`
	// Session is the owner UI sign-in session lifetime. It is read from
	// cleartext at locked startup like the rest of status-page and, unlike
	// the listener fields, applies on reload.
	Session UISessionConfig `yaml:"session,omitempty"`
}

// EffectiveBaseURL returns the canonical https:// origin used for owner approve
// and OIDC callback URLs, defaulting to https://<addr> when base-url is omitted.
func (s StatusPageConfig) EffectiveBaseURL() string {
	if strings.TrimSpace(s.BaseURL) != "" {
		return strings.TrimRight(strings.TrimSpace(s.BaseURL), "/")
	}
	return "https://" + strings.TrimSpace(s.Addr)
}

// EffectiveUIClientID returns status-page.ui-client-id if set, otherwise
// idp.client-id (or "baxter-<instance>-ui" if both are empty) (§10b).
func (c *Config) EffectiveUIClientID() string {
	if strings.TrimSpace(c.StatusPage.UIClientID) != "" {
		return strings.TrimSpace(c.StatusPage.UIClientID)
	}
	if strings.TrimSpace(c.IDP.ClientID) != "" {
		return strings.TrimSpace(c.IDP.ClientID)
	}
	return "baxter-" + strings.TrimSpace(c.Instance) + "-ui"
}

// IDPConfig defines the OpenID Connect login provider settings (§5.6).
type IDPConfig struct {
	Issuer              string        `yaml:"issuer"`
	ClientID            string        `yaml:"client-id"`
	ClientSecret        secret.String `yaml:"client-secret,omitempty"`
	GroupsClaim         string        `yaml:"groups-claim,omitempty"`
	GroupsScope         string        `yaml:"groups-scope,omitempty"`
	UsernameClaim       string        `yaml:"username-claim,omitempty"`
	UsernameClaimUnique bool          `yaml:"username-claim-unique,omitempty"`
}

// EffectiveGroupsClaim returns idp.groups-claim, defaulting to "groups".
func (c IDPConfig) EffectiveGroupsClaim() string {
	if g := strings.TrimSpace(c.GroupsClaim); g != "" {
		return g
	}
	return "groups"
}

// EffectiveUsernameClaim returns idp.username-claim, defaulting to "sub".
func (c IDPConfig) EffectiveUsernameClaim() string {
	if u := strings.TrimSpace(c.UsernameClaim); u != "" {
		return u
	}
	return "sub"
}

// MaxGrantDuration bounds finite grant durations.
const MaxGrantDuration = grantval.MaxLifetime

// DefaultDerivedTTL is the default and maximum derived-ttl: how long a
// derived bearer stays valid after gw issues or reuses it. API calls made
// with the bearer do not extend it.
const DefaultDerivedTTL = 2 * time.Hour

// LifetimesConfig defines Baxter-wide grant idle timeout and maximum
// lifetime (at least one is required), and derived-ttl, how long a derived
// bearer stays valid after gw issues or reuses it (unrelated to grant
// lifetimes). Access entries can override Idle and Max for the pairs their
// rules cover.
type LifetimesConfig struct {
	LifetimeBounds `yaml:",inline"`
	DerivedTTL     *Duration `yaml:"derived-ttl,omitempty"`
}

func (l LifetimesConfig) EffectiveDerivedTTL() time.Duration {
	if l.DerivedTTL != nil {
		return l.DerivedTTL.Std()
	}
	return DefaultDerivedTTL
}

// Duration is the YAML duration type shared with the backend configuration
// packages.
type Duration = cfgval.Duration

// ParseStrict parses decrypted YAML bytes into Config, rejecting duplicate keys,
// unknown fields, multi-document streams, and missing or invalid required fields.
func ParseStrict(plaintext []byte) (*Config, error) {
	var doc yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(plaintext))
	if err := dec.Decode(&doc); err != nil {
		return nil, cfgval.Check("invalid config YAML", fmt.Errorf("parse config yaml: %w", err))
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			err := errors.New("config yaml must contain a single document")
			return nil, cfgval.Check(err.Error(), err)
		}
		return nil, cfgval.Check("invalid trailing content in config YAML", fmt.Errorf("parse config yaml trailing content: %w", err))
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		err := errors.New("config yaml root must be a mapping")
		return nil, cfgval.Check(err.Error(), err)
	}
	if err := validateYAMLNodes(&doc); err != nil {
		return nil, err
	}
	if err := checkNoDuplicateKeys(&doc, ""); err != nil {
		return nil, err
	}

	var cfg Config
	strictDec := yaml.NewDecoder(bytes.NewReader(plaintext))
	strictDec.KnownFields(true)
	if err := strictDec.Decode(&cfg); err != nil {
		return nil, cfgval.Check("strict YAML decoding failed", fmt.Errorf("strict decode config yaml: %w", err))
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	cfg.sourceDigest = sha256.Sum256(plaintext)
	cfg.LoadedAt = time.Now().UTC()
	return &cfg, nil
}

func checkNoDuplicateKeys(node *yaml.Node, path string) error {
	switch node.Kind {
	case yaml.DocumentNode:
		for _, child := range node.Content {
			if err := checkNoDuplicateKeys(child, path); err != nil {
				return err
			}
		}
	case yaml.MappingNode:
		seen := make(map[string]struct{}, len(node.Content)/2)
		for i := 0; i+1 < len(node.Content); i += 2 {
			k := node.Content[i]
			v := node.Content[i+1]
			keyName := k.Value
			if _, exists := seen[keyName]; exists {
				loc := keyName
				if path != "" {
					loc = path + "." + keyName
				}
				err := fmt.Errorf("duplicate key %q at line %d", loc, k.Line)
				return cfgval.Check(fmt.Sprintf("config: duplicate key at line %d", k.Line), err)
			}
			seen[keyName] = struct{}{}
			childPath := keyName
			if path != "" {
				childPath = path + "." + keyName
			}
			if strings.HasPrefix(childPath, "agent.") && v.Kind == yaml.ScalarNode && v.Tag == "!!null" {
				return fmt.Errorf("config: %s must not be null or empty; omit the key to leave it unset", childPath)
			}
			if childPath == "lifetimes.derived-ttl" {
				var duration Duration
				if v.ShortTag() != "!!str" || duration.UnmarshalYAML(v) != nil {
					return cfgval.Check(ErrInvalidDerivedTTL.Error(), ErrInvalidDerivedTTL)
				}
			}
			if childPath == "cloudflare.token-lifetime" {
				var duration Duration
				if v.ShortTag() != "!!str" || duration.UnmarshalYAML(v) != nil {
					return fmt.Errorf("config: %w", cfgval.Check(cloudflare.ErrInvalidTokenLifetime.Error(), cloudflare.ErrInvalidTokenLifetime))
				}
			}
			if repo, ok := strings.CutPrefix(path, "github.repos."); ok && keyName == "allowed-bases" && v.Kind == yaml.ScalarNode && v.Tag == "!!null" {
				canon := strings.ToLower(strings.TrimSpace(repo))
				return cfgval.Check("invalid github configuration", &githubpolicy.EmptyAllowedBasesError{Repo: canon})
			}
			if err := checkNoDuplicateKeys(v, childPath); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		for i, child := range node.Content {
			childPath := fmt.Sprintf("%s[%d]", path, i)
			if err := checkNoDuplicateKeys(child, childPath); err != nil {
				return err
			}
		}
	}
	return nil
}

// Validate enforces that all required fields are present and well-formed.
func (c *Config) Validate() error {
	if strings.TrimSpace(c.Instance) == "" {
		return cfgval.Required("instance")
	}
	if err := cfgval.ValidateHostPort("listen.addr", c.Listen.Addr); err != nil {
		return cfgval.Check("invalid listen.addr configuration", err)
	}
	if strings.TrimSpace(c.Listen.Cert) == "" {
		return cfgval.Required("listen.cert")
	}
	if strings.TrimSpace(c.Listen.Key.Reveal()) == "" {
		return cfgval.Required("listen.key")
	}

	if err := sshpolicy.ValidateSSH(c.SSH); err != nil {
		return cfgval.Check("invalid ssh configuration", err)
	}

	sshConfigured := strings.TrimSpace(c.SSH.Addr) != ""
	if err := c.Agent.Validate(sshConfigured); err != nil {
		return cfgval.Check("invalid agent configuration", err)
	}
	if c.Agent.SSHHost != "" && c.Agent.EffectiveSSHPort(c.SSH.Addr) == 0 {
		return cfgval.Check("invalid agent configuration", errors.New("config: agent.ssh-port is required because ssh.addr has no usable port"))
	}

	if err := cfgval.ValidateHostPort("status-page.addr", c.StatusPage.Addr); err != nil {
		return cfgval.Check("invalid status-page.addr configuration", err)
	}
	if strings.TrimSpace(c.StatusPage.Cert) == "" {
		return cfgval.Required("status-page.cert")
	}
	if strings.TrimSpace(c.StatusPage.Key) == "" {
		return cfgval.Required("status-page.key")
	}
	if strings.TrimSpace(c.StatusPage.BaseURL) != "" {
		if err := cfgval.ValidateHTTPSOrigin("status-page.base-url", c.StatusPage.BaseURL); err != nil {
			return cfgval.Check("invalid status-page.base-url configuration", err)
		}
	}

	if err := validateHTTPSURL("idp.issuer", c.IDP.Issuer); err != nil {
		return cfgval.Check("invalid idp.issuer configuration", err)
	}
	if strings.TrimSpace(c.IDP.ClientID) == "" {
		return cfgval.Required("idp.client-id")
	}
	if c.IDP.EffectiveUsernameClaim() != "sub" && !c.IDP.UsernameClaimUnique {
		return cfgval.Check("idp.username-claim requires idp.username-claim-unique: true", fmt.Errorf("config: idp.username-claim %q requires idp.username-claim-unique: true", c.IDP.EffectiveUsernameClaim()))
	}
	if err := c.AWS.Validate(); err != nil {
		return cfgval.Check("invalid aws configuration", err)
	}
	if err := c.validateClients(); err != nil {
		return cfgval.Check("invalid clients configuration", err)
	}
	if c.AgentIdentity != nil {
		if err := c.AgentIdentity.Validate(); err != nil {
			return cfgval.Check("invalid agent-identity configuration", err)
		}
	}

	if c.Lifetimes.Idle == nil && c.Lifetimes.Max == nil {
		err := &LifetimesError{Reason: LifetimesMissingIdleOrMax, Path: "lifetimes"}
		return cfgval.Check(err.Error(), err)
	}
	if err := c.Lifetimes.validate("lifetimes"); err != nil {
		return cfgval.Check(err.Error(), err)
	}

	if err := c.Tokenize.Lifetimes.validate("tokenize.lifetimes"); err != nil {
		return cfgval.Check(err.Error(), err)
	}

	if ttl := c.Lifetimes.EffectiveDerivedTTL(); ttl <= 0 || ttl > DefaultDerivedTTL {
		return cfgval.Check(ErrInvalidDerivedTTL.Error(), ErrInvalidDerivedTTL)
	}

	if err := githubpolicy.ValidateGitHub(&c.GitHub); err != nil {
		return cfgval.Check("invalid github configuration", err)
	}

	if err := sshpolicy.ValidateSigning(c.Signing); err != nil {
		return cfgval.Check(err.Error(), err) // ValidateSigning never echoes key data.
	}

	if strings.TrimSpace(c.Signing.Key.Reveal()) != "" {
		if err := githubpolicy.ValidateCommitIdentity(c.GitHub.Identity); err != nil {
			return cfgval.Check("invalid github.identity configuration", err)
		}
	}

	if err := sshpolicy.ValidateBoxes(c.Boxes); err != nil {
		return cfgval.Check("invalid boxes configuration", err)
	}

	if err := secretpolicy.ValidateSecrets(c.Secrets); err != nil {
		return cfgval.Check("invalid secrets configuration", err)
	}

	if c.Cloudflare != nil {
		if err := c.Cloudflare.Validate(); err != nil {
			return cfgval.Check("invalid cloudflare configuration", fmt.Errorf("config: %w", err))
		}
	}

	if err := hetznerpolicy.ValidateHetzner(c.Hetzner); err != nil {
		return cfgval.Check("invalid hetzner configuration", err)
	}

	if err := c.validateDeciders(); err != nil {
		return err
	}

	c.catalog = c.buildCatalog()
	if err := c.validateACL(); err != nil {
		return cfgval.Check(aclDiagnostic(err), err)
	}
	return nil
}

// aclDiagnostic maps typed ACL, capability, and GitHub rule errors to safe
// public startup/reload messages without echoing decrypted configuration data.
func aclDiagnostic(err error) string {
	var ghRuleErr *githubpolicy.RuleError
	if errors.As(err, &ghRuleErr) && ghRuleErr.Reason == githubpolicy.RuleReasonUnknownPermission {
		return "unknown GitHub permission in a credential group; define permission sets under capabilities"
	}
	var capErr *CapabilityError
	if errors.As(err, &capErr) {
		switch capErr.Reason {
		case CapabilityInvalidPair:
			if errors.Is(capErr, grants.ErrUnknownPermission) {
				return "unknown permission in a capability; list valid Baxter permissions under capabilities"
			}
			return "invalid pair in capabilities configuration"
		case CapabilityNested:
			return "nested capability in capabilities configuration; capabilities cannot reference other capabilities"
		case CapabilityDuplicatePair:
			return "duplicate pair in capabilities configuration"
		case CapabilityUnknownClient:
			return "unknown client in capabilities configuration"
		case CapabilityInvalidRule:
			return "invalid capability rule in credential-groups configuration"
		default:
			return "invalid capabilities configuration"
		}
	}
	var aclErr *ACLError
	if errors.As(err, &aclErr) {
		switch aclErr.Reason {
		case ACLUnknownGroup:
			return "access entry names an unknown credential group"
		case ACLUnknownClient:
			return "unknown client in access configuration"
		case ACLOverlappingMappings:
			return "overlapping client mappings in access configuration"
		case ACLUnknownDecider:
			return "unknown decider in access configuration"
		case ACLMissingDecider:
			return "missing decider in access configuration"
		case ACLAutoOptionWithoutAuto:
			return "auto decider option set on access entry without auto approver"
		case ACLAutoMinConfidenceNotJev:
			return "auto-min-confidence is only valid with a jev decider"
		case ACLInvalidAutoFallback:
			return "invalid auto-fallback in access configuration"
		}
	}
	return "invalid access, unlock, capabilities, or credential-groups configuration"
}

func validateHTTPSURL(field, raw string) error {
	if strings.TrimSpace(raw) == "" {
		return fmt.Errorf("config: %s is required", field)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("config: %s invalid URL: %w", field, err)
	}
	if u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("config: %s must be an https://host[:port][/path] URL (got %q)", field, raw)
	}
	return nil
}

// CredentialSummaries returns non-secret metadata about loaded credentials for §10b.
func (c *Config) CredentialSummaries() []cfgval.CredentialSummary {
	var out []cfgval.CredentialSummary
	if strings.TrimSpace(c.IDP.ClientSecret.Reveal()) != "" {
		out = append(out, cfgval.CredentialSummary{Name: "idp_client_secret", Type: "oidc-client-secret", LoadedAt: c.LoadedAt})
	}
	if c.AgentIdentity != nil {
		out = append(out, cfgval.CredentialSummary{
			Name:        "agent_identity_ca",
			Type:        "mldsa65-client-ca",
			LoadedAt:    c.LoadedAt,
			Fingerprint: c.AgentIdentity.SPKIDigest(),
		})
	}
	out = append(out, githubpolicy.CredentialSummaries(c.GitHub, c.LoadedAt)...)
	out = append(out, sshpolicy.CredentialSummaries(c.Signing, c.SSH, c.Boxes, c.LoadedAt)...)
	out = append(out, aws.CredentialSummaries(c.AWS, c.LoadedAt)...)
	out = append(out, cloudflare.CredentialSummaries(c.Cloudflare, c.LoadedAt)...)
	out = append(out, secretpolicy.CredentialSummaries(c.Secrets, c.LoadedAt)...)
	out = append(out, hetznerpolicy.CredentialSummaries(c.Hetzner, c.LoadedAt)...)
	for name := range c.Deciders {
		out = append(out, cfgval.CredentialSummary{
			Name:     "decider:" + name,
			Type:     "decider-api-key",
			LoadedAt: c.LoadedAt,
		})
	}
	slices.SortFunc(out, func(a, b cfgval.CredentialSummary) int {
		return cmp.Compare(a.Name, b.Name)
	})
	return out
}

// TokenizeConfig controls storage and the initial grants issued by bx tokenize.
type TokenizeConfig struct {
	EncryptionKey secret.String  `yaml:"encryption-key,omitempty"`
	Lifetimes     LifetimeBounds `yaml:"lifetimes,omitempty"`
}

// StorageKey preserves internal whitespace, including in multiline keys.
// A missing or blank key disables new tokenization.
func (t TokenizeConfig) StorageKey() secret.String {
	return secret.New(strings.TrimSpace(t.EncryptionKey.Reveal()))
}

// SourceDigest binds durable approvals to the configuration that issued them.
func (c *Config) SourceDigest() [32]byte { return c.sourceDigest }
