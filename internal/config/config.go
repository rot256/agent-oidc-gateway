package config

import (
	"bytes"
	"cmp"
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
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

// Config is the decrypted gateway instance configuration (§12a).
type Config struct {
	Instance         string                               `yaml:"instance"`
	Listen           ListenConfig                         `yaml:"listen"`
	SSH              sshpolicy.SSHConfig                  `yaml:"ssh,omitempty"`
	Agent            AgentConfig                          `yaml:"agent,omitempty"`
	AgentIdentity    *AgentIdentityConfig                 `yaml:"agent_identity,omitempty"`
	StatusPage       StatusPageConfig                     `yaml:"status_page"`
	IDP              IDPConfig                            `yaml:"idp"`
	Clients          map[string]ClientConfig              `yaml:"clients,omitempty"`
	AgeIdentity      string                               `yaml:"age_identity,omitempty"`
	Unlock           []string                             `yaml:"unlock,omitempty"`
	CredentialGroups map[string][]string                  `yaml:"credential_groups,omitempty"`
	Access           map[string]*AccessEntry              `yaml:"access,omitempty"`
	Lifetimes        LifetimesConfig                      `yaml:"lifetimes"`
	GitHub           githubpolicy.GitHubConfig            `yaml:"github"`
	Signing          sshpolicy.SigningConfig              `yaml:"signing,omitempty"`
	Boxes            map[string]sshpolicy.BoxConfig       `yaml:"boxes"`
	AWS              aws.Config                           `yaml:"aws,omitempty"`
	Secrets          map[string]secretpolicy.SecretConfig `yaml:"secrets"`
	Cloudflare       *cloudflare.Config                   `yaml:"cloudflare,omitempty"`
	Hetzner          hetznerpolicy.HetznerConfig          `yaml:"hetzner,omitempty"`
	LoadedAt         time.Time                            `yaml:"-"`
	compiledGroups   map[string][]CredentialRule          `yaml:"-"`
}

// ErrRemovedConfigKey is returned when a configuration contains a key or rule
// option removed when the git gateway became a stateless relay.
var ErrRemovedConfigKey = errors.New("removed configuration key")

// RemovedConfigKeyError identifies a removed configuration key and the GitHub
// setting or behavior that replaces it.
type RemovedConfigKeyError struct {
	Key         string
	Replacement string
}

func (e *RemovedConfigKeyError) Error() string {
	return fmt.Sprintf("config: %s was removed; %s", e.Key, e.Replacement)
}

func (e *RemovedConfigKeyError) Unwrap() error {
	return ErrRemovedConfigKey
}

func removedKeyError(key, replacement, publicDiag string) error {
	err := &RemovedConfigKeyError{Key: key, Replacement: replacement}
	if publicDiag == "" {
		publicDiag = err.Error()
	}
	return cfgval.Check(publicDiag, err)
}

// ListenConfig defines the primary agent-facing TLS listener (§3, §12a).
// Cert and Key are file paths outside SOPS encryption so enrollment stays available while
// the gateway is locked and returns the fixed `locked` error.
type ListenConfig struct {
	Addr string        `yaml:"addr"`
	Cert string        `yaml:"cert"`
	Key  secret.String `yaml:"key"`
}

// StatusPageConfig defines the owner-only UI listener (§10b).
// Cert and key are loaded from external TLS certificate files outside SOPS, and
// ui_client_id names the public Pocket ID UI login client so login works while locked.
type StatusPageConfig struct {
	Addr       string `yaml:"addr"`
	Cert       string `yaml:"cert"`
	Key        string `yaml:"key"`
	BaseURL    string `yaml:"base_url,omitempty"`
	UIClientID string `yaml:"ui_client_id,omitempty"`
}

// EffectiveBaseURL returns the canonical https:// origin used for owner approve
// and OIDC callback URLs, defaulting to https://<addr> when base_url is omitted.
func (s StatusPageConfig) EffectiveBaseURL() string {
	if strings.TrimSpace(s.BaseURL) != "" {
		return strings.TrimRight(strings.TrimSpace(s.BaseURL), "/")
	}
	return "https://" + strings.TrimSpace(s.Addr)
}

// EffectiveUIClientID returns status_page.ui_client_id if set, otherwise
// idp.client_id (or "gateway-<instance>-ui" if both are empty) (§10b).
func (c *Config) EffectiveUIClientID() string {
	if strings.TrimSpace(c.StatusPage.UIClientID) != "" {
		return strings.TrimSpace(c.StatusPage.UIClientID)
	}
	if strings.TrimSpace(c.IDP.ClientID) != "" {
		return strings.TrimSpace(c.IDP.ClientID)
	}
	return "gateway-" + strings.TrimSpace(c.Instance) + "-ui"
}

// IDPConfig defines the OpenID Connect login provider settings (§5.6).
type IDPConfig struct {
	Issuer              string        `yaml:"issuer"`
	ClientID            string        `yaml:"client_id"`
	ClientSecret        secret.String `yaml:"client_secret,omitempty"`
	GroupsClaim         string        `yaml:"groups_claim,omitempty"`
	GroupsScope         string        `yaml:"groups_scope,omitempty"`
	UsernameClaim       string        `yaml:"username_claim,omitempty"`
	UsernameClaimUnique bool          `yaml:"username_claim_unique,omitempty"`
}

// EffectiveGroupsClaim returns idp.groups_claim, defaulting to "groups".
func (c IDPConfig) EffectiveGroupsClaim() string {
	if g := strings.TrimSpace(c.GroupsClaim); g != "" {
		return g
	}
	return "groups"
}

// EffectiveUsernameClaim returns idp.username_claim, defaulting to "sub".
func (c IDPConfig) EffectiveUsernameClaim() string {
	if u := strings.TrimSpace(c.UsernameClaim); u != "" {
		return u
	}
	return "sub"
}

// MaxGrantDuration bounds finite grant durations.
const MaxGrantDuration = 365 * 24 * time.Hour

// DefaultDerivedTTL is the default and maximum fixed bearer lifetime.
const DefaultDerivedTTL = 2 * time.Hour

// LifetimesConfig defines grant and bearer duration policy.
type LifetimesConfig struct {
	Access     Duration  `yaml:"access"`
	DerivedTTL *Duration `yaml:"derived_ttl,omitempty"`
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
	if err := validateNoYAMLReferences(&doc); err != nil {
		return nil, err
	}
	if err := checkNoDuplicateKeys(&doc, ""); err != nil {
		return nil, err
	}
	if err := checkRemovedKeys(doc.Content[0]); err != nil {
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
			if childPath == "lifetimes.derived_ttl" && v.Tag == "!!null" {
				return errors.New("config: lifetimes.derived_ttl must be a positive duration")
			}
			if childPath == "lifetimes.refresh_window" {
				return errors.New("config: lifetimes.refresh_window was removed; refresh now extends idle expiry on use")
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
		return cfgval.Check("invalid agent configuration", errors.New("config: agent.ssh_port is required because ssh.addr has no usable port"))
	}

	if err := cfgval.ValidateHostPort("status_page.addr", c.StatusPage.Addr); err != nil {
		return cfgval.Check("invalid status_page.addr configuration", err)
	}
	if strings.TrimSpace(c.StatusPage.Cert) == "" {
		return cfgval.Required("status_page.cert")
	}
	if strings.TrimSpace(c.StatusPage.Key) == "" {
		return cfgval.Required("status_page.key")
	}
	if strings.TrimSpace(c.StatusPage.BaseURL) != "" {
		if err := cfgval.ValidateHTTPSOrigin("status_page.base_url", c.StatusPage.BaseURL); err != nil {
			return cfgval.Check("invalid status_page.base_url configuration", err)
		}
	}

	if err := validateHTTPSURL("idp.issuer", c.IDP.Issuer); err != nil {
		return cfgval.Check("invalid idp.issuer configuration", err)
	}
	if strings.TrimSpace(c.IDP.ClientID) == "" {
		return cfgval.Required("idp.client_id")
	}
	if c.IDP.EffectiveUsernameClaim() != "sub" && !c.IDP.UsernameClaimUnique {
		return cfgval.Check("idp.username_claim requires idp.username_claim_unique: true", fmt.Errorf("config: idp.username_claim %q requires idp.username_claim_unique: true", c.IDP.EffectiveUsernameClaim()))
	}
	if err := c.AWS.Validate(); err != nil {
		return cfgval.Check("invalid aws configuration", err)
	}
	if err := c.validateACL(); err != nil {
		return cfgval.Check("invalid access, unlock, or credential_groups configuration", err)
	}
	if err := c.validateClients(); err != nil {
		return cfgval.Check("invalid clients configuration", err)
	}
	if c.AgentIdentity != nil {
		if err := c.AgentIdentity.Validate(); err != nil {
			return cfgval.Check("invalid agent_identity configuration", err)
		}
	}

	if c.Lifetimes.Access.Std() <= 0 {
		return cfgval.Check("lifetimes.access must be positive", errors.New("config: lifetimes.access must be positive"))
	}
	if c.Lifetimes.Access.Std() > MaxGrantDuration {
		return errors.New("config: lifetimes.access must be at most 365d")
	}

	if ttl := c.Lifetimes.EffectiveDerivedTTL(); ttl <= 0 || ttl > DefaultDerivedTTL {
		return errors.New("config: lifetimes.derived_ttl must be positive and at most 2h")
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

	return nil
}

func checkRemovedKeys(root *yaml.Node) error {
	if root == nil || root.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		key := root.Content[i].Value
		val := root.Content[i+1]
		switch key {
		case "limits":
			const repl = "the git gateway no longer keeps local repository mirrors; GitHub enforces push size limits natively"
			if val.Kind == yaml.MappingNode {
				for j := 0; j+1 < len(val.Content); j += 2 {
					sub := val.Content[j].Value
					switch sub {
					case "mirror_disk", "mirror_repo_disk", "max_pack_size":
						return removedKeyError("limits."+sub, repl, "")
					}
				}
			}
			return removedKeyError("limits", repl, "")
		case "github":
			if val.Kind != yaml.MappingNode {
				continue
			}
			for j := 0; j+1 < len(val.Content); j += 2 {
				ghKey := val.Content[j].Value
				ghVal := val.Content[j+1]
				switch ghKey {
				case "push":
					if ghVal.Kind == yaml.MappingNode {
						for k := 0; k+1 < len(ghVal.Content); k += 2 {
							switch ghVal.Content[k].Value {
							case "force_own_prefix":
								return removedKeyError(
									"github.push.force_own_prefix",
									`use a GitHub repository ruleset ("Block force pushes") to control force pushes`,
									"",
								)
							case "deny_github_dir":
								return removedKeyError(
									"github.push.deny_github_dir",
									`use a GitHub push ruleset ("Restrict file paths") to protect .github/`,
									"",
								)
							}
						}
					}
					return removedKeyError(
						"github.push",
						`use GitHub repository rulesets ("Block force pushes", "Restrict file paths") instead`,
						"",
					)
				case "repos":
					if ghVal.Kind != yaml.MappingNode {
						continue
					}
					for k := 0; k+1 < len(ghVal.Content); k += 2 {
						repoName := ghVal.Content[k].Value
						repoVal := ghVal.Content[k+1]
						if repoVal.Kind != yaml.MappingNode {
							continue
						}
						for m := 0; m+1 < len(repoVal.Content); m += 2 {
							if repoVal.Content[m].Value == "protected_paths" {
								return removedKeyError(
									"github.repos."+repoName+".protected_paths",
									`use a GitHub push ruleset ("Restrict file paths") instead`,
									`config: github.repos.*.protected_paths was removed; use a GitHub push ruleset ("Restrict file paths") instead`,
								)
							}
						}
					}
				}
			}
		}
	}
	return nil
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
	slices.SortFunc(out, func(a, b cfgval.CredentialSummary) int {
		return cmp.Compare(a.Name, b.Name)
	})
	return out
}
