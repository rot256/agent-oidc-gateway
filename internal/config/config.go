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
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

// Config is the decrypted gateway instance configuration (§12a).
type Config struct {
	Instance         string                               `yaml:"instance"`
	Listen           ListenConfig                         `yaml:"listen"`
	SSH              sshpolicy.SSHConfig                  `yaml:"ssh,omitempty"`
	StatusPage       StatusPageConfig                     `yaml:"status_page"`
	IDP              IDPConfig                            `yaml:"idp"`
	Clients          map[string]ClientConfig              `yaml:"clients,omitempty"`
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
	Hetzner          HetznerConfig                        `yaml:"hetzner,omitempty"`
	Limits           LimitsConfig                         `yaml:"limits"`
	LoadedAt         time.Time                            `yaml:"-"`
	compiledGroups   map[string][]CredentialRule          `yaml:"-"`
}

// ListenConfig defines the primary agent-facing TLS listener (§3, §12a).
// Cert and Key are file paths outside SOPS encryption so /mcp stays up while
// the gateway is locked and returns the fixed `locked` error.
type ListenConfig struct {
	Addr string `yaml:"addr"`
	Cert string `yaml:"cert"`
	Key  string `yaml:"key"`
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
	Issuer              string `yaml:"issuer"`
	ClientID            string `yaml:"client_id"`
	ClientSecret        string `yaml:"client_secret,omitempty"`
	GroupsClaim         string `yaml:"groups_claim,omitempty"`
	GroupsScope         string `yaml:"groups_scope,omitempty"`
	UsernameClaim       string `yaml:"username_claim,omitempty"`
	UsernameClaimUnique bool   `yaml:"username_claim_unique,omitempty"`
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

// LifetimesConfig defines grant and session duration policy (§4, §5.3).
type LifetimesConfig struct {
	Access        Duration `yaml:"access"`
	RefreshWindow Duration `yaml:"refresh_window"`
	SessionIdle   Duration `yaml:"session_idle"`
}

// HetznerConfig holds Hetzner Console project tokens served through the
// policy-aware /hcloud/<project>/v1/... and /hetzner/<project>/v1/... proxies.
type HetznerConfig struct {
	Projects map[string]HetznerProjectConfig `yaml:"projects,omitempty"`
	// DispatchTimeout bounds how long a mutation waits for upstream response
	// headers while it holds its project's lock (default 2m).
	DispatchTimeout Duration `yaml:"dispatch_timeout,omitempty"`
}

// HetznerProjectConfig configures one Hetzner Console project token.
type HetznerProjectConfig struct {
	Token          string   `yaml:"token"`
	Description    string   `yaml:"description,omitempty"`
	AgentLabelKeys []string `yaml:"agent_label_keys,omitempty"`
}

// LimitsConfig defines operational resource limits.
type LimitsConfig struct {
	MirrorDisk ByteSize `yaml:"mirror_disk"`
}

// Duration and ByteSize are the YAML value types shared with the backend
// configuration packages.
type (
	Duration = cfgval.Duration
	ByteSize = cfgval.ByteSize
)

// ParseStrict parses decrypted YAML bytes into Config, rejecting duplicate keys,
// unknown fields, multi-document streams, and missing or invalid required fields.
func ParseStrict(plaintext []byte) (*Config, error) {
	var doc yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(plaintext))
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("parse config yaml: %w", err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, errors.New("config yaml must contain a single document")
		}
		return nil, fmt.Errorf("parse config yaml trailing content: %w", err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("config yaml root must be a mapping")
	}
	if err := checkNoDuplicateKeys(&doc, ""); err != nil {
		return nil, err
	}

	var cfg Config
	strictDec := yaml.NewDecoder(bytes.NewReader(plaintext))
	strictDec.KnownFields(true)
	if err := strictDec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("strict decode config yaml: %w", err)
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
				return fmt.Errorf("duplicate key %q at line %d", loc, k.Line)
			}
			seen[keyName] = struct{}{}
			childPath := keyName
			if path != "" {
				childPath = path + "." + keyName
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
		return errors.New("config: instance is required")
	}
	if err := cfgval.ValidateHostPort("listen.addr", c.Listen.Addr); err != nil {
		return err
	}
	if strings.TrimSpace(c.Listen.Cert) == "" {
		return errors.New("config: listen.cert is required")
	}
	if strings.TrimSpace(c.Listen.Key) == "" {
		return errors.New("config: listen.key is required")
	}

	if err := sshpolicy.ValidateSSH(c.SSH); err != nil {
		return err
	}

	if err := cfgval.ValidateHostPort("status_page.addr", c.StatusPage.Addr); err != nil {
		return err
	}
	if strings.TrimSpace(c.StatusPage.Cert) == "" {
		return errors.New("config: status_page.cert is required")
	}
	if strings.TrimSpace(c.StatusPage.Key) == "" {
		return errors.New("config: status_page.key is required")
	}
	if strings.TrimSpace(c.StatusPage.BaseURL) != "" {
		if err := cfgval.ValidateHTTPSOrigin("status_page.base_url", c.StatusPage.BaseURL); err != nil {
			return err
		}
	}

	if err := validateHTTPSURL("idp.issuer", c.IDP.Issuer); err != nil {
		return err
	}
	if strings.TrimSpace(c.IDP.ClientID) == "" {
		return errors.New("config: idp.client_id is required")
	}
	if c.IDP.EffectiveUsernameClaim() != "sub" && !c.IDP.UsernameClaimUnique {
		return fmt.Errorf("config: idp.username_claim %q requires idp.username_claim_unique: true", c.IDP.EffectiveUsernameClaim())
	}
	if err := c.AWS.Validate(); err != nil {
		return err
	}
	if err := c.validateACL(); err != nil {
		return err
	}
	if err := c.validateClients(); err != nil {
		return err
	}

	if c.Lifetimes.Access.Std() <= 0 {
		return errors.New("config: lifetimes.access must be positive")
	}
	if c.Lifetimes.RefreshWindow.Std() <= 0 {
		return errors.New("config: lifetimes.refresh_window must be positive")
	}
	if c.Lifetimes.SessionIdle == 0 {
		c.Lifetimes.SessionIdle = Duration(60 * time.Minute)
	} else if c.Lifetimes.SessionIdle.Std() < 0 {
		return errors.New("config: lifetimes.session_idle must be positive")
	}

	if err := githubpolicy.ValidateGitHub(&c.GitHub); err != nil {
		return err
	}

	if err := sshpolicy.ValidateSigning(c.Signing); err != nil {
		return err
	}

	if err := sshpolicy.ValidateBoxes(c.Boxes); err != nil {
		return err
	}

	if err := secretpolicy.ValidateSecrets(c.Secrets); err != nil {
		return err
	}

	if c.Cloudflare != nil {
		if err := c.Cloudflare.Validate(); err != nil {
			return fmt.Errorf("config: %w", err)
		}
	}

	for projName, proj := range c.Hetzner.Projects {
		if !grants.ValidHetznerProjectName(projName) {
			return fmt.Errorf("config: invalid hetzner project name %q", projName)
		}
		if strings.TrimSpace(proj.Token) == "" {
			return fmt.Errorf("config: hetzner.projects.%s.token is required", projName)
		}
		if strings.ContainsAny(proj.Token, "\r\n\x00") {
			return fmt.Errorf("config: hetzner.projects.%s.token must not contain CR, LF, or NUL bytes", projName)
		}
		seenLabelKeys := make(map[string]struct{}, len(proj.AgentLabelKeys))
		for _, k := range proj.AgentLabelKeys {
			if !grants.ValidHetznerLabelKey(k) {
				return fmt.Errorf("config: hetzner.projects.%s.agent_label_keys contains invalid label key %q", projName, k)
			}
			if _, dup := seenLabelKeys[k]; dup {
				return fmt.Errorf("config: hetzner.projects.%s.agent_label_keys contains duplicate key %q", projName, k)
			}
			seenLabelKeys[k] = struct{}{}
		}
	}

	if c.Limits.MirrorDisk == 0 {
		return errors.New("config: limits.mirror_disk is required")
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

// CredentialSummary lives in cfgval so backend packages can return their own rows.
type CredentialSummary = cfgval.CredentialSummary

// CredentialSummaries returns non-secret metadata about loaded credentials for §10b.
func (c *Config) CredentialSummaries() []CredentialSummary {
	var out []CredentialSummary
	if strings.TrimSpace(c.IDP.ClientSecret) != "" {
		out = append(out, CredentialSummary{Name: "idp_client_secret", Type: "oidc-client-secret", LoadedAt: c.LoadedAt})
	}
	out = append(out, githubpolicy.CredentialSummaries(c.GitHub, c.LoadedAt)...)
	out = append(out, sshpolicy.CredentialSummaries(c.Signing, c.SSH, c.Boxes, c.LoadedAt)...)
	if c.Cloudflare != nil {
		out = append(out, CredentialSummary{Name: "cloudflare_api_token", Type: "cloudflare-api-token", LoadedAt: c.LoadedAt})
	}
	out = append(out, secretpolicy.CredentialSummaries(c.Secrets, c.LoadedAt)...)
	for projName := range c.Hetzner.Projects {
		out = append(out, CredentialSummary{
			Name:     "hetzner:" + projName,
			Type:     "hetzner-project-token",
			LoadedAt: c.LoadedAt,
		})
	}
	slices.SortFunc(out, func(a, b CredentialSummary) int {
		return cmp.Compare(a.Name, b.Name)
	})
	return out
}
