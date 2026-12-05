package config

import (
	"bytes"
	"cmp"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

// Config is the decrypted gateway instance configuration (§12a).
type Config struct {
	Instance         string                      `yaml:"instance"`
	Listen           ListenConfig                `yaml:"listen"`
	SSH              SSHConfig                   `yaml:"ssh,omitempty"`
	StatusPage       StatusPageConfig            `yaml:"status_page"`
	IDP              IDPConfig                   `yaml:"idp"`
	Clients          map[string]ClientConfig     `yaml:"clients,omitempty"`
	Unlock           []string                    `yaml:"unlock,omitempty"`
	CredentialGroups map[string][]string         `yaml:"credential_groups,omitempty"`
	Access           map[string]*AccessEntry     `yaml:"access,omitempty"`
	Lifetimes        LifetimesConfig             `yaml:"lifetimes"`
	GitHub           GitHubConfig                `yaml:"github"`
	Signing          SigningConfig               `yaml:"signing,omitempty"`
	Boxes            map[string]BoxConfig        `yaml:"boxes"`
	AWS              aws.Config                  `yaml:"aws,omitempty"`
	Secrets          map[string]SecretConfig     `yaml:"secrets"`
	Cloudflare       *cloudflare.Config          `yaml:"cloudflare,omitempty"`
	Hetzner          HetznerConfig               `yaml:"hetzner,omitempty"`
	Limits           LimitsConfig                `yaml:"limits"`
	LoadedAt         time.Time                   `yaml:"-"`
	compiledGroups   map[string][]CredentialRule `yaml:"-"`
}

// ListenConfig defines the primary agent-facing TLS listener (§3, §12a).
// Cert and Key are file paths outside SOPS encryption so /mcp stays up while
// the gateway is locked and returns the fixed `locked` error.
type ListenConfig struct {
	Addr string `yaml:"addr"`
	Cert string `yaml:"cert"`
	Key  string `yaml:"key"`
}

// SSHConfig defines the optional direct SSH listener and session CA (§3a).
// HostKey must be an Ed25519 private key PEM and CAKey must be an SSH CA
// private key PEM, both decrypted from the SOPS-encrypted config.
type SSHConfig struct {
	Addr    string `yaml:"addr"`
	HostKey string `yaml:"host_key"`
	CAKey   string `yaml:"ca_key"`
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

// DefaultGitHubAPIBaseURL is the default GitHub REST API origin (§6).
const DefaultGitHubAPIBaseURL = "https://api.github.com"

// GitHubConfig holds GitHub credentials and per-repo push policy (§6).
type GitHubConfig struct {
	Token      string                `yaml:"token"`
	APIBaseURL string                `yaml:"api_base_url,omitempty"`
	SSHKey     string                `yaml:"ssh_key"`
	HostKeys   []string              `yaml:"host_keys"`
	Identity   GitIdentity           `yaml:"identity"`
	Repos      map[string]RepoPolicy `yaml:"repos"`
	Push       PushPolicy            `yaml:"push"`
}

// EffectiveAPIBaseURL returns github.api_base_url if configured, otherwise
// DefaultGitHubAPIBaseURL.
func (g GitHubConfig) EffectiveAPIBaseURL() string {
	if s := strings.TrimSpace(g.APIBaseURL); s != "" {
		return strings.TrimRight(s, "/")
	}
	return DefaultGitHubAPIBaseURL
}

// GitIdentity is the owner's commit author/committer identity (§7).
type GitIdentity struct {
	Name  string `yaml:"name"`
	Email string `yaml:"email"`
}

// RepoPolicy holds optional per-repository push protections (§6.3).
type RepoPolicy struct {
	ProtectedPaths []string `yaml:"protected_paths"`
	AllowedBases   []string `yaml:"allowed_bases"`
}

// PushPolicy holds global git push enforcement flags (§6.3).
type PushPolicy struct {
	ForceOwnPrefix bool `yaml:"force_own_prefix"`
	DenyGitHubDir  bool `yaml:"deny_github_dir"`
}

// SigningConfig holds the SSH commit-signing private key (§7).
type SigningConfig struct {
	Key string `yaml:"key"`
}

// BoxConfig describes an SSH box reachable through the gateway (§8).
type BoxConfig struct {
	Host        string                      `yaml:"host"`
	Port        int                         `yaml:"port,omitempty"`
	HostKey     string                      `yaml:"host_key"`
	Description string                      `yaml:"description,omitempty"`
	Accounts    map[string]BoxAccountConfig `yaml:"accounts"`
}

// DialAddr returns the host:port address for dialing the box.
func (b BoxConfig) DialAddr() string {
	host := strings.TrimSpace(b.Host)
	if b.Port > 0 {
		return net.JoinHostPort(host, strconv.Itoa(b.Port))
	}
	return host
}

// BoxAccountConfig holds credentials for one account on a box (§8).
type BoxAccountConfig struct {
	Key string `yaml:"key"`
}

// InjectConfig specifies how a tokenized secret is injected into an upstream request (§6a).
type InjectConfig struct {
	Header string `yaml:"header"`
}

// SecretConfig describes a registered tokenized API secret (§6a).
type SecretConfig struct {
	Value          string            `yaml:"value"`
	Description    string            `yaml:"description,omitempty"`
	Destinations   []string          `yaml:"destinations"`
	DestinationCAs map[string]string `yaml:"destination_cas,omitempty"`
	UpstreamCA     string            `yaml:"upstream_ca,omitempty"`
	Inject         InjectConfig      `yaml:"inject"`
	Upgrade        bool              `yaml:"upgrade,omitempty"`
	Lifetime       Duration          `yaml:"lifetime,omitempty"`
	Refresh        *bool             `yaml:"refresh,omitempty"`
}

func mustMarshalNode(n *yaml.Node) []byte {
	b, _ := yaml.Marshal(n)
	return b
}

// UnmarshalYAML accepts destinations as either plain "https://host[:port]" strings
// or "{ origin: https://host[:port], ca: PEM }" objects while preserving strict
// decoding of all other SecretConfig fields.
func (s *SecretConfig) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.MappingNode {
		return errors.New("secret config must be a YAML mapping")
	}

	rewritten := *value
	rewritten.Content = make([]*yaml.Node, len(value.Content))
	copy(rewritten.Content, value.Content)

	var inlineCAs map[string]string
	for i := 0; i+1 < len(rewritten.Content); i += 2 {
		if rewritten.Content[i].Value != "destinations" {
			continue
		}
		destNode := rewritten.Content[i+1]
		if destNode.Kind == yaml.ScalarNode && destNode.Tag == "!!null" {
			continue
		}
		if destNode.Kind != yaml.SequenceNode {
			return errors.New("secret destinations must be a sequence")
		}
		seqCopy := *destNode
		seqCopy.Content = make([]*yaml.Node, len(destNode.Content))
		for j, item := range destNode.Content {
			switch item.Kind {
			case yaml.ScalarNode:
				seqCopy.Content[j] = item
			case yaml.MappingNode:
				var entry struct {
					Origin string `yaml:"origin"`
					CA     string `yaml:"ca,omitempty"`
				}
				dec := yaml.NewDecoder(bytes.NewReader(mustMarshalNode(item)))
				dec.KnownFields(true)
				if err := dec.Decode(&entry); err != nil {
					return fmt.Errorf("decode destination entry: %w", err)
				}
				if strings.TrimSpace(entry.Origin) == "" {
					return errors.New("destination object requires origin")
				}
				if strings.TrimSpace(entry.CA) != "" {
					if inlineCAs == nil {
						inlineCAs = make(map[string]string)
					}
					if _, dup := inlineCAs[entry.Origin]; dup {
						return fmt.Errorf("duplicate destination CA for %q", entry.Origin)
					}
					inlineCAs[entry.Origin] = entry.CA
				}
				seqCopy.Content[j] = &yaml.Node{
					Kind:  yaml.ScalarNode,
					Tag:   "!!str",
					Value: entry.Origin,
				}
			default:
				return errors.New("each destination must be an origin string or {origin, ca} mapping")
			}
		}
		rewritten.Content[i+1] = &seqCopy
	}

	type plainSecretConfig SecretConfig
	var decoded plainSecretConfig
	dec := yaml.NewDecoder(bytes.NewReader(mustMarshalNode(&rewritten)))
	dec.KnownFields(true)
	if err := dec.Decode(&decoded); err != nil {
		return err
	}
	*s = SecretConfig(decoded)

	if len(inlineCAs) > 0 {
		if s.DestinationCAs == nil {
			s.DestinationCAs = make(map[string]string, len(inlineCAs))
		}
		for origin, ca := range inlineCAs {
			if _, exists := s.DestinationCAs[origin]; exists {
				return fmt.Errorf("duplicate CA configured for destination %q", origin)
			}
			s.DestinationCAs[origin] = ca
		}
	}
	return nil
}

// CAForDestination returns the pinned CA PEM for canonicalOrigin if one is
// configured on this secret (per-destination CA takes precedence over upstream_ca).
func (s SecretConfig) CAForDestination(canonicalOrigin string) string {
	if ca, ok := s.DestinationCAs[canonicalOrigin]; ok && strings.TrimSpace(ca) != "" {
		return ca
	}
	for origin, ca := range s.DestinationCAs {
		if strings.TrimSpace(ca) == "" {
			continue
		}
		if canon, err := grants.CanonicalHTTPSOrigin(origin); err == nil && canon == canonicalOrigin {
			return ca
		}
	}
	if strings.TrimSpace(s.UpstreamCA) != "" {
		return s.UpstreamCA
	}
	return ""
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

// Duration is a time.Duration parsed from YAML strings like "12h" or "60m".
type Duration time.Duration

func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.ScalarNode {
		return fmt.Errorf("duration must be a string scalar")
	}
	parsed, err := time.ParseDuration(strings.TrimSpace(value.Value))
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", value.Value, err)
	}
	*d = Duration(parsed)
	return nil
}

func (d Duration) Std() time.Duration {
	return time.Duration(d)
}

// ByteSize is a byte count parsed from YAML strings like "50GiB" or "512MiB".
type ByteSize uint64

func (b *ByteSize) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.ScalarNode {
		return fmt.Errorf("byte size must be a scalar")
	}
	parsed, err := parseByteSize(strings.TrimSpace(value.Value))
	if err != nil {
		return err
	}
	*b = ByteSize(parsed)
	return nil
}

func parseByteSize(s string) (uint64, error) {
	if s == "" {
		return 0, errors.New("empty byte size")
	}
	suffixes := []struct {
		suffix string
		mult   uint64
	}{
		{"TiB", 1 << 40},
		{"GiB", 1 << 30},
		{"MiB", 1 << 20},
		{"KiB", 1 << 10},
		{"TB", 1000 * 1000 * 1000 * 1000},
		{"GB", 1000 * 1000 * 1000},
		{"MB", 1000 * 1000},
		{"KB", 1000},
		{"B", 1},
	}
	for _, entry := range suffixes {
		if strings.HasSuffix(s, entry.suffix) {
			numStr := strings.TrimSpace(strings.TrimSuffix(s, entry.suffix))
			n, err := strconv.ParseUint(numStr, 10, 64)
			if err != nil {
				return 0, fmt.Errorf("invalid byte size %q: %w", s, err)
			}
			if n > ^uint64(0)/entry.mult {
				return 0, fmt.Errorf("byte size overflow: %q", s)
			}
			return n * entry.mult, nil
		}
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid byte size %q: %w", s, err)
	}
	return n, nil
}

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
	if err := validateHostPort("listen.addr", c.Listen.Addr); err != nil {
		return err
	}
	if strings.TrimSpace(c.Listen.Cert) == "" {
		return errors.New("config: listen.cert is required")
	}
	if strings.TrimSpace(c.Listen.Key) == "" {
		return errors.New("config: listen.key is required")
	}

	if strings.TrimSpace(c.SSH.Addr) != "" || strings.TrimSpace(c.SSH.HostKey) != "" || strings.TrimSpace(c.SSH.CAKey) != "" {
		if err := validateHostPort("ssh.addr", c.SSH.Addr); err != nil {
			return err
		}
		if strings.TrimSpace(c.SSH.HostKey) == "" {
			return errors.New("config: ssh.host_key is required when ssh is configured")
		}
		hostSigner, err := ssh.ParsePrivateKey([]byte(c.SSH.HostKey))
		if err != nil {
			return errors.New("config: ssh.host_key is not a valid SSH private key")
		}
		if hostSigner.PublicKey().Type() != ssh.KeyAlgoED25519 {
			return fmt.Errorf("config: ssh.host_key must be an Ed25519 key (got %s)", hostSigner.PublicKey().Type())
		}
		if strings.TrimSpace(c.SSH.CAKey) == "" {
			return errors.New("config: ssh.ca_key is required when ssh is configured")
		}
		if _, err := ssh.ParsePrivateKey([]byte(c.SSH.CAKey)); err != nil {
			return errors.New("config: ssh.ca_key is not a valid SSH private key")
		}
	}

	if err := validateHostPort("status_page.addr", c.StatusPage.Addr); err != nil {
		return err
	}
	if strings.TrimSpace(c.StatusPage.Cert) == "" {
		return errors.New("config: status_page.cert is required")
	}
	if strings.TrimSpace(c.StatusPage.Key) == "" {
		return errors.New("config: status_page.key is required")
	}
	if strings.TrimSpace(c.StatusPage.BaseURL) != "" {
		if err := validateHTTPSOrigin("status_page.base_url", c.StatusPage.BaseURL); err != nil {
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

	if strings.TrimSpace(c.GitHub.Token) == "" {
		return errors.New("config: github.token is required")
	}
	if strings.TrimSpace(c.GitHub.APIBaseURL) != "" {
		if err := validateHTTPSOrigin("github.api_base_url", c.GitHub.APIBaseURL); err != nil {
			return err
		}
	}
	if strings.TrimSpace(c.GitHub.SSHKey) == "" {
		return errors.New("config: github.ssh_key is required")
	}
	if strings.TrimSpace(c.GitHub.Identity.Name) == "" {
		return errors.New("config: github.identity.name is required")
	}
	if strings.TrimSpace(c.GitHub.Identity.Email) == "" {
		return errors.New("config: github.identity.email is required")
	}
	if len(c.GitHub.Repos) > 0 {
		normalizedRepos := make(map[string]RepoPolicy, len(c.GitHub.Repos))
		for repo, policy := range c.GitHub.Repos {
			canon := strings.ToLower(strings.TrimSpace(repo))
			parts := strings.Split(canon, "/")
			if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
				return fmt.Errorf("config: invalid github.repos key %q", repo)
			}
			if _, dup := normalizedRepos[canon]; dup {
				return fmt.Errorf("config: duplicate github.repos policy for %q", canon)
			}
			for _, p := range policy.ProtectedPaths {
				if strings.TrimSpace(p) == "" {
					return fmt.Errorf("config: github.repos.%s has empty protected_path", canon)
				}
			}
			normalizedRepos[canon] = policy
		}
		c.GitHub.Repos = normalizedRepos
	}

	if strings.TrimSpace(c.Signing.Key) != "" {
		signSigner, err := ssh.ParsePrivateKey([]byte(c.Signing.Key))
		if err != nil {
			return errors.New("config: signing.key is not a valid SSH private key")
		}
		if signSigner.PublicKey().Type() != ssh.KeyAlgoED25519 {
			return fmt.Errorf("config: signing.key must be an Ed25519 key (got %s)", signSigner.PublicKey().Type())
		}
	}

	for boxName, box := range c.Boxes {
		if strings.TrimSpace(boxName) == "" {
			return errors.New("config: empty box name")
		}
		if box.Port != 0 {
			if box.Port < 1 || box.Port > 65535 {
				return fmt.Errorf("config: boxes.%s.port must be between 1 and 65535 (got %d)", boxName, box.Port)
			}
			host := strings.TrimSpace(box.Host)
			if host == "" {
				return fmt.Errorf("config: boxes.%s.host is required", boxName)
			}
			if net.ParseIP(host) == nil {
				if _, _, err := net.SplitHostPort(host); err == nil {
					return fmt.Errorf("config: boxes.%s.host must not include a port when boxes.%s.port is set", boxName, boxName)
				}
			}
		} else if err := validateHostPort("boxes."+boxName+".host", box.Host); err != nil {
			return err
		}
		if strings.TrimSpace(box.HostKey) == "" {
			return fmt.Errorf("config: boxes.%s.host_key is required", boxName)
		}
		if len(box.Accounts) == 0 {
			return fmt.Errorf("config: boxes.%s.accounts must not be empty", boxName)
		}
		for acct, acctCfg := range box.Accounts {
			if strings.TrimSpace(acct) == "" {
				return fmt.Errorf("config: boxes.%s has empty account name", boxName)
			}
			if strings.TrimSpace(acctCfg.Key) == "" {
				return fmt.Errorf("config: boxes.%s.accounts.%s.key is required", boxName, acct)
			}
		}
	}

	for secName, sec := range c.Secrets {
		if !reSecretName.MatchString(secName) {
			return fmt.Errorf("config: invalid secret name %q", secName)
		}
		if strings.TrimSpace(sec.Value) == "" {
			return fmt.Errorf("config: secrets.%s.value is required", secName)
		}
		if strings.ContainsRune(sec.Value, '\x00') {
			return fmt.Errorf("config: secrets.%s.value must not contain NUL bytes", secName)
		}
		if len(sec.Destinations) == 0 {
			return fmt.Errorf("config: secrets.%s.destinations must not be empty", secName)
		}
		destSet := make(map[string]struct{}, len(sec.Destinations))
		canonDests := make([]string, 0, len(sec.Destinations))
		for _, dest := range sec.Destinations {
			canon, err := grants.CanonicalHTTPSOrigin(dest)
			if err != nil {
				return fmt.Errorf("config: secrets.%s.destinations: %w", secName, err)
			}
			if _, dup := destSet[canon]; dup {
				return fmt.Errorf("config: secrets.%s.destinations contains duplicate origin %q", secName, canon)
			}
			destSet[canon] = struct{}{}
			canonDests = append(canonDests, canon)
		}
		sec.Destinations = canonDests

		if len(sec.DestinationCAs) > 0 {
			canonCAs := make(map[string]string, len(sec.DestinationCAs))
			for origin, caPEM := range sec.DestinationCAs {
				canon, err := grants.CanonicalHTTPSOrigin(origin)
				if err != nil {
					return fmt.Errorf("config: secrets.%s.destination_cas: %w", secName, err)
				}
				if _, listed := destSet[canon]; !listed {
					return fmt.Errorf("config: secrets.%s has CA for unlisted destination %q", secName, canon)
				}
				if _, dup := canonCAs[canon]; dup {
					return fmt.Errorf("config: secrets.%s has duplicate CA for destination %q", secName, canon)
				}
				if err := validateCAPEM(caPEM); err != nil {
					return fmt.Errorf("config: secrets.%s CA for %q: %w", secName, canon, err)
				}
				canonCAs[canon] = caPEM
			}
			sec.DestinationCAs = canonCAs
		}
		if strings.TrimSpace(sec.UpstreamCA) != "" {
			if err := validateCAPEM(sec.UpstreamCA); err != nil {
				return fmt.Errorf("config: secrets.%s.upstream_ca: %w", secName, err)
			}
		}

		if strings.TrimSpace(sec.Inject.Header) == "" {
			return fmt.Errorf("config: secrets.%s.inject.header is required", secName)
		}
		canonHeader, format, err := ParseInjectHeader(sec.Inject.Header)
		if err != nil {
			return fmt.Errorf("config: secrets.%s.inject.header: %w", secName, err)
		}
		if strings.ContainsAny(sec.Value, "\r\n") {
			return fmt.Errorf("config: secrets.%s.value must not contain CR or LF for header injection", secName)
		}
		sec.Inject.Header = canonHeader + ": " + format
		c.Secrets[secName] = sec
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

var reSecretName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

var forbiddenInjectHeaders = map[string]struct{}{
	"host":              {},
	"content-length":    {},
	"transfer-encoding": {},
	"connection":        {},
	"keep-alive":        {},
	"te":                {},
	"trailer":           {},
	"upgrade":           {},
	"proxy-connection":  {},
}

// ParseInjectHeader parses an HTTP header injection line such as
// "Authorization: Bearer {}" or "x-api-key: {}". It returns the canonicalized
// RFC 9110 header name and the trimmed value template containing exactly one "{}".
func ParseInjectHeader(raw string) (header, format string, err error) {
	if strings.ContainsAny(raw, "\r\n\x00") {
		return "", "", errors.New("must not contain control characters")
	}
	rawName, rawVal, ok := strings.Cut(raw, ":")
	if !ok {
		return "", "", errors.New("must be an HTTP header line like \"Authorization: Bearer {}\"")
	}
	if err := validateInjectHeaderName(rawName); err != nil {
		return "", "", err
	}
	format = strings.Trim(rawVal, " \t")
	if strings.Count(format, "{}") != 1 {
		return "", "", errors.New("header value template must contain {} exactly once")
	}
	for i := 0; i < len(format); i++ {
		c := format[i]
		if (c < 0x20 && c != '\t') || c == 0x7f {
			return "", "", errors.New("header value template must not contain control characters")
		}
	}
	return textproto.CanonicalMIMEHeaderKey(rawName), format, nil
}

func validateInjectHeaderName(name string) error {
	if name == "" {
		return errors.New("header name is required")
	}
	if _, bad := forbiddenInjectHeaders[strings.ToLower(name)]; bad {
		return fmt.Errorf("header %q cannot be used for secret injection", name)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !isHTTPTokenByte(c) {
			return fmt.Errorf("invalid HTTP header name %q", name)
		}
	}
	return nil
}

func isHTTPTokenByte(c byte) bool {
	if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
		return true
	}
	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	}
	return false
}

func validateCAPEM(raw string) error {
	rest := []byte(strings.TrimSpace(raw))
	if len(rest) == 0 {
		return errors.New("empty CA PEM")
	}
	certCount := 0
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return errors.New("invalid PEM data in CA")
		}
		if block.Type != "CERTIFICATE" {
			return fmt.Errorf("unexpected PEM block type %q in CA", block.Type)
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return fmt.Errorf("invalid X.509 certificate in CA: %w", err)
		}
		certCount++
		rest = bytes.TrimSpace(rest)
	}
	if certCount == 0 {
		return errors.New("CA PEM contains no certificates")
	}
	return nil
}

func validateHostPort(field, value string) error {
	if strings.TrimSpace(value) == "" {
		return fmt.Errorf("config: %s is required", field)
	}
	host, port, err := net.SplitHostPort(value)
	if err != nil || host == "" || port == "" {
		return fmt.Errorf("config: %s must be host:port (got %q)", field, value)
	}
	return nil
}

func validateHTTPSOrigin(field, raw string) error {
	if strings.TrimSpace(raw) == "" {
		return fmt.Errorf("config: %s is required", field)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("config: %s invalid URL: %w", field, err)
	}
	if u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("config: %s must be an exact https://host[:port] origin (got %q)", field, raw)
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

// CredentialSummary describes a configured credential without exposing any secret value,
// prefix, or hash, for display on the owner status page (§10b).
type CredentialSummary struct {
	Name        string
	Type        string
	LoadedAt    time.Time
	Fingerprint string
}

// SecretSummary describes a registered tokenized secret without its value (§10b).
type SecretSummary struct {
	Name         string
	Destinations []string
}

// BoxSummary describes a configured SSH box without private keys (§10b).
type BoxSummary struct {
	Name     string
	Host     string
	Accounts []string
}

// CredentialSummaries returns non-secret metadata about loaded credentials for §10b.
func (c *Config) CredentialSummaries() []CredentialSummary {
	var out []CredentialSummary
	if strings.TrimSpace(c.IDP.ClientSecret) != "" {
		out = append(out, CredentialSummary{Name: "idp_client_secret", Type: "oidc-client-secret", LoadedAt: c.LoadedAt})
	}
	out = append(out,
		CredentialSummary{Name: "github_token", Type: "github-access-token", LoadedAt: c.LoadedAt},
		CredentialSummary{
			Name:        "github_ssh_key",
			Type:        "ssh-private-key",
			LoadedAt:    c.LoadedAt,
			Fingerprint: sshKeyFingerprint(c.GitHub.SSHKey),
		},
	)
	if strings.TrimSpace(c.Signing.Key) != "" {
		out = append(out, CredentialSummary{
			Name:        "signing_key",
			Type:        "ssh-signing-key",
			LoadedAt:    c.LoadedAt,
			Fingerprint: sshKeyFingerprint(c.Signing.Key),
		})
	}
	if strings.TrimSpace(c.SSH.HostKey) != "" {
		out = append(out, CredentialSummary{
			Name:        "ssh_host_key",
			Type:        "ssh-host-key",
			LoadedAt:    c.LoadedAt,
			Fingerprint: sshKeyFingerprint(c.SSH.HostKey),
		})
	}
	if strings.TrimSpace(c.SSH.CAKey) != "" {
		out = append(out, CredentialSummary{
			Name:        "ssh_ca_key",
			Type:        "ssh-ca-key",
			LoadedAt:    c.LoadedAt,
			Fingerprint: sshKeyFingerprint(c.SSH.CAKey),
		})
	}
	for boxName, box := range c.Boxes {
		for acct, acctCfg := range box.Accounts {
			out = append(out, CredentialSummary{
				Name:        fmt.Sprintf("box:%s:%s", boxName, acct),
				Type:        "ssh-private-key",
				LoadedAt:    c.LoadedAt,
				Fingerprint: sshKeyFingerprint(acctCfg.Key),
			})
		}
	}
	if c.Cloudflare != nil {
		out = append(out, CredentialSummary{Name: "cloudflare_api_token", Type: "cloudflare-api-token", LoadedAt: c.LoadedAt})
	}
	for secName := range c.Secrets {
		out = append(out, CredentialSummary{
			Name:     "secret:" + secName,
			Type:     "tokenized-secret",
			LoadedAt: c.LoadedAt,
		})
	}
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

// SecretSummaries returns non-secret descriptions of registered tokenized secrets.
func (c *Config) SecretSummaries() []SecretSummary {
	out := make([]SecretSummary, 0, len(c.Secrets))
	for name, sec := range c.Secrets {
		dests := append([]string(nil), sec.Destinations...)
		slices.Sort(dests)
		out = append(out, SecretSummary{
			Name:         name,
			Destinations: dests,
		})
	}
	slices.SortFunc(out, func(a, b SecretSummary) int {
		return cmp.Compare(a.Name, b.Name)
	})
	return out
}

// BoxSummaries returns non-secret descriptions of configured SSH boxes.
func (c *Config) BoxSummaries() []BoxSummary {
	out := make([]BoxSummary, 0, len(c.Boxes))
	for name, box := range c.Boxes {
		accounts := make([]string, 0, len(box.Accounts))
		for acct := range box.Accounts {
			accounts = append(accounts, acct)
		}
		slices.Sort(accounts)
		out = append(out, BoxSummary{
			Name:     name,
			Host:     box.DialAddr(),
			Accounts: accounts,
		})
	}
	slices.SortFunc(out, func(a, b BoxSummary) int {
		return cmp.Compare(a.Name, b.Name)
	})
	return out
}

func sshKeyFingerprint(rawPrivateKey string) string {
	signer, err := ssh.ParsePrivateKey([]byte(rawPrivateKey))
	if err != nil {
		return ""
	}
	return ssh.FingerprintSHA256(signer.PublicKey())
}
