package config

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
	"golang.org/x/crypto/ssh"
)

const (
	IDPModeAuthorizationServer = "authorization-server"
	IDPModeLogin               = "login"
)

// Config is the decrypted gateway instance configuration (§12a).
type Config struct {
	Instance   string                     `yaml:"instance"`
	Listen     ListenConfig               `yaml:"listen"`
	StatusPage StatusPageConfig           `yaml:"status_page"`
	UI         UIConfig                   `yaml:"ui,omitempty"`
	IDP        IDPConfig                  `yaml:"idp"`
	Lifetimes  LifetimesConfig            `yaml:"lifetimes"`
	Approvals  map[string]*ApprovalPolicy `yaml:"approvals,omitempty"`
	GitHub     GitHubConfig               `yaml:"github"`
	Signing    SigningConfig              `yaml:"signing"`
	Boxes      map[string]BoxConfig       `yaml:"boxes"`
	Secrets    map[string]SecretConfig    `yaml:"secrets"`
	Limits     LimitsConfig               `yaml:"limits"`
	LoadedAt   time.Time                  `yaml:"-"`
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
// Cert and key are loaded from Tailscale certificate files outside SOPS, and
// ui_client_id names the public Pocket ID UI login client so login works while locked.
type StatusPageConfig struct {
	Addr       string `yaml:"addr"`
	Cert       string `yaml:"cert"`
	Key        string `yaml:"key"`
	BaseURL    string `yaml:"base_url,omitempty"`
	UIClientID string `yaml:"ui_client_id,omitempty"`
}

// UIConfig defines the owner UI access roles (§10b, §12a).
type UIConfig struct {
	Owners []string `yaml:"owners,omitempty"`
	Group  string   `yaml:"group,omitempty"`
}

// ApprovalPolicy specifies who may approve a credential or permission (§6a).
// In YAML it may be:
//   - "none" (auto-granted without Pocket ID approval)
//   - "group:<name>" (any Pocket ID user in that group)
//   - ["sub1", "sub2"] (list of Pocket ID subject IDs)
//   - { subjects: [...], group: "..." }
//
// When nil/unset, only the configured owners may approve.
type ApprovalPolicy struct {
	None     bool
	Subjects []string
	Group    string
}

// Matches reports whether (sub, groups) satisfies this explicit approval policy.
func (a *ApprovalPolicy) Matches(sub string, groups []string) bool {
	if a == nil || sub == "" {
		return false
	}
	if a.None {
		return true
	}
	if slices.Contains(a.Subjects, sub) {
		return true
	}
	if a.Group != "" && slices.Contains(groups, a.Group) {
		return true
	}
	return false
}

func (a *ApprovalPolicy) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.ScalarNode:
		s := strings.TrimSpace(value.Value)
		if s == "none" {
			*a = ApprovalPolicy{None: true}
			return nil
		}
		if g, ok := strings.CutPrefix(s, "group:"); ok && strings.TrimSpace(g) != "" {
			*a = ApprovalPolicy{Group: strings.TrimSpace(g)}
			return nil
		}
		return fmt.Errorf("approval scalar must be \"none\" or \"group:<name>\" (got %q)", s)
	case yaml.SequenceNode:
		var subs []string
		if err := value.Decode(&subs); err != nil {
			return fmt.Errorf("decode approval subject list: %w", err)
		}
		if len(subs) == 0 {
			return errors.New("approval subject list must not be empty")
		}
		for i, sub := range subs {
			subs[i] = strings.TrimSpace(sub)
			if subs[i] == "" {
				return errors.New("approval subject list contains empty entry")
			}
		}
		*a = ApprovalPolicy{Subjects: subs}
		return nil
	case yaml.MappingNode:
		var raw struct {
			Subjects []string `yaml:"subjects"`
			Group    string   `yaml:"group"`
		}
		// Decode strictly into raw struct.
		dec := yaml.NewDecoder(bytes.NewReader(mustMarshalNode(value)))
		dec.KnownFields(true)
		if err := dec.Decode(&raw); err != nil {
			return fmt.Errorf("decode approval mapping: %w", err)
		}
		raw.Group = strings.TrimSpace(raw.Group)
		for i, sub := range raw.Subjects {
			raw.Subjects[i] = strings.TrimSpace(sub)
			if raw.Subjects[i] == "" {
				return errors.New("approval.subjects contains empty entry")
			}
		}
		if len(raw.Subjects) == 0 && raw.Group == "" {
			return errors.New("approval mapping must set subjects and/or group")
		}
		*a = ApprovalPolicy{Subjects: raw.Subjects, Group: raw.Group}
		return nil
	default:
		return errors.New("approval must be \"none\", a list of subjects, or a {subjects, group} mapping")
	}
}

func mustMarshalNode(n *yaml.Node) []byte {
	b, _ := yaml.Marshal(n)
	return b
}

// EffectiveBaseURL returns the canonical https:// origin used for owner approve
// and OIDC callback URLs, defaulting to https://<addr> when base_url is omitted.
func (s StatusPageConfig) EffectiveBaseURL() string {
	if strings.TrimSpace(s.BaseURL) != "" {
		return strings.TrimRight(strings.TrimSpace(s.BaseURL), "/")
	}
	return "https://" + strings.TrimSpace(s.Addr)
}

// EffectiveUIClientID returns status_page.ui_client_id, defaulting to
// "gateway-<instance>-ui" when omitted (§10b).
func (c *Config) EffectiveUIClientID() string {
	if strings.TrimSpace(c.StatusPage.UIClientID) != "" {
		return strings.TrimSpace(c.StatusPage.UIClientID)
	}
	return "gateway-" + strings.TrimSpace(c.Instance) + "-ui"
}

// EffectiveOwners returns the OIDC subject IDs holding the owner role
// (ui.owners if set, otherwise [idp.approver_sub]).
func (c *Config) EffectiveOwners() []string {
	if len(c.UI.Owners) > 0 {
		out := make([]string, 0, len(c.UI.Owners))
		for _, o := range c.UI.Owners {
			if s := strings.TrimSpace(o); s != "" {
				out = append(out, s)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	if sub := strings.TrimSpace(c.IDP.ApproverSub); sub != "" {
		return []string{sub}
	}
	return nil
}

// IsOwner reports whether sub has the owner UI role.
func (c *Config) IsOwner(sub string) bool {
	if sub == "" {
		return false
	}
	return slices.Contains(c.EffectiveOwners(), sub)
}

// AllApprovalPolicies iterates every configured per-credential / per-permission ApprovalPolicy.
func (c *Config) AllApprovalPolicies() []*ApprovalPolicy {
	var out []*ApprovalPolicy
	for _, p := range c.Approvals {
		if p != nil {
			out = append(out, p)
		}
	}
	for _, rp := range c.GitHub.Repos {
		if rp.Approval != nil {
			out = append(out, rp.Approval)
		}
	}
	for _, box := range c.Boxes {
		if box.Approval != nil {
			out = append(out, box.Approval)
		}
		for _, acct := range box.Accounts {
			if acct.Approval != nil {
				out = append(out, acct.Approval)
			}
		}
	}
	for _, sec := range c.Secrets {
		if sec.Approval != nil {
			out = append(out, sec.Approval)
		}
	}
	return out
}

// IsConfiguredApprover reports whether (sub, groups) is an owner or appears as
// an approver on any credential or permission policy in the configuration (§6a, §10b).
func (c *Config) IsConfiguredApprover(sub string, groups []string) bool {
	if sub == "" {
		return false
	}
	if c.IsOwner(sub) {
		return true
	}
	for _, p := range c.AllApprovalPolicies() {
		if p.None {
			continue
		}
		if slices.Contains(p.Subjects, sub) {
			return true
		}
		if p.Group != "" && slices.Contains(groups, p.Group) {
			return true
		}
	}
	return false
}

// HasGroupApprovalPolicy reports whether any configured approval policy uses a
// Pocket ID group name rather than explicit subject IDs (§6a).
func (c *Config) HasGroupApprovalPolicy() bool {
	for _, p := range c.AllApprovalPolicies() {
		if !p.None && p.Group != "" {
			return true
		}
	}
	return false
}

// StringOrSlice accepts either a single YAML string scalar or a list of strings.
type StringOrSlice []string

func (s *StringOrSlice) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.ScalarNode:
		v := strings.TrimSpace(value.Value)
		if v == "" {
			return errors.New("value must not be empty")
		}
		*s = []string{v}
		return nil
	case yaml.SequenceNode:
		var items []string
		if err := value.Decode(&items); err != nil {
			return fmt.Errorf("decode string list: %w", err)
		}
		if len(items) == 0 {
			return errors.New("list must not be empty")
		}
		for i, item := range items {
			items[i] = strings.TrimSpace(item)
			if items[i] == "" {
				return errors.New("list contains empty entry")
			}
		}
		*s = items
		return nil
	default:
		return errors.New("expected a string or list of strings")
	}
}

// IDPConfig defines the OIDC identity provider settings (§5.5, §5.6).
type IDPConfig struct {
	Mode         string        `yaml:"mode"` // "authorization-server" (default) or "login"
	Issuer       string        `yaml:"issuer"`
	API          string        `yaml:"api"` // required in authorization-server mode; optional in login mode
	ClientID     string        `yaml:"client_id"`
	ClientSecret string        `yaml:"client_secret"` // required in authorization-server mode; optional in login mode
	ApproverSub  string        `yaml:"approver_sub"`
	GroupsClaim  string        `yaml:"groups_claim"`          // optional; defaults to "groups"
	GroupsScope  string        `yaml:"groups_scope"`          // optional; defaults to "groups" when supported
	MaxAuthAge   Duration      `yaml:"max_auth_age"`          // optional; defaults to 60s on every approval
	RequireAMR   StringOrSlice `yaml:"require_amr,omitempty"` // optional; required ID-token amr methods
	RequireACR   StringOrSlice `yaml:"require_acr,omitempty"` // optional; accepted ID-token acr values (sent as acr_values)
}

// EffectiveMode returns the configured IDP mode, defaulting to "authorization-server".
func (c IDPConfig) EffectiveMode() string {
	if m := strings.TrimSpace(c.Mode); m != "" {
		return m
	}
	return IDPModeAuthorizationServer
}

// EffectiveGroupsClaim returns the configured groups claim name, defaulting to "groups".
func (c IDPConfig) EffectiveGroupsClaim() string {
	if g := strings.TrimSpace(c.GroupsClaim); g != "" {
		return g
	}
	return "groups"
}

// LifetimesConfig defines grant and session duration policy (§4, §5.3).
type LifetimesConfig struct {
	Access        Duration `yaml:"access"`
	RefreshWindow Duration `yaml:"refresh_window"`
	SessionIdle   Duration `yaml:"session_idle"`
}

// GitHubConfig holds GitHub credentials and per-repo push policy (§6).
type GitHubConfig struct {
	Token    string                `yaml:"token"`
	SSHKey   string                `yaml:"ssh_key"`
	HostKeys []string              `yaml:"host_keys"`
	Identity GitIdentity           `yaml:"identity"`
	Repos    map[string]RepoPolicy `yaml:"repos"`
	Push     PushPolicy            `yaml:"push"`
}

// GitIdentity is the owner's commit author/committer identity (§7).
type GitIdentity struct {
	Name  string `yaml:"name"`
	Email string `yaml:"email"`
}

// RepoPolicy holds optional per-repository push protections and approval policy (§6.3, §6a).
type RepoPolicy struct {
	ProtectedPaths []string        `yaml:"protected_paths"`
	AllowedBases   []string        `yaml:"allowed_bases"`
	Approval       *ApprovalPolicy `yaml:"approval,omitempty"`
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
	Host     string                      `yaml:"host"`
	HostKey  string                      `yaml:"host_key"`
	Accounts map[string]BoxAccountConfig `yaml:"accounts"`
	Approval *ApprovalPolicy             `yaml:"approval,omitempty"`
}

// BoxAccountConfig holds credentials for one account on a box (§8).
type BoxAccountConfig struct {
	Key      string          `yaml:"key"`
	Approval *ApprovalPolicy `yaml:"approval,omitempty"`
}

// SecretConfig describes a registered tokenized API secret (§6a).
type SecretConfig struct {
	Value        string          `yaml:"value"`
	Destinations []string        `yaml:"destinations"`
	UpstreamCA   string          `yaml:"upstream_ca,omitempty"`
	Inject       InjectConfig    `yaml:"inject"`
	Paths        *PathRules      `yaml:"paths,omitempty"`
	Profile      string          `yaml:"profile,omitempty"`
	Models       []string        `yaml:"models,omitempty"`
	Approval     *ApprovalPolicy `yaml:"approval,omitempty"`
	Upgrade      bool            `yaml:"upgrade,omitempty"`
	Lifetime     Duration        `yaml:"lifetime,omitempty"`
	Refresh      *bool           `yaml:"refresh,omitempty"`
}

// InjectConfig specifies where a tokenized secret is substituted (§6a).
type InjectConfig struct {
	Header string `yaml:"header,omitempty"`
	Query  string `yaml:"query,omitempty"`
	Format string `yaml:"format"`
}

// PathRules defines optional allow/deny rules for a tokenized secret (§6a).
type PathRules struct {
	Allow []string `yaml:"allow,omitempty"`
	Deny  []string `yaml:"deny,omitempty"`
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

	mode := c.IDP.EffectiveMode()
	if mode != IDPModeAuthorizationServer && mode != IDPModeLogin {
		return fmt.Errorf("config: idp.mode %q must be %q or %q", mode, IDPModeAuthorizationServer, IDPModeLogin)
	}
	c.IDP.Mode = mode
	if err := validateHTTPSURL("idp.issuer", c.IDP.Issuer); err != nil {
		return err
	}
	if mode == IDPModeAuthorizationServer {
		if err := validateHTTPSURL("idp.api", c.IDP.API); err != nil {
			return err
		}
		if strings.TrimSpace(c.IDP.ClientSecret) == "" {
			return errors.New("config: idp.client_secret is required in authorization-server mode")
		}
	} else if strings.TrimSpace(c.IDP.API) != "" {
		if err := validateHTTPSURL("idp.api", c.IDP.API); err != nil {
			return err
		}
	}
	if strings.TrimSpace(c.IDP.ClientID) == "" {
		return errors.New("config: idp.client_id is required")
	}
	if len(c.EffectiveOwners()) == 0 {
		return errors.New("config: idp.approver_sub or ui.owners is required")
	}
	if c.IDP.MaxAuthAge.Std() < 0 {
		return errors.New("config: idp.max_auth_age must not be negative")
	}
	for _, amr := range c.IDP.RequireAMR {
		if strings.TrimSpace(amr) == "" || strings.ContainsAny(amr, " \t\r\n") {
			return fmt.Errorf("config: invalid idp.require_amr entry %q", amr)
		}
	}
	for _, acr := range c.IDP.RequireACR {
		if strings.TrimSpace(acr) == "" || strings.ContainsAny(acr, " \t\r\n") {
			return fmt.Errorf("config: invalid idp.require_acr entry %q", acr)
		}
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
	if strings.TrimSpace(c.GitHub.SSHKey) == "" {
		return errors.New("config: github.ssh_key is required")
	}
	if len(c.GitHub.HostKeys) == 0 {
		return errors.New("config: github.host_keys must not be empty")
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

	if strings.TrimSpace(c.Signing.Key) == "" {
		return errors.New("config: signing.key is required")
	}

	for boxName, box := range c.Boxes {
		if strings.TrimSpace(boxName) == "" {
			return errors.New("config: empty box name")
		}
		if err := validateHostPort("boxes."+boxName+".host", box.Host); err != nil {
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
		if strings.TrimSpace(secName) == "" {
			return errors.New("config: empty secret name")
		}
		if strings.TrimSpace(sec.Value) == "" {
			return fmt.Errorf("config: secrets.%s.value is required", secName)
		}
		if len(sec.Destinations) == 0 {
			return fmt.Errorf("config: secrets.%s.destinations must not be empty", secName)
		}
		for _, dest := range sec.Destinations {
			if err := validateHTTPSOrigin("secrets."+secName+".destinations", dest); err != nil {
				return err
			}
		}
		hasHeader := strings.TrimSpace(sec.Inject.Header) != ""
		hasQuery := strings.TrimSpace(sec.Inject.Query) != ""
		if hasHeader == hasQuery {
			return fmt.Errorf("config: secrets.%s.inject must set exactly one of header or query", secName)
		}
		if !strings.Contains(sec.Inject.Format, "{}") {
			return fmt.Errorf("config: secrets.%s.inject.format must contain {}", secName)
		}
		if sec.Profile != "" && sec.Profile != "inference" {
			return fmt.Errorf("config: secrets.%s.profile %q is unsupported", secName, sec.Profile)
		}
	}

	if c.Limits.MirrorDisk == 0 {
		return errors.New("config: limits.mirror_disk is required")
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
	Profile      string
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
		CredentialSummary{
			Name:        "signing_key",
			Type:        "ssh-signing-key",
			LoadedAt:    c.LoadedAt,
			Fingerprint: sshKeyFingerprint(c.Signing.Key),
		},
	)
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
	for secName := range c.Secrets {
		out = append(out, CredentialSummary{
			Name:     "secret:" + secName,
			Type:     "tokenized-secret",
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
			Profile:      sec.Profile,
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
			Host:     box.Host,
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
