// Package cloudflare mints a narrowly scoped, short-lived Cloudflare API token
// per grant. The gateway holds one account token that may create account API
// tokens. For every granted `cloudflare:<scope> <target>` pair it creates an
// account-owned token limited to the scope's permission groups on exactly one
// zone or the account, valid only until the grant ends and only from the
// gateway's egress IPs, and deletes it when the grant ends.
package cloudflare

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

const (
	// DefaultTokenLifetime is the default cap on a minted Cloudflare token's lifetime.
	DefaultTokenLifetime = 10 * time.Minute
	// MinTokenLifetime is the shortest configurable cloudflare.token_lifetime.
	// At 2m, the half-lifetime extension threshold (1m) covers the full
	// 2*apiTimeout (60s) budget of an extend plus fallback mint while bounding
	// steady-state extensions to at most one per minute per active token.
	MinTokenLifetime = 2 * time.Minute
	// MaxTokenLifetime is the longest configurable cloudflare.token_lifetime.
	MaxTokenLifetime = 12 * time.Hour
)

// ErrInvalidTokenLifetime reports a cloudflare.token_lifetime that is malformed
// or outside [MinTokenLifetime, MaxTokenLifetime].
var ErrInvalidTokenLifetime = errors.New("cloudflare.token_lifetime must be a duration between 2m and 12h")

// Config is the `cloudflare:` section of the gateway config.
type Config struct {
	// AccountID is the Cloudflare account that owns the minted tokens.
	AccountID string `yaml:"account_id"`
	// APIToken is the minting token. It needs "Account API Tokens Write" and
	// is effectively account admin.
	APIToken secret.String `yaml:"api_token"`
	// EgressIPs lists the gateway's egress IPs or CIDR ranges. Every minted
	// token is limited to them.
	EgressIPs []string `yaml:"egress_ips"`
	// TokenLifetime caps how long each minted token stays valid before it must
	// be extended or replaced (default 10m, allowed 2m..12h).
	TokenLifetime *cfgval.Duration `yaml:"token_lifetime,omitempty"`
	// Scopes maps a scope name to the permission groups a minted token gets.
	Scopes map[string]Scope `yaml:"scopes"`
}

// EffectiveTokenLifetime returns token_lifetime or DefaultTokenLifetime (10m).
func (c *Config) EffectiveTokenLifetime() time.Duration {
	if c == nil || c.TokenLifetime == nil {
		return DefaultTokenLifetime
	}
	return c.TokenLifetime.Std()
}

// CatalogScopes returns the configured scope names, or nil if unconfigured.
func CatalogScopes(cfg *Config) map[string]struct{} {
	if cfg == nil {
		return nil
	}
	scopes := make(map[string]struct{}, len(cfg.Scopes))
	for name := range cfg.Scopes {
		scopes[name] = struct{}{}
	}
	return scopes
}

// CredentialSummaries returns the status-page row for the minting credential.
func CredentialSummaries(cfg *Config, loadedAt time.Time) []cfgval.CredentialSummary {
	if cfg == nil {
		return nil
	}
	return []cfgval.CredentialSummary{{Name: "cloudflare_api_token", Type: "cloudflare-api-token", LoadedAt: loadedAt}}
}

// Scope is one named set of Cloudflare permission groups.
type Scope struct {
	// PermissionGroups are permission group IDs (32 hex characters) or names.
	// Names are resolved once through the permission-groups API.
	PermissionGroups []string `yaml:"permission_groups"`
	// Description is shown to agents in capabilities and docs.
	Description string `yaml:"description,omitempty"`
}

var (
	reScopeName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	// reHexID matches Cloudflare account, zone and permission group IDs.
	reHexID = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// Permission groups no scope may hold. A token with one could mint, roll or
// read API tokens, add members or
// change their roles, or administer users, billing or the organization:
// authority that escapes the grant. An explicit list will always miss a
// group (SCIM Provisioning was missed once), so a group is refused if its
// name is on the list or matches the pattern. Sources: Cloudflare's API token
// permissions reference, the account members API (which accepts SCIM
// Provisioning), and the names returned by the permission-groups API, in both
// the "Edit" (dashboard) and "Write" (API) spellings.
var (
	forbiddenGroupNames = map[string]bool{
		"api tokens read": true, "api tokens write": true, "api tokens edit": true,
		"account api tokens read": true, "account api tokens write": true, "account api tokens edit": true,
		"api token provisioning": true,
		"memberships read":       true, "memberships write": true, "memberships edit": true,
		"account settings read": true, "account settings write": true, "account settings edit": true,
		"scim provisioning": true,
		"user details read": true, "user details write": true, "user details edit": true,
		"billing read": true, "billing write": true, "billing edit": true,
	}
	// forbiddenGroupPattern matches whole words in the case-folded name:
	// tokens, members and memberships, SCIM, roles, permissions, account
	// settings, billing, users and user details, organizations, IAM and seats.
	forbiddenGroupPattern = regexp.MustCompile(`\b(tokens?|members?|memberships?|scim|roles?|permissions?|account settings|billing|users?|organizations?|iam|seats?)\b`)
)

// ForbiddenGroup reports whether a permission group name is on the forbidden
// list or matches the forbidden pattern.
func ForbiddenGroup(name string) bool {
	n := strings.Join(strings.Fields(strings.ToLower(name)), " ")
	return forbiddenGroupNames[n] || forbiddenGroupPattern.MatchString(n)
}

// AnyAddress reports whether an egress prefix matches every address, which
// makes the IP condition ineffective.
func AnyAddress(prefix string) bool {
	p, err := netip.ParsePrefix(prefix)
	return err == nil && p.Bits() == 0
}

// Validate checks the fields the gateway needs to mint tokens and normalizes
// egress IPs to CIDR prefixes.
func (c *Config) Validate() error {
	c.AccountID = strings.TrimSpace(c.AccountID)
	if !reHexID.MatchString(c.AccountID) {
		return errors.New("cloudflare.account_id must be the 32-character hex account ID")
	}
	if strings.TrimSpace(c.APIToken.Reveal()) == "" {
		return errors.New("cloudflare.api_token is required")
	}
	if len(c.EgressIPs) == 0 {
		return errors.New("cloudflare.egress_ips is required: minted tokens are limited to these addresses")
	}
	for i, raw := range c.EgressIPs {
		p, err := parsePrefix(raw)
		if err != nil {
			return fmt.Errorf("cloudflare.egress_ips: %w", err)
		}
		c.EgressIPs[i] = p.String()
	}
	if c.TokenLifetime != nil {
		d := c.TokenLifetime.Std()
		if d < MinTokenLifetime || d > MaxTokenLifetime {
			return cfgval.Check(ErrInvalidTokenLifetime.Error(), ErrInvalidTokenLifetime)
		}
	}
	if len(c.Scopes) == 0 {
		return errors.New("cloudflare.scopes must not be empty")
	}
	for name, s := range c.Scopes {
		if !reScopeName.MatchString(name) {
			return fmt.Errorf("cloudflare.scopes: invalid scope name %q", name)
		}
		if len(s.PermissionGroups) == 0 {
			return fmt.Errorf("cloudflare.scopes.%s.permission_groups must not be empty", name)
		}
		for _, g := range s.PermissionGroups {
			if strings.TrimSpace(g) == "" {
				return fmt.Errorf("cloudflare.scopes.%s.permission_groups has an empty entry", name)
			}
			if ForbiddenGroup(g) {
				return fmt.Errorf("cloudflare.scopes.%s: permission group %q is forbidden in scopes (token, member, role, user, billing or account administration)", name, g)
			}
		}
	}
	return nil
}

func parsePrefix(raw string) (netip.Prefix, error) {
	raw = strings.TrimSpace(raw)
	if strings.Contains(raw, "/") {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid CIDR %q", raw)
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid IP %q", raw)
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}
