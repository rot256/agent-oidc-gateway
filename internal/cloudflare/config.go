// Package cloudflare mints a narrowly scoped, short-lived Cloudflare API token
// per grant. The gateway holds one account token that may create account API
// tokens. For every granted `cloudflare:<scope> <target>` pair it creates an
// account-owned token limited to the scope's permission groups on exactly one
// zone or the account, valid only until the grant ends and only from the
// gateway's egress IPs, and deletes it when the grant ends. The agent never
// sees that token: it gets a gwt_ token that the forwarding proxy swaps for it.
package cloudflare

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// Config is the `cloudflare:` section of the gateway config.
type Config struct {
	// AccountID is the Cloudflare account that owns the minted tokens.
	AccountID string `yaml:"account_id"`
	// APIToken is the minting token. It needs "Account API Tokens Write" and
	// is effectively account admin.
	APIToken string `yaml:"api_token"`
	// EgressIPs lists the gateway's egress IPs or CIDR ranges. Every minted
	// token is limited to them.
	EgressIPs []string `yaml:"egress_ips"`
	// Scopes maps a scope name to the permission groups a minted token gets.
	Scopes map[string]Scope `yaml:"scopes"`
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
	reGroupID   = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// Validate checks the fields the gateway needs to mint tokens and normalizes
// egress IPs to CIDR prefixes.
func (c *Config) Validate() error {
	if strings.TrimSpace(c.AccountID) == "" {
		return errors.New("cloudflare.account_id is required")
	}
	if strings.TrimSpace(c.APIToken) == "" {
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
