package cloudflare

import (
	"cmp"
	"slices"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

// Capability describes the Cloudflare setup to agents.
type Capability struct {
	Destination string      `json:"destination"`
	APIBaseURL  string      `json:"api_base_url"`
	Scopes      []ScopeInfo `json:"scopes"`
}

// ScopeInfo is one grantable scope.
type ScopeInfo struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

// Capability returns the agent-facing description of the configured scopes.
func (m *Manager) Capability() *Capability {
	c := &Capability{Destination: m.origin, APIBaseURL: m.baseURL}
	for name, s := range m.cfg.Scopes {
		c.Scopes = append(c.Scopes, ScopeInfo{Name: name, Description: s.Description})
	}
	slices.SortFunc(c.Scopes, func(a, b ScopeInfo) int { return cmp.Compare(a.Name, b.Name) })
	return c
}

// PermissionCapabilities returns the capability rows in scope order.
func (c *Capability) PermissionCapabilities() []grantval.PermissionCapability {
	var perms []grantval.PermissionCapability
	for _, s := range c.Scopes {
		desc := s.Description
		if desc == "" {
			desc = "Cloudflare API access through a token Bxtion mints for this scope"
		}
		perms = append(perms, grantval.PermissionCapability{
			Permission:     PermissionPrefix + s.Name,
			Description:    desc,
			TargetFormat:   `zone name (e.g. example.com) or "account", depending on the scope`,
			TargetKind:     grantval.CapabilityTargetKindRequired,
			TargetSyntax:   "<zone or account>",
			TargetNote:     `zone name or "account", depending on the scope`,
			TargetExamples: []string{"example.com", "account"},
		})
	}
	return perms
}

// ApproveRow returns the Cloudflare target displayed to approvers.
func ApproveRow(t grantval.Target) string {
	return t.Cloudflare
}
