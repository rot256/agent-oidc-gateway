package cloudflare

import (
	"cmp"
	_ "embed"
	"fmt"
	"slices"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

//go:embed docs.md
var agentDocs string

// DocsTopic is the docs topic name for the agent guide.
const DocsTopic = "cloudflare"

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
			desc = "Cloudflare API access through a token the gateway mints for this scope"
		}
		perms = append(perms, grantval.PermissionCapability{
			Permission:   PermissionPrefix + s.Name,
			Description:  desc,
			TargetFormat: `zone name (e.g. example.com) or "account", depending on the scope`,
		})
	}
	return perms
}

// RenderCapabilities writes the Cloudflare section for a configured gateway.
func (c *Capability) RenderCapabilities(b *strings.Builder) {
	if c != nil {
		fmt.Fprintf(b, "\n%s\n", c.Render())
	}
}

// RenderDocsIndex writes the Cloudflare entry in the docs index.
func RenderDocsIndex(b *strings.Builder) {
	b.WriteString("\n\n## Cloudflare\n\n- `cloudflare`: requesting `cloudflare:<scope>` grants and calling the Cloudflare API through the gateway.")
}

// ApproveRow returns the Cloudflare target displayed to approvers.
func ApproveRow(t grantval.Target) string {
	return t.Cloudflare
}

// forwardBase is the gateway path prefix agents use for API calls.
func (c *Capability) forwardBase() string {
	return "https://<gateway>/fwd/https/" + strings.TrimPrefix(c.APIBaseURL, "https://")
}

// Render is the plain-text block for the capabilities tool.
func (c *Capability) Render() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Cloudflare (request cloudflare:<scope> with target <zone> or %q; the gwt_ token is for %s, base URL %s):\n",
		AccountTarget, c.Destination, c.forwardBase())
	for _, s := range c.Scopes {
		fmt.Fprintf(&b, "  - cloudflare:%s\n", s.Name)
		for line := range strings.SplitSeq(strings.TrimRight(s.Description, "\r\n"), "\n") {
			if strings.TrimSpace(line) != "" {
				fmt.Fprintf(&b, "    %s\n", strings.TrimRight(line, "\r"))
			}
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

// Docs is the markdown for the "cloudflare" docs topic.
func (c *Capability) Docs() string {
	var b strings.Builder
	b.WriteString(strings.TrimSpace(strings.NewReplacer(
		"{{destination}}", c.Destination,
		"{{forward_base}}", c.forwardBase(),
	).Replace(agentDocs)))
	b.WriteString("\n\n## Scopes on this gateway\n")
	for _, s := range c.Scopes {
		fmt.Fprintf(&b, "\n- `cloudflare:%s`", s.Name)
		if d := strings.TrimSpace(s.Description); d != "" {
			fmt.Fprintf(&b, ": %s", strings.ReplaceAll(d, "\n", " "))
		}
	}
	return b.String()
}
