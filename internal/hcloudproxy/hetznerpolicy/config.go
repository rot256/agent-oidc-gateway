package hetznerpolicy

import (
	"fmt"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

// HetznerConfig holds Hetzner Console project tokens served through the
// policy-aware /hcloud/<project>/v1/... and /hetzner/<project>/v1/... proxies.
type HetznerConfig struct {
	Projects map[string]HetznerProjectConfig `yaml:"projects,omitempty"`
	// DispatchTimeout bounds how long a mutation waits for upstream response
	// headers while it holds its project's lock (default 2m).
	DispatchTimeout cfgval.Duration `yaml:"dispatch_timeout,omitempty"`
}

// HetznerProjectConfig configures one Hetzner Console project token.
type HetznerProjectConfig struct {
	Token          secret.String `yaml:"token"`
	Description    string        `yaml:"description,omitempty"`
	AgentLabelKeys []string      `yaml:"agent_label_keys,omitempty"`
	ScopeLabelKeys []string      `yaml:"scope_label_keys,omitempty"`
}

// ValidateHetzner validates the `hetzner` configuration: project names,
// project tokens, agent label keys, and reserved scope label keys. Errors carry the full "config:
// ..." text that config.Validate reports unchanged.
func ValidateHetzner(c HetznerConfig) error {
	for projName, proj := range c.Projects {
		if !ValidHetznerProjectName(projName) {
			return fmt.Errorf("config: invalid hetzner project name %q", projName)
		}
		if strings.TrimSpace(proj.Token.Reveal()) == "" {
			return fmt.Errorf("config: hetzner.projects.%s.token is required", projName)
		}
		if strings.ContainsAny(proj.Token.Reveal(), "\r\n\x00") {
			return fmt.Errorf("config: hetzner.projects.%s.token must not contain CR, LF, or NUL bytes", projName)
		}
		seenScopeKeys := make(map[string]struct{}, len(proj.ScopeLabelKeys))
		for _, k := range proj.ScopeLabelKeys {
			if !ValidHetznerLabelKey(k) {
				return fmt.Errorf("config: hetzner.projects.%s.scope_label_keys contains invalid label key %q", projName, k)
			}
			folded := strings.ToLower(k)
			if _, dup := seenScopeKeys[folded]; dup {
				return fmt.Errorf("config: hetzner.projects.%s.scope_label_keys contains duplicate label key %q", projName, k)
			}
			seenScopeKeys[folded] = struct{}{}
		}
		seenLabelKeys := make(map[string]struct{}, len(proj.AgentLabelKeys))
		for _, k := range proj.AgentLabelKeys {
			if !ValidHetznerLabelKey(k) {
				return fmt.Errorf("config: hetzner.projects.%s.agent_label_keys contains invalid label key %q", projName, k)
			}
			if _, dup := seenLabelKeys[k]; dup {
				return fmt.Errorf("config: hetzner.projects.%s.agent_label_keys contains duplicate key %q", projName, k)
			}
			seenLabelKeys[k] = struct{}{}
		}
	}
	return nil
}

// CredentialSummaries returns the status page credential rows of the
// configured Hetzner projects, one per project token, in map order.
func CredentialSummaries(c HetznerConfig, loadedAt time.Time) []cfgval.CredentialSummary {
	var out []cfgval.CredentialSummary
	for projName := range c.Projects {
		out = append(out, cfgval.CredentialSummary{
			Name:     "hetzner:" + projName,
			Type:     "hetzner-project-token",
			LoadedAt: loadedAt,
		})
	}
	return out
}
