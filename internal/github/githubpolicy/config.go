package githubpolicy

import (
	"fmt"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
	"github.com/rot256/agent-oidc-gateway/internal/gitident"
)

// DefaultGitHubAPIBaseURL is the default GitHub REST API origin (§6).
const DefaultGitHubAPIBaseURL = "https://api.github.com"

// GitHubConfig holds GitHub credentials and per-repo push policy (§6).
type GitHubConfig struct {
	Token           string                `yaml:"token"`
	APIBaseURL      string                `yaml:"api_base_url,omitempty"`
	SSHUpstreamAddr string                `yaml:"ssh_upstream_addr,omitempty"`
	SSHKey          string                `yaml:"ssh_key"`
	HostKeys        []string              `yaml:"host_keys"`
	Identity        GitIdentity           `yaml:"identity"`
	Repos           map[string]RepoPolicy `yaml:"repos"`
	Push            PushPolicy            `yaml:"push"`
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
	ForceOwnPrefix bool  `yaml:"force_own_prefix"`
	DenyGitHubDir  *bool `yaml:"deny_github_dir,omitempty"`
}

// EffectiveDenyGitHubDir reports whether changes to the root .github path are
// rejected. It defaults to true unless explicitly set to false.
func (p PushPolicy) EffectiveDenyGitHubDir() bool {
	return p.DenyGitHubDir == nil || *p.DenyGitHubDir
}

// ValidateCommitIdentity checks that the identity can appear in a commit the
// gateway signs. Call it only when commit signing is configured: without a
// signing key the identity is never used and ValidateGitHub's non-blank check
// is enough. The diagnostics are fixed text and never echo the values.
func ValidateCommitIdentity(id GitIdentity) error {
	if err := gitident.ValidName(id.Name); err != nil {
		return cfgval.Check("github.identity.name is invalid with commit signing configured: "+err.Error(),
			fmt.Errorf("config: github.identity.name: %w", err))
	}
	if err := gitident.ValidEmail(id.Email); err != nil {
		return cfgval.Check("github.identity.email is invalid with commit signing configured: "+err.Error(),
			fmt.Errorf("config: github.identity.email: %w", err))
	}
	return nil
}

// ValidateGitHub validates the `github` configuration and rewrites its repos
// map in place with lowercased, trimmed owner/name keys. Errors carry the
// "config: github..." text config.Validate reports.
func ValidateGitHub(g *GitHubConfig) error {
	if strings.TrimSpace(g.Token) == "" {
		return cfgval.Required("github.token")
	}
	if strings.TrimSpace(g.APIBaseURL) != "" {
		if err := cfgval.ValidateHTTPSOrigin("github.api_base_url", g.APIBaseURL); err != nil {
			return err
		}
	}
	g.SSHUpstreamAddr = strings.TrimSpace(g.SSHUpstreamAddr)
	if g.SSHUpstreamAddr != "" {
		if err := cfgval.ValidateHostPort("github.ssh_upstream_addr", g.SSHUpstreamAddr); err != nil {
			return err
		}
	}
	if strings.TrimSpace(g.SSHKey) == "" {
		return cfgval.Required("github.ssh_key")
	}
	if strings.TrimSpace(g.Identity.Name) == "" {
		return cfgval.Required("github.identity.name")
	}
	if strings.TrimSpace(g.Identity.Email) == "" {
		return cfgval.Required("github.identity.email")
	}
	if len(g.Repos) > 0 {
		normalizedRepos := make(map[string]RepoPolicy, len(g.Repos))
		for repo, policy := range g.Repos {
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
				for _, component := range strings.Split(strings.TrimSuffix(p, "/"), "/") {
					if component == "" || component == "." || component == ".." {
						return fmt.Errorf("config: github.repos.%s has invalid protected_path %q", canon, p)
					}
				}
			}
			normalizedRepos[canon] = policy
		}
		g.Repos = normalizedRepos
	}
	return nil
}

// CredentialSummaries returns the status page credential rows of the GitHub
// access token and the GitHub SSH key.
func CredentialSummaries(g GitHubConfig, loadedAt time.Time) []cfgval.CredentialSummary {
	return []cfgval.CredentialSummary{
		{Name: "github_token", Type: "github-access-token", LoadedAt: loadedAt},
		{
			Name:        "github_ssh_key",
			Type:        "ssh-private-key",
			LoadedAt:    loadedAt,
			Fingerprint: cfgval.SSHKeyFingerprint(g.SSHKey),
		},
	}
}
