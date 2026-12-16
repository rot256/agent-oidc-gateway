package githubpolicy

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
	"github.com/rot256/agent-oidc-gateway/internal/gitident"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

// DefaultGitHubAPIBaseURL is the default GitHub REST API origin (§6).
const DefaultGitHubAPIBaseURL = "https://api.github.com"

// GitHubConfig holds GitHub credentials and per-repo policy (§6).
type GitHubConfig struct {
	Token           secret.String         `yaml:"token"`
	APIBaseURL      string                `yaml:"api-base-url,omitempty"`
	SSHUpstreamAddr string                `yaml:"ssh-upstream-addr,omitempty"`
	SSHKey          secret.String         `yaml:"ssh-key"`
	HostKeys        []string              `yaml:"host-keys"`
	Identity        GitIdentity           `yaml:"identity"`
	Repos           map[string]RepoPolicy `yaml:"repos"`
}

// EffectiveAPIBaseURL returns github.api-base-url if configured, otherwise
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

// RepoPolicy holds optional per-repository PR base rules (§6.3).
type RepoPolicy struct {
	AllowedBases []string       `yaml:"allowed-bases"`
	Dispatches   []DispatchRule `yaml:"dispatches,omitempty"`
}

// DispatchRule permits exactly one workflow, ref and complete input set.
type DispatchRule struct {
	WorkflowID int64             `yaml:"workflow-id"`
	Ref        string            `yaml:"ref"`
	Inputs     map[string]string `yaml:"inputs,omitempty"`
}

var (
	// ErrInvalidRepoKey is unwrapped by *InvalidRepoKeyError when a github.repos
	// key does not satisfy the exact owner/repo grammar used by requests.
	ErrInvalidRepoKey = errors.New("invalid github.repos key")
	// ErrDuplicateRepoPolicy is unwrapped by *DuplicateRepoPolicyError when two
	// github.repos keys canonicalize to the same lowercase owner/repo.
	ErrDuplicateRepoPolicy = errors.New("duplicate github.repos policy")
	// ErrEmptyAllowedBases is unwrapped by *EmptyAllowedBasesError.
	ErrEmptyAllowedBases = errors.New("empty github.repos allowed-bases")
)

// InvalidRepoKeyError reports a github.repos key that does not satisfy the
// exact owner/repo grammar used by GitHub requests.
type InvalidRepoKeyError struct {
	Key string
	Err error
}

func (e *InvalidRepoKeyError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("config: invalid github.repos key %q: %v", e.Key, e.Err)
	}
	return fmt.Sprintf("config: invalid github.repos key %q", e.Key)
}

func (e *InvalidRepoKeyError) Unwrap() []error {
	if e.Err != nil {
		return []error{ErrInvalidRepoKey, e.Err}
	}
	return []error{ErrInvalidRepoKey}
}

// DuplicateRepoPolicyError reports two github.repos keys that normalize to the
// same lowercase owner/repo.
type DuplicateRepoPolicyError struct {
	Repo string
}

func (e *DuplicateRepoPolicyError) Error() string {
	return fmt.Sprintf("config: duplicate github.repos policy for %q", e.Repo)
}

func (e *DuplicateRepoPolicyError) Unwrap() error {
	return ErrDuplicateRepoPolicy
}

// EmptyAllowedBasesError reports a github.repos entry that explicitly sets
// allowed-bases to an empty list instead of omitting it.
type EmptyAllowedBasesError struct {
	Repo string
}

func (e *EmptyAllowedBasesError) Error() string {
	return fmt.Sprintf("config: github.repos.%s.allowed-bases must not be empty; omit allowed-bases to allow any valid base branch", e.Repo)
}

func (e *EmptyAllowedBasesError) Unwrap() error {
	return ErrEmptyAllowedBases
}

// ValidateCommitIdentity checks that the identity can appear in a commit the
// Baxter signs. Call it only when commit signing is configured: without a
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
// map in place with lowercased canonical owner/name keys. Errors carry the
// "config: github..." text config.Validate reports.
func ValidateGitHub(g *GitHubConfig) error {
	if strings.TrimSpace(g.Token.Reveal()) == "" {
		return cfgval.Required("github.token")
	}
	if strings.TrimSpace(g.APIBaseURL) != "" {
		if err := cfgval.ValidateHTTPSOrigin("github.api-base-url", g.APIBaseURL); err != nil {
			return err
		}
	}
	g.SSHUpstreamAddr = strings.TrimSpace(g.SSHUpstreamAddr)
	if g.SSHUpstreamAddr != "" {
		if err := cfgval.ValidateHostPort("github.ssh-upstream-addr", g.SSHUpstreamAddr); err != nil {
			return err
		}
	}
	if strings.TrimSpace(g.SSHKey.Reveal()) == "" {
		return cfgval.Required("github.ssh-key")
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
			target, err := ParseRepoTarget(repo)
			if err != nil {
				return &InvalidRepoKeyError{Key: repo, Err: err}
			}
			canon := target.Owner + "/" + target.Repo
			if _, dup := normalizedRepos[canon]; dup {
				return &DuplicateRepoPolicyError{Repo: canon}
			}
			if policy.AllowedBases != nil && len(policy.AllowedBases) == 0 {
				return &EmptyAllowedBasesError{Repo: canon}
			}
			for _, d := range policy.Dispatches {
				if d.WorkflowID <= 0 || ValidateBranchName(d.Ref) != nil {
					return fmt.Errorf("config: invalid github.repos.%s dispatch workflow or ref", canon)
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
			Fingerprint: cfgval.SSHKeyFingerprint(g.SSHKey.Reveal()),
		},
	}
}
