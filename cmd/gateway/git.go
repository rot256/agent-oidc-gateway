package main

import (
	"errors"
	"fmt"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/gitgw"
	"github.com/rot256/agent-oidc-gateway/internal/gitgw/gitpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
)

// newGitHandler builds the git-over-SSH handler that startSSH passes to the
// SSH server if the upstream GitHub SSH key is configured, and otherwise
// returns a nil *gitgw.Handler. The handler keeps its mirrors and hooks in
// the configured -data-dir directory and refuses to fall back to /tmp.
func (g *runningGateway) newGitHandler(cfg *config.Config, log *auditlog.Logger) (*gitgw.Handler, error) {
	if strings.TrimSpace(cfg.GitHub.SSHKey) == "" {
		return nil, nil
	}
	if cfg.GitHub.EffectiveAPIBaseURL() != githubpolicy.DefaultGitHubAPIBaseURL && strings.TrimSpace(cfg.GitHub.SSHUpstreamAddr) == "" {
		return nil, fmt.Errorf("git SSH requires github.ssh_upstream_addr when github.api_base_url is not %s", githubpolicy.DefaultGitHubAPIBaseURL)
	}
	dataDir := strings.TrimSpace(g.dataDir)
	if dataDir == "" {
		return nil, errors.New("git SSH requires -data-dir")
	}
	if log != nil && cfg.AgentIdentity != nil && strings.TrimSpace(cfg.AgentIdentity.NameStateDir) != "" &&
		gitgw.SameFilesystem(dataDir, cfg.AgentIdentity.NameStateDir) {
		log.Warn("git_mirror_shared_filesystem",
			"data_dir", dataDir,
			"name_state_dir", cfg.AgentIdentity.NameStateDir,
		)
	}
	gitHandler, err := gitgw.New(gitgw.Config{
		DataDir:      dataDir,
		SSHKeyPEM:    cfg.GitHub.SSHKey,
		UpstreamAddr: cfg.GitHub.SSHUpstreamAddr,
		HostKeys:     cfg.GitHub.HostKeys,
		Repos:        cfg.GitHub.Repos,
		Push:         cfg.GitHub.Push,
		Limits:       cfg.Limits,
		LiveConfig: func() *githubpolicy.GitHubConfig {
			current := g.svc.Config()
			if current == nil {
				return nil
			}
			return &current.GitHub
		},
		LiveLimits: func() gitpolicy.LimitsConfig {
			current := g.svc.Config()
			if current == nil {
				return cfg.Limits
			}
			return current.Limits
		},
	}, g.svc, log)
	if err != nil {
		return nil, fmt.Errorf("initialize git ssh handler: %w", err)
	}
	return gitHandler, nil
}

// closeGitHandler closes the git handler, if any, waiting for in-flight git
// operations.
func closeGitHandler(gitHandler *gitgw.Handler) {
	if gitHandler != nil {
		_ = gitHandler.Close()
	}
}

func validateGitReload(cfg *config.Config) error {
	if strings.TrimSpace(cfg.SSH.Addr) == "" {
		return nil
	}
	if strings.TrimSpace(cfg.GitHub.SSHKey) == "" {
		return nil
	}
	if cfg.GitHub.EffectiveAPIBaseURL() != githubpolicy.DefaultGitHubAPIBaseURL && strings.TrimSpace(cfg.GitHub.SSHUpstreamAddr) == "" {
		return errors.New("git SSH requires github.ssh_upstream_addr for a custom GitHub API origin")
	}
	if err := gitgw.ValidateUpstream(cfg.GitHub); err != nil {
		return errors.New("invalid Git SSH key or pinned host keys")
	}
	return nil
}
