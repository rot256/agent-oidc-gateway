package main

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/gitgw"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
)

// newGitHandler builds the git-over-SSH handler that startSSH passes to the
// SSH server if the upstream GitHub SSH key is configured, and otherwise
// returns a nil *gitgw.Handler. The handler keeps its mirrors and hooks in
// the -data-dir directory, or in a new temporary directory, returned as the
// second result, when no data dir is set. On error nothing is left to clean
// up.
func (g *runningGateway) newGitHandler(cfg *config.Config, log *auditlog.Logger) (*gitgw.Handler, string, error) {
	var (
		gitHandler  *gitgw.Handler
		tempDataDir string
	)
	if strings.TrimSpace(cfg.GitHub.SSHKey) != "" {
		if cfg.GitHub.EffectiveAPIBaseURL() != githubpolicy.DefaultGitHubAPIBaseURL && strings.TrimSpace(cfg.GitHub.SSHUpstreamAddr) == "" {
			return nil, "", fmt.Errorf("git SSH requires github.ssh_upstream_addr when github.api_base_url is not %s", githubpolicy.DefaultGitHubAPIBaseURL)
		}
		dataDir := strings.TrimSpace(g.dataDir)
		if dataDir == "" {
			var err error
			tempDataDir, err = os.MkdirTemp("", "gateway-data-*")
			if err != nil {
				return nil, "", fmt.Errorf("create temp git data dir: %w", err)
			}
			dataDir = tempDataDir
		}
		var err error
		gitHandler, err = gitgw.New(gitgw.Config{
			DataDir:      dataDir,
			SSHKeyPEM:    cfg.GitHub.SSHKey,
			UpstreamAddr: cfg.GitHub.SSHUpstreamAddr,
			HostKeys:     cfg.GitHub.HostKeys,
			Repos:        cfg.GitHub.Repos,
			Push:         cfg.GitHub.Push,
			LiveConfig: func() *githubpolicy.GitHubConfig {
				current := g.svc.Config()
				if current == nil {
					return nil
				}
				return &current.GitHub
			},
		}, g.svc, log)
		if err != nil {
			if tempDataDir != "" {
				_ = os.RemoveAll(tempDataDir)
			}
			return nil, "", fmt.Errorf("initialize git ssh handler: %w", err)
		}
	}
	return gitHandler, tempDataDir, nil
}

// closeGitHandler closes the git handler, if any, which waits for in-flight
// git operations, and then removes the temporary data dir, if any.
func closeGitHandler(gitHandler *gitgw.Handler, tempDataDir string) {
	if gitHandler != nil {
		_ = gitHandler.Close()
	}
	if tempDataDir != "" {
		_ = os.RemoveAll(tempDataDir)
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
