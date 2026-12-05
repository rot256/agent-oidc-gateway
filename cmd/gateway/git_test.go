package main

import (
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
)

func TestGitRequiresExplicitSSHUpstreamForCustomAPI(t *testing.T) {
	cfg := &config.Config{GitHub: githubpolicy.GitHubConfig{
		Token: "fixture-token", APIBaseURL: "https://api.example.com",
		SSHKey: "fixture-key",
	}}
	gw := &runningGateway{}
	h, dir, err := gw.newGitHandler(cfg, nil)
	if err == nil || !strings.Contains(err.Error(), "github.ssh_upstream_addr") || h != nil || dir != "" {
		t.Fatalf("expected custom API to be refused before git setup, got %v", err)
	}
}
