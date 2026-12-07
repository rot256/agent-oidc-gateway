package credservice

import (
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

func TestAgentFactsApplyOnReloadWithFixedSSHCertificateTTL(t *testing.T) {
	cfg := concConfig(t)
	cfg.SSH.Addr = "127.0.0.1:2222"
	cfg.Agent = config.AgentConfig{
		SSHHost: "old.example.internal", KnownHostsPath: "/etc/gateway/old-known-hosts",
	}
	mgr, core := reloadTestCore(t, cfg, WithGitHubRepoResolver(githubrepo.Resolve))
	ctx := t.Context()
	peer, identity := enrollTestPeer(t, mgr)
	key := concUserPubKey(t)
	before, err := mgr.IssueSSHCertificate(ctx, identity, key)
	if err != nil {
		t.Fatal(err)
	}
	next := *cfg
	next.Agent = config.AgentConfig{
		HTTPSOrigin: "https://gateway.internal", SSHHost: "new.example.internal", SSHPort: 2223,
		KnownHostsPath: "/etc/gateway/new-known-hosts",
	}
	if err := mgr.applyConfig(core, &next, nil); err != nil {
		t.Fatal(err)
	}
	identity = admitTestPeer(t, mgr, peer)
	caps, err := mgr.Capabilities(ctx, identity)
	if err != nil || caps.Agent == nil || caps.Agent.HTTPSOrigin != next.Agent.HTTPSOrigin ||
		caps.Agent.SSHHost != next.Agent.SSHHost || caps.Agent.SSHPort != int(next.Agent.SSHPort) ||
		caps.Agent.KnownHostsPath != next.Agent.KnownHostsPath || caps.SSHCertificateLifetime != "15m0s" {
		t.Fatalf("reloaded capability: %+v, %v", caps, err)
	}
	after, err := mgr.IssueSSHCertificate(ctx, identity, key)
	if err != nil {
		t.Fatal(err)
	}
	for _, validity := range []time.Duration{before.ValidBefore.Sub(before.ValidAfter), after.ValidBefore.Sub(after.ValidAfter)} {
		if validity != 15*time.Minute {
			t.Fatalf("SSH certificate validity = %v, want 15m", validity)
		}
	}
	if after.Principal != before.Principal {
		t.Fatal("reloading connection facts changed existing SSH authority")
	}
}
