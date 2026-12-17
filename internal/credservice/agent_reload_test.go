package credservice

import (
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

func TestAgentOriginReloadPreservesActiveStream(t *testing.T) {
	cfg := concConfig(t)
	mgr, core := reloadTestCore(t, cfg, WithGitHubRepoResolver(githubrepo.Resolve))
	ctx := t.Context()
	peer, identity := enrollTestPeer(t, mgr)
	before, err := openTestStream(t, identity)
	if err != nil {
		t.Fatal(err)
	}
	next := *cfg
	next.Agent.HTTPSOrigin = "https://gateway.internal"
	if err := mgr.applyConfig(core, &next, nil); err != nil {
		t.Fatal(err)
	}
	identity = admitTestPeer(t, mgr, peer)
	caps, err := mgr.Capabilities(ctx, identity)
	if err != nil || caps.Agent == nil || caps.Agent.HTTPSOrigin != next.Agent.HTTPSOrigin {
		t.Fatalf("reloaded capability: %+v, %v", caps, err)
	}
	after, err := openTestStream(t, identity)
	if err != nil {
		t.Fatal(err)
	}
	if after.SessionID != before.SessionID || before.Context.Err() != nil {
		t.Fatal("reloading connection facts changed existing SSH authority")
	}
}
