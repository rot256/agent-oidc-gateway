package gitgw

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
)

type livePushAuthorizer struct {
	*concAuth
	beforePush func()
}

func (a *livePushAuthorizer) AuthorizeGitPush(ctx context.Context, id, owner, repo string, branches ...string) (*credservice.AuthorizationResult, error) {
	if len(branches) > 0 && a.beforePush != nil {
		a.beforePush()
	}
	return a.concAuth.AuthorizeGitPush(ctx, id, owner, repo, branches...)
}

func TestLiveConfigRecheckedByPushHook(t *testing.T) {
	var current atomic.Pointer[githubpolicy.GitHubConfig]
	var candidate atomic.Pointer[githubpolicy.GitHubConfig]
	auth := &livePushAuthorizer{
		concAuth:   newConcAuth("alice"),
		beforePush: func() { current.Store(candidate.Load()) },
	}
	e := newConcEnvWithAuthorizer(t, githubpolicy.PushPolicy{}, auth, func(cfg *Config) {
		current.Store(&githubpolicy.GitHubConfig{
			SSHKey: cfg.SSHKeyPEM, SSHUpstreamAddr: cfg.UpstreamAddr, HostKeys: cfg.HostKeys,
		})
		cfg.LiveConfig = current.Load
	})
	initial := *current.Load()
	unrelated := initial
	unrelated.Repos = map[string]githubpolicy.RepoPolicy{"acme/different": {ProtectedPaths: []string{"ops"}}}
	candidate.Store(&unrelated)
	if out, err := e.push("alice", e.commit(e.mainOID, "unrelated edit"), "refs/heads/agent/alice/first"); err != nil {
		t.Fatalf("unrelated repo policy blocked push: %v, %s", err, out)
	}
	changed := initial
	changed.Repos = map[string]githubpolicy.RepoPolicy{concOwner + "/" + concRepo: {ProtectedPaths: []string{"ops"}}}
	candidate.Store(&changed)
	out, err := e.push("alice", e.commit(e.mainOID, "changed policy"), "refs/heads/agent/alice/second")
	if err == nil || !strings.Contains(out, "Git configuration changed; retry") {
		t.Fatalf("push with retired repo policy: %v, %s", err, out)
	}
	if n := len(e.upstreamPushLog()); n != 1 {
		t.Fatalf("upstream accepted %d pushes, want 1", n)
	}
}
