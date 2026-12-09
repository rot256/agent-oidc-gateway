package gitgw

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

type livePushAuthorizer struct {
	*concAuth
	beforePush func()
}

func (a *livePushAuthorizer) AuthorizeGitPush(ctx context.Context, id, owner, repo string, refs ...grants.Target) (*credservice.AuthorizationResult, error) {
	if len(refs) > 0 && a.beforePush != nil {
		a.beforePush()
	}
	return a.concAuth.AuthorizeGitPush(ctx, id, owner, repo, refs...)
}

func TestLiveConfigRecheckedBeforeForwardingPush(t *testing.T) {
	var current atomic.Pointer[githubpolicy.GitHubConfig]
	var candidate atomic.Pointer[githubpolicy.GitHubConfig]
	auth := &livePushAuthorizer{
		concAuth:   newConcAuth(t, "alice"),
		beforePush: func() { current.Store(candidate.Load()) },
	}
	e := newConcEnvWithAuthorizer(t, auth, func(cfg *Config) {
		current.Store(&githubpolicy.GitHubConfig{
			Token:           secret.New("tok-1"),
			SSHKey:          secret.New(cfg.SSHKeyPEM),
			SSHUpstreamAddr: cfg.UpstreamAddr,
			HostKeys:        cfg.HostKeys,
		})
		cfg.LiveConfig = current.Load
	})
	initial := *current.Load()
	unrelated := initial
	unrelated.Repos = map[string]githubpolicy.RepoPolicy{"acme/different": {AllowedBases: []string{"main"}}}
	candidate.Store(&unrelated)
	if out, err := e.push("alice", e.commit(e.mainOID, "unrelated edit"), concRef("alice", "first")); err != nil {
		t.Fatalf("unrelated repo policy blocked push: %v, %s", err, out)
	}

	_, rotatedKey := genEd25519(t)
	changed := initial
	changed.SSHKey = secret.New(rotatedKey)
	candidate.Store(&changed)
	out, err := e.push("alice", e.commit(e.mainOID, "rotated key"), concRef("alice", "second"))
	if err == nil || !strings.Contains(out, "Git configuration changed; retry") {
		t.Fatalf("push with retired upstream SSH key: %v, %s", err, out)
	}
	if n := len(e.upstreamPushLog()); n != 1 {
		t.Fatalf("upstream accepted %d pushes, want 1", n)
	}
}
