package credservice

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

// Standing access never starts an authority slot for an identity that is no
// longer current: only a current identity without a slot may get one. Each
// entry point that can start a slot is called with an identity admitted
// before a reload cut it off, or with the clock past its certificate.
func TestStandingAccessNeedsCurrentIdentity(t *testing.T) {
	entries := map[string]func(*Manager, Identity) error{
		"github": func(m *Manager, i Identity) error {
			_, err := m.Authorize(t.Context(), i, concPair(t, "github:issues:read", standingRepo))
			return err
		},
		"sign": func(m *Manager, i Identity) error {
			_, err := m.Authorize(t.Context(), i, grants.Pair{Permission: "sign:commit"})
			return err
		},
		"hetzner": func(m *Manager, i Identity) error {
			_, err := m.AuthorizeHetzner(context.Background(), i, "staging")
			return err
		},
		"forwarding": func(m *Manager, i Identity) error {
			_, err := m.AuthorizeForwardingGrant(t.Context(), i, concPair(t, "token:use", concSecret+"@"+concSecretDest), "")
			return err
		},
	}
	modes := map[string]func(*Manager, Identity, *atomic.Int64){
		"identities_not_before": func(m *Manager, i Identity, _ *atomic.Int64) {
			next := *m.Config()
			next.Clients = maps.Clone(next.Clients)
			client := next.Clients[enrolled.Client]
			client.IdentitiesNotBefore = config.NewUTCTimestamp(i.principal().EnrolledAt())
			next.Clients[enrolled.Client] = client
			if err := m.applyConfig(m.core, &next, nil); err != nil {
				t.Fatal(err)
			}
		},
		"certificate_expired": func(_ *Manager, i Identity, advance *atomic.Int64) {
			advance.Store(int64(time.Until(i.principal().NotAfter()) + time.Minute))
		},
	}
	for modeName, mode := range modes {
		for entryName, entry := range entries {
			t.Run(modeName+"/"+entryName, func(t *testing.T) {
				var advance atomic.Int64
				clock := func() time.Time { return time.Now().Add(time.Duration(advance.Load())) }
				mgr, _ := newStandingManager(t, standingConfig(t), WithClock(clock))
				identity := newTestIdentity(t, mgr)
				mode(mgr, identity, &advance)
				err := entry(mgr, identity)
				if !errors.Is(err, ErrInvalidSession) || errors.Is(err, errNoAuthoritySlot) {
					t.Fatalf("standing use by an identity that is not current: %v", err)
				}
				mgr.core.mu.Lock()
				s := mgr.core.active[identity.ID()]
				mgr.core.unlock()
				if s != nil {
					t.Fatal("standing access started an authority slot for an identity that is not current")
				}
			})
		}
	}
}

// Standing access over an SSH certificate's slot counts that slot toward
// max_sessions, as a grant from gw add does: with the client's budget used
// by another identity, the standing use is refused.
func TestStandingAccessPromotesSSHOnlySlot(t *testing.T) {
	cfg := standingConfig(t)
	mgr, _ := newStandingManager(t, cfg)
	next := *mgr.Config()
	next.Clients = maps.Clone(next.Clients)
	client := next.Clients[enrolled.Client]
	client.MaxSessions = 1
	next.Clients[enrolled.Client] = client
	if err := mgr.applyConfig(mgr.core, &next, nil); err != nil {
		t.Fatal(err)
	}
	first := newTestIdentity(t, mgr)
	if _, err := mgr.Authorize(t.Context(), first, concPair(t, "github:issues:read", standingRepo)); err != nil {
		t.Fatal(err)
	}
	second := newTestIdentity(t, mgr)
	session := standingSSHSession(t, mgr, second)
	if _, err := mgr.AuthorizeSession(t.Context(), session, grants.Pair{Permission: "sign:commit"}); !errors.Is(err, ErrActiveIdentityLimit) {
		t.Fatalf("standing use beyond max_sessions over an SSH-only slot: %v", err)
	}

	// Within the budget, the slot is promoted and stays counted.
	if err := mgr.ReleaseAccess(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.AuthorizeSession(t.Context(), session, grants.Pair{Permission: "sign:commit"}); err != nil {
		t.Fatal(err)
	}
	mgr.core.mu.Lock()
	counted := mgr.core.active[second.ID()].countedSlot
	mgr.core.unlock()
	if !counted {
		t.Fatal("standing access left the slot outside max_sessions")
	}
}

// Standing access to a branch pattern admits a git push to the repository,
// whose refs are checked later, but never authorizes repository-wide
// github:contents:write: the record it records covers only the pattern.
func TestStandingRepoWideWriteNeedsCoverage(t *testing.T) {
	mgr, _ := newStandingManager(t, standingConfig(t))
	identity := newTestIdentity(t, mgr)
	repoWide := grants.Pair{Permission: "github:contents:write", Target: grants.Target{
		Kind: grants.TargetRepo, Owner: "example", Repo: "standing",
	}}
	var missing *MissingGrantError
	if _, err := mgr.Authorize(t.Context(), identity, repoWide); !errors.As(err, &missing) {
		t.Fatalf("repository-wide write under a branch-pattern standing rule: %v", err)
	}
	session := standingSSHSession(t, mgr, identity)
	if _, err := mgr.AuthorizeSession(t.Context(), session, repoWide); !errors.As(err, &missing) {
		t.Fatalf("repository-wide write over SSH under a branch-pattern standing rule: %v", err)
	}
	if _, err := mgr.AuthorizeGitPush(t.Context(), session, "example", "standing"); err != nil {
		t.Fatalf("git push admission: %v", err)
	}
}

// A reload that removes the rule behind standing access ends a git push and
// an SSH session in flight under it at once.
func TestStandingAccessRuleRemovalEndsGitPushAndSSH(t *testing.T) {
	for name, tc := range map[string]struct {
		rule      string
		authorize func(context.Context, *Manager, string, Identity) (*AuthorizationResult, error)
	}{
		"git push": {
			rule: "github:contents:write " + standingRepo + "@agent/{agent}/*",
			authorize: func(ctx context.Context, m *Manager, session string, i Identity) (*AuthorizationResult, error) {
				return m.AuthorizeGitPush(ctx, session, "example", "standing",
					grants.Target{Kind: grants.TargetRepoBranch, Branch: i.BranchPrefix().String() + "topic"})
			},
		},
		"ssh session": {
			rule: "ssh:box1:agent",
			authorize: func(ctx context.Context, m *Manager, session string, _ Identity) (*AuthorizationResult, error) {
				return m.AuthorizeSession(ctx, session, grants.Pair{Permission: "ssh:box1:agent", Target: grants.Target{Kind: grants.TargetBox, Box: "box1"}})
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := standingConfig(t)
			mgr, _ := newStandingManager(t, cfg)
			identity := newTestIdentity(t, mgr)
			session := standingSSHSession(t, mgr, identity)
			ctx, endOperation := WithOperation(t.Context())
			defer endOperation()
			res, err := tc.authorize(ctx, mgr, session, identity)
			if err != nil {
				t.Fatal(err)
			}
			inFlight, cancel := res.BindContext(context.Background())
			defer cancel()

			next := *mgr.Config()
			next.CredentialGroups = maps.Clone(next.CredentialGroups)
			next.CredentialGroups["standing"] = slices.DeleteFunc(slices.Clone(cfg.CredentialGroups["standing"]), func(rule string) bool {
				return rule == tc.rule
			})
			if err := mgr.applyConfig(mgr.core, &next, nil); err != nil {
				t.Fatal(err)
			}
			if inFlight.Err() == nil {
				t.Fatalf("removing %q left the %s in flight", tc.rule, name)
			}
			select {
			case <-res.Done:
			default:
				t.Fatalf("removing %q left the %s's grant open", tc.rule, name)
			}
		})
	}
}
