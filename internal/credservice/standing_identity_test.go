package credservice

import (
	"errors"
	"maps"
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
			_, err := m.AuthorizeHetzner(i, "staging")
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
