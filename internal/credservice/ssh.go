package credservice

import (
	"context"
	"crypto/tls"
	"sync"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
)

// SSHSession pins the authority generation for one live operation. The
// transport must stop using it on cancellation and release it on return.
type SSHSession struct {
	Context   context.Context
	SessionID string
	Client    string
	Close     func()
}

// OpenSSH uses the same enrollment and version checks as the HTTP API.
// Neither the client nor the open frame can supply a session identifier.
func (m *Manager) OpenSSH(ctx context.Context, state *tls.ConnectionState, version string) (*SSHSession, error) {
	ctx = gwcompat.MarkVersion(ctx, "bx/"+version)
	i, _, err := m.admitTLS(ctx, state, false, false)
	if err != nil {
		return nil, err
	}
	return i.openStream(ctx)
}

func (i Identity) openStream(ctx context.Context) (*SSHSession, error) {
	if err := gwcompat.Check(ctx); err != nil {
		return nil, err
	}
	c := i.core
	if c == nil {
		return nil, ErrInvalidSession
	}
	c.mu.Lock()
	defer c.unlock()
	now := c.now().UTC()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := c.checkIdentityLocked(i, now); err != nil {
		return nil, err
	}
	s, err := c.streamSlotLocked(i, now)
	if err != nil {
		return nil, err
	}
	s.streams++
	s.lastUsedAt.record(now)
	// Renewing an identity on a different connection must never extend
	// this connection past the certificate it actually presented.
	until := earliestDeadline(s.deadline, i.principal().NotAfter())
	live, cancel := context.WithTimeout(ctx, until.Sub(now))
	stop := context.AfterFunc(s.ctx, cancel)
	return &SSHSession{
		Context: live, SessionID: s.id, Client: s.client,
		Close: sync.OnceFunc(func() {
			stop()
			cancel()
			c.mu.Lock()
			defer c.unlock()
			s.streams--
			if c.active[i.ID()] == s {
				c.pruneSessionLocked(s, c.now().UTC())
			}
		}),
	}, nil
}

func (c *memoryCore) streamSlotLocked(i Identity, now time.Time) (*sessionState, error) {
	if s := c.active[i.ID()]; s != nil && c.pruneSessionLocked(s, now) {
		return s, nil
	}
	return c.startSlotLocked(i, now, slotForStream)
}

func (c *memoryCore) BoxCredentials(box, account string) (*sshpolicy.BoxCredentials, error) {
	c.mu.Lock()
	defer c.unlock()
	return sshpolicy.LookupBoxCredentials(c.cfg.Boxes, box, account)
}
