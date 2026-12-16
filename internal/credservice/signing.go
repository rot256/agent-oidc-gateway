package credservice

import (
	"context"
	"io"
	"sync"

	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
)

// SignResult is an armored SSHSIG and its authorizing grant.
// SSH callers must guard delivery so revocation can interrupt the write.
type SignResult struct {
	Signature string
	GrantID   string

	core *memoryCore
	auth *AuthorizationResult
}

func (c *memoryCore) SigningPublicKey() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.signingPubKey
}

func (c *memoryCore) CommitIdentity() *sshpolicy.CommitIdentityCapability {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cfg == nil {
		return nil
	}
	return sshpolicy.NewCommitIdentityCapability(c.signingPubKey, c.cfg.GitHub.Identity.Name, c.cfg.GitHub.Identity.Email)
}

func (c *memoryCore) SignCommit(ctx context.Context, sessionID string, payload []byte) (*SignResult, error) {
	c.mu.Lock()
	cfg, signer := c.cfg, c.signingSigner
	c.mu.Unlock()
	if err := sshpolicy.CheckSignPayload(signer, payload); err != nil {
		return nil, err
	}
	auth, err := c.AuthorizeSession(ctx, sessionID, grants.Pair{
		Permission: sshpolicy.PermSignCommit,
		Target:     grants.Target{Kind: grants.TargetNone},
	})
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	identity := cfg.GitHub.Identity
	signed, err := sshpolicy.SignCommit(signer, identity.Name, identity.Email, payload)
	if err != nil {
		return nil, err
	}

	// Signing runs outside the service lock. Do not release the result if its
	// grant was revoked, expired, or replaced while signing.
	c.mu.Lock()
	if c.isClosedLocked() {
		c.mu.Unlock()
		return nil, ErrClosed
	}
	if cfg != c.cfg {
		c.mu.Unlock()
		return nil, ErrConfigChanged
	}
	_, err = c.signingGrantLocked(ctx, auth)
	if err == nil {
		c.usage.record("signing_key", c.now())
		c.queueInfoLocked("commit_signed",
			"session", auth.SessionID,
			"grant", auth.GrantID,
			"client", auth.Client,
			"payload_bytes", len(payload),
			"payload_sha256", signed.PayloadSHA256,
			"parent_count", signed.ParentCount,
		)
	}
	c.unlock()
	if err != nil {
		return nil, err
	}
	return &SignResult{Signature: signed.Signature, GrantID: auth.GrantID, core: c, auth: auth}, nil
}

func (c *memoryCore) SignTag(ctx context.Context, sessionID string, payload []byte) (*SignResult, error) {
	c.mu.Lock()
	cfg, signer := c.cfg, c.signingSigner
	c.mu.Unlock()
	if err := sshpolicy.CheckSignPayload(signer, payload); err != nil {
		return nil, err
	}
	auth, err := c.AuthorizeSession(ctx, sessionID, grants.Pair{
		Permission: sshpolicy.PermSignTag,
		Target:     grants.Target{Kind: grants.TargetNone},
	})
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	identity := cfg.GitHub.Identity
	signed, err := sshpolicy.SignTag(signer, identity.Name, identity.Email, payload)
	if err != nil {
		return nil, err
	}

	// Signing runs outside the service lock. Do not release the result if its
	// grant was revoked, expired, or replaced while signing.
	c.mu.Lock()
	if c.isClosedLocked() {
		c.mu.Unlock()
		return nil, ErrClosed
	}
	if cfg != c.cfg {
		c.mu.Unlock()
		return nil, ErrConfigChanged
	}
	_, err = c.signingGrantLocked(ctx, auth)
	if err == nil {
		c.usage.record("signing_key", c.now())
		c.queueInfoLocked("tag_signed",
			"session", auth.SessionID,
			"grant", auth.GrantID,
			"client", auth.Client,
			"payload_bytes", len(payload),
			"payload_sha256", signed.PayloadSHA256,
			"object_type", signed.ObjectType,
		)
	}
	c.unlock()
	if err != nil {
		return nil, err
	}
	return &SignResult{Signature: signed.Signature, GrantID: auth.GrantID, core: c, auth: auth}, nil
}

func (c *memoryCore) signingGrantLocked(ctx context.Context, auth *AuthorizationResult) (*grantState, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s := c.sessionsByID[auth.SessionID]
	now := c.now().UTC()
	if s == nil || !c.pruneSessionLocked(s, now) || s.ctx.Err() != nil {
		return nil, ErrInvalidSession
	}
	g := s.grants[auth.GrantID]
	if g == nil || auth.Ctx.Err() != nil || !c.isGrantLiveLocked(g, now) {
		return nil, ErrAccessDenied
	}
	return g, nil
}

// GuardDelivery atomically rechecks the exact signing grant and registers the
// transport until the returned cleanup function is called. The transport must
// be comparable, and Close must interrupt writes immediately, without a
// protocol handshake or waiting on this service. Keep the guard registered
// until the written signature has flushed past any transport rekey queue (for
// example, after a synchronous SSH global request round trip) or the transport
// has closed. Concurrent deliveries on the same transport are reference-counted,
// and cleanup is idempotent. Revocation cannot recall bytes already sent.
func (r *SignResult) GuardDelivery(ctx context.Context, transport io.Closer) (func(), error) {
	c := r.core
	c.mu.Lock()
	defer c.unlock()
	g, err := c.signingGrantLocked(ctx, r.auth)
	if err != nil {
		return nil, err
	}
	if g.signDeliveries == nil {
		g.signDeliveries = make(map[io.Closer]int)
	}
	g.signDeliveries[transport]++
	var once sync.Once
	return func() {
		once.Do(func() {
			c.mu.Lock()
			if n := g.signDeliveries[transport]; n <= 1 {
				delete(g.signDeliveries, transport)
			} else {
				g.signDeliveries[transport] = n - 1
			}
			c.mu.Unlock()
		})
	}, nil
}
