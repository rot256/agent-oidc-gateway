package credservice

import (
	"context"
	"io"

	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
)

// SignCommitResult is an armored SSHSIG and its authorizing grant.
// SSH callers must guard delivery so revocation can interrupt the write.
type SignCommitResult struct {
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

func (c *memoryCore) SignCommit(ctx context.Context, sessionID string, payload []byte) (*SignCommitResult, error) {
	c.mu.Lock()
	cfg, signer := c.cfg, c.signingSigner
	c.mu.Unlock()
	if err := sshpolicy.CheckSignCommit(signer, payload); err != nil {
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
	if cfg != c.cfg {
		c.mu.Unlock()
		return nil, ErrConfigChanged
	}
	_, err = c.signingGrantLocked(ctx, auth)
	c.mu.Unlock()
	if err != nil {
		return nil, err
	}

	c.log.Info("commit_signed",
		"session", auth.SessionID,
		"grant", auth.GrantID,
		"payload_bytes", len(payload),
		"payload_sha256", signed.PayloadSHA256,
		"tree", signed.Tree,
		"parents", signed.Parents,
		"parent_count", signed.ParentCount,
	)
	return &SignCommitResult{Signature: signed.Signature, GrantID: auth.GrantID, core: c, auth: auth}, nil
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
// protocol handshake or waiting on this service. Call cleanup only once the
// transport is closed: a successful SSH channel write can still be queued
// during rekey. Revocation cannot recall bytes already sent.
func (r *SignCommitResult) GuardDelivery(ctx context.Context, transport io.Closer) (func(), error) {
	c := r.core
	c.mu.Lock()
	defer c.mu.Unlock()
	g, err := c.signingGrantLocked(ctx, r.auth)
	if err != nil {
		return nil, err
	}
	if g.signDeliveries == nil {
		g.signDeliveries = make(map[io.Closer]struct{})
	}
	g.signDeliveries[transport] = struct{}{}
	return func() {
		c.mu.Lock()
		delete(g.signDeliveries, transport)
		c.mu.Unlock()
	}, nil
}

func (g *grantState) cancelLocked() {
	if g.cancel != nil {
		g.cancel()
	}
	for transport := range g.signDeliveries {
		_ = transport.Close()
	}
	clear(g.signDeliveries)
}
