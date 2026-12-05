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
	return c.signingPubKey
}

func (c *memoryCore) SignCommit(ctx context.Context, sessionID string, payload []byte) (*SignCommitResult, error) {
	if err := sshpolicy.CheckSignCommit(c.signingSigner, payload); err != nil {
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

	identity := c.cfg.GitHub.Identity
	signed, err := sshpolicy.SignCommit(c.signingSigner, identity.Name, identity.Email, payload)
	if err != nil {
		return nil, err
	}

	// Signing runs outside the service lock. Do not release the result if its
	// grant was revoked, expired, or replaced while signing.
	c.mu.Lock()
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
	if s == nil || s.ctx.Err() != nil {
		return nil, ErrInvalidSession
	}
	g := s.grants[auth.GrantID]
	if g == nil || auth.Ctx.Err() != nil || !c.isGrantLiveLocked(g, c.now().UTC()) {
		return nil, ErrAccessDenied
	}
	return g, nil
}

type signDelivery struct {
	transport io.Closer
}

// GuardDelivery atomically rechecks the exact signing grant and registers the
// transport until the returned cleanup function is called. The transport must
// be a socket (or equivalent): Close must interrupt writes immediately, without
// a protocol handshake or waiting on this service. No write holds the service
// lock. Revocation can stop new writes but cannot recall bytes already sent.
func (r *SignCommitResult) GuardDelivery(ctx context.Context, transport io.Closer) (func(), error) {
	c := r.core
	c.mu.Lock()
	defer c.mu.Unlock()
	g, err := c.signingGrantLocked(ctx, r.auth)
	if err != nil {
		return nil, err
	}
	delivery := &signDelivery{transport: transport}
	if g.signDeliveries == nil {
		g.signDeliveries = make(map[*signDelivery]struct{})
	}
	g.signDeliveries[delivery] = struct{}{}
	return func() {
		c.mu.Lock()
		delete(g.signDeliveries, delivery)
		c.mu.Unlock()
	}, nil
}

func (g *grantState) cancelLocked() {
	if g.cancel != nil {
		g.cancel()
	}
	for delivery := range g.signDeliveries {
		_ = delivery.transport.Close()
	}
	clear(g.signDeliveries)
}
