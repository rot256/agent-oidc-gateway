package credservice

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
)

// AWSOperation serves signed requests on the authenticated agent endpoint.
func (m *Manager) AWSOperation(transport http.RoundTripper) AgentOperation {
	if m != nil && m.opts.awsProxyTransport != nil {
		transport = m.opts.awsProxyTransport
	}
	return func(w http.ResponseWriter, r *http.Request, identity Identity) (status int) {
		if gwcompat.Check(r.Context()) != nil {
			return gwcompat.Reject(w)
		}
		service, _, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, aws.ProxyRoute), "/")
		call, err := aws.ParseCall(r)
		if err != nil {
			return aws.WriteProxyError(w, service, http.StatusBadRequest, "Unsupported AWS operation, resource or request options. See bx docs aws.")
		}
		pair := grants.Pair{Permission: call.Permission, Target: grants.Target{Kind: grants.TargetAWS, AWS: call.Target}}
		c := identity.core
		var grantID string
		defer func() {
			c.mu.Lock()
			c.queueInfoLocked("aws_request", "client", identity.Client(), "principal_id", identity.ID(), "grant", grantID, "permission", pair.Permission, "target", pair.Target.String(), "status", status)
			c.unlock()
		}()
		c.mu.RLock()
		allowed := c.cfg.AWS.RoleARN != ""
		c.mu.RUnlock()
		if !allowed {
			return aws.WriteProxyError(w, service, http.StatusForbidden, "AWS access is not configured.")
		}
		auth, err := c.Authorize(r.Context(), identity, pair)
		if err != nil {
			msg := "Baxter denied this AWS operation."
			if missing, ok := errors.AsType[*MissingGrantError](err); ok {
				if needs := missing.Needs(); len(needs) == 1 {
					msg += " " + needs[0].AdviceText()
				}
			}
			return aws.WriteProxyError(w, service, http.StatusForbidden, msg)
		}
		grantID = auth.GrantID
		ctx, cancel := auth.BindContext(r.Context())
		defer cancel()
		err = c.signAWSCall(ctx, identity, auth, pair, call)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, ErrAccessDenied) {
				return aws.WriteProxyError(w, service, http.StatusForbidden, "Baxter access ended.")
			}
			return aws.WriteProxyError(w, service, http.StatusBadGateway, "Baxter could not obtain scoped credentials for this AWS request.")
		}
		return call.Forward(ctx, w, transport)
	}
}

// Cache only on the exact grant. Recheck access after STS responds so
// revocation and reload can proceed while a role session is being issued.
func (c *memoryCore) signAWSCall(ctx context.Context, id Identity, auth *AuthorizationResult, pair grants.Pair, call *aws.Call) error {
	c.mu.Lock()
	s := c.active[id.ID()]
	if s == nil || s.id != auth.SessionID {
		c.unlock()
		return ErrAccessDenied
	}
	g := s.grants[auth.GrantID]
	if g == nil || g.ctx != auth.Ctx || len(g.pairs) != 1 || g.pairs[0] != pair {
		c.unlock()
		return ErrAccessDenied
	}
	if g.awsLease == nil {
		g.awsLease = aws.NewSigningLease(g.id, pair.Permission, pair.Target.AWS)
	}
	signer, lease := c.awsSigner, g.awsLease
	deadline := earliestDeadline(id.principal().NotAfter(), auth.ExpiresAt)
	c.unlock()
	if err := lease.Sign(ctx, signer, call, deadline); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now().UTC()
	if ctx.Err() != nil || c.awsSigner != signer || c.checkIdentityLocked(id, now) != nil ||
		c.active[id.ID()] != s || s.grants[auth.GrantID] != g || g.ctx != auth.Ctx || !c.isGrantLiveLocked(g, now) || !now.Before(deadline) || now.Before(s.minLeafStart) {
		return ErrAccessDenied
	}
	c.usage.record("aws_sts", now)
	c.usage.record("aws_access_key", now)
	return nil
}
