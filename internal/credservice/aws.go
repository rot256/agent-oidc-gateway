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
		c := identity.core
		c.mu.RLock()
		cfg, signer := c.cfg.AWS, c.awsSigner
		c.mu.RUnlock()
		if !cfg.Enabled() {
			return aws.WriteProxyError(w, service, http.StatusForbidden, "AWS access is not configured.")
		}
		call, err := cfg.ParseCall(r)
		if err != nil {
			return aws.WriteProxyError(w, service, http.StatusBadRequest, "Unsupported AWS operation, resource or request options. See bx docs aws.")
		}
		ctx := r.Context()
		var uses []awsUse
		defer func() {
			c.mu.Lock()
			defer c.unlock()
			for _, use := range uses {
				var grantID string
				if use.auth != nil {
					grantID = use.auth.GrantID
				}
				c.queueInfoLocked("aws_request", "client", identity.Client(), "principal_id", identity.ID(), "grant", grantID, "permission", use.pair.Permission, "target", use.pair.Target.String(), "status", status)
			}
		}()
		for _, s := range append([]aws.Scope{call.Scope}, call.Additional...) {
			pair := grants.Pair{Permission: s.Permission, Target: grants.Target{Kind: grants.TargetAWS, AWS: s.Target}}
			if s.Permission == aws.PermFull {
				pair = grants.Pair{Permission: aws.PermFull}
				ctx = context.WithValue(ctx, toolOperationKey{}, toolOperation{name: call.Operation()})
			}
			auth, err := c.Authorize(ctx, identity, pair)
			if err != nil && cfg.FullRoleARN != "" && s.Permission != aws.PermFull {
				// A scoped refusal must never initiate a broader automatic decision.
				full := grants.Pair{Permission: aws.PermFull}
				if existing, e := c.Authorize(WithoutAutoDecide(ctx), identity, full); e == nil {
					call.UseFull()
					uses = []awsUse{{full, existing}}
					break
				}
			}
			uses = append(uses, awsUse{pair, auth})
			if err != nil {
				msg := "Baxter denied this AWS operation."
				if missing, ok := errors.AsType[*MissingGrantError](err); ok {
					if needs := missing.Needs(); len(needs) == 1 {
						msg += " " + needs[0].AdviceText()
					}
				}
				return aws.WriteProxyError(w, service, http.StatusForbidden, msg)
			}
		}
		for _, use := range uses {
			var cancel context.CancelFunc
			ctx, cancel = use.auth.BindContext(ctx)
			defer cancel()
		}
		if err := c.signAWSCall(ctx, identity, signer, uses, call); err != nil {
			if ctx.Err() != nil || errors.Is(err, ErrAccessDenied) {
				return aws.WriteProxyError(w, service, http.StatusForbidden, "Baxter access ended.")
			}
			return aws.WriteProxyError(w, service, http.StatusBadGateway, "Baxter could not obtain scoped credentials for this AWS request.")
		}
		return call.Forward(ctx, w, transport)
	}
}

type awsUse struct {
	pair grants.Pair
	auth *AuthorizationResult
}

// Recheck every grant around the unlocked STS call. A multi-action operation
// gets a fresh session so a grant can never retain another grant's authority.
func (c *memoryCore) signAWSCall(ctx context.Context, id Identity, signer *aws.Signer, uses []awsUse, call *aws.Call) error {
	deadline := id.principal().NotAfter()
	for _, use := range uses {
		deadline = earliestDeadline(deadline, use.auth.ExpiresAt)
	}
	live := func() bool {
		s := c.active[id.ID()]
		now := c.now().UTC()
		if s == nil || ctx.Err() != nil || c.awsSigner != signer || c.checkIdentityLocked(id, now) != nil || !now.Before(deadline) || now.Before(s.minLeafStart) {
			return false
		}
		for _, use := range uses {
			auth := use.auth
			g := s.grants[auth.GrantID]
			if auth.SessionID != s.id || g == nil || g.ctx != auth.Ctx || len(g.pairs) != 1 || g.pairs[0] != use.pair || !c.isGrantLiveLocked(g, now) {
				return false
			}
		}
		return true
	}

	c.mu.Lock()
	if !live() {
		c.unlock()
		return ErrAccessDenied
	}
	g := c.active[id.ID()].grants[uses[0].auth.GrantID]
	lease := g.awsLease
	if lease == nil || len(uses) > 1 {
		lease = aws.NewSigningLease(g.id, call.Permission, call.Target, call.Additional...)
		if len(uses) == 1 {
			g.awsLease = lease
		}
	}
	c.unlock()
	if err := lease.Sign(ctx, signer, call, deadline); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.unlock()
	if !live() {
		return ErrAccessDenied
	}
	c.usage.record("aws_sts", c.now().UTC())
	c.usage.record("aws_access_key", c.now().UTC())
	return nil
}
