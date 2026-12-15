package credservice

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
	"github.com/rot256/agent-oidc-gateway/internal/strictjson"
)

// AgentOperation runs a registered typed POST after mTLS identity admission.
type AgentOperation func(http.ResponseWriter, *http.Request, Identity) int

// GrantNeed names a missing grant when its target can be safely disclosed.
// SourceIP and MaxRedemptions are the request terms the pair needs (an AWS
// source address, a raw secret's redemption budget). Refused is set when
// Bastion policy would refuse a request for the pair, so the agent must ask
// the human; Alternative is then an allowed pair serving the same purpose,
// if there is one. Standing is set on an alternative that standing access
// covers, so the agent uses it without gw add.
type GrantNeed struct {
	Permission     string     `json:"permission"`
	Target         string     `json:"target"`
	Capability     bool       `json:"capability,omitzero"`
	SourceIP       string     `json:"source_ip,omitempty"`
	MaxRedemptions int        `json:"max_redemptions,omitzero"`
	Refused        bool       `json:"refused,omitzero"`
	RequiresIntent bool       `json:"requires_intent,omitzero"`
	Standing       bool       `json:"standing,omitzero"`
	Alternative    *GrantNeed `json:"alternative,omitempty"`
}

// AgentProblem describes a provider error using only agent-safe data.
type AgentProblem struct {
	Status  int
	Code    errcode.Code
	Message string
	Need    []GrantNeed
	// RetryAfter, when positive, is sent as the Retry-After header (whole
	// seconds, rounded up): how long the upstream asked the client to
	// wait, as for a rate limit.
	RetryAfter time.Duration
	// ProjectTitle is the project title, as the agent supplied it, that
	// matched no project (project_not_found); ItemURL is the issue or pull
	// request being edited, when the refusal concerns one.
	ProjectTitle string
	ItemURL      string
}

// JSONAgentOperation binds a strict request type to a provider operation.
func JSONAgentOperation[I, O any](maxRequest, maxResult int64,
	run func(context.Context, Identity, I) (O, error), classify func(I, error) AgentProblem,
) AgentOperation {
	return func(w http.ResponseWriter, r *http.Request, identity Identity) int {
		var in I
		if status := readBoundedControlJSON(w, r, &in, maxRequest, true); status != 0 {
			return status
		}
		// The grants the operation is authorized under stay held until the
		// result has been checked and written.
		ctx, endOperation := WithOperation(r.Context())
		defer endOperation()
		deadline := earliestDeadline(time.Now().Add(25*time.Second), identity.principal().NotAfter())
		ctx, cancel := context.WithDeadline(ctx, deadline)
		defer cancel()
		if gwcompat.Check(ctx) != nil {
			ctx = WithoutGrantActivity(ctx)
		}
		fence := &agentOperationFence{identity: identity}
		ctx = context.WithValue(ctx, agentOperationFenceKey{}, fence)
		respondError := func(err error) int {
			if len(fence.auths) != 0 {
				if revoked := fence.check(); revoked != nil {
					err = revoked
				}
			}
			// Provider operations may see no active authority slot for a valid
			// enrolled peer. Report missing grants, not an inactive enrollment.
			if errors.Is(err, ErrInvalidSession) && !errors.Is(err, errCertificateValidity) {
				var missing *MissingGrantError
				if check := identity.checkCurrent(); check != nil {
					err = check
				} else if errors.As(err, &missing) {
					err = missing
				} else {
					err = ErrAccessDenied
				}
			}
			p := classify(in, err)
			if p.Status == 0 {
				return writeOperationError(w, err)
			}
			if p.RetryAfter > 0 {
				w.Header().Set("Retry-After", strconv.FormatInt(int64((p.RetryAfter+time.Second-1)/time.Second), 10))
			}
			return writeControlProblem(w, p.Status, apiProblem{Code: p.Code, Message: p.Message, Need: p.Need,
				ProjectTitle: p.ProjectTitle, ItemURL: p.ItemURL})
		}
		out, err := run(ctx, identity, in)
		if err != nil {
			return respondError(err)
		}
		body, err := strictjson.Marshal(out)
		if err != nil {
			return respondError(err)
		}
		// Publish only while the exact grants backing the result and the
		// request's enrollment are still authorized. The transport write can
		// block and must run outside the authority lock.
		if err := fence.check(); err != nil {
			return respondError(err)
		}
		if int64(len(body)) > maxResult {
			return writeControlError(w, http.StatusBadGateway, errcode.ResultTooLarge, "The result exceeds Bastion limit.", nil)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
		return http.StatusOK
	}
}

func (i Identity) checkCurrent() error {
	c := i.core
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.checkIdentityLocked(i, c.now().UTC())
}

type agentOperationFenceKey struct{}

type agentOperationFence struct {
	identity Identity
	auths    []*AuthorizationResult
}

// CheckAgentOperation pins the exact authority behind a provider dispatch.
// The captured set is rechecked before releasing the result or an error.
// Provider calls that do not originate from an agent operation are unchanged.
func CheckAgentOperation(ctx context.Context, auths ...*AuthorizationResult) error {
	f, ok := ctx.Value(agentOperationFenceKey{}).(*agentOperationFence)
	if !ok {
		return nil
	}
	f.auths = append(f.auths[:0], auths...)
	return f.check()
}

// AdmitAgentOperation checks compatibility once the operation has established
// all required authority. Evidence lookups use CheckAgentOperation and keep
// their grants pinned while authorization is still in progress.
func AdmitAgentOperation(ctx context.Context, auths ...*AuthorizationResult) error {
	if err := CheckAgentOperation(ctx, auths...); err != nil {
		return err
	}
	return gwcompat.Check(ctx)
}

func (f *agentOperationFence) check() error {
	c := f.identity.core
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now().UTC()
	if err := c.checkIdentityLocked(f.identity, now); err != nil {
		return err
	}
	s := c.active[f.identity.ID()]
	for _, auth := range f.auths {
		if auth == nil || s == nil || s.id != auth.SessionID || !now.Before(s.deadline) || now.Before(s.minLeafStart) {
			return ErrAccessDenied
		}
		g := s.grants[auth.GrantID]
		if g == nil || g.ctx != auth.Ctx || !c.isGrantLiveLocked(g, now) {
			return ErrAccessDenied
		}
	}
	return nil
}

// BindRequestCancellation orders cancellation of an upstream request against
// revocation of this grant, including when another grant owns the context.
func (a *AuthorizationResult) BindRequestCancellation(cancel context.CancelFunc) (func(), error) {
	c := a.core
	if c == nil {
		return nil, ErrAccessDenied
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.sessionsByID[a.SessionID]
	now := c.now().UTC()
	if s == nil || !now.Before(s.deadline) {
		return nil, ErrAccessDenied
	}
	g := s.grants[a.GrantID]
	if g == nil || g.ctx != a.Ctx || !c.isGrantLiveLocked(g, now) {
		return nil, ErrAccessDenied
	}
	if g.requestCancels == nil {
		g.requestCancels = make(map[*context.CancelFunc]struct{})
	}
	g.requestCancels[&cancel] = struct{}{}
	return func() {
		c.mu.Lock()
		delete(g.requestCancels, &cancel)
		c.mu.Unlock()
	}, nil
}
