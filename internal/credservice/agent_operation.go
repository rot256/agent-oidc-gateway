package credservice

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

// AgentOperation runs a registered typed POST after mTLS identity admission.
type AgentOperation func(http.ResponseWriter, *http.Request, Identity) int

// GrantNeed names a missing grant when its target can be safely disclosed.
type GrantNeed = grantNeed

// AgentProblem describes a provider error using only agent-safe data.
type AgentProblem struct {
	Status  int
	Code    string
	Message string
	Need    []GrantNeed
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
		deadline := earliestDeadline(time.Now().Add(25*time.Second), identity.principal().NotAfter())
		ctx, cancel := context.WithDeadline(r.Context(), deadline)
		defer cancel()
		fence := &agentOperationFence{identity: identity}
		ctx = context.WithValue(ctx, agentOperationFenceKey{}, fence)
		respondError := func(err error) int {
			// Provider operations may see no active authority slot for a valid
			// enrolled peer. Report missing grants, not an inactive enrollment.
			if errors.Is(err, ErrInvalidSession) && !errors.Is(err, errCertificateValidity) {
				if check := identity.checkCurrent(); check == nil {
					err = ErrAccessDenied
				} else {
					err = check
				}
			}
			p := classify(in, err)
			if p.Status == 0 {
				return writeOperationError(w, err)
			}
			return writeControlProblem(w, p.Status, apiProblem{Code: p.Code, Message: p.Message, Need: p.Need})
		}
		out, err := run(ctx, identity, in)
		if err != nil {
			return respondError(err)
		}
		body, err := json.Marshal(out)
		if err != nil {
			return writeOperationError(w, err)
		}
		if int64(len(body)) > maxResult {
			return writeControlError(w, http.StatusBadGateway, "result_too_large", "The GitHub result exceeds the gateway limit.", nil)
		}
		// Publish only while the exact grants backing the result and the
		// request's enrollment are still authorized. The transport write can
		// block and must run outside the authority lock.
		if err := fence.check(); err != nil {
			return respondError(err)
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
// Its last successful set is rechecked before releasing the encoded result.
// Provider calls that do not originate from an agent operation are unchanged.
func CheckAgentOperation(ctx context.Context, auths ...*AuthorizationResult) error {
	f, ok := ctx.Value(agentOperationFenceKey{}).(*agentOperationFence)
	if !ok {
		return nil
	}
	f.auths = append(f.auths[:0], auths...)
	return f.check()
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
		if g == nil || g.ctx != auth.Ctx || !c.isGrantLiveLocked(g, now) || !c.approvalStillAllowed(c.cfg, g.approval()) {
			return ErrAccessDenied
		}
	}
	return nil
}
