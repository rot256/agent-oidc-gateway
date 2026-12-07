package credservice

import (
	"container/list"
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/enroll"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

const (
	maxTerminalPerIdentity = 128
	maxTerminalRequests    = 16384
)

// Identity binds an authenticated peer to the core and its authority revision.
// The zero value and identities from other cores carry no authority.
type Identity struct {
	core              *memoryCore
	peer              enroll.Peer
	coreVersion       uint64
	enrollmentVersion uint64
}

var errCertificateValidity = fmt.Errorf("%w: certificate outside its validity period", ErrInvalidSession)

type identityReset struct {
	peer    enroll.Peer
	version uint64
}

func (i Identity) principal() agentpki.SealedPrincipal {
	return i.peer.Principal()
}

func (i Identity) ID() string { return i.principal().ID() }

func (i Identity) BranchPrefix() agentpki.BranchPrefix { return i.principal().BranchPrefix() }

// AgentTLSOptions supplies the live client CA pool to both TLS listener paths.
func (m *Manager) AgentTLSOptions() tlsutil.AgentTLSOptions {
	return tlsutil.AgentTLSOptions{ClientCAs: m.enrollment.ClientCAPool}
}

// Admit derives core authority from the verified peer on this request.
func (m *Manager) Admit(r *http.Request) (Identity, error) {
	identity, _, err := m.admit(r, false, false)
	return identity, err
}

// Capture the operation fence under the same lock as identity admission.
// No request body or provider lookup may run before this capture.
func (m *Manager) admit(r *http.Request, fenced, countSubmission bool) (Identity, *requestFence, error) {
	c, err := m.getCore()
	if err != nil {
		return Identity{}, nil, err
	}
	var identity Identity
	var fence *requestFence
	err = m.enrollment.Admit(r, func(peer enroll.Peer) error {
		c.mu.Lock()
		defer c.mu.Unlock()
		p := peer.Principal()
		i := Identity{
			core: c, peer: peer, coreVersion: c.resetVersion,
			enrollmentVersion: c.identityResets[p.ID()].version,
		}
		now := c.now().UTC()
		if err := c.checkIdentityLocked(i, now); err != nil {
			return err
		}
		if gwcompat.Check(r.Context()) == nil {
			c.observeLeafLocked(p, p.NotBefore(), p.NotAfter(), now)
		}
		identity = i
		if fenced {
			fence, err = c.captureRequestFenceLocked(i.ID(), countSubmission)
			return err
		}
		return nil
	})
	return identity, fence, err
}

func enrollmentView(p agentpki.SealedPrincipal, certificate, enrollment time.Time) IdentityView {
	return IdentityView{
		Name: p.Name(), Client: p.Client(), Fingerprint: p.LeafSPKIDigest(), KeyType: p.KeyType(),
		EnrolledAt: p.EnrolledAt(), CertificateExpires: certificate, EnrollmentExpires: enrollment,
	}
}

func (c *memoryCore) identityDeadlineLocked(p agentpki.SealedPrincipal, now time.Time) time.Time {
	client, enabled := c.cfg.Clients[p.Client()]
	if !enabled || c.cfg.AgentIdentity == nil || p.IssuerSPKIDigest() != c.issuer.SPKI ||
		now.Before(c.issuer.NotBefore) ||
		(client.IdentitiesNotBefore != nil && p.EnrolledAtUnixNano() <= client.IdentitiesNotBefore.UnixNano()) {
		return time.Time{}
	}
	return earliestDeadline(c.issuer.NotAfter, p.EnrolledAt().Add(c.cfg.AgentIdentity.EffectiveMaxIdentityAge()))
}

func (c *memoryCore) checkIdentityLocked(i Identity, now time.Time) error {
	if c.closed {
		return ErrClosed
	}
	if i.core != c {
		return ErrInvalidSession
	}
	if !i.peer.AuthorityAvailable() {
		return ErrLocked
	}
	p := i.principal()
	if now.Before(p.NotBefore()) || !now.Before(p.NotAfter()) {
		return errCertificateValidity
	}
	if !now.Before(c.identityDeadlineLocked(p, now)) || !i.peer.CurrentEnrollment() {
		return ErrInvalidSession
	}
	if i.coreVersion != c.resetVersion || i.enrollmentVersion != c.identityResets[i.ID()].version {
		return ErrConfigChanged
	}
	return nil
}

func (c *memoryCore) observeLeafLocked(p agentpki.SealedPrincipal, notBefore, notAfter, now time.Time) {
	s := c.active[p.ID()]
	if s == nil || !c.pruneSessionLocked(s, now) {
		return
	}
	deadline := c.identityDeadlineLocked(p, now)
	if !now.Before(deadline) {
		c.endSlotLocked(s, "identity_authority_expired", now)
		return
	}
	// The observed leaf and the active interval both cover now.
	if notBefore.Before(s.minLeafStart) {
		s.minLeafStart = notBefore
	}
	if notAfter.After(s.maxLeafExpiry) {
		s.maxLeafExpiry = notAfter
		s.deadline = earliestDeadline(notAfter, deadline)
		c.scheduleSlotExpiryLocked(s, now)
	}
}

func (c *memoryCore) slotForIdentityLocked(i Identity, now time.Time) (*sessionState, error) {
	if err := c.checkIdentityLocked(i, now); err != nil {
		return nil, err
	}
	s := c.active[i.ID()]
	if s == nil || !c.pruneSessionLocked(s, now) {
		return nil, ErrInvalidSession
	}
	return s, nil
}

func (c *memoryCore) startSlotLocked(i Identity, now time.Time) (*sessionState, error) {
	p := i.principal()
	client := p.Client()
	count := 0
	for _, s := range c.active {
		if s.client == client && c.pruneSessionLocked(s, now) {
			count++
		}
	}
	if count >= c.cfg.Clients[client].SessionLimit() {
		return nil, errActiveLimit
	}
	generation, err := generateRandomID("")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(c.baseCtx)
	s := &sessionState{
		id: generation, principal: p, peer: i.peer, client: client, createdAt: now,
		minLeafStart: p.NotBefore(), maxLeafExpiry: p.NotAfter(),
		deadline: earliestDeadline(p.NotAfter(), c.identityDeadlineLocked(p, now)),
		ctx:      ctx, cancel: cancel, grants: make(map[string]*grantState),
		pending: make(map[[32]byte]*pendingRequest),
	}
	s.lastUsedAt.record(now)
	c.active[p.ID()] = s
	c.sessionsByID[generation] = s
	c.log.Info("identity_authority_started", "session", s.id, "principal_id", p.ID(), "client", s.client)
	c.scheduleSlotExpiryLocked(s, now)
	return s, nil
}

func (c *memoryCore) scheduleSlotExpiryLocked(s *sessionState, now time.Time) {
	if s.expiryTimer != nil {
		s.expiryTimer.Stop()
	}
	deadline := s.deadline
	if now.Before(s.sshUntil) {
		deadline = earliestDeadline(deadline, s.sshUntil)
	}
	s.expiryTimer = time.AfterFunc(max(0, deadline.Sub(now)), func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		now := c.now().UTC()
		if c.active[s.principal.ID()] == s && c.pruneSessionLocked(s, now) {
			c.scheduleSlotExpiryLocked(s, now)
		}
	})
}

func (c *memoryCore) endSlotLocked(s *sessionState, reason string, now time.Time) {
	if s.expiryTimer != nil {
		s.expiryTimer.Stop()
	}
	c.cancelSessionPendingLocked(s, reason, now)
	for _, g := range s.grants {
		c.revokeGrantLocked(g)
	}
	s.cancel()
	delete(c.sessionsByID, s.id)
	delete(c.active, s.principal.ID())
	c.log.Info("identity_authority_ended", "session", s.id, "principal_id", s.principal.ID(), "client", s.client, "reason", reason)
}

func (c *memoryCore) resetSlotLocked(s *sessionState, reason string, now time.Time) {
	id := s.principal.ID()
	c.fenceRequestsLocked(id)
	c.identityResets[id] = identityReset{peer: s.peer, version: c.identityResets[id].version + 1}
	c.endSlotLocked(s, reason, now)
}

func (c *memoryCore) resetAdmissionsLocked() {
	c.resetVersion++
	clear(c.identityResets)
	close(c.admissionsChanged)
	c.admissionsChanged = make(chan struct{})
	for id := range c.operations {
		c.fenceRequestsLocked(id)
	}
}

func (c *memoryCore) retireAllLocked(reason string, now time.Time) {
	c.resetAdmissionsLocked()
	for _, s := range c.active {
		c.endSlotLocked(s, reason, now)
	}
}

func (c *memoryCore) expireSlotRequestsLocked(s *sessionState, now time.Time) {
	if s.nextPendingExpiry.IsZero() || now.Before(s.nextPendingExpiry) {
		return
	}
	s.nextPendingExpiry = time.Time{}
	for _, pr := range s.pending {
		c.expirePendingIfDueLocked(pr, now)
		if pr.state == RequestPending {
			s.nextPendingExpiry = earliestDeadline(s.nextPendingExpiry, pr.expiresAt)
		}
	}
}

func (c *memoryCore) pruneAllLocked(now time.Time) {
	for id, reset := range c.identityResets {
		if !reset.peer.CurrentEnrollment() {
			delete(c.identityResets, id)
		}
	}
	for _, s := range c.active {
		c.pruneSessionLocked(s, now)
	}
	for entry := c.terminal.Front(); entry != nil; {
		next := entry.Next()
		pr := entry.Value.(*pendingRequest)
		if c.pendingPastGraceLocked(pr, now) {
			c.removeTerminalLocked(pr)
		}
		entry = next
	}
}

func (c *memoryCore) retainTerminalLocked(pr *pendingRequest) {
	identity := c.terminalByID[pr.principalID]
	if identity == nil {
		identity = list.New()
		c.terminalByID[pr.principalID] = identity
	}
	pr.terminalEntry = c.terminal.PushBack(pr)
	pr.identityEntry = identity.PushBack(pr)
	if identity.Len() > maxTerminalPerIdentity {
		c.removeTerminalLocked(identity.Front().Value.(*pendingRequest))
	}
	if c.terminal.Len() > maxTerminalRequests {
		c.removeTerminalLocked(c.terminal.Front().Value.(*pendingRequest))
	}
}

func (c *memoryCore) removeTerminalLocked(pr *pendingRequest) {
	identity := c.terminalByID[pr.principalID]
	identity.Remove(pr.identityEntry)
	if identity.Len() == 0 {
		delete(c.terminalByID, pr.principalID)
	}
	c.terminal.Remove(pr.terminalEntry)
	delete(c.pendingByHash, pr.hash)
}

func (c *memoryCore) Authorize(ctx context.Context, identity Identity, pair grants.Pair) (*AuthorizationResult, error) {
	return c.authorizeWithRepo(ctx, []grants.Pair{pair}, func(now time.Time) (*sessionState, error) {
		return c.slotForIdentityLocked(identity, now)
	}, false)
}

func (c *memoryCore) ReleaseAccess(_ context.Context, identity Identity) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now().UTC()
	s, err := c.slotForIdentityLocked(identity, now)
	if err != nil {
		return err
	}
	c.resetSlotLocked(s, "released_by_identity", now)
	return nil
}
