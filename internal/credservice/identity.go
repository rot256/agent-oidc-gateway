package credservice

import (
	"container/list"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/enroll"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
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
	core                *memoryCore
	peer                enroll.Peer
	coreVersion         uint64
	enrollmentVersion   uint64
	enrollmentExpiresAt time.Time
}

// ErrCertificateExpired reports that the presented client certificate is
// outside its validity period. It wraps ErrInvalidSession.
var ErrCertificateExpired = fmt.Errorf("%w: certificate outside its validity period", ErrInvalidSession)

var errCertificateValidity = ErrCertificateExpired

// errNoAuthoritySlot reports that a current identity holds no authority slot
// yet. Only this error, never another ErrInvalidSession, lets standing access
// start a slot: the identity itself has passed checkIdentityLocked.
var errNoAuthoritySlot = fmt.Errorf("%w: no authority slot", ErrInvalidSession)

type identityReset struct {
	peer    enroll.Peer
	version uint64
}

type observedLeaf struct {
	principal agentpki.SealedPrincipal
	minStart  time.Time
	maxExpiry time.Time
}

func (i Identity) principal() agentpki.SealedPrincipal {
	return i.peer.Principal()
}

func (i Identity) ID() string { return i.principal().ID() }

func (i Identity) Client() string { return i.principal().Client() }

func (i Identity) BranchPrefix() agentpki.BranchPrefix { return i.principal().BranchPrefix() }

// AgentTLSOptions supplies the live client CA pool to both TLS listener paths.
func (m *Manager) AgentTLSOptions() tlsutil.AgentTLSOptions {
	return tlsutil.AgentTLSOptions{ClientCAs: m.enrollment.ClientCAPool, CheckLeaf: m.enrollment.CheckLeaf}
}

// Admit derives core authority from the verified peer on this request.
func (m *Manager) Admit(r *http.Request) (Identity, error) {
	identity, _, err := m.admit(r, false, false)
	return identity, err
}

// Capture the operation fence under the same lock as identity admission.
// No request body or provider lookup may run before this capture.
func (m *Manager) admit(r *http.Request, fenced, countSubmission bool) (Identity, *requestFence, error) {
	if r == nil {
		return m.admitTLS(context.Background(), nil, fenced, countSubmission)
	}
	if !hasVerifiedClientCert(r) {
		return Identity{}, nil, &enroll.APIError{
			Status:  http.StatusUnauthorized,
			Code:    errcode.Unauthorized,
			Message: "verified client certificate is required",
		}
	}
	return m.admitTLS(r.Context(), r.TLS, fenced, countSubmission)
}

func (m *Manager) admitTLS(ctx context.Context, state *tls.ConnectionState, fenced, countSubmission bool) (Identity, *requestFence, error) {
	c, err := m.getCore()
	if err != nil {
		return Identity{}, nil, err
	}
	var identity Identity
	var fence *requestFence
	var hasAudit bool
	err = m.enrollment.AdmitTLS(state, func(peer enroll.Peer) error {
		c.mu.Lock()
		defer func() {
			hasAudit = c.enqueuePendingAuditLocked()
			c.mu.Unlock()
		}()
		p := peer.Principal()
		i := Identity{
			core: c, peer: peer, coreVersion: c.resetVersion,
			enrollmentVersion: c.identityResets[p.ID()].version,
		}
		now := c.now().UTC()
		if err := c.checkIdentityLocked(i, now); err != nil {
			return err
		}
		i.enrollmentExpiresAt = c.identityDeadlineLocked(p, now)
		if gwcompat.Check(ctx) == nil {
			c.observeLeafLocked(p, p.NotBefore(), p.NotAfter(), now)
		}
		identity = i
		if fenced {
			fence, err = c.captureRequestFenceLocked(i.ID(), i.peer, countSubmission)
			return err
		}
		return nil
	})
	if hasAudit {
		c.audit.drain()
	}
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
	if c.isClosedLocked() {
		return ErrClosed
	}
	if i.core != c {
		return ErrInvalidSession
	}
	if !i.peer.AuthorityAvailable() {
		if i.peer.AuthorityClosed() {
			return ErrClosed
		}
		if i.peer.AuthorityFenced() {
			return ErrStoreFenced
		}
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

// Keep server-owned state attached to the enrollment across rotation.
// Previously admitted requests keep their original peer and must revalidate it.
func (c *memoryCore) observeRotationLocked(peer enroll.Peer, now time.Time) {
	p := peer.Principal()
	id := p.ID()
	if slot := c.active[id]; slot != nil && slot.principal.LeafSPKIDigest() != p.LeafSPKIDigest() {
		slot.peer, slot.principal = peer, p
		// Do not revive an expired session if the timer is still queued.
		if c.pruneSessionLocked(slot, now) {
			slot.minLeafStart, slot.maxLeafExpiry = p.NotBefore(), p.NotAfter()
			slot.deadline = earliestDeadline(p.NotAfter(), c.identityDeadlineLocked(p, now))
			c.scheduleSlotExpiryLocked(slot, now)
			c.approvalsDirty.Store(true)
		}
	}
	if st := c.identities[id]; st != nil {
		st.peer, st.principal = peer, p
	}
	if st, ok := c.awsSourceIPs[id]; ok {
		st.peer, st.principal = peer, p
		c.awsSourceIPs[id] = st
	}
	if st, ok := c.identityResets[id]; ok {
		st.peer = peer
		c.identityResets[id] = st
	}

	if obs, ok := c.observedLeaves[id]; ok && obs.principal.LeafSPKIDigest() != p.LeafSPKIDigest() {
		delete(c.observedLeaves, id)
	}
	c.observeLeafLocked(p, p.NotBefore(), p.NotAfter(), now)
}

func (c *memoryCore) observeLeafLocked(p agentpki.SealedPrincipal, notBefore, notAfter, now time.Time) {
	id := p.ID()
	deadline := c.identityDeadlineLocked(p, now)
	if !now.Before(deadline) {
		delete(c.observedLeaves, id)
		if s := c.active[id]; s != nil {
			c.endSlotLocked(s, reasonIdentityAuthorityExpired, now)
		}
		c.clearIdentityHistoryLocked(id)
		return
	}
	obs := c.observedLeaves[id]
	if obs.maxExpiry.IsZero() || !now.Before(obs.maxExpiry) {
		obs = observedLeaf{principal: p, minStart: notBefore, maxExpiry: notAfter}
	} else {
		if notBefore.Before(obs.minStart) {
			obs.minStart = notBefore
		}
		if notAfter.After(obs.maxExpiry) {
			obs.principal = p
			obs.maxExpiry = notAfter
		}
	}
	if c.observedLeaves == nil {
		c.observedLeaves = make(map[string]observedLeaf)
	}
	c.observedLeaves[id] = obs

	s := c.active[id]
	if s == nil || !c.pruneSessionLocked(s, now) {
		return
	}
	// The observed leaf and the active interval both cover now.
	if obs.minStart.Before(s.minLeafStart) {
		s.minLeafStart = obs.minStart
	}
	if obs.maxExpiry.After(s.maxLeafExpiry) {
		c.approvalsDirty.Store(true)
		s.maxLeafExpiry = obs.maxExpiry
		s.deadline = earliestDeadline(s.maxLeafExpiry, deadline)
		c.scheduleSlotExpiryLocked(s, now)
	}
}

func (c *memoryCore) observedLeafWindowLocked(p agentpki.SealedPrincipal, now time.Time) (minStart, maxExpiry time.Time) {
	minStart, maxExpiry = p.NotBefore(), p.NotAfter()
	if obs, ok := c.observedLeaves[p.ID()]; ok && now.Before(obs.maxExpiry) {
		if obs.minStart.Before(minStart) {
			minStart = obs.minStart
		}
		if obs.maxExpiry.After(maxExpiry) {
			maxExpiry = obs.maxExpiry
		}
	}
	if s := c.active[p.ID()]; s != nil && c.pruneSessionLocked(s, now) {
		if s.minLeafStart.Before(minStart) {
			minStart = s.minLeafStart
		}
		if s.maxLeafExpiry.After(maxExpiry) {
			maxExpiry = s.maxLeafExpiry
		}
	}
	return minStart, maxExpiry
}

func (c *memoryCore) pruneObservedLeavesLocked(now time.Time) {
	for id, obs := range c.observedLeaves {
		if !now.Before(obs.maxExpiry) || !now.Before(c.identityDeadlineLocked(obs.principal, now)) {
			delete(c.observedLeaves, id)
		}
	}
}

func (c *memoryCore) slotForIdentityLocked(i Identity, now time.Time) (*sessionState, error) {
	if err := c.checkIdentityLocked(i, now); err != nil {
		return nil, err
	}
	s := c.active[i.ID()]
	if s == nil || !c.pruneSessionLocked(s, now) {
		return nil, errNoAuthoritySlot
	}
	return s, nil
}

type slotPurpose uint8

const (
	slotForGrant slotPurpose = iota
	slotForPending
	slotForStream
)

func (c *memoryCore) clientSlotCountsLocked(client string, now time.Time) (counted, pendingOnly, streamOnly int) {
	for _, s := range c.active {
		if s.client != client || !c.pruneSessionLocked(s, now) {
			continue
		}
		if !s.countedSlot {
			streamOnly++
			continue
		}
		counted++
		if len(s.grants) == 0 && len(s.pending) > 0 {
			pendingOnly++
		}
	}
	return counted, pendingOnly, streamOnly
}

func pendingSlotCap(limit int) int {
	if limit >= 2 {
		return limit / 2
	}
	return limit
}

func (c *memoryCore) checkSlotCapacityLocked(client string, purpose slotPurpose, now time.Time) error {
	limit := c.cfg.Clients[client].SessionLimit()
	counted, pendingOnly, streamOnly := c.clientSlotCountsLocked(client, now)
	switch purpose {
	case slotForStream:
		// Zero-grant stream slots have their own bounded pool so they never
		// consume max-sessions capacity reserved for grants and pending requests.
		if streamOnly >= limit {
			return ErrActiveIdentityLimit
		}
	case slotForPending:
		// Reserve at least half of max-sessions (when limit >= 2) exclusively
		// for identities with approved grants.
		if counted >= limit || pendingOnly >= pendingSlotCap(limit) {
			return ErrActiveIdentityLimit
		}
	default:
		if counted >= limit {
			return ErrActiveIdentityLimit
		}
	}
	return nil
}

func (c *memoryCore) checkPendingCapLocked(client string, now time.Time) error {
	limit := c.cfg.Clients[client].SessionLimit()
	_, pendingOnly, _ := c.clientSlotCountsLocked(client, now)
	if pendingOnly >= pendingSlotCap(limit) {
		return ErrActiveIdentityLimit
	}
	return nil
}

func (c *memoryCore) startSlotLocked(i Identity, now time.Time, purpose slotPurpose) (*sessionState, error) {
	p := i.principal()
	client := p.Client()
	if err := c.checkSlotCapacityLocked(client, purpose, now); err != nil {
		return nil, err
	}
	generation, err := generateRandomID("")
	if err != nil {
		return nil, err
	}
	minLeafStart, maxLeafExpiry := c.observedLeafWindowLocked(p, now)
	ctx, cancel := context.WithCancel(c.baseCtx)
	s := &sessionState{
		approvalsDirty: &c.approvalsDirty, id: generation, principal: p, peer: i.peer, client: client,
		countedSlot: purpose != slotForStream, createdAt: now,
		minLeafStart: minLeafStart, maxLeafExpiry: maxLeafExpiry,
		deadline: earliestDeadline(maxLeafExpiry, c.identityDeadlineLocked(p, now)),
		ctx:      ctx, cancel: cancel, grants: make(map[string]*grantState),
		pending: make(map[string]*pendingRequest),
	}
	s.lastUsedAt.record(now)
	c.active[p.ID()] = s
	c.sessionsByID[generation] = s
	c.queueInfoLocked("identity_authority_started", "session", s.id, "principal_id", p.ID(), "client", s.client)
	c.scheduleSlotExpiryLocked(s, now)
	return s, nil
}

func (c *memoryCore) scheduleSlotExpiryLocked(s *sessionState, now time.Time) {
	if s.expiryTimer != nil {
		s.expiryTimer.Stop()
	}
	s.expiryTimer = time.AfterFunc(max(0, s.deadline.Sub(now)), func() {
		c.mu.Lock()
		defer c.unlock()
		if c.closed {
			return
		}
		now := c.now().UTC()
		if c.active[s.principal.ID()] == s && c.pruneSessionLocked(s, now) {
			c.scheduleSlotExpiryLocked(s, now)
		}
	})
}

func (c *memoryCore) endSlotLocked(s *sessionState, reason terminalReason, now time.Time) {
	if s.expiryTimer != nil {
		s.expiryTimer.Stop()
	}
	c.cancelSessionPendingLocked(s, reason, now)
	c.revokeAllSessionIntentsLocked(s)
	for _, g := range s.grants {
		c.revokeGrantLocked(g)
	}
	s.cancel()
	delete(c.sessionsByID, s.id)
	delete(c.active, s.principal.ID())
	c.queueInfoLocked("identity_authority_ended", "session", s.id, "principal_id", s.principal.ID(), "client", s.client, "reason", reason.String())
}

func (c *memoryCore) resetPrincipalAdmissionsLocked(id string, peer enroll.Peer) {
	c.fenceRequestsLocked(id)
	c.identityResets[id] = identityReset{peer: peer, version: c.identityResets[id].version + 1}
}

func (c *memoryCore) resetSlotLocked(s *sessionState, reason terminalReason, now time.Time) {
	c.resetPrincipalAdmissionsLocked(s.principal.ID(), s.peer)
	c.endSlotLocked(s, reason, now)
}

func (c *memoryCore) principalPeerLocked(id string) (enroll.Peer, bool) {
	if s := c.active[id]; s != nil {
		return s.peer, true
	}
	if f := c.operations[id]; f != nil {
		return f.peer, true
	}
	if state := c.identities[id]; state != nil {
		return state.peer, true
	}
	return enroll.Peer{}, false
}

// revokePrincipalLocked ends sessions, grants, pending requests and streams
// and clears add history under the same admission fence. Values stored with
// bx tokenize remain available to the owner.
func (c *memoryCore) revokePrincipalLocked(id string, peer enroll.Peer, reason terminalReason, now time.Time) {
	c.resetPrincipalAdmissionsLocked(id, peer)
	if s := c.active[id]; s != nil {
		c.endSlotLocked(s, reason, now)
	}
	c.clearIdentityHistoryLocked(id)
	delete(c.observedLeaves, id)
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

// revokeEveryoneLocked ends every identity's authority (Revoke All). What
// agents stored with gw tokenize stays stored.
func (c *memoryCore) revokeEveryoneLocked(reason terminalReason, now time.Time) {
	c.resetAdmissionsLocked()
	for _, s := range c.active {
		c.endSlotLocked(s, reason, now)
	}
	c.clearAllHistoryLocked()
	clear(c.observedLeaves)
}

// retireAllLocked ends live authority and wipes decrypted secret values.
func (c *memoryCore) retireAllLocked(reason terminalReason, now time.Time) {
	// Retiring live sessions is not an operator revocation. Keep the last
	// saved human decisions for the next unlock, including on an enrollment lock.
	c.approvals = nil
	c.revokeEveryoneLocked(reason, now)
	c.clearAllStoredLocked()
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
	c.pruneObservedLeavesLocked(now)
	c.pruneExpiredIdentitiesLocked(now)
	for entry := c.terminal.Front(); entry != nil; {
		next := entry.Next()
		pr := entry.Value.(*pendingRequest)
		if c.pendingPastGraceLocked(pr, now) {
			c.removeTerminalLocked(pr)
		}
		entry = next
	}
	for entry := c.records.Front(); entry != nil; {
		next := entry.Next()
		rec := entry.Value.(*requestRecord)
		if c.recordPastGraceLocked(rec, now) {
			c.removeRecordLocked(rec)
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
	client := c.terminalByClient[pr.identity.Client]
	if client == nil {
		client = list.New()
		if c.terminalByClient == nil {
			c.terminalByClient = make(map[string]*list.List)
		}
		c.terminalByClient[pr.identity.Client] = client
	}
	pr.terminalEntry = c.terminal.PushBack(pr)
	pr.identityEntry = identity.PushBack(pr)
	pr.clientEntry = client.PushBack(pr)
	if identity.Len() > maxTerminalPerIdentity {
		c.removeTerminalLocked(identity.Front().Value.(*pendingRequest))
	}
	clientCap := max(maxTerminalPerIdentity, maxTerminalRequests/max(1, len(c.cfg.Clients)))
	if client.Len() > clientCap {
		c.removeTerminalLocked(client.Front().Value.(*pendingRequest))
	}
	if c.terminal.Len() > maxTerminalRequests {
		c.removeTerminalLocked(c.terminal.Front().Value.(*pendingRequest))
	}
}

func (c *memoryCore) removeTerminalLocked(pr *pendingRequest) {
	if identity := c.terminalByID[pr.principalID]; identity != nil && pr.identityEntry != nil {
		identity.Remove(pr.identityEntry)
		if identity.Len() == 0 {
			delete(c.terminalByID, pr.principalID)
		}
	}
	if client := c.terminalByClient[pr.identity.Client]; client != nil && pr.clientEntry != nil {
		client.Remove(pr.clientEntry)
		if client.Len() == 0 {
			delete(c.terminalByClient, pr.identity.Client)
		}
	}
	if pr.terminalEntry != nil {
		c.terminal.Remove(pr.terminalEntry)
	}
	pr.identityEntry = nil
	pr.clientEntry = nil
	pr.terminalEntry = nil
	if c.pendingByID[pr.id] == pr {
		delete(c.pendingByID, pr.id)
	}
}

// identityState holds an identity's newest add record and most recent pending
// approval unit outside the bounded history FIFO. Its count is bounded by live
// enrollments and entries are deleted on revocation or enrollment expiry.
type identityState struct {
	principal agentpki.SealedPrincipal
	peer      enroll.Peer
	latest    *requestRecord
	pending   *pendingRequest
}

func (c *memoryCore) recordPastGraceLocked(rec *requestRecord, now time.Time) bool {
	if rec.pending == nil {
		return !now.Before(rec.createdAt.Add(c.terminalGrace))
	}
	return c.pendingPastGraceLocked(rec.pending, now)
}

func (c *memoryCore) retainRecordLocked(rec *requestRecord) {
	identity := c.recordsByIdentity[rec.principalID]
	if identity == nil {
		identity = list.New()
		if c.recordsByIdentity == nil {
			c.recordsByIdentity = make(map[string]*list.List)
		}
		c.recordsByIdentity[rec.principalID] = identity
	}
	if c.recordsByID == nil {
		c.recordsByID = make(map[string]*requestRecord)
	}
	c.recordsByID[rec.id] = rec
	rec.recordEntry = c.records.PushBack(rec)
	rec.identityEntry = identity.PushBack(rec)
	for identity.Len() > maxTerminalPerIdentity {
		c.removeRecordLocked(identity.Front().Value.(*requestRecord))
	}
	for c.records.Len() > maxTerminalRequests {
		c.removeRecordLocked(c.records.Front().Value.(*requestRecord))
	}
}

func (c *memoryCore) removeRecordLocked(rec *requestRecord) {
	if identity := c.recordsByIdentity[rec.principalID]; identity != nil && rec.identityEntry != nil {
		identity.Remove(rec.identityEntry)
		if identity.Len() == 0 {
			delete(c.recordsByIdentity, rec.principalID)
		}
	}
	if rec.recordEntry != nil {
		c.records.Remove(rec.recordEntry)
	}
	rec.identityEntry = nil
	rec.recordEntry = nil
	if c.recordsByID[rec.id] == rec {
		delete(c.recordsByID, rec.id)
	}
}

func (c *memoryCore) setLatestLocked(identity Identity, rec *requestRecord) {
	owner := rec.principalID
	st := c.identities[owner]
	if st == nil {
		st = &identityState{}
		c.identities[owner] = st
	}
	if st.latest != nil {
		delete(c.latestByID, st.latest.id)
	}
	st.principal = identity.principal()
	st.peer = identity.peer
	st.latest = rec
	c.latestByID[rec.id] = rec
	if rec.pending != nil {
		st.pending = rec.pending
	}
}

func (c *memoryCore) clearIdentityHistoryLocked(principalID string) {
	if records := c.recordsByIdentity[principalID]; records != nil {
		for e := records.Front(); e != nil; {
			next := e.Next()
			c.removeRecordLocked(e.Value.(*requestRecord))
			e = next
		}
	}
	if st := c.identities[principalID]; st != nil {
		delete(c.latestByID, st.latest.id)
		delete(c.identities, principalID)
	}
	delete(c.awsSourceIPs, principalID)
	if term := c.terminalByID[principalID]; term != nil {
		for e := term.Front(); e != nil; {
			next := e.Next()
			c.removeTerminalLocked(e.Value.(*pendingRequest))
			e = next
		}
	}
}

func (c *memoryCore) clearAllHistoryLocked() {
	clear(c.pendingByID)
	c.terminal.Init()
	clear(c.terminalByID)
	clear(c.terminalByClient)
	c.records.Init()
	clear(c.recordsByID)
	clear(c.recordsByIdentity)
	clear(c.identities)
	clear(c.awsSourceIPs)
	clear(c.latestByID)
}

func (c *memoryCore) pruneExpiredIdentitiesLocked(now time.Time) {
	for id, st := range c.identities {
		if !now.Before(c.identityDeadlineLocked(st.principal, now)) || !st.peer.CurrentEnrollment() {
			c.clearIdentityHistoryLocked(id)
		}
	}
	for id, st := range c.awsSourceIPs {
		if !now.Before(c.identityDeadlineLocked(st.principal, now)) || !st.peer.CurrentEnrollment() {
			c.clearIdentityHistoryLocked(id)
		}
	}
}

func (c *memoryCore) Authorize(ctx context.Context, identity Identity, pair grants.Pair) (*AuthorizationResult, error) {
	return c.authorizeWithRepo(ctx, []grants.Pair{pair}, authoritySource{
		find: func(now time.Time) (*sessionState, error) {
			s, err := c.slotForIdentityLocked(identity, now)
			if errors.Is(err, ErrInvalidSession) && c.checkIdentityLocked(identity, now) == nil {
				// A current agent without a live slot holds no grants at all:
				// name the pair it lacks.
				return nil, fmt.Errorf("%w: %w", err, c.principalMissingGrantLocked(identity.principal(), []grants.Pair{pair}))
			}
			return s, err
		},
		identity: &identity,
	}, false)
}

func (c *memoryCore) ReleaseAccess(_ context.Context, identity Identity) error {
	c.mu.Lock()
	defer c.unlock()
	now := c.now().UTC()
	s, err := c.slotForIdentityLocked(identity, now)
	if err != nil {
		return err
	}
	c.resetSlotLocked(s, reasonReleasedByIdentity, now)
	return nil
}
