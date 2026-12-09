package credservice

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
	"github.com/rot256/agent-oidc-gateway/internal/requestid"
)

const maxRequestPage = 100
const maxRequestWait = 60 * time.Second

var (
	errPollLimit = errors.New("too many status calls waiting for this identity")
	errCursor    = errors.New("invalid cursor")
)

type requestView struct {
	RequestID      string              `json:"request_id"`
	Status         RequestState        `json:"status"`
	ApprovalURL    string              `json:"approval_url,omitempty"`
	CreatedAt      time.Time           `json:"created_at"`
	ExpiresAt      time.Time           `json:"expires_at"`
	TerminalAt     *time.Time          `json:"terminal_at,omitzero"`
	TerminalReason string              `json:"terminal_reason,omitempty"`
	Pairs          []RequestPairResult `json:"pairs"`
}

type requestPage struct {
	Requests   []requestView `json:"requests"`
	NextCursor string        `json:"next_cursor,omitempty"`
}

func (c *memoryCore) recordPairResultsLocked(s *sessionState, rec *requestRecord, now time.Time) []RequestPairResult {
	var pr *pendingRequest
	var pendingSpecs []pairWithSpec
	if rec.pending != nil {
		pr = rec.pending
		if pr.state == RequestPending {
			pendingSpecs = c.approvalSpecsLocked(pr, s, now)
		} else {
			pendingSpecs = pr.pairSpecs
		}
	}
	findPendingSpec := func(pair grants.Pair) (pairWithSpec, bool) {
		for _, ps := range pendingSpecs {
			if ps.pair == pair {
				return ps, true
			}
		}
		return pairWithSpec{}, false
	}

	out := make([]RequestPairResult, len(rec.entries))
	for i, entry := range rec.entries {
		disposition := entry.kind.String()
		outcome := entry.outcome
		if outcome == "" {
			outcome = "new"
		}
		switch entry.kind {
		case pairEntryAuto, pairEntryHeld:
			if entry.grantID != "" && s != nil {
				if g := s.grants[entry.grantID]; g != nil && c.isGrantLiveLocked(g, now) {
					res := c.liveGrantResultLocked(s, g, entry.spec.pair)
					res.Disposition = disposition
					res.Outcome = outcome
					out[i] = res
					continue
				}
			}
			res := pairResult(entry.spec)
			res.RepoFullName, res.RepoID = entry.repoBinding.slug, entry.repoBinding.id
			res.Disposition = disposition
			res.Outcome = outcome
			res.GrantID = entry.grantID
			out[i] = res

		case pairEntryPending:
			ps := entry.spec
			if linked, ok := findPendingSpec(entry.spec.pair); ok {
				ps = linked
			}
			if pr != nil && pr.state == RequestApproved && ps.approvedGrantID != "" && s != nil {
				if g := s.grants[ps.approvedGrantID]; g != nil && c.isGrantLiveLocked(g, now) {
					res := c.liveGrantResultLocked(s, g, ps.pair)
					res.Disposition = disposition
					res.Outcome = outcome
					out[i] = res
					continue
				}
			}
			res := pairResult(ps)
			b := entry.repoBinding
			if pr != nil {
				if pb, ok := pr.repoBindings[repoSlug(ps.pair)]; ok && (pb.id > 0 || pb.slug != "") {
					b = pb
				}
			}
			res.RepoFullName, res.RepoID = b.slug, b.id
			res.Disposition = disposition
			res.Outcome = outcome
			if pr != nil {
				switch pr.state {
				case RequestPending:
					res.RemainingRedemptions = c.liveRawRemainingLocked(s, ps.pair, now)
				case RequestApproved:
					res.GrantID = ps.approvedGrantID
				}
			}
			out[i] = res
		}
	}
	return out
}

func (c *memoryCore) viewRecordLocked(rec *requestRecord) requestView {
	s := c.active[rec.principalID]
	now := c.now().UTC()
	if s != nil && !now.Before(s.deadline) {
		s = nil
	}
	view := requestView{
		RequestID: rec.id,
		CreatedAt: rec.createdAt,
	}
	if rec.pending == nil {
		view.Status = RequestApproved
		view.ExpiresAt = rec.createdAt
		view.TerminalAt = deadlinePointer(rec.createdAt)
	} else {
		pr := rec.pending
		view.Status = pr.state
		view.ExpiresAt = pr.expiresAt
		view.TerminalAt = deadlinePointer(pr.terminalAt)
		view.TerminalReason = pr.reason
		if pr.state == RequestPending {
			view.ApprovalURL = c.approvalURLLocked(pr.id)
		}
	}
	view.Pairs = c.recordPairResultsLocked(s, rec, now)
	return view
}

func (c *memoryCore) findRecordLocked(id string, now time.Time) *requestRecord {
	rec := c.recordsByID[id]
	if rec == nil {
		return nil
	}
	if rec.pending != nil && rec.pending.state == RequestPending && !now.Before(rec.pending.expiresAt) {
		c.expirePendingIfDueLocked(rec.pending, now)
		if s := c.sessionsByID[rec.pending.sessionID]; s != nil {
			c.pruneSessionLocked(s, now)
		}
	}
	if c.recordPastGraceLocked(rec, now) {
		c.removeRecordLocked(rec)
		return nil
	}
	return rec
}

func validHandle(s string) bool {
	if len(s) != 64 || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func (c *memoryCore) requestStatus(ctx context.Context, identity Identity, id string, wait time.Duration) (requestView, error) {
	owner := identity.ID()
	c.mu.Lock()
	defer c.unlock()
	now := c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		return requestView{}, err
	}
	rec := c.recordsByID[id]
	if rec == nil || rec.principalID != owner {
		return requestView{}, ErrRequestNotFound
	}
	rec = c.findRecordLocked(id, now)
	if rec == nil {
		return requestView{}, ErrRequestNotFound
	}
	if err := gwcompat.Check(ctx); err != nil {
		return requestView{}, err
	}
	if s := c.active[owner]; s != nil && rec.pending != nil && rec.pending.state == RequestPending {
		c.pruneSessionLocked(s, now)
	}
	if wait == 0 || rec.pending == nil || rec.pending.state != RequestPending {
		return c.viewRecordLocked(rec), nil
	}
	if c.polls[owner] >= 2 {
		return requestView{}, errPollLimit
	}
	c.polls[owner]++
	defer func() {
		c.polls[owner]--
		if c.polls[owner] == 0 {
			delete(c.polls, owner)
		}
	}()

	p := identity.principal()
	wait = min(wait, p.NotAfter().Sub(now), c.identityDeadlineLocked(p, now).Sub(now), rec.pending.expiresAt.Sub(now))
	timer := time.NewTimer(max(0, wait))
	defer timer.Stop()
	orig := rec
	changed, done := c.admissionsChanged, rec.pending.done
	var slotEnded <-chan struct{}
	if s := c.active[owner]; s != nil {
		slotEnded = s.ctx.Done()
	}
	c.unlock()
	select {
	case <-done:
	case <-changed:
	case <-slotEnded:
	case <-timer.C:
	case <-ctx.Done():
	}
	c.mu.Lock()
	if err := ctx.Err(); err != nil {
		return requestView{}, err
	}
	now = c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		return requestView{}, err
	}
	if orig.pending != nil && orig.pending.state == RequestPending && !now.Before(orig.pending.expiresAt) {
		c.expirePendingIfDueLocked(orig.pending, now)
		if s := c.sessionsByID[orig.pending.sessionID]; s != nil {
			c.pruneSessionLocked(s, now)
		}
	}
	if s := c.active[owner]; s != nil && orig.pending != nil && orig.pending.state == RequestPending {
		c.pruneSessionLocked(s, now)
	}
	return c.viewRecordLocked(orig), nil
}

func encodeCursor(rec *requestRecord) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatUint(rec.seq, 10) + "/" + rec.id))
}

func decodeCursor(cursor string) (uint64, error) {
	if len(cursor) > 160 {
		return 0, errCursor
	}
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return 0, errCursor
	}
	seqStr, id, ok := strings.Cut(string(raw), "/")
	if !ok || !requestid.Valid(id) {
		return 0, errCursor
	}
	seq, err := strconv.ParseUint(seqStr, 10, 64)
	if err != nil || seq == 0 {
		return 0, errCursor
	}
	return seq, nil
}

func (c *memoryCore) listRequests(ctx context.Context, identity Identity, limit int, cursor string) (requestPage, error) {
	var afterSeq uint64
	if cursor != "" {
		var err error
		afterSeq, err = decodeCursor(cursor)
		if err != nil {
			return requestPage{}, err
		}
	}
	c.mu.Lock()
	defer c.unlock()
	now := c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		return requestPage{}, err
	}
	if err := gwcompat.Check(ctx); err != nil {
		return requestPage{}, err
	}
	if s := c.active[identity.ID()]; s != nil {
		c.pruneSessionLocked(s, now)
	}
	page := requestPage{Requests: make([]requestView, 0)}
	if records := c.recordsByIdentity[identity.ID()]; records != nil {
		var last *requestRecord
		for e := records.Back(); e != nil; {
			prev := e.Prev()
			rec := e.Value.(*requestRecord)
			if rec.pending != nil && rec.pending.state == RequestPending && !now.Before(rec.pending.expiresAt) {
				c.expirePendingIfDueLocked(rec.pending, now)
			}
			if c.recordPastGraceLocked(rec, now) {
				c.removeRecordLocked(rec)
				e = prev
				continue
			}
			if afterSeq != 0 && rec.seq >= afterSeq {
				e = prev
				continue
			}
			if len(page.Requests) == limit {
				page.NextCursor = encodeCursor(last)
				break
			}
			last = rec
			page.Requests = append(page.Requests, c.viewRecordLocked(rec))
			e = prev
		}
	}
	return page, nil
}
