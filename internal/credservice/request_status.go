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
	errPollLimit   = errors.New("too many status calls waiting for this identity")
	errCursor      = errors.New("invalid cursor")
	errPendingGone = errors.New("pending request is gone")
)

type requestView struct {
	RequestID         string              `json:"request_id"`
	IntentID          string              `json:"intent_id,omitempty"`
	PendingID         string              `json:"pending_id,omitempty"`
	PendingGeneration string              `json:"pending_generation,omitempty"`
	Status            RequestState        `json:"status"`
	ApprovalURL       string              `json:"approval_url,omitempty"`
	CreatedAt         time.Time           `json:"created_at"`
	ExpiresAt         time.Time           `json:"expires_at"`
	TerminalAt        *time.Time          `json:"terminal_at,omitzero"`
	TerminalReason    string              `json:"terminal_reason,omitempty"`
	Pairs             []RequestPairResult `json:"pairs"`
}

// terminalReason says why a request or identity session ended. It is the
// terminal_reason that gw status shows for a request that stopped pending
// without approval. Values exist only as the definitions below, so every
// reason Baxter sets is listed by TerminalReasons.
type terminalReason struct{ name string }

// String returns the reason as gw status shows it ("" for none).
func (r terminalReason) String() string { return r.name }

var terminalReasons []terminalReason

func defineTerminalReason(name string) terminalReason {
	r := terminalReason{name}
	terminalReasons = append(terminalReasons, r)
	return r
}

// The reasons, sorted by name.
var (
	reasonClearedByIdentity        = defineTerminalReason("cleared_by_identity")
	reasonConfigChanged            = defineTerminalReason("config_changed")
	reasonEnrollmentLocked         = defineTerminalReason("enrollment_locked")
	reasonGatewayShutdown          = defineTerminalReason("gateway_shutdown")
	reasonIdentityAuthorityEnded   = defineTerminalReason("identity_authority_ended")
	reasonIdentityAuthorityExpired = defineTerminalReason("identity_authority_expired")
	reasonIdentityRetired          = defineTerminalReason("identity_retired")
	reasonInternalError            = defineTerminalReason("internal_error")
	reasonNoActiveAuthority        = defineTerminalReason("no_active_authority")
	reasonReleasedByIdentity       = defineTerminalReason("released_by_identity")
	reasonRequestDeclined          = defineTerminalReason("request_declined")
	reasonRequestExpired           = defineTerminalReason("request_expired")
	reasonRevokedByOwner           = defineTerminalReason("revoked_by_owner")
)

// TerminalReasons returns every terminal_reason Baxter can report for a
// request, in definition order, for the agent skill's drift test.
func TerminalReasons() []string {
	out := make([]string, len(terminalReasons))
	for i, r := range terminalReasons {
		out[i] = r.name
	}
	return out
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
		disposition := entry.kind
		outcome := entry.outcome
		if outcome == "" {
			outcome = PairOutcomeNew
		}
		switch entry.kind {
		case DispositionStanding:
			res := pairResult(entry.spec)
			res.RepoFullName, res.RepoID = entry.repoBinding.slug, entry.repoBinding.id
			res.Lifetime, res.AccessDuration, res.Refresh = "", "", false
			res.Disposition = disposition
			res.Outcome = outcome
			out[i] = res

		case DispositionGrantedNow, DispositionHeld:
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

		case DispositionSentForApproval:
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
		view.PendingID = pr.id
		view.PendingGeneration = pr.generation
		if pr.intent != nil {
			view.IntentID = pr.intent.intentID
		}
		view.Status = pr.state
		view.ExpiresAt = pr.expiresAt
		view.TerminalAt = deadlinePointer(pr.terminalAt)
		view.TerminalReason = pr.reason.String()
		if pr.state == RequestPending {
			view.ApprovalURL = c.approvalURLLocked(pr.id)
		}
	}
	view.Pairs = c.recordPairResultsLocked(s, rec, now)
	return view
}

func (c *memoryCore) pendingPairResultsLocked(s *sessionState, pr *pendingRequest, now time.Time) []RequestPairResult {
	var specs []pairWithSpec
	if pr.state == RequestPending {
		specs = c.approvalSpecsLocked(pr, s, now)
	} else {
		specs = pr.pairSpecs
	}
	disposition := DispositionSentForApproval
	out := make([]RequestPairResult, len(specs))
	for i, ps := range specs {
		outcome := ps.approvedOutcome
		if outcome == "" {
			outcome = PairOutcomeNew
			if pr.state == RequestPending && s != nil {
				if held, shortfall := c.requestCoverageLocked(s, ps, now, pr.repoBindings[repoSlug(ps.pair)].id); held != nil || shortfall != nil {
					outcome = PairOutcomeExtension
				}
			}
		}
		if pr.state == RequestApproved && ps.approvedGrantID != "" && s != nil {
			if g := s.grants[ps.approvedGrantID]; g != nil && c.isGrantLiveLocked(g, now) {
				res := c.liveGrantResultLocked(s, g, ps.pair)
				res.Disposition = disposition
				res.Outcome = outcome
				out[i] = res
				continue
			}
		}
		res := pairResult(ps)
		if pb, ok := pr.repoBindings[repoSlug(ps.pair)]; ok && (pb.id > 0 || pb.slug != "") {
			res.RepoFullName, res.RepoID = pb.slug, pb.id
		}
		res.Disposition = disposition
		res.Outcome = outcome
		switch pr.state {
		case RequestPending:
			res.RemainingRedemptions = c.liveRawRemainingLocked(s, ps.pair, now)
		case RequestApproved:
			res.GrantID = ps.approvedGrantID
		}
		out[i] = res
	}
	return out
}

func (c *memoryCore) viewPendingLocked(pr *pendingRequest) requestView {
	s := c.active[pr.principalID]
	now := c.now().UTC()
	if s != nil && !now.Before(s.deadline) {
		s = nil
	}
	view := requestView{
		RequestID:         pr.id,
		PendingID:         pr.id,
		PendingGeneration: pr.generation,
		Status:            pr.state,
		CreatedAt:         pr.createdAt,
		ExpiresAt:         pr.expiresAt,
		TerminalAt:        deadlinePointer(pr.terminalAt),
		TerminalReason:    pr.reason.String(),
	}
	if pr.intent != nil {
		view.IntentID = pr.intent.intentID
	}
	if pr.state == RequestPending {
		view.ApprovalURL = c.approvalURLLocked(pr.id)
	}
	view.Pairs = c.pendingPairResultsLocked(s, pr, now)
	return view
}

func (c *memoryCore) findRecordForOwnerLocked(owner, id string, now time.Time) *requestRecord {
	if st := c.identities[owner]; st != nil && st.latest != nil && st.latest.id == id {
		rec := st.latest
		if rec.pending != nil && rec.pending.state == RequestPending && !now.Before(rec.pending.expiresAt) {
			c.expirePendingIfDueLocked(rec.pending, now)
			if s := c.sessionsByID[rec.pending.sessionID]; s != nil {
				c.pruneSessionLocked(s, now)
			}
		}
		return rec
	}
	rec := c.recordsByID[id]
	if rec == nil || rec.principalID != owner {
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

func (c *memoryCore) findPendingUnitLocked(owner, id string, now time.Time) *pendingRequest {
	if st := c.identities[owner]; st != nil && st.pending != nil && st.pending.id == id {
		pr := st.pending
		if pr.state == RequestPending && !now.Before(pr.expiresAt) {
			c.expirePendingIfDueLocked(pr, now)
			if s := c.sessionsByID[pr.sessionID]; s != nil {
				c.pruneSessionLocked(s, now)
			}
		}
		return pr
	}
	if pr := c.pendingByID[id]; pr != nil && pr.principalID == owner {
		if pr.state == RequestPending && !now.Before(pr.expiresAt) {
			c.expirePendingIfDueLocked(pr, now)
			if s := c.sessionsByID[pr.sessionID]; s != nil {
				c.pruneSessionLocked(s, now)
			}
		}
		if c.pendingPastGraceLocked(pr, now) {
			c.removeTerminalLocked(pr)
		} else {
			return pr
		}
	}
	return nil
}

func validHandle(s string) bool {
	if len(s) != 64 || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func (c *memoryCore) waitPendingLocked(ctx context.Context, identity Identity, pr *pendingRequest, wait time.Duration, now time.Time) error {
	owner := identity.ID()
	if s := c.active[owner]; s != nil && pr != nil && pr.state == RequestPending {
		c.pruneSessionLocked(s, now)
	}
	if wait == 0 || pr == nil || pr.state != RequestPending {
		return nil
	}
	if c.polls[owner] >= 2 {
		return errPollLimit
	}
	c.polls[owner]++
	defer func() {
		c.polls[owner]--
		if c.polls[owner] == 0 {
			delete(c.polls, owner)
		}
	}()

	p := identity.principal()
	wait = min(wait, p.NotAfter().Sub(now), c.identityDeadlineLocked(p, now).Sub(now), pr.expiresAt.Sub(now))
	timer := time.NewTimer(max(0, wait))
	defer timer.Stop()
	changed, done := c.admissionsChanged, pr.done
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
		return err
	}
	now = c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		return err
	}
	if pr.state == RequestPending && !now.Before(pr.expiresAt) {
		c.expirePendingIfDueLocked(pr, now)
		if s := c.sessionsByID[pr.sessionID]; s != nil {
			c.pruneSessionLocked(s, now)
		}
	}
	if s := c.active[owner]; s != nil && pr.state == RequestPending {
		c.pruneSessionLocked(s, now)
	}
	return nil
}

func (c *memoryCore) pendingStatus(ctx context.Context, identity Identity, id, generation string, wait time.Duration) (requestView, error) {
	owner := identity.ID()
	c.mu.Lock()
	defer c.unlock()
	now := c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		return requestView{}, err
	}
	pr := c.findPendingUnitLocked(owner, id, now)
	if pr == nil {
		// Not a request this Baxter knows: pending requests live in
		// memory, and this one was lost (a restart) or is long gone.
		return requestView{}, ErrRequestNotFound
	}
	if pr.generation != generation {
		return requestView{}, errPendingGone
	}
	if err := gwcompat.Check(ctx); err != nil {
		return requestView{}, err
	}
	if err := c.waitPendingLocked(ctx, identity, pr, wait, now); err != nil {
		return requestView{}, err
	}
	if c.findPendingUnitLocked(owner, id, c.now().UTC()) != pr {
		return requestView{}, errPendingGone
	}
	return c.viewPendingLocked(pr), nil
}

func (c *memoryCore) requestStatus(ctx context.Context, identity Identity, id string, wait time.Duration) (requestView, error) {
	owner := identity.ID()
	c.mu.Lock()
	defer c.unlock()
	now := c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		return requestView{}, err
	}
	rec := c.findRecordForOwnerLocked(owner, id, now)
	if rec != nil {
		if err := gwcompat.Check(ctx); err != nil {
			return requestView{}, err
		}
		if err := c.waitPendingLocked(ctx, identity, rec.pending, wait, now); err != nil {
			return requestView{}, err
		}
		return c.viewRecordLocked(rec), nil
	}
	pr := c.findPendingUnitLocked(owner, id, now)
	if pr == nil {
		return requestView{}, ErrRequestNotFound
	}
	if err := gwcompat.Check(ctx); err != nil {
		return requestView{}, err
	}
	if err := c.waitPendingLocked(ctx, identity, pr, wait, now); err != nil {
		return requestView{}, err
	}
	return c.viewPendingLocked(pr), nil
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
	var last *requestRecord
	var skipSeq uint64
	if afterSeq == 0 {
		if st := c.identities[identity.ID()]; st != nil && st.latest != nil {
			rec := st.latest
			if rec.pending != nil && rec.pending.state == RequestPending && !now.Before(rec.pending.expiresAt) {
				c.expirePendingIfDueLocked(rec.pending, now)
			}
			last = rec
			skipSeq = rec.seq
			page.Requests = append(page.Requests, c.viewRecordLocked(rec))
		}
	}
	if records := c.recordsByIdentity[identity.ID()]; records != nil {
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
			if (afterSeq != 0 && rec.seq >= afterSeq) || (skipSeq != 0 && rec.seq >= skipSeq) {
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
