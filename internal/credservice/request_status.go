package credservice

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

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

func (c *memoryCore) pendingPairResultsLocked(s *sessionState, pr *pendingRequest, now time.Time) []RequestPairResult {
	specs := c.approvalSpecsLocked(pr, s, now)
	coverage := c.reviewCoverageLocked(pr, specs, s, now)
	out := make([]RequestPairResult, len(specs))
	for i, ps := range specs {
		res := pairResult(ps)
		b := pr.repoBindings[repoSlug(ps.pair)]
		res.RepoFullName, res.RepoID = b.slug, b.id
		res.Outcome = "new"
		if coverage[i].extension {
			res.Outcome = "extension"
		}
		res.RemainingRedemptions = coverage[i].remainingRedemptions
		out[i] = res
	}
	return out
}

func (c *memoryCore) viewRequestLocked(pr *pendingRequest) requestView {
	s := c.active[pr.principalID]
	now := c.now().UTC()
	if s != nil && !now.Before(s.deadline) {
		s = nil
	}
	view := requestView{
		RequestID: pr.id, Status: pr.state, CreatedAt: pr.createdAt, ExpiresAt: pr.expiresAt,
		TerminalAt: deadlinePointer(pr.terminalAt), TerminalReason: pr.reason,
	}
	if pr.state == RequestPending {
		view.ApprovalURL = c.approvalURLLocked(pr.id)
		view.Pairs = c.pendingPairResultsLocked(s, pr, now)
		return view
	}
	view.Pairs = make([]RequestPairResult, len(pr.pairSpecs))
	for i, ps := range pr.pairSpecs {
		outcome := ps.approvedOutcome
		if outcome == "" {
			outcome = "new"
		}
		if pr.state == RequestApproved && ps.approvedGrantID != "" && s != nil {
			if g := s.grants[ps.approvedGrantID]; g != nil && c.isGrantLiveLocked(g, now) {
				res := c.liveGrantResultLocked(s, g, ps.pair)
				res.Outcome = outcome
				view.Pairs[i] = res
				continue
			}
		}
		res := pairResult(ps)
		b := pr.repoBindings[repoSlug(ps.pair)]
		res.RepoFullName, res.RepoID = b.slug, b.id
		res.Outcome = outcome
		if pr.state == RequestApproved {
			res.GrantID = ps.approvedGrantID
		}
		view.Pairs[i] = res
	}
	return view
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
	pr := c.pendingByID[id]
	if pr == nil || pr.principalID != owner {
		return requestView{}, ErrRequestNotFound
	}
	pr = c.findRequestLocked(id, now)
	if pr == nil {
		return requestView{}, ErrRequestNotFound
	}
	if err := gwcompat.Check(ctx); err != nil {
		return requestView{}, err
	}
	if s := c.active[owner]; s != nil && pr.state == RequestPending {
		c.pruneSessionLocked(s, now)
	}
	if wait == 0 || pr.state != RequestPending {
		return c.viewRequestLocked(pr), nil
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
	wait = min(wait, p.NotAfter().Sub(now), c.identityDeadlineLocked(p, now).Sub(now), pr.expiresAt.Sub(now))
	timer := time.NewTimer(max(0, wait))
	defer timer.Stop()
	orig := pr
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
		return requestView{}, err
	}
	now = c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		return requestView{}, err
	}
	if pr = c.findRequestLocked(id, now); pr == nil || pr != orig {
		return requestView{}, ErrRequestNotFound
	}
	if s := c.active[owner]; s != nil && pr.state == RequestPending {
		c.pruneSessionLocked(s, now)
	}
	return c.viewRequestLocked(pr), nil
}

func encodeCursor(pr *pendingRequest) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatUint(pr.seq, 10) + "/" + pr.id))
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
	var records []*pendingRequest
	if s := c.active[identity.ID()]; s != nil && c.pruneSessionLocked(s, now) {
		for _, pr := range s.pending {
			records = append(records, pr)
		}
	}
	if terminal := c.terminalByID[identity.ID()]; terminal != nil {
		for e := terminal.Front(); e != nil; {
			next := e.Next()
			pr := e.Value.(*pendingRequest)
			if c.pendingPastGraceLocked(pr, now) {
				c.removeTerminalLocked(pr)
			} else {
				records = append(records, pr)
			}
			e = next
		}
	}
	slices.SortFunc(records, func(a, b *pendingRequest) int {
		return cmp.Compare(b.seq, a.seq)
	})

	page := requestPage{Requests: make([]requestView, 0, min(limit, len(records)))}
	var last *pendingRequest
	for _, pr := range records {
		if afterSeq != 0 && pr.seq >= afterSeq {
			continue
		}
		if len(page.Requests) == limit {
			page.NextCursor = encodeCursor(last)
			break
		}
		last = pr
		page.Requests = append(page.Requests, c.viewRequestLocked(pr))
	}
	return page, nil
}
