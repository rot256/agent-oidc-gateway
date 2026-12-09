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

func (c *memoryCore) viewRequestLocked(pr *pendingRequest) requestView {
	view := requestView{
		RequestID: pr.id, Status: pr.state, CreatedAt: pr.createdAt, ExpiresAt: pr.expiresAt,
		TerminalAt: deadlinePointer(pr.terminalAt), TerminalReason: pr.reason,
		Pairs: slices.Clone(pr.outcomes),
	}
	if pr.state == RequestPending {
		view.ApprovalURL = c.approvalURLLocked(pr.id)
	}
	s := c.active[pr.principalID]
	now := c.now().UTC()
	for i := range view.Pairs {
		pair := &view.Pairs[i]
		if pr.state == RequestPending && pair.GrantID == "" && pair.Lifetime == "default" {
			pair.AccessDuration = c.cfg.Lifetimes.Access.Std().String()
		}
		if pair.RemainingRedemptions != nil {
			pair.RemainingRedemptions = nil
			if s != nil && now.Before(s.deadline) {
				if g := s.grants[pair.GrantID]; g != nil && c.isGrantLiveLocked(g, now) {
					pair.RemainingRedemptions = g.remainingRawBudget()
				}
			}
		}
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
	return base64.RawURLEncoding.EncodeToString([]byte(pr.createdAt.Format(time.RFC3339Nano) + "/" + strconv.FormatUint(pr.seq, 10) + "/" + pr.id))
}

func decodeCursor(cursor string) (time.Time, uint64, string, error) {
	if len(cursor) > 160 {
		return time.Time{}, 0, "", errCursor
	}
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	date, rest, ok := strings.Cut(string(raw), "/")
	if err != nil || !ok {
		return time.Time{}, 0, "", errCursor
	}
	seqStr, id, ok := strings.Cut(rest, "/")
	if !ok || !requestid.Valid(id) {
		return time.Time{}, 0, "", errCursor
	}
	seq, err := strconv.ParseUint(seqStr, 10, 64)
	if err != nil {
		return time.Time{}, 0, "", errCursor
	}
	created, err := time.Parse(time.RFC3339Nano, date)
	if err != nil || created.IsZero() {
		return time.Time{}, 0, "", errCursor
	}
	return created, seq, id, nil
}

func (c *memoryCore) listRequests(ctx context.Context, identity Identity, limit int, cursor string) (requestPage, error) {
	var after time.Time
	var afterSeq uint64
	var afterID string
	if cursor != "" {
		var err error
		after, afterSeq, afterID, err = decodeCursor(cursor)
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
		if order := b.createdAt.Compare(a.createdAt); order != 0 {
			return order
		}
		if order := cmp.Compare(b.seq, a.seq); order != 0 {
			return order
		}
		return cmp.Compare(b.id, a.id)
	})

	page := requestPage{Requests: make([]requestView, 0, min(limit, len(records)))}
	var last *pendingRequest
	for _, pr := range records {
		if !after.IsZero() {
			if pr.createdAt.After(after) ||
				(pr.createdAt.Equal(after) && (pr.seq > afterSeq || (pr.seq == afterSeq && pr.id >= afterID))) {
				continue
			}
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
