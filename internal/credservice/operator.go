package credservice

import (
	"context"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/enroll"
	"github.com/rot256/agent-oidc-gateway/internal/namestore"
)

// OperatorInfo is presentation-only metadata. It is intentionally separate
// from IdentityView, which is also consumed by agents.
type OperatorInfo struct {
	Label            string
	Blocked          bool
	LatestEnrollment time.Time
}

func (m *Manager) OperatorInfo(agent, client string) (info OperatorInfo) {
	_ = m.enrollment.WithOperatorStore(func(store *namestore.Store) error {
		label, rec := store.OperatorInfo(agent, client)
		info.Label = label
		info.Blocked = rec.Blocked
		if rec.HasWatermark {
			info.LatestEnrollment = time.Unix(0, rec.WatermarkUnixNano)
		}
		return nil
	})
	return
}

// CanReviewIntent reports whether the original approval is still retained
// and reviewable. The approval route independently rechecks authorization.
func (m *Manager) CanReviewIntent(actor string, groups []string, it IntentView) bool {
	c, err := m.getCore()
	if err != nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	pr := c.pendingByID[it.RequestID]
	return !c.isClosedLocked() && pr != nil && pr.state == RequestApproved && pr.intent != nil && pr.intent.intentID == it.ID && !c.pendingPastGraceLocked(pr, c.now()) && c.canReviewRequestLocked(pr, actor, groups)
}

// ManageOperator serializes changes with enrollment and request admission.
// The UI session and current management ACL remain pinned through commit.
func (m *Manager) ManageOperator(ctx context.Context, actor string, groups []string, action, target, label string) error {
	c, err := m.getCore()
	if err != nil {
		return err
	}
	return m.enrollment.WithOperatorStore(func(store *namestore.Store) error {
		c.mu.Lock()
		defer c.unlockAsync()
		if c.isClosedLocked() {
			return ErrClosed
		}
		live, release, err := acquireActorSession(ctx, groups)
		if err != nil {
			return err
		}
		defer release()
		if !c.canRevokeAll(actor, live) {
			return ErrNotAuthorized
		}
		if action == "delete" {
			removed, err := store.DeleteTree(target)
			if err != nil {
				return err
			}
			c.revokeMatchingLocked(func(p enroll.Peer) bool { return removed[p.Principal().Name()] })
			c.queueInfoLocked("agent_deleted", "agent_id", target, "count", len(removed), "actor", actor)
			return nil
		}
		if action == "rename" {
			label = strings.TrimSpace(label)
			if label == target {
				label = ""
			}
			if err := store.SetDisplayName(target, label); err != nil {
				return err
			}
			if label == "" {
				c.queueInfoLocked("agent_name_removed", "agent_id", target, "actor", actor)
			} else {
				c.queueInfoLocked("agent_named", "agent_id", target, "actor", actor)
			}
			return nil
		}
		if _, ok := c.cfg.Clients[target]; !ok {
			return namestore.ErrUnknownRecord
		}

		switch action {
		case "block", "unblock":
			if err := store.SetBlocked(target, action == "block"); err != nil {
				return err
			}
			if action == "unblock" {
				c.queueInfoLocked("client_unblocked", "client", target, "actor", actor)
				return nil
			}

		case "revoke":
		default:
			return ErrNotAuthorized
		}
		c.revokeMatchingLocked(func(p enroll.Peer) bool { return p.Principal().Client() == target })
		if action == "block" {
			c.queueInfoLocked("client_blocked", "client", target, "actor", actor)
		} else {
			c.queueInfoLocked("client_revoked", "client", target, "actor", actor)
		}
		return nil
	})
}

func (c *memoryCore) revokeMatchingLocked(matches func(enroll.Peer) bool) {
	peers := make(map[string]enroll.Peer)
	for id, s := range c.active {
		if matches(s.peer) {
			peers[id] = s.peer
		}
	}
	for id, f := range c.operations {
		if matches(f.peer) {
			peers[id] = f.peer
		}
	}
	for id, state := range c.identities {
		if matches(state.peer) {
			peers[id] = state.peer
		}
	}
	now := c.now().UTC()
	for id, peer := range peers {
		c.revokePrincipalLocked(id, peer, reasonRevokedByOwner, now)
	}
}
