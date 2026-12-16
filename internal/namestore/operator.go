package namestore

import (
	"errors"
	"math"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/termtext"
)

var ErrInvalidLabel = errors.New("invalid agent display name")
var ErrUnknownRecord = errors.New("unknown enrollment or client")

func validLabel(label string) bool {
	if termtext.ContainsDisallowedIntentRune(label) || utf8.RuneCountInString(label) > 64 {
		return false
	}
	return strings.IndexFunc(label, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}

// OperatorInfo reads only presentation metadata from one immutable snapshot.
func (s *Store) OperatorInfo(agent, client string) (string, ClientRecord) {
	snap := s.readSnapshot.Load()
	if snap == nil || s.fenced.Load() {
		return "", ClientRecord{}
	}
	return snap.Enrollments[agent].DisplayName, snap.Clients[client]
}

func (s *Store) updateOperator(change func(*Snapshot) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	if s.fenced.Load() {
		return ErrFenced
	}
	if s.snap.Revision == math.MaxUint64 {
		return ErrSnapshotTooLarge
	}
	next := s.snap.clone()
	next.Revision++
	if err := change(next); err != nil {
		return err
	}
	return s.persistNextLocked(next, s.maxSnapshotBytes)
}

func (s *Store) SetDisplayName(agent, label string) error {
	if !validLabel(label) {
		return ErrInvalidLabel
	}
	return s.updateOperator(func(next *Snapshot) error {
		rec, ok := next.Enrollments[agent]
		if !ok {
			return ErrUnknownRecord
		}
		if slug, seq, err := agentpki.ValidateName(label); err == nil && seq < next.Slugs[slug] {
			return ErrInvalidLabel
		}
		rec.DisplayName = label
		next.Enrollments[agent] = rec
		if label != "" {
			return s.checkEnrollmentCapacityLocked(next, rec.Client)
		}
		return nil
	})
}

// SetBlocked retires the bindings themselves so unblocking can never
// resurrect an old certificate, even after clock rollback or a reload.
func (s *Store) SetBlocked(client string, blocked bool) error {
	return s.updateOperator(func(next *Snapshot) error {
		rec, ok := next.Clients[client]
		if !ok || rec.Removed {
			return ErrUnknownRecord
		}
		rec.Blocked = blocked
		next.Clients[client] = rec
		if blocked {
			for name, enr := range next.Enrollments {
				if enr.Client == client {
					delete(next.Enrollments, name)
					next.CompactedEnrollments++
				}
			}
		}
		return nil
	})
}
