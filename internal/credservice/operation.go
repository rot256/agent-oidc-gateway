package credservice

import (
	"context"
	"sync"
)

// An operation holds every grant it is authorized under until it ends, so
// the standing access limit never replaces a record that work in flight
// depends on (§5.1a). Revocation, expiry and reload still end held grants;
// a hold only keeps a record from being chosen to make room.

type operationKey struct{}

type operation struct {
	mu    sync.Mutex
	ended bool
	held  map[*grantState]*memoryCore
}

// WithOperation returns a context under which every authorization holds the
// grants it returns until end is called. A context already inside an
// operation joins it, and end is then a no-op: the outer operation releases.
// end is safe to call more than once.
func WithOperation(ctx context.Context) (context.Context, func()) {
	if _, ok := ctx.Value(operationKey{}).(*operation); ok {
		return ctx, func() {}
	}
	op := &operation{held: make(map[*grantState]*memoryCore)}
	return context.WithValue(ctx, operationKey{}, op), op.end
}

// holdForOperationLocked holds gs for the operation ctx belongs to, if any.
func (c *memoryCore) holdForOperationLocked(ctx context.Context, gs ...*grantState) {
	op, ok := ctx.Value(operationKey{}).(*operation)
	if !ok {
		return
	}
	op.mu.Lock()
	defer op.mu.Unlock()
	if op.ended {
		return
	}
	for _, g := range gs {
		if g == nil {
			continue
		}
		if _, dup := op.held[g]; dup {
			continue
		}
		g.holds++
		op.held[g] = c
	}
}

func (op *operation) end() {
	op.mu.Lock()
	held := op.held
	op.held, op.ended = nil, true
	op.mu.Unlock()
	for g, c := range held {
		c.mu.Lock()
		g.holds--
		c.mu.Unlock()
	}
}
