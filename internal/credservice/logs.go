package credservice

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog/logpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/enrollproto"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
)

const routeLogs = "/gw/v1/logs"

// errLogsReadLimit refuses a logs read while the same identity has one in
// progress. A transfer may last up to enrollproto.LogsTransferTimeout, so
// without this one identity could hold many full windows at once.
var errLogsReadLimit = errors.New("a gateway log read is already in progress for this identity")

// acquireLogsRead takes the identity's single logs-transfer slot. The returned
// function releases it.
func (c *memoryCore) acquireLogsRead(identity Identity) (func(), error) {
	owner := identity.ID()
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, busy := c.logReads[owner]; busy {
		return nil, errLogsReadLimit
	}
	c.logReads[owner] = struct{}{}
	return func() {
		c.mu.Lock()
		delete(c.logReads, owner)
		c.mu.Unlock()
	}, nil
}

// serveLogs answers GET /gw/v1/logs: the gateway's log lines of the last 24
// hours, for all agents, to an identity holding gateway:logs. There is no
// standing access to it, not even to an agent's own entries. The lines are
// exactly what the gateway wrote to its output stream; they are safe to show
// because the gateway logs no secrets, so nothing is filtered here.
func (c *memoryCore) serveLogs(w http.ResponseWriter, r *http.Request, identity Identity) int {
	ctx := r.Context()
	if gwcompat.Check(ctx) != nil {
		ctx = WithoutGrantActivity(ctx)
	}
	auth, err := c.Authorize(ctx, identity, logpolicy.Pair())
	if err != nil {
		return c.writeLogsAuthError(w, identity, err)
	}
	if gwcompat.Check(ctx) != nil {
		return gwcompat.Reject(w)
	}
	release, err := c.acquireLogsRead(identity)
	if err != nil {
		return writeOperationError(w, err)
	}
	defer release()

	window := c.log.Window()
	size := 0
	for _, line := range window.Lines {
		size += len(line)
	}
	if c.audit.enqueue(deferredAudit{level: auditInfo, event: "gateway_logs_read", args: []any{
		"principal_id", identity.ID(), "client", auth.Client, "grant", auth.GrantID,
		"lines", len(window.Lines), "bytes", size, "truncated", window.Truncated,
	}}) {
		c.audit.drain()
	}

	// The grant or the enrollment may have ended while the read was logged.
	// Send nothing unless both are still live, and stop sending as soon as
	// the grant ends.
	fence := &agentOperationFence{identity: identity, auths: []*AuthorizationResult{auth}}
	if err := fence.check(); err != nil {
		return c.writeLogsAuthError(w, identity, err)
	}
	live, cancel := auth.BindContext(r.Context())
	defer cancel()
	rc := http.NewResponseController(w)
	// The window can hold more than the listener's ordinary write deadline
	// lets a slow link receive.
	_ = rc.SetWriteDeadline(time.Now().Add(enrollproto.LogsTransferTimeout))
	// The watcher runs in its own goroutine. Wait for one that already
	// started before returning: once the handler returns, the server may
	// release the response writer (HTTP/2 does), and a late deadline call
	// would then touch freed state outside the handler.
	watchDone := make(chan struct{})
	stopWatch := context.AfterFunc(live, func() {
		defer close(watchDone)
		_ = rc.SetWriteDeadline(time.Now())
	})
	defer func() {
		if !stopWatch() {
			<-watchDone
		}
	}()

	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Content-Length", strconv.Itoa(size))
	if window.Truncated {
		w.Header().Set(enrollproto.LogsTruncatedHeader, "true")
	}
	w.WriteHeader(http.StatusOK)
	for _, line := range window.Lines {
		if live.Err() != nil {
			// The response stays shorter than its Content-Length, so the
			// client sees a failed transfer, not a complete log.
			break
		}
		if _, err := w.Write(line); err != nil {
			break
		}
	}
	return http.StatusOK
}

// writeLogsAuthError answers a logs read whose authority is missing or ended.
// A missing grant names gateway:logs with the policy advice for it, like
// every other grant_missing denial.
func (c *memoryCore) writeLogsAuthError(w http.ResponseWriter, identity Identity, err error) int {
	if errors.Is(err, ErrInvalidSession) && !errors.Is(err, errCertificateValidity) {
		// An enrolled identity without any grant has no authority slot.
		if check := identity.checkCurrent(); check == nil {
			err = ErrAccessDenied
		} else {
			err = check
		}
	}
	if errors.Is(err, ErrAccessDenied) {
		c.mu.Lock()
		need := c.needLocked(identity.principal(), logpolicy.Pair())
		c.unlock()
		return writeControlProblem(w, http.StatusForbidden, apiProblem{
			Code: errcode.GrantMissing, Message: "Reading the gateway log needs the gateway:logs grant.",
			Need: []GrantNeed{need},
		})
	}
	return writeOperationError(w, err)
}
