package credservice

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestTimingPendingRequestDecisionReadsDeadlineUnderLock(t *testing.T) {
	start := time.Now()
	var advance atomic.Int64
	clock := func() time.Time { return start.Add(time.Duration(advance.Load())) }
	mgr := newTimingManager(t, testConfig(), WithClock(clock))
	defer mgr.Close()
	identity := newTestIdentity(t, mgr)
	req := timingRequest(t, mgr, identity, "", nil)
	ctx := approveCtxWithTerms(t.Context(), mgr, req.RequestID)
	c := timingCore(t, mgr)
	c.mu.Lock()
	result := make(chan error, 1)
	go func() {
		_, err := mgr.ApproveRequest(ctx, req.RequestID, "approver-1", nil)
		result <- err
	}()
	advance.Store(int64(requestExpiryDuration))
	c.mu.Unlock()
	if err := <-result; !errors.Is(err, ErrRequestNotPending) {
		t.Fatalf("decision across deadline = %v", err)
	}
}
