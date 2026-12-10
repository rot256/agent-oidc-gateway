package statuspage

import (
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

func TestDeclineHoldsSessionLockThroughCommit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var h *Handler
		var observing atomic.Bool
		var samples atomic.Int32
		var entryUnlocked atomic.Bool
		atCommit := make(chan struct{})
		resume := make(chan struct{})
		clock := func() time.Time {
			if observing.Load() {
				switch samples.Add(1) {
				case 1:
					if h.sessMu.TryLock() {
						h.sessMu.Unlock()
						entryUnlocked.Store(true)
					}
				case 2: // The final expiry check, after authorization.
					close(atCommit)
					<-resume
				}
			}
			return time.Now()
		}
		log := auditlog.New(io.Discard, 200)
		svc, err := credservice.NewUnlocked(
			enrolled.Config(t, testStatusConfig(), time.Now()), log, credservice.WithClock(clock),
		)
		if err != nil {
			t.Fatal(err)
		}
		defer svc.Close()
		c := newConcHarness(svc, log)
		h = c.h
		cookie := c.mustLogin(t)
		res, err := svc.RequestAccess(t.Context(), credservice.RequestAccessInput{
			Identity: newUIIdentity(t, svc),
			Pairs:    []credservice.PairInput{{Permission: "token:use", Target: "https://api.openai.com"}},
			Lifetime: "1h",
		})
		if err != nil {
			t.Fatal(err)
		}
		view, err := svc.ApprovePageView(t.Context(), res.RequestID)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, concOrigin+"/approve/"+res.RequestID+"/decline", nil)
		req.AddCookie(cookie)
		sess, ok := h.authenticatedSession(req)
		if !ok {
			t.Fatal("decline session is missing")
		}
		ctx := credservice.WithRequestNonce(h.actorCtx(req, sess), view.RequestNonce)
		done := make(chan error, 1)
		go func() {
			observing.Store(true)
			err := svc.DeclineRequest(ctx, res.RequestID, sess.sub, sess.groups)
			observing.Store(false)
			done <- err
		}()
		select {
		case <-atCommit:
		case err := <-done:
			if entryUnlocked.Load() {
				t.Fatalf("decline began its mutation with the session lock free (result %v)", err)
			}
			t.Fatalf("decline returned %v without reaching the final expiry check", err)
		}

		// clearSession needs this mutex to delete the session. A nonblocking
		// attempt can establish whether it would wait without using a timer.
		if h.sessMu.TryLock() {
			h.sessMu.Unlock()
			h.clearSession(httptest.NewRecorder(), req)
			t.Error("session eviction completed before the decline mutation")
		}
		close(resume)
		if err := <-done; err != nil {
			t.Fatalf("decline: %v", err)
		}
		h.clearSession(httptest.NewRecorder(), req)
		if _, ok := h.authenticatedSession(req); ok {
			t.Fatal("session survived eviction")
		}
		view, err = svc.ApprovePageView(t.Context(), res.RequestID)
		if err != nil || view.State != credservice.RequestDeclined {
			t.Fatalf("request after decline = (%+v, %v), want declined", view, err)
		}
	})
}
