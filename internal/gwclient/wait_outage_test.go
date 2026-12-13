package gwclient

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// gw wait keeps polling a gateway that is shutting down (a restart) only
// for its outage budget, measured on the wall clock from the first
// failure: slow answers from a gateway on its way down count, not just the
// pauses between polls.
func TestWaitOutageBudgetIsWallClock(t *testing.T) {
	baseNow := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)
	const reqID = "aaaaaaaa"
	var polls atomic.Int32
	orig := gw.server.Handler
	gw.server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != RoutePendingRequests+"/"+reqID {
			orig.ServeHTTP(w, r)
			return
		}
		if _, apiErr := gw.svc.AuthenticateRequest(r); apiErr != nil {
			w.WriteHeader(apiErr.Status)
			return
		}
		// A gateway draining its connections answers slowly.
		if polls.Add(1) > 1 {
			select {
			case <-time.After(400 * time.Millisecond):
			case <-r.Context().Done():
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":{"code":"shutting_down","message":"The gateway is shutting down."}}`))
	})

	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".gw")
	if _, err := Init(context.Background(), InitOptions{Cwd: workDir, Slug: "wait-outage", Getenv: gw.env(gwDir), Now: gw.Now}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	sess, err := OpenGatewaySession(context.Background(), SessionOptions{Cwd: workDir, Mode: CallModeControl, Getenv: gw.envNoToken(gwDir), Now: gw.Now})
	if err != nil {
		t.Fatalf("OpenGatewaySession: %v", err)
	}
	defer sess.Close()

	policy := defaultWaitBackoffPolicy()
	policy.outageInitBackoff = 20 * time.Millisecond
	policy.outageMaxBackoff = 40 * time.Millisecond
	policy.maxOutageBudget = 300 * time.Millisecond
	start := time.Now()
	_, err = sess.waitStatusWithPolicy(t.Context(), RoutePendingRequests, reqID, strings.Repeat("a", 64), MaxWaitPollSeconds, policy)
	elapsed := time.Since(start)
	if !errors.Is(err, ErrGatewayShuttingDown) || elapsed > policy.maxOutageBudget+250*time.Millisecond {
		t.Fatalf("wait = %v after %v and %d polls, want gateway shutting down within the %v budget", err, elapsed, polls.Load(), policy.maxOutageBudget)
	}
}
