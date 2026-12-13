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

// cutOffTransport answers the second status poll only once the client has
// cut it off, with a response the gateway never sent: a poll gw wait ended
// at its outage deadline may still come back with whatever was in flight.
type cutOffTransport struct {
	base  http.RoundTripper
	route string
	polls atomic.Int32
}

func (c *cutOffTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Path != c.route || c.polls.Add(1) < 2 {
		return c.base.RoundTrip(r)
	}
	<-r.Context().Done()
	return &http.Response{StatusCode: http.StatusOK, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: http.Header{"Content-Length": {"0"}}, Body: http.NoBody, ContentLength: 0, Request: r}, nil
}

// A poll cut off at the outage deadline ends gw wait with the outage that
// started the retries, whatever the cut-off poll returned.
func TestWaitCutOffPollReportsOutage(t *testing.T) {
	baseNow := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)
	const reqID = "aaaaaaaa"
	route := RoutePendingRequests + "/" + reqID
	orig := gw.server.Handler
	gw.server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != route {
			orig.ServeHTTP(w, r)
			return
		}
		if _, apiErr := gw.svc.AuthenticateRequest(r); apiErr != nil {
			w.WriteHeader(apiErr.Status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":{"code":"shutting_down","message":"The gateway is shutting down."}}`))
	})

	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".gw")
	if _, err := Init(context.Background(), InitOptions{Cwd: workDir, Slug: "wait-cutoff", Getenv: gw.env(gwDir), Now: gw.Now}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	sess, err := OpenGatewaySession(context.Background(), SessionOptions{Cwd: workDir, Mode: CallModeControl, Getenv: gw.envNoToken(gwDir), Now: gw.Now})
	if err != nil {
		t.Fatalf("OpenGatewaySession: %v", err)
	}
	defer sess.Close()
	client := *sess.HTTPClient
	transport := &cutOffTransport{base: client.Transport, route: route}
	client.Transport = transport
	sess.HTTPClient = &client

	policy := defaultWaitBackoffPolicy()
	policy.outageInitBackoff = 20 * time.Millisecond
	policy.outageMaxBackoff = 40 * time.Millisecond
	policy.maxOutageBudget = 200 * time.Millisecond
	_, err = sess.waitStatusWithPolicy(t.Context(), RoutePendingRequests, reqID, strings.Repeat("a", 64), MaxWaitPollSeconds, policy)
	if !errors.Is(err, ErrGatewayShuttingDown) || transport.polls.Load() != 2 {
		t.Fatalf("wait = %v after %d polls, want the gateway shutting down after 2", err, transport.polls.Load())
	}
}

// A restart late in a healthy long poll is an outage that starts when the
// poll fails, not when it began: gw wait retries it within its budget and
// reports what the restarted gateway says about the request.
func TestWaitRetriesRestartLateInLongPoll(t *testing.T) {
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
		w.Header().Set("Content-Type", "application/json")
		if polls.Add(1) > 1 {
			// The restarted gateway no longer knows the request.
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":"request_not_found","message":"Request not found."}}`))
			return
		}
		// A healthy long poll, longer than the outage budget, ended by
		// the gateway shutting down.
		select {
		case <-time.After(350 * time.Millisecond):
		case <-r.Context().Done():
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":{"code":"shutting_down","message":"The gateway is shutting down."}}`))
	})

	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".gw")
	if _, err := Init(context.Background(), InitOptions{Cwd: workDir, Slug: "wait-late-restart", Getenv: gw.env(gwDir), Now: gw.Now}); err != nil {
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
	_, err = sess.waitStatusWithPolicy(t.Context(), RoutePendingRequests, reqID, strings.Repeat("a", 64), MaxWaitPollSeconds, policy)
	if !errors.Is(err, ErrPendingRequestLost) || polls.Load() != 2 {
		t.Fatalf("wait = %v after %d polls, want the restarted gateway's lost request after 2", err, polls.Load())
	}
}
