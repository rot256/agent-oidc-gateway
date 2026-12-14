package gwclient

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

func waitOutageResponse(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}
}

func waitOutageStatus(t *testing.T, budget time.Duration, poll httpRoundTripFunc) error {
	t.Helper()
	const reqID = "aaaaaaaa"
	route := RoutePendingRequests + "/" + reqID
	client := &http.Client{Transport: httpRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != route {
			t.Fatalf("poll path = %q, want %q", r.URL.Path, route)
		}
		return poll(r)
	})}
	// Both poll paths use the scripted transport so the bubble controls their timing.
	sess := &GatewaySession{
		Endpoint:    EndpointConfig{Origin: tlsutil.CanonicalOrigin{Canonical: "https://gw.example"}},
		Generation:  &LoadedGeneration{},
		HTTPClient:  client,
		pollClients: map[time.Duration]*http.Client{MaxWaitPollSeconds * time.Second: client},
	}
	policy := defaultWaitBackoffPolicy()
	policy.outageInitBackoff = 20 * time.Millisecond
	policy.outageMaxBackoff = 40 * time.Millisecond
	policy.maxOutageBudget = budget
	_, err := sess.waitStatusWithPolicy(t.Context(), RoutePendingRequests, reqID, strings.Repeat("a", 64), MaxWaitPollSeconds, policy)
	return err
}

const waitShuttingDownBody = `{"error":{"code":"shutting_down","message":"Bastion is shutting down."}}`

// Slow answers from a Bastion instance shutting down count against the outage budget
// along with the pauses between polls.
func TestWaitOutageBudgetIsWallClock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const budget = 300 * time.Millisecond
		polls := 0
		start := time.Now()
		err := waitOutageStatus(t, budget, func(r *http.Request) (*http.Response, error) {
			polls++
			if polls > 1 {
				select {
				case <-time.After(400 * time.Millisecond):
				case <-r.Context().Done():
					return nil, r.Context().Err()
				}
			}
			return waitOutageResponse(http.StatusServiceUnavailable, waitShuttingDownBody), nil
		})
		if elapsed := time.Since(start); !errors.Is(err, ErrGatewayShuttingDown) || elapsed != budget || polls != 2 {
			t.Fatalf("wait = %v after %v and %d polls, want Bastion shutting down after %v and 2 polls", err, elapsed, polls, budget)
		}
	})
}

// The outage that started the retries is reported even if the poll cut off
// at the deadline returns a response that was already in flight.
func TestWaitCutOffPollReportsOutage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		polls := 0
		err := waitOutageStatus(t, 200*time.Millisecond, func(r *http.Request) (*http.Response, error) {
			polls++
			if polls == 1 {
				return waitOutageResponse(http.StatusServiceUnavailable, waitShuttingDownBody), nil
			}
			if _, ok := r.Context().Deadline(); !ok {
				t.Fatal("retry poll has no outage deadline")
			}
			<-r.Context().Done()
			return waitOutageResponse(http.StatusOK, ""), nil
		})
		if !errors.Is(err, ErrGatewayShuttingDown) || polls != 2 {
			t.Fatalf("wait = %v after %d polls, want Bastion shutting down after 2", err, polls)
		}
	})
}

// A restart late in a healthy long poll starts its outage budget when the poll
// fails. The wait still retries and reports the lost request.
func TestWaitRetriesRestartLateInLongPoll(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const budget = 300 * time.Millisecond
		polls := 0
		err := waitOutageStatus(t, budget, func(*http.Request) (*http.Response, error) {
			polls++
			if polls == 1 {
				time.Sleep(budget + 50*time.Millisecond)
				return waitOutageResponse(http.StatusServiceUnavailable, waitShuttingDownBody), nil
			}
			return waitOutageResponse(http.StatusNotFound, `{"error":{"code":"request_not_found","message":"Request not found."}}`), nil
		})
		if !errors.Is(err, ErrPendingRequestLost) || polls != 2 {
			t.Fatalf("wait = %v after %d polls, want the restarted Bastion's lost request after 2", err, polls)
		}
	})
}
