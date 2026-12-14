package credservice

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/requestid"
)

func TestRequestIDFormatAndCollisionRetry(t *testing.T) {
	ctx := t.Context()

	t.Run("generated IDs use short base32 format", func(t *testing.T) {
		m := newConcManager(t, concConfig(t))
		_, id := enrollTestPeer(t, m)

		res, err := m.RequestAccess(ctx, RequestAccessInput{
			Identity: id,
			Pairs:    []PairInput{{Permission: "sign:commit"}},
		})
		if err != nil {
			t.Fatalf("RequestAccess: %v", err)
		}
		if !requestid.Valid(res.RequestID) {
			t.Fatalf("RequestID = %q, want valid 8-char lowercase base32 ID", res.RequestID)
		}
		wantURL := m.Config().StatusPage.EffectiveBaseURL() + "/approve/" + res.RequestID
		if res.ApproveURL != wantURL {
			t.Fatalf("ApproveURL = %q, want %q", res.ApproveURL, wantURL)
		}
	})

	t.Run("regenerates on collision with pending and retained terminal requests", func(t *testing.T) {
		m := newConcManager(t, concConfig(t))
		_, id1 := enrollTestPeer(t, m)
		_, id2 := enrollTestPeer(t, m)

		seq := []string{
			"aaaaaaaa", // first request (will remain pending)
			"aaaaaaaa", // collides with pending request
			"bbbbbbbb", // second request (will be declined and retained)
			"aaaaaaaa", // collides with pending request
			"bbbbbbbb", // collides with retained terminal request
			"cccccccc", // third request succeeds
		}
		idx := 0
		m.core.mu.Lock()
		m.core.newRequestID = func() (string, error) {
			if idx >= len(seq) {
				return "", errors.New("unexpected extra generation call")
			}
			out := seq[idx]
			idx++
			return out, nil
		}
		m.core.mu.Unlock()

		submit := func(id Identity) *RequestAccessResult {
			t.Helper()
			res, err := m.RequestAccess(ctx, RequestAccessInput{
				Identity: id,
				Pairs:    []PairInput{{Permission: "sign:commit"}},
			})
			if err != nil {
				t.Fatalf("RequestAccess: %v", err)
			}
			return res
		}

		r1 := submit(id1)
		if r1.RequestID != "aaaaaaaa" {
			t.Fatalf("r1.RequestID = %q, want aaaaaaaa", r1.RequestID)
		}
		r2 := submit(id2)
		if r2.RequestID != "bbbbbbbb" {
			t.Fatalf("r2.RequestID = %q, want bbbbbbbb", r2.RequestID)
		}
		if err := m.DeclineRequest(requestNonceCtx(ctx, m, r2.RequestID), r2.RequestID, concApprover, nil); err != nil {
			t.Fatalf("DeclineRequest: %v", err)
		}
		r3 := submit(id2)
		if r3.RequestID != "cccccccc" {
			t.Fatalf("r3.RequestID = %q, want cccccccc", r3.RequestID)
		}
		if idx != len(seq) {
			t.Fatalf("generator calls = %d, want %d", idx, len(seq))
		}
	})

	t.Run("stops after collision retry limit without creating a request", func(t *testing.T) {
		m := newConcManager(t, concConfig(t))
		_, id1 := enrollTestPeer(t, m)
		_, id2 := enrollTestPeer(t, m)

		m.core.mu.Lock()
		m.core.newRequestID = func() (string, error) { return "aaaaaaaa", nil }
		m.core.mu.Unlock()

		first, err := m.RequestAccess(ctx, RequestAccessInput{
			Identity: id1,
			Pairs:    []PairInput{{Permission: "sign:commit"}},
		})
		if err != nil || first.RequestID != "aaaaaaaa" {
			t.Fatalf("first RequestAccess = %+v, %v", first, err)
		}

		if _, err := m.RequestAccess(ctx, RequestAccessInput{
			Identity: id2,
			Pairs:    []PairInput{{Permission: "sign:commit"}},
		}); !errors.Is(err, errRequestIDCollision) {
			t.Fatalf("colliding RequestAccess err = %v, want %v", err, errRequestIDCollision)
		}
		m.core.mu.Lock()
		known := len(m.core.pendingByID)
		m.core.mu.Unlock()
		if known != 1 {
			t.Fatalf("pendingByID len = %d, want 1", known)
		}
	})
}

func TestAgentRoutesRejectOldAndMalformedRequestIDs(t *testing.T) {
	m := newConcManager(t, concConfig(t))
	peer, _ := enrollTestPeer(t, m)
	ctx := context.Background()

	badIDs := []string{
		strings.Repeat("a", 64),
		"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"ABCDEFGH",
		"abc0defg",
		"abc1defg",
		"abc8defg",
		"abc9defg",
		"abcdefg",
		"abcdefghi",
		"abcd-efg",
		"req_aaaa",
	}
	for _, id := range badIDs {
		p := controlProblem(t, control(m, ctx, peer, http.MethodGet, routeRequests+"/"+id, ""), http.StatusNotFound)
		if p.Code != errcode.RequestNotFound {
			t.Errorf("GET %s/%s code = %q, want request_not_found", routeRequests, id, p.Code)
		}
		cursor := base64.RawURLEncoding.EncodeToString([]byte("1/" + id))
		p = controlProblem(t, control(m, ctx, peer, http.MethodGet, routeRequests+"?cursor="+cursor, ""), http.StatusBadRequest)
		if p.Code != errcode.InvalidRequest {
			t.Errorf("GET %s?cursor=(%s) code = %q, want invalid_request", routeRequests, id, p.Code)
		}
	}
}

func TestStaleRequestNonceRejectedOnReusedID(t *testing.T) {
	ctx := t.Context()

	t.Run("after terminal grace expiry", func(t *testing.T) {
		now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
		var elapsed atomic.Int64
		m := newConcManager(t, concConfig(t),
			WithClock(func() time.Time { return now.Add(time.Duration(elapsed.Load())) }),
			WithSweeperInterval(time.Hour),
		)
		_, id := enrollTestPeer(t, m)

		const reusedID = "aaaaaaaa"
		m.core.mu.Lock()
		m.core.newRequestID = func() (string, error) { return reusedID, nil }
		m.core.mu.Unlock()

		reqX, err := m.RequestAccess(ctx, RequestAccessInput{
			Identity: id,
			Pairs:    []PairInput{{Permission: "github:contents:read", Target: concRepo}},
		})
		if err != nil || reqX.RequestID != reusedID {
			t.Fatalf("reqX = %+v, %v", reqX, err)
		}
		viewX, err := m.ReviewRequest(ctx, reqX.RequestID, concApprover, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := m.DeclineRequest(WithRequestNonce(ctx, viewX.RequestNonce), reqX.RequestID, concApprover, nil); err != nil {
			t.Fatalf("decline X: %v", err)
		}

		// Advance past terminal grace so X is forgotten and its ID can be reused.
		elapsed.Store(int64(defaultTerminalRequestGrace))
		if _, err := m.ApprovePageView(ctx, reusedID); !errors.Is(err, ErrRequestNotFound) {
			t.Fatalf("X still present after grace: %v", err)
		}

		reqY, err := m.RequestAccess(ctx, RequestAccessInput{
			Identity: id,
			Pairs:    []PairInput{{Permission: "sign:commit"}},
		})
		if err != nil || reqY.RequestID != reusedID {
			t.Fatalf("reqY = %+v, %v", reqY, err)
		}
		viewY, err := m.ReviewRequest(ctx, reqY.RequestID, concApprover, nil)
		if err != nil {
			t.Fatal(err)
		}
		if viewX.RequestNonce == "" || viewY.RequestNonce == "" || viewX.RequestNonce == viewY.RequestNonce {
			t.Fatalf("nonces did not distinguish reused ID: X=%q Y=%q", viewX.RequestNonce, viewY.RequestNonce)
		}

		// Stale Approve and Decline from X must return ErrRequestReplaced and leave Y pending.
		if _, err := m.ApproveRequest(viewApproveCtx(ctx, viewX), reusedID, concApprover, nil); !errors.Is(err, ErrRequestReplaced) {
			t.Fatalf("ApproveRequest with stale X nonce = %v, want ErrRequestReplaced", err)
		}
		if _, err := m.ApproveRequest(WithApprovalTerms(WithRequestNonce(ctx, viewX.RequestNonce), viewY.Terms), reusedID, concApprover, nil); !errors.Is(err, ErrRequestReplaced) {
			t.Fatalf("ApproveRequest with stale X nonce and Y terms = %v, want ErrRequestReplaced", err)
		}
		if _, err := m.ApproveRequest(WithApprovalTerms(ctx, viewY.Terms), reusedID, concApprover, nil); !errors.Is(err, ErrRequestReplaced) {
			t.Fatalf("ApproveRequest without nonce = %v, want ErrRequestReplaced", err)
		}
		if err := m.DeclineRequest(WithRequestNonce(ctx, viewX.RequestNonce), reusedID, concApprover, nil); !errors.Is(err, ErrRequestReplaced) {
			t.Fatalf("DeclineRequest with stale X nonce = %v, want ErrRequestReplaced", err)
		}
		if err := m.DeclineRequest(ctx, reusedID, concApprover, nil); !errors.Is(err, ErrRequestReplaced) {
			t.Fatalf("DeclineRequest without nonce = %v, want ErrRequestReplaced", err)
		}
		if _, err := m.ReviewRequest(WithRequestNonce(ctx, viewX.RequestNonce), reusedID, concApprover, nil); !errors.Is(err, ErrRequestReplaced) {
			t.Fatalf("ReviewRequest with stale X nonce = %v, want ErrRequestReplaced", err)
		}
		if _, err := m.ReviewRequest(WithRequestNonce(ctx, ""), reusedID, concApprover, nil); !errors.Is(err, ErrRequestReplaced) {
			t.Fatalf("ReviewRequest with empty nonce = %v, want ErrRequestReplaced", err)
		}
		if _, err := m.ReviewRequest(WithRequestNonce(ctx, ""), reusedID, "other-user", nil); !errors.Is(err, ErrRequestReplaced) {
			t.Fatalf("ReviewRequest with empty nonce for unauthorized actor = %v, want ErrRequestReplaced", err)
		}

		// Y must remain untouched and still approvable with its own nonce.
		after, err := m.ApprovePageView(ctx, reusedID)
		if err != nil || after.State != RequestPending || after.RequestNonce != viewY.RequestNonce {
			t.Fatalf("Y state changed after stale X actions: %+v, %v", after, err)
		}
		if grants := concGrantCount(t, m, reqY.SessionID); grants != 0 {
			t.Fatalf("stale X action installed %d grants", grants)
		}
		if _, err := m.ApproveRequest(viewApproveCtx(ctx, viewY), reusedID, concApprover, nil); err != nil {
			t.Fatalf("ApproveRequest with Y nonce: %v", err)
		}
	})

	t.Run("after per-identity terminal cap eviction at identical timestamp", func(t *testing.T) {
		fixedNow := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
		m := newConcManager(t, concConfig(t),
			WithClock(func() time.Time { return fixedNow }),
			WithSweeperInterval(time.Hour),
		)
		_, id := enrollTestPeer(t, m)

		const reusedID = "aaaaaaaa"
		var nextID atomic.Value
		nextID.Store(reusedID)
		m.core.mu.Lock()
		m.core.newRequestID = func() (string, error) {
			if forced, ok := nextID.Load().(string); ok && forced != "" {
				return forced, nil
			}
			return requestid.Generate()
		}
		m.core.mu.Unlock()

		reqX, err := m.RequestAccess(ctx, RequestAccessInput{
			Identity: id,
			Pairs:    []PairInput{{Permission: "sign:commit"}},
		})
		if err != nil || reqX.RequestID != reusedID {
			t.Fatalf("reqX = %+v, %v", reqX, err)
		}
		viewX, err := m.ApprovePageView(ctx, reqX.RequestID)
		if err != nil {
			t.Fatal(err)
		}
		if err := m.DeclineRequest(WithRequestNonce(ctx, viewX.RequestNonce), reqX.RequestID, concApprover, nil); err != nil {
			t.Fatalf("decline X: %v", err)
		}

		// Fill and overflow maxTerminalPerIdentity at the exact same clock timestamp to evict X.
		nextID.Store("")
		for range maxTerminalPerIdentity {
			r, err := m.RequestAccess(ctx, RequestAccessInput{
				Identity: id,
				Pairs:    []PairInput{{Permission: "sign:commit"}},
			})
			if err != nil {
				t.Fatalf("filler RequestAccess: %v", err)
			}
			if err := m.DeclineRequest(requestNonceCtx(ctx, m, r.RequestID), r.RequestID, concApprover, nil); err != nil {
				t.Fatalf("filler DeclineRequest: %v", err)
			}
		}

		// Recreate Y with the reused ID at the exact same fixedNow timestamp.
		nextID.Store(reusedID)
		reqY, err := m.RequestAccess(ctx, RequestAccessInput{
			Identity: id,
			Pairs:    []PairInput{{Permission: "sign:commit"}},
		})
		if err != nil || reqY.RequestID != reusedID {
			t.Fatalf("reqY = %+v, %v", reqY, err)
		}
		viewY, err := m.ApprovePageView(ctx, reqY.RequestID)
		if err != nil {
			t.Fatal(err)
		}
		if !viewX.CreatedAt.Equal(viewY.CreatedAt) {
			t.Fatalf("expected identical timestamps for eviction test: X=%v Y=%v", viewX.CreatedAt, viewY.CreatedAt)
		}
		if viewX.RequestNonce == viewY.RequestNonce {
			t.Fatalf("identical nonce on reused ID at same timestamp: %q", viewX.RequestNonce)
		}

		if _, err := m.ApproveRequest(viewApproveCtx(ctx, viewX), reusedID, concApprover, nil); !errors.Is(err, ErrRequestReplaced) {
			t.Fatalf("ApproveRequest with stale X nonce = %v, want ErrRequestReplaced", err)
		}
		if err := m.DeclineRequest(WithRequestNonce(ctx, viewX.RequestNonce), reusedID, concApprover, nil); !errors.Is(err, ErrRequestReplaced) {
			t.Fatalf("DeclineRequest with stale X nonce = %v, want ErrRequestReplaced", err)
		}
		after, err := m.ApprovePageView(ctx, reusedID)
		if err != nil || after.State != RequestPending || after.RequestNonce != viewY.RequestNonce {
			t.Fatalf("Y state changed after stale X actions: %+v, %v", after, err)
		}
	})
}

func TestLongPollRejectsReusedRequestIDAfterEviction(t *testing.T) {
	for _, sameIdentity := range []bool{true, false} {
		name := "different_identity"
		if sameIdentity {
			name = "same_identity"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m := newConcManager(t, concConfig(t), WithSweeperInterval(24*time.Hour))
				peerA, idA := enrollTestPeer(t, m)
				_, idB := enrollTestPeer(t, m)
				ownerY := idB
				if sameIdentity {
					ownerY = idA
				}
				ctx := t.Context()

				const reusedID = "aaaaaaaa"
				seq := []string{reusedID, "bbbbbbbb"}
				idx := 0
				m.core.mu.Lock()
				m.core.newRequestID = func() (string, error) {
					out := seq[idx]
					idx++
					return out, nil
				}
				m.core.mu.Unlock()

				reqX, err := m.RequestAccess(ctx, RequestAccessInput{
					Identity: idA,
					Pairs:    []PairInput{{Permission: "sign:commit"}},
				})
				if err != nil || reqX.RequestID != reusedID {
					t.Fatalf("reqX = %+v, %v", reqX, err)
				}

				waiter := make(chan *httptest.ResponseRecorder, 1)
				go func() {
					waiter <- control(m, ctx, peerA, http.MethodGet, routeRequests+"/"+reusedID+"?wait=60", "")
				}()
				synctest.Wait()

				// Create a genuine second request Y on idB, then atomically end and evict X
				// and place Y under the reused ID (owned by ownerY) while the waiter is waking
				// up to re-acquire core.mu, directly exercising the pr != orig re-check.
				reqY, err := m.RequestAccess(ctx, RequestAccessInput{
					Identity: idB,
					Pairs:    []PairInput{{Permission: "github:contents:read", Target: concRepo}},
				})
				if err != nil || reqY.RequestID != "bbbbbbbb" {
					t.Fatalf("reqY = %+v, %v", reqY, err)
				}

				m.core.mu.Lock()
				now := m.core.now().UTC()
				prX := m.core.pendingByID[reusedID]
				recX := m.core.recordsByID[reusedID]
				prY := m.core.pendingByID[reqY.RequestID]
				recY := m.core.recordsByID[reqY.RequestID]
				sX := m.core.sessionsByID[prX.sessionID]
				m.core.markPendingTerminalLocked(prX, RequestDeclined, reasonRequestDeclined, now)
				m.core.removeTerminalLocked(prX)
				m.core.removeRecordLocked(recX)
				if stX := m.core.identities[recX.principalID]; stX != nil && stX.latest == recX {
					m.core.clearIdentityHistoryLocked(recX.principalID)
				}
				delete(m.core.pendingByID, prY.id)
				delete(m.core.recordsByID, recY.id)
				if stY := m.core.identities[recY.principalID]; stY != nil && stY.latest == recY {
					delete(m.core.identities, recY.principalID)
					delete(m.core.latestByID, recY.id)
				}
				if sY := m.core.sessionsByID[prY.sessionID]; sY != nil {
					delete(sY.pending, prY.id)
				}
				prY.id = reusedID
				recY.id = reusedID
				if sameIdentity && sX != nil {
					prY.principalID = ownerY.ID()
					prY.sessionID = sX.id
					recY.principalID = ownerY.ID()
					sX.pending[reusedID] = prY
				} else if sY := m.core.sessionsByID[prY.sessionID]; sY != nil {
					sY.pending[reusedID] = prY
				}
				m.core.pendingByID[reusedID] = prY
				m.core.recordsByID[reusedID] = recY
				m.core.setLatestLocked(ownerY, recY)
				m.core.mu.Unlock()

				waited := controlResult[requestView](t, <-waiter, http.StatusOK)
				if waited.RequestID != reusedID || waited.Status != RequestDeclined || len(waited.Pairs) != 1 || waited.Pairs[0].Permission != "sign:commit" {
					t.Fatalf("waiter after ID reuse returned %+v, want original declined sign:commit request X", waited)
				}
				if sameIdentity {
					// Confirm a fresh poll sees Y, proving the waiter rendered its own held record X rather than Y.
					got := controlResult[requestView](t, control(m, ctx, peerA, http.MethodGet, routeRequests+"/"+reusedID, ""), http.StatusOK)
					if got.Status != RequestPending || len(got.Pairs) != 1 || got.Pairs[0].Permission != "github:contents:read" {
						t.Fatalf("fresh poll for reused ID = %+v, want pending replacement request Y", got)
					}
				}
			})
		})
	}
}

func TestPendingStatusRejectsReusedIDBetweenPolls(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newConcManager(t, concConfig(t), WithSweeperInterval(24*time.Hour))
		peer, _ := enrollTestPeer(t, m)
		ctx := t.Context()
		const reusedID = "aaaaaaaa"
		m.core.mu.Lock()
		m.core.newRequestID = func() (string, error) { return reusedID, nil }
		m.core.mu.Unlock()

		first := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"pairs":[{"permission":"sign:commit"}]}`), http.StatusOK)
		findPollPath := func(add submission) string {
			t.Helper()
			// Read directly from the wire so the same test can exercise a
			// server whose list schema predates pending generations.
			type selection struct {
				PendingID  string `json:"pending_id"`
				Generation string `json:"pending_generation"`
			}
			selected := controlResult[selection](t, control(m, ctx, peer, http.MethodGet,
				routeRequests+"/"+add.RequestID, ""), http.StatusOK)
			if selected.PendingID != reusedID {
				t.Fatalf("selected pending ID = %q, want %q", selected.PendingID, reusedID)
			}
			path := routePendingRequests + "/" + selected.PendingID + "?wait=1"
			if selected.Generation != "" {
				path += "&generation=" + selected.Generation
			}
			return path
		}
		oldPath := findPollPath(first)
		view := controlResult[requestView](t, control(m, ctx, peer, http.MethodGet, oldPath, ""), http.StatusOK)
		if view.Status != RequestPending {
			t.Fatalf("first poll = %+v, want pending", view)
		}
		if err := m.DeclineRequest(requestNonceCtx(ctx, m, reusedID), reusedID, concApprover, nil); err != nil {
			t.Fatal(err)
		}
		time.Sleep(m.core.terminalGrace + time.Second)
		replacement := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"pairs":[{"permission":"github:contents:read","target":"`+concRepo+`"}]}`), http.StatusOK)
		if replacement.PendingID != reusedID {
			t.Fatalf("replacement pending ID = %q, want reuse of %q", replacement.PendingID, reusedID)
		}

		problem := controlProblem(t, control(m, ctx, peer, http.MethodGet, oldPath, ""), http.StatusGone)
		if problem.Code != errcode.PendingRequestGone {
			t.Fatalf("old poll error = %+v, want pending_request_gone", problem)
		}
		view = controlResult[requestView](t, control(m, ctx, peer, http.MethodGet, findPollPath(replacement), ""), http.StatusOK)
		if view.Status != RequestPending || len(view.Pairs) != 1 || view.Pairs[0].Permission != "github:contents:read" {
			t.Fatalf("fresh poll = %+v, want pending replacement", view)
		}
	})
}
