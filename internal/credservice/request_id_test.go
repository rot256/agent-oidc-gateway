package credservice

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"testing"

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
		_, id := enrollTestPeer(t, m)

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

		submit := func() *RequestAccessResult {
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

		r1 := submit()
		if r1.RequestID != "aaaaaaaa" {
			t.Fatalf("r1.RequestID = %q, want aaaaaaaa", r1.RequestID)
		}
		r2 := submit()
		if r2.RequestID != "bbbbbbbb" {
			t.Fatalf("r2.RequestID = %q, want bbbbbbbb", r2.RequestID)
		}
		if err := m.DeclineRequest(ctx, r2.RequestID, concApprover, nil); err != nil {
			t.Fatalf("DeclineRequest: %v", err)
		}
		r3 := submit()
		if r3.RequestID != "cccccccc" {
			t.Fatalf("r3.RequestID = %q, want cccccccc", r3.RequestID)
		}
		if idx != len(seq) {
			t.Fatalf("generator calls = %d, want %d", idx, len(seq))
		}
	})

	t.Run("stops after collision retry limit without creating a request", func(t *testing.T) {
		m := newConcManager(t, concConfig(t))
		_, id := enrollTestPeer(t, m)

		m.core.mu.Lock()
		m.core.newRequestID = func() (string, error) { return "aaaaaaaa", nil }
		m.core.mu.Unlock()

		first, err := m.RequestAccess(ctx, RequestAccessInput{
			Identity: id,
			Pairs:    []PairInput{{Permission: "sign:commit"}},
		})
		if err != nil || first.RequestID != "aaaaaaaa" {
			t.Fatalf("first RequestAccess = %+v, %v", first, err)
		}

		if _, err := m.RequestAccess(ctx, RequestAccessInput{
			Identity: id,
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
		if p.Code != "request_not_found" {
			t.Errorf("GET %s/%s code = %q, want request_not_found", routeRequests, id, p.Code)
		}
		cursor := base64.RawURLEncoding.EncodeToString([]byte("2026-12-08T12:00:00Z/" + id))
		p = controlProblem(t, control(m, ctx, peer, http.MethodGet, routeRequests+"?cursor="+cursor, ""), http.StatusBadRequest)
		if p.Code != "invalid_request" {
			t.Errorf("GET %s?cursor=(%s) code = %q, want invalid_request", routeRequests, id, p.Code)
		}
	}
}
