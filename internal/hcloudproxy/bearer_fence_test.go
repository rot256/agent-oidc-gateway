package hcloudproxy

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
)

type hetznerAuth func(context.Context, string, string) (*hetznerpolicy.HetznerAuthResult, error)

func (f hetznerAuth) IsLocked() bool { return false }

func (f hetznerAuth) AuthorizeHetznerToken(ctx context.Context, raw, project string) (*hetznerpolicy.HetznerAuthResult, error) {
	return f(ctx, raw, project)
}

func TestHetznerPeerGateAndFallbackBacking(t *testing.T) {
	h := newTestHarness(t)
	pair := credservice.PairInput{Permission: "hcloud:read", Target: "staging"}
	tok, _, _ := h.grantToken(pair)
	count := 0
	proxy := NewHandler(hetznerAuth(func(ctx context.Context, raw, project string) (*hetznerpolicy.HetznerAuthResult, error) {
		count++
		if got := bearer.PeerIP(ctx).String(); got != "192.0.2.6" {
			t.Errorf("peer = %s", got)
		}
		res, err := h.auth.AuthorizeHetznerToken(ctx, raw, project)
		if err == nil {
			res.ConfirmUse = nil
			if count == 2 {
				res.Done = make(chan struct{})
			}
		}
		return res, err
	}), nil, WithCloudBaseURL(h.api.cloudBaseURL()), WithUpstreamCA(h.api.caPEM))
	defer proxy.CloseIdleConnections()
	for _, test := range []struct {
		scheme string
		want   int
		count  int
	}{
		{"http", http.StatusUnauthorized, 0},
		{"https", http.StatusForbidden, 2},
	} {
		r := httptest.NewRequest(http.MethodGet, test.scheme+"://gateway.example/hcloud/staging/v1/servers", nil)
		r.RemoteAddr = "[::ffff:192.0.2.6]:8080"
		r.Header.Set("X-Forwarded-For", "192.0.2.99")
		r.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		proxy.ServeHTTP(w, r)
		if w.Code != test.want || count != test.count || len(h.api.requests()) != 0 {
			t.Fatalf("%s: status=%d, authorizations=%d, upstream calls=%d", test.scheme, w.Code, count, len(h.api.requests()))
		}
	}
}

func TestHetznerRejectsEscapedCredentialBeforePolicy(t *testing.T) {
	h := newTestHarness(t)
	tok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:write", Target: "staging"})
	escaped := `\u0067` + tok[1:]
	for _, body := range []string{
		`{"name":"` + escaped + `"}`,
		`{"` + escaped + `":"unexpected field"}`,
		`{"labels":{"` + escaped + `":true,"` + escaped + `":false}}`,
	} {
		rec := h.do(http.MethodPost, "/hcloud/staging/v1/servers", tok, body)
		if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), tok) || len(h.api.requests()) != 0 {
			t.Fatalf("status=%d, response=%s, upstream calls=%d", rec.Code, rec.Body, len(h.api.requests()))
		}
	}
}

func TestHetznerRejectsCredentialFormedByRewrite(t *testing.T) {
	h := newTestHarness(t)
	name := "gwd_" + strings.Repeat("a", 43)
	tok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:dns", Target: "staging/example.com/" + name})
	body := `{"name":"` + strings.ToUpper(name) + `","type":"TXT","records":[{"value":"text"}]}`
	rec := h.do(http.MethodPost, "/hcloud/staging/v1/zones/example.com/rrsets", tok, body)
	if rec.Code != http.StatusForbidden || len(h.api.requests()) == 0 || len(h.api.nonPreflightRequests()) != 0 {
		t.Fatalf("status=%d, response=%s, upstream calls=%+v", rec.Code, rec.Body, h.api.requests())
	}
}

func TestConcurrencyHetznerSelectedGrantFencesBufferedResponse(t *testing.T) {
	for _, revoke := range []string{"selected", "unselected"} {
		t.Run(revoke, func(t *testing.T) {
			h := newTestHarness(t)
			identity := h.auth.admit(t)
			request := func(permission string) *credservice.RequestAccessResult {
				t.Helper()
				res, err := h.svc.RequestAccess(t.Context(), credservice.RequestAccessInput{Identity: identity, Pairs: []credservice.PairInput{
					{Permission: permission, Target: "staging"},
				}})
				if err != nil || !res.GrantedImmediately {
					t.Fatalf("grant: %+v, %v", res, err)
				}
				return res
			}
			selected := request("hcloud:read")
			unselected := request("hetzner:storage:read")
			tok := h.auth.bind(identity, credservice.PairInput{Permission: "hcloud:read", Target: "staging"})
			up := startStreamingUpstream(t, false)
			front := newStreamingFront(t, h, up)
			done := make(chan streamResult, 1)
			go func() { done <- fetchResponse(front, tok) }()
			awaitHetznerFence(t, up.firstSent, "upstream body")
			before, err := h.svc.StatusSnapshot(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			for _, g := range before.Sessions[0].Grants {
				if g.ID == unselected.GrantID && g.LastUsedAt.After(g.ApprovedAt) {
					t.Fatal("cloud operation refreshed the unused storage grant")
				}
			}
			retired := selected
			status := http.StatusForbidden
			if revoke == "unselected" {
				retired, status = unselected, http.StatusOK
			}
			if err := h.svc.RevokeGrant(t.Context(), retired.SessionID, retired.GrantID, "approver", nil); err != nil {
				t.Fatal(err)
			}
			if revoke == "unselected" {
				close(up.release)
			}
			select {
			case res := <-done:
				if res.err != nil || res.status != status {
					t.Fatalf("response after %s revoke: %+v", revoke, res)
				}
			case <-time.After(4 * time.Second):
				t.Fatal("handler did not finish")
			}
		})
	}
}

type blockedHetznerWriter struct {
	*httptest.ResponseRecorder
	writing, canceled chan struct{}
	once              sync.Once
}

func (w *blockedHetznerWriter) Write([]byte) (int, error) {
	close(w.writing)
	<-w.canceled
	return 0, errors.New("downstream write canceled")
}

func (w *blockedHetznerWriter) SetWriteDeadline(time.Time) error {
	w.once.Do(func() { close(w.canceled) })
	return nil
}

func TestConcurrencyHetznerRevokesBlockedDownstreamWrite(t *testing.T) {
	for _, path := range []string{"/hcloud/staging/v1/servers", "/hcloud/staging/v1/zones/example.com"} {
		t.Run(path, func(t *testing.T) {
			h := newTestHarness(t)
			tok, sess, grant := h.grantToken(credservice.PairInput{Permission: "hcloud:read", Target: "staging"})
			r := httptest.NewRequest(http.MethodGet, "https://gateway.example"+path, nil)
			r.Header.Set("Authorization", "Bearer "+tok)
			w := &blockedHetznerWriter{ResponseRecorder: httptest.NewRecorder(), writing: make(chan struct{}), canceled: make(chan struct{})}
			defer w.once.Do(func() { close(w.canceled) })
			done := make(chan struct{})
			go func() {
				defer close(done)
				h.proxy.ServeHTTP(w, r)
			}()
			awaitHetznerFence(t, w.writing, "downstream write")
			if err := h.svc.RevokeGrant(t.Context(), sess, grant, "approver", nil); err != nil {
				t.Fatal(err)
			}
			awaitHetznerFence(t, done, "downstream cancellation")
		})
	}
}

func awaitHetznerFence(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(4 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}
