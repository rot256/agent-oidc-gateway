package hcloudproxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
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
			if revoke == "unselected" {
				retired = unselected
			}
			if err := h.svc.RevokeGrant(t.Context(), retired.SessionID, retired.GrantID, "approver", nil); err != nil {
				t.Fatal(err)
			}
			if revoke == "unselected" {
				close(up.release)
			} else {
				defer close(up.release)
			}
			select {
			case res := <-done:
				if revoke == "selected" {
					denied := res.err == nil && res.status == http.StatusForbidden && string(res.body) == "access denied\n"
					aborted := res.err != nil && !strings.Contains(string(res.body), streamSecondChunk)
					if !denied && !aborted {
						t.Fatalf("response after selected revoke: %+v, want 403 or aborted stream without post-revoke bytes", res)
					}
				} else if res.err != nil || res.status != http.StatusOK {
					t.Fatalf("response after unselected revoke: %+v, want 200", res)
				}
			case <-time.After(4 * time.Second):
				t.Fatal("handler did not finish")
			}
		})
	}
}

type blockedHetznerWriter struct {
	*httptest.ResponseRecorder
	blockFlush        bool
	blocked, canceled chan struct{}
	once              sync.Once
}

func (w *blockedHetznerWriter) block() error {
	close(w.blocked)
	<-w.canceled
	return errors.New("downstream write canceled")
}

func (w *blockedHetznerWriter) Write(body []byte) (int, error) {
	if w.blockFlush {
		return w.ResponseRecorder.Write(body)
	}
	return 0, w.block()
}

func (w *blockedHetznerWriter) FlushError() error {
	if w.blockFlush {
		return w.block()
	}
	return nil
}

func (w *blockedHetznerWriter) SetWriteDeadline(end time.Time) error {
	if !end.After(time.Now()) {
		w.once.Do(func() { close(w.canceled) })
	}
	return nil
}

func TestConcurrencyHetznerRevokesBlockedDownstreamWrite(t *testing.T) {
	for _, tc := range []struct {
		path string
		pair credservice.PairInput
	}{
		{"/hcloud/staging/v1/servers", credservice.PairInput{Permission: "hcloud:read", Target: "staging"}},
		{"/hcloud/staging/v1/zones/example.com", credservice.PairInput{Permission: "hcloud:dns", Target: "staging/example.com/www"}},
	} {
		for _, stage := range []string{"write", "flush"} {
			t.Run(tc.path+"/"+stage, func(t *testing.T) {
				h := newTestHarness(t)
				tok, sess, grant := h.grantToken(tc.pair)
				r := httptest.NewRequest(http.MethodGet, "https://gateway.example"+tc.path, nil)
				r.Header.Set("Authorization", "Bearer "+tok)
				w := &blockedHetznerWriter{
					ResponseRecorder: httptest.NewRecorder(), blockFlush: stage == "flush",
					blocked: make(chan struct{}), canceled: make(chan struct{}),
				}
				defer w.once.Do(func() { close(w.canceled) })
				result := make(chan any, 1)
				go func() {
					defer func() { result <- recover() }()
					h.proxy.ServeHTTP(w, r)
				}()
				awaitHetznerFence(t, w.blocked, "downstream "+stage)
				if err := h.svc.RevokeGrant(t.Context(), sess, grant, "approver", nil); err != nil {
					t.Fatal(err)
				}
				select {
				case p := <-result:
					if p != http.ErrAbortHandler {
						t.Errorf("interrupted %s returned %v, want http.ErrAbortHandler", stage, p)
					}
					if !strings.Contains(h.logBuf.String(), `"msg":"hcloud_proxy_stream_aborted"`) {
						t.Errorf("interrupted %s missing hcloud_proxy_stream_aborted log:\n%s", stage, h.logBuf.String())
					}
				case <-time.After(4 * time.Second):
					t.Fatal("downstream cancellation did not interrupt the response")
				}
			})
		}
	}
}

type socketHetznerWriter struct {
	*httptest.ResponseRecorder
	conn                        net.Conn
	flushing                    chan struct{}
	flushOnce                   sync.Once
	readDeadline, writeDeadline time.Time
	err                         error
}

func (w *socketHetznerWriter) SetReadDeadline(end time.Time) error {
	w.readDeadline = end
	return w.conn.SetReadDeadline(end)
}

func (w *socketHetznerWriter) SetWriteDeadline(end time.Time) error {
	w.writeDeadline = end
	return w.conn.SetWriteDeadline(end)
}

func (w *socketHetznerWriter) FlushError() error {
	if w.Body.Len() == 0 {
		return nil
	}
	w.flushOnce.Do(func() { close(w.flushing) })
	_, w.err = w.conn.Write(w.Body.Bytes())
	return w.err
}

func TestHetznerSelectedGrantDeadlineStopsPendingWrite(t *testing.T) {
	h := newTestHarness(t)
	handler := h.svc.AgentHandler()
	peer, _ := enrolled.Request(t, handler, enrolled.Origin, enrolled.Token, "hetzner")
	identity, err := h.svc.Admit(peer)
	if err != nil {
		t.Fatal(err)
	}
	fixed := false
	grant := func(permission, lifetime string) time.Time {
		t.Helper()
		res, err := h.svc.RequestAccess(t.Context(), credservice.RequestAccessInput{Identity: identity, Pairs: []credservice.PairInput{
			{Permission: permission, Target: "staging", Lifetime: lifetime, Refresh: &fixed},
		}})
		if err != nil || !res.GrantedImmediately || res.ExpiresAt.IsZero() {
			t.Fatalf("issue %s grant: %v", permission, err)
		}
		return res.ExpiresAt
	}
	grant("hetzner:storage:read", "1h")
	cloudEnd := grant("hcloud:read", "2s")
	issue := httptest.NewRequest(http.MethodPost, enrolled.Origin+"/gw/v1/bearers", strings.NewReader(`{"audience":"hetzner/staging"}`))
	issue.TLS = peer.TLS
	out := httptest.NewRecorder()
	handler.ServeHTTP(out, issue)
	var issued struct {
		Token     string
		ExpiresAt time.Time `json:"expires_at"`
	}
	if err := json.Unmarshal(out.Body.Bytes(), &issued); err != nil || out.Code != http.StatusOK ||
		issued.Token == "" || !issued.ExpiresAt.After(cloudEnd) {
		t.Fatalf("issue project bearer: status %d, expiry %v, error %v", out.Code, issued.ExpiresAt, err)
	}

	proxy := NewHandler(hetznerAuth(func(ctx context.Context, raw, project string) (*hetznerpolicy.HetznerAuthResult, error) {
		res, err := h.svc.AuthorizeHetznerToken(ctx, raw, project)
		if err != nil {
			return nil, err
		}
		confirm := res.ConfirmUse
		res.ConfirmUse = func(ctx context.Context, used []grants.Pair) ([]context.Context, time.Time, bool) {
			selected, end, ok := confirm(ctx, used)
			for i, grantCtx := range selected {
				// Keep cancellation from reaching the writer. Only its
				// installed socket deadline can interrupt the flush.
				selected[i] = context.WithoutCancel(grantCtx)
			}
			return selected, end, ok
		}
		return res, nil
	}), nil, WithCloudBaseURL(h.api.cloudBaseURL()), WithUpstreamCA(h.api.caPEM))
	defer proxy.CloseIdleConnections()

	client, conn := net.Pipe()
	defer client.Close()
	defer conn.Close()
	w := &socketHetznerWriter{ResponseRecorder: httptest.NewRecorder(), conn: conn, flushing: make(chan struct{})}
	r := httptest.NewRequest(http.MethodGet, enrolled.Origin+"/hcloud/staging/v1/servers", nil)
	r.Header.Set("Authorization", "Bearer "+issued.Token)
	result := make(chan any, 1)
	go func() {
		defer func() { result <- recover() }()
		proxy.ServeHTTP(w, r)
	}()
	awaitHetznerFence(t, w.flushing, "pending downstream flush")
	if !w.readDeadline.Equal(cloudEnd) || !w.writeDeadline.Equal(cloudEnd) {
		t.Fatalf("operation deadlines read %v, write %v, want selected grant deadline %v", w.readDeadline, w.writeDeadline, cloudEnd)
	}
	select {
	case p := <-result:
		if p != http.ErrAbortHandler || !errors.Is(w.err, os.ErrDeadlineExceeded) {
			t.Fatalf("flush returned %v, handler recovered %v, want socket deadline and abort", w.err, p)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("selected-grant expiry did not interrupt the pending flush")
	}
}

type deadlineCallbackWriter struct {
	*httptest.ResponseRecorder
	cancelGrant                     context.CancelFunc
	started, release, flushReturned chan struct{}
}

func (w *deadlineCallbackWriter) FlushError() error {
	w.cancelGrant()
	<-w.started
	close(w.flushReturned)
	return nil
}

func (w *deadlineCallbackWriter) SetWriteDeadline(time.Time) error {
	close(w.started)
	<-w.release
	return nil
}

func TestConcurrencyHetznerJoinsSelectedGrantCallback(t *testing.T) {
	h := newTestHarness(t)
	tok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:read", Target: "staging"})
	selected, cancelGrant := context.WithCancel(t.Context())
	defer cancelGrant()
	proxy := NewHandler(hetznerAuth(func(ctx context.Context, raw, project string) (*hetznerpolicy.HetznerAuthResult, error) {
		res, err := h.auth.AuthorizeHetznerToken(ctx, raw, project)
		if err == nil {
			res.ConfirmUse = func(context.Context, []grants.Pair) ([]context.Context, time.Time, bool) {
				return []context.Context{selected}, time.Time{}, true
			}
		}
		return res, err
	}), nil, WithCloudBaseURL(h.api.cloudBaseURL()), WithUpstreamCA(h.api.caPEM))
	defer proxy.CloseIdleConnections()
	r := httptest.NewRequest(http.MethodGet, "https://gateway.example/hcloud/staging/v1/servers", nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	w := &deadlineCallbackWriter{
		ResponseRecorder: httptest.NewRecorder(), cancelGrant: cancelGrant, started: make(chan struct{}),
		release: make(chan struct{}), flushReturned: make(chan struct{}),
	}
	release := sync.OnceFunc(func() { close(w.release) })
	defer release()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			if p := recover(); p != nil && p != http.ErrAbortHandler {
				panic(p)
			}
		}()
		proxy.ServeHTTP(w, r)
	}()
	awaitHetznerFence(t, w.flushReturned, "flush with a selected-grant callback in progress")
	select {
	case <-done:
		t.Fatal("handler returned while the selected-grant callback still held the response writer")
	case <-time.After(100 * time.Millisecond):
	}
	release()
	awaitHetznerFence(t, done, "handler completion after the callback returns")
}

type writeCountingListener struct {
	net.Listener
	bytes *atomic.Int64
}

func (l writeCountingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &writeCountingConn{Conn: conn, bytes: l.bytes}, nil
}

type writeCountingConn struct {
	net.Conn
	bytes *atomic.Int64
}

func (c *writeCountingConn) Write(data []byte) (int, error) {
	n, err := c.Conn.Write(data)
	c.bytes.Add(int64(n))
	return n, err
}

func TestHetznerFlushesBufferedTLSResponseBeforeReturning(t *testing.T) {
	for _, tc := range []struct {
		path string
		pair credservice.PairInput
	}{
		{"/hcloud/staging/v1/servers", credservice.PairInput{Permission: "hcloud:read", Target: "staging"}},
		{"/hcloud/staging/v1/zones/example.com", credservice.PairInput{Permission: "hcloud:dns", Target: "staging/example.com/www"}},
	} {
		t.Run(tc.path, func(t *testing.T) {
			h := newTestHarness(t)
			tok, _, _ := h.grantToken(tc.pair)
			var written atomic.Int64
			result := make(chan int64, 1)
			front := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				before := written.Load()
				h.proxy.ServeHTTP(w, r)
				result <- written.Load() - before
			}))
			front.Listener = writeCountingListener{Listener: front.Listener, bytes: &written}
			front.StartTLS()
			defer front.Close()
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, front.URL+tc.path, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+tok)
			resp, err := front.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil || len(body) == 0 || len(body) >= 2048 || resp.StatusCode != http.StatusOK {
				t.Fatalf("want a response small enough for net/http buffering, got status %d, %d bytes, %v", resp.StatusCode, len(body), err)
			}
			if during := <-result; during < int64(len(body)) || resp.ContentLength != int64(len(body)) {
				t.Errorf("flushed %d wire bytes during handling %d body bytes; Content-Length=%d", during, len(body), resp.ContentLength)
			}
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

func issueRealProjectBearer(t *testing.T, svc *credservice.Manager, project string, pairs ...credservice.PairInput) (string, []*credservice.RequestAccessResult) {
	return issueRealProjectBearerFrom(t, svc, project, "", pairs...)
}

func issueRealProjectBearerFrom(t *testing.T, svc *credservice.Manager, project, remoteAddr string, pairs ...credservice.PairInput) (string, []*credservice.RequestAccessResult) {
	t.Helper()
	handler := svc.AgentHandler()
	peer, _ := enrolled.Request(t, handler, enrolled.Origin, enrolled.Token, "hetzner")
	identity, err := svc.Admit(peer)
	if err != nil {
		t.Fatal(err)
	}
	results := make([]*credservice.RequestAccessResult, 0, len(pairs))
	for _, p := range pairs {
		res, err := svc.RequestAccess(t.Context(), credservice.RequestAccessInput{
			Identity: identity,
			Pairs:    []credservice.PairInput{p},
		})
		if err != nil || !res.GrantedImmediately {
			t.Fatalf("grant %+v: %+v, %v", p, res, err)
		}
		results = append(results, res)
	}
	issue := httptest.NewRequest(http.MethodPost, enrolled.Origin+"/gw/v1/bearers", strings.NewReader(`{"audience":"hetzner/`+project+`"}`))
	issue.TLS = peer.TLS
	if remoteAddr != "" {
		issue.RemoteAddr = remoteAddr
	}
	out := httptest.NewRecorder()
	handler.ServeHTTP(out, issue)
	var issued struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(out.Body.Bytes(), &issued); err != nil || out.Code != http.StatusOK || issued.Token == "" {
		t.Fatalf("issue project bearer: status=%d body=%q err=%v", out.Code, out.Body.String(), err)
	}
	return issued.Token, results
}

func TestConcurrencyPreflightRevokeCancelsFetchAndReleasesLock(t *testing.T) {
	for _, tc := range []struct {
		name           string
		method         string
		path           string
		body           string
		preflightPath  string
		preflightPage  string
		seedExtraZones bool
		pairs          []credservice.PairInput
		revokeIdx      int
		revokeKeepOnly bool
		wantStatus     int
	}{
		{
			name:          "mutation_authorizing_grant_revoked",
			method:        http.MethodPost,
			path:          "/hcloud/staging/v1/servers/10/actions/poweroff",
			preflightPath: "/v1/servers/10",
			pairs: []credservice.PairInput{
				{Permission: "hcloud:write", Target: "staging[env=dev]"},
				{Permission: "hcloud:read", Target: "staging"},
			},
			revokeIdx:  0,
			wantStatus: http.StatusForbidden,
		},
		{
			name:          "mutation_unrelated_grant_revoked_completes",
			method:        http.MethodPost,
			path:          "/hcloud/staging/v1/servers/10/actions/poweroff",
			preflightPath: "/v1/servers/10",
			pairs: []credservice.PairInput{
				{Permission: "hcloud:write", Target: "staging[env=dev]"},
				{Permission: "hetzner:storage:read", Target: "staging"},
			},
			revokeIdx:      1,
			revokeKeepOnly: true,
			wantStatus:     http.StatusCreated,
		},
		{
			name:          "dns_read_preflight_authorizing_grant_revoked",
			method:        http.MethodGet,
			path:          "/hcloud/staging/v1/zones/42",
			preflightPath: "/v1/zones/42",
			pairs: []credservice.PairInput{
				{Permission: "hcloud:dns", Target: "staging/example.com"},
				{Permission: "hetzner:storage:read", Target: "staging"},
			},
			revokeIdx:  0,
			wantStatus: http.StatusForbidden,
		},
		{
			name:          "dns_zone_wide_change_revoked_while_record_grant_survives",
			method:        http.MethodPost,
			path:          "/hcloud/staging/v1/zones/example.com/actions/change_ttl",
			body:          `{"ttl":600}`,
			preflightPath: "/v1/zones/example.com",
			pairs: []credservice.PairInput{
				{Permission: "hcloud:dns", Target: "staging/example.com"},
				{Permission: "hcloud:dns", Target: "staging/example.com/www"},
			},
			revokeIdx:  0,
			wantStatus: http.StatusForbidden,
		},
		{
			name:          "dns_zone_wide_change_by_id_revoked_while_record_grant_survives",
			method:        http.MethodPost,
			path:          "/hcloud/staging/v1/zones/200/actions/change_ttl",
			body:          `{"ttl":600}`,
			preflightPath: "/v1/zones/200",
			pairs: []credservice.PairInput{
				{Permission: "hcloud:dns", Target: "staging/example.com"},
				{Permission: "hcloud:dns", Target: "staging/example.com/www"},
			},
			revokeIdx:  0,
			wantStatus: http.StatusForbidden,
		},
		{
			name:          "managed_cert_create_covering_dns_revoked_while_other_zone_survives",
			method:        http.MethodPost,
			path:          "/hcloud/staging/v1/certificates",
			body:          `{"name":"managed","type":"managed","domain_names":["app.example.com"]}`,
			preflightPath: "/v1/zones",
			pairs: []credservice.PairInput{
				{Permission: "hcloud:write", Target: "staging"},
				{Permission: "hcloud:dns", Target: "staging/example.com"},
				{Permission: "hcloud:dns", Target: "staging/other.org"},
			},
			revokeIdx:  1,
			wantStatus: http.StatusForbidden,
		},
		{
			name:          "managed_cert_wildcard_zone_grant_revoked_while_record_grant_survives",
			method:        http.MethodPost,
			path:          "/hcloud/staging/v1/certificates",
			body:          `{"name":"managed-wild","type":"managed","domain_names":["*.example.com"]}`,
			preflightPath: "/v1/zones",
			pairs: []credservice.PairInput{
				{Permission: "hcloud:write", Target: "staging"},
				{Permission: "hcloud:dns", Target: "staging/example.com"},
				{Permission: "hcloud:dns", Target: "staging/example.com/@"},
			},
			revokeIdx:  1,
			wantStatus: http.StatusForbidden,
		},
		{
			name:          "managed_cert_create_unrelated_dns_revoked_completes",
			method:        http.MethodPost,
			path:          "/hcloud/staging/v1/certificates",
			body:          `{"name":"managed","type":"managed","domain_names":["app.example.com"]}`,
			preflightPath: "/v1/zones",
			pairs: []credservice.PairInput{
				{Permission: "hcloud:write", Target: "staging"},
				{Permission: "hcloud:dns", Target: "staging/example.com"},
				{Permission: "hcloud:dns", Target: "staging/other.org"},
			},
			revokeIdx:      2,
			revokeKeepOnly: true,
			wantStatus:     http.StatusCreated,
		},
		{
			name:          "dns_zone_wide_by_id_resolved_revoked_while_other_zone_survives",
			method:        http.MethodPut,
			path:          "/hcloud/staging/v1/zones/200/rrsets/www/NS",
			body:          `{"labels":{"owner":"y"}}`,
			preflightPath: "/v1/zones/200/rrsets/www/NS",
			pairs: []credservice.PairInput{
				{Permission: "hcloud:dns", Target: "staging/example.com"},
				{Permission: "hcloud:dns", Target: "staging/other.org"},
			},
			revokeIdx:  0,
			wantStatus: http.StatusForbidden,
		},
		{
			name:          "dns_zone_wide_by_id_resolved_unrelated_zone_revoked_completes",
			method:        http.MethodPut,
			path:          "/hcloud/staging/v1/zones/200/rrsets/www/NS",
			body:          `{"labels":{"owner":"y"}}`,
			preflightPath: "/v1/zones/200/rrsets/www/NS",
			pairs: []credservice.PairInput{
				{Permission: "hcloud:dns", Target: "staging/example.com"},
				{Permission: "hcloud:dns", Target: "staging/other.org"},
			},
			revokeIdx:      1,
			revokeKeepOnly: true,
			wantStatus:     http.StatusOK,
		},
		{
			name:           "managed_cert_child_zone_revoked_while_parent_zone_survives",
			method:         http.MethodPost,
			path:           "/hcloud/staging/v1/certificates",
			body:           `{"name":"managed-child","type":"managed","domain_names":["app.prod.example.com"]}`,
			preflightPath:  "/v1/zones",
			preflightPage:  "2",
			seedExtraZones: true,
			pairs: []credservice.PairInput{
				{Permission: "hcloud:write", Target: "staging"},
				{Permission: "hcloud:dns", Target: "staging/prod.example.com"},
				{Permission: "hcloud:dns", Target: "staging/example.com"},
			},
			revokeIdx:  1,
			wantStatus: http.StatusForbidden,
		},
		{
			name:           "managed_cert_child_zone_parent_revoked_completes",
			method:         http.MethodPost,
			path:           "/hcloud/staging/v1/certificates",
			body:           `{"name":"managed-child","type":"managed","domain_names":["app.prod.example.com"]}`,
			preflightPath:  "/v1/zones",
			preflightPage:  "2",
			seedExtraZones: true,
			pairs: []credservice.PairInput{
				{Permission: "hcloud:write", Target: "staging"},
				{Permission: "hcloud:dns", Target: "staging/prod.example.com"},
				{Permission: "hcloud:dns", Target: "staging/example.com"},
			},
			revokeIdx:      2,
			revokeKeepOnly: true,
			wantStatus:     http.StatusCreated,
		},
		{
			name:           "managed_cert_wildcard_child_apex_revoked_while_parent_zone_survives",
			method:         http.MethodPost,
			path:           "/hcloud/staging/v1/certificates",
			body:           `{"name":"managed-wild-child","type":"managed","domain_names":["*.example.com"]}`,
			preflightPath:  "/v1/zones",
			preflightPage:  "2",
			seedExtraZones: true,
			pairs: []credservice.PairInput{
				{Permission: "hcloud:write", Target: "staging"},
				{Permission: "hcloud:dns", Target: "staging/example.com"},
				{Permission: "hcloud:dns", Target: "staging/prod.example.com/@"},
			},
			revokeIdx:  2,
			wantStatus: http.StatusForbidden,
		},
		{
			name:          "managed_cert_retry_covering_dns_revoked_while_other_zone_survives",
			method:        http.MethodPost,
			path:          "/hcloud/staging/v1/certificates/112/actions/retry",
			preflightPath: "/v1/zones",
			pairs: []credservice.PairInput{
				{Permission: "hcloud:write", Target: "staging"},
				{Permission: "hcloud:dns", Target: "staging/example.com"},
				{Permission: "hcloud:dns", Target: "staging/other.org"},
			},
			revokeIdx:  1,
			wantStatus: http.StatusForbidden,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestHarness(t)
			h.api.seed("staging", "/zones", 201, "other.org", map[string]string{}, nil)
			if tc.seedExtraZones {
				h.api.seed("staging", "/zones", 202, "prod.example.com", map[string]string{}, nil)
				for i := range 55 {
					h.api.seed("staging", "/zones", int64(1000+i), fmt.Sprintf("extra-%02d.invalid", i), map[string]string{}, nil)
				}
			}
			h.api.seed("staging", "/certificates", 112, "managed-cert", map[string]string{"env": "dev"}, map[string]any{
				"type":         "managed",
				"domain_names": []any{"app.example.com"},
			})
			proxy := NewHandler(h.svc, nil, WithCloudBaseURL(h.api.cloudBaseURL()), WithUpstreamCA(h.api.caPEM))
			defer proxy.CloseIdleConnections()

			tok, grants := issueRealProjectBearer(t, h.svc, "staging", tc.pairs...)
			otherTok, _ := issueRealProjectBearer(t, h.svc, "staging", credservice.PairInput{Permission: "hcloud:write", Target: "staging"})

			preflightEntered := make(chan struct{})
			preflightCanceled := make(chan struct{})
			releasePreflight := make(chan struct{})
			var enteredOnce, canceledOnce, releaseOnce sync.Once
			release := func() { releaseOnce.Do(func() { close(releasePreflight) }) }
			h.api.mu.Lock()
			h.api.onRequest = func(r *http.Request, _ *MatchedRoute) {
				if r.Method == http.MethodGet && r.URL.Path == tc.preflightPath &&
					(tc.preflightPage == "" || r.URL.Query().Get("page") == tc.preflightPage) {
					enteredOnce.Do(func() { close(preflightEntered) })
					select {
					case <-r.Context().Done():
						canceledOnce.Do(func() { close(preflightCanceled) })
					case <-releasePreflight:
					}
				}
			}
			h.api.mu.Unlock()
			defer release()

			rec := httptest.NewRecorder()
			done := make(chan struct{})
			go func() {
				defer close(done)
				var bodyReader io.Reader
				if tc.body != "" {
					bodyReader = strings.NewReader(tc.body)
				}
				req := httptest.NewRequest(tc.method, enrolled.Origin+tc.path, bodyReader)
				req.Header.Set("Authorization", "Bearer "+tok)
				enrolled.WithTLSPeer(proxy).ServeHTTP(rec, req)
			}()

			awaitHetznerFence(t, preflightEntered, "preflight GET to reach upstream")

			target := grants[tc.revokeIdx]
			if err := h.svc.RevokeGrant(t.Context(), target.SessionID, target.GrantID, "approver", nil); err != nil {
				t.Fatalf("RevokeGrant: %v", err)
			}
			if tc.revokeKeepOnly {
				// Release preflight after revoking the unrelated grant; request must succeed.
				h.api.mu.Lock()
				h.api.onRequest = nil
				h.api.mu.Unlock()
				release()
			} else {
				// Preflight GET must be cancelled promptly even though surviving grants keep the project bearer live.
				awaitHetznerFence(t, preflightCanceled, "preflight GET context cancellation after revoke")
			}

			awaitHetznerFence(t, done, "handler to finish after preflight revoke")
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body=%q)", rec.Code, tc.wantStatus, rec.Body.String())
			}

			if !tc.revokeKeepOnly {
				// No mutation dispatch may have reached upstream.
				for _, r := range h.api.requests() {
					if r.Method != http.MethodGet {
						t.Fatalf("post-revoke mutation dispatched upstream: %+v", r)
					}
				}
				// Project lock must already be released for other mutations on staging.
				h.api.mu.Lock()
				h.api.onRequest = nil
				h.api.mu.Unlock()
				rec2 := httptest.NewRecorder()
				req2 := httptest.NewRequest(http.MethodPost, enrolled.Origin+"/hcloud/staging/v1/servers/10/actions/poweron", nil)
				req2.Header.Set("Authorization", "Bearer "+otherTok)
				enrolled.WithTLSPeer(proxy).ServeHTTP(rec2, req2)
				if rec2.Code != http.StatusCreated {
					t.Fatalf("follow-up mutation after preflight revoke: status=%d body=%q, want 201", rec2.Code, rec2.Body.String())
				}
			}
		})
	}
}

func TestConcurrencyDNSReadConfirmUseOnlyBindsAuthorizingZone(t *testing.T) {
	for _, tc := range []struct {
		name           string
		pairs          []credservice.PairInput
		revokeIdx      int
		wantStatus     int
		wantFullLabels bool
	}{
		{
			name: "zone_A_and_B_revoke_B_succeeds",
			pairs: []credservice.PairInput{
				{Permission: "hcloud:dns", Target: "staging/example.com"},
				{Permission: "hcloud:dns", Target: "staging/other.org"},
			},
			revokeIdx:      1,
			wantStatus:     http.StatusOK,
			wantFullLabels: true,
		},
		{
			name: "zone_A_and_B_revoke_A_denies",
			pairs: []credservice.PairInput{
				{Permission: "hcloud:dns", Target: "staging/example.com"},
				{Permission: "hcloud:dns", Target: "staging/other.org"},
			},
			revokeIdx:  0,
			wantStatus: http.StatusForbidden,
		},
		{
			name: "record_A_and_zone_B_revoke_B_succeeds",
			pairs: []credservice.PairInput{
				{Permission: "hcloud:dns", Target: "staging/example.com/www"},
				{Permission: "hcloud:dns", Target: "staging/other.org"},
			},
			revokeIdx:      1,
			wantStatus:     http.StatusOK,
			wantFullLabels: false,
		},
		{
			name: "record_A_and_zone_B_revoke_A_denies",
			pairs: []credservice.PairInput{
				{Permission: "hcloud:dns", Target: "staging/example.com/www"},
				{Permission: "hcloud:dns", Target: "staging/other.org"},
			},
			revokeIdx:  0,
			wantStatus: http.StatusForbidden,
		},
		{
			name: "zone_wide_A_and_record_A_revoke_record_succeeds",
			pairs: []credservice.PairInput{
				{Permission: "hcloud:dns", Target: "staging/example.com"},
				{Permission: "hcloud:dns", Target: "staging/example.com/www"},
			},
			revokeIdx:      1,
			wantStatus:     http.StatusOK,
			wantFullLabels: true,
		},
		{
			name: "zone_wide_A_and_record_A_revoke_zone_wide_denies",
			pairs: []credservice.PairInput{
				{Permission: "hcloud:dns", Target: "staging/example.com"},
				{Permission: "hcloud:dns", Target: "staging/example.com/www"},
			},
			revokeIdx:  0,
			wantStatus: http.StatusForbidden,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestHarness(t)
			h.api.seed("staging", "/zones", 201, "other.org", map[string]string{}, nil)
			proxy := NewHandler(h.svc, nil, WithCloudBaseURL(h.api.cloudBaseURL()), WithUpstreamCA(h.api.caPEM))
			defer proxy.CloseIdleConnections()

			tok, gs := issueRealProjectBearer(t, h.svc, "staging", tc.pairs...)

			// The first GET /v1/zones/example.com is the policy preflight lookup;
			// the second is the actual forwarded read after ConfirmUse has bound
			// the selected grants.
			var getCount atomic.Int32
			forwardedEntered := make(chan struct{})
			releaseForwarded := make(chan struct{})
			var enteredOnce, releaseOnce sync.Once
			release := func() { releaseOnce.Do(func() { close(releaseForwarded) }) }
			defer release()

			h.api.mu.Lock()
			h.api.onRequest = func(r *http.Request, _ *MatchedRoute) {
				if r.Method == http.MethodGet && r.URL.Path == "/v1/zones/example.com" {
					if getCount.Add(1) == 2 {
						enteredOnce.Do(func() { close(forwardedEntered) })
						select {
						case <-r.Context().Done():
						case <-releaseForwarded:
						}
					}
				}
			}
			h.api.mu.Unlock()

			rec := httptest.NewRecorder()
			done := make(chan struct{})
			go func() {
				defer close(done)
				req := httptest.NewRequest(http.MethodGet, enrolled.Origin+"/hcloud/staging/v1/zones/example.com", nil)
				req.Header.Set("Authorization", "Bearer "+tok)
				enrolled.WithTLSPeer(proxy).ServeHTTP(rec, req)
			}()

			awaitHetznerFence(t, forwardedEntered, "forwarded zone read to reach upstream")

			target := gs[tc.revokeIdx]
			if err := h.svc.RevokeGrant(t.Context(), target.SessionID, target.GrantID, "approver", nil); err != nil {
				t.Fatalf("RevokeGrant: %v", err)
			}
			if tc.wantStatus == http.StatusOK {
				release()
			}
			awaitHetznerFence(t, done, "zone read handler to finish")
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body=%q)", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if tc.wantStatus == http.StatusOK {
				var body struct {
					Zone map[string]any `json:"zone"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
					t.Fatalf("decode zone response: %v (body=%q)", err, rec.Body.String())
				}
				_, hasLabels := body.Zone["labels"]
				if hasLabels != tc.wantFullLabels {
					t.Fatalf("zone labels present = %v, want %v (body=%q)", hasLabels, tc.wantFullLabels, rec.Body.String())
				}
			}
		})
	}
}

func TestPostDispatchAuditUsesConfirmedPairs(t *testing.T) {
	for _, revokeOther := range []bool{false, true} {
		name := "narrowed_to_authorizing_grant"
		if revokeOther {
			name = "other_grant_revoked_during_preflight"
		}
		t.Run(name, func(t *testing.T) {
			h := newTestHarness(t)
			var logBuf syncBuffer
			log := auditlog.New(&logBuf, 100)
			proxy := NewHandler(h.svc, log, WithCloudBaseURL(h.api.cloudBaseURL()), WithUpstreamCA(h.api.caPEM))
			defer proxy.CloseIdleConnections()

			// Bearer holds two distinct label-scoped write grants; server 10 carries
			// env=dev during preflight, so ConfirmUse authorizes only env=dev.
			tok, gs := issueRealProjectBearer(t, h.svc, "staging",
				credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"},
				credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=prod]"},
			)

			var revokeOnce sync.Once
			h.api.mu.Lock()
			h.api.onRequest = func(r *http.Request, _ *MatchedRoute) {
				if revokeOther && r.Method == http.MethodGet && r.URL.Path == "/v1/servers/10" {
					revokeOnce.Do(func() {
						// Revoke staging[env=prod] during preflight so live pairs narrow before ConfirmUse.
						if err := h.svc.RevokeGrant(context.Background(), gs[1].SessionID, gs[1].GrantID, "approver", nil); err != nil {
							t.Errorf("RevokeGrant: %v", err)
						}
					})
				}
				if r.Method == http.MethodPost && r.URL.Path == "/v1/servers/10/actions/poweroff" {
					// External writer relabels server 10 to env=prod (covered by the
					// unconfirmed/revoked grant in authRes.Pairs, NOT by confirmedPairs).
					h.api.mu.Lock()
					h.api.resources["staging"]["/servers"][10].Labels = map[string]string{"env": "prod"}
					h.api.mu.Unlock()
				}
			}
			h.api.mu.Unlock()

			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, enrolled.Origin+"/hcloud/staging/v1/servers/10/actions/poweroff", nil)
			req.Header.Set("Authorization", "Bearer "+tok)
			enrolled.WithTLSPeer(proxy).ServeHTTP(rec, req)

			if rec.Code != http.StatusCreated {
				t.Fatalf("status = %d, want 201 (body=%q)", rec.Code, rec.Body.String())
			}
			logs := logBuf.String()
			if !strings.Contains(logs, "hcloud_post_dispatch_scope_mismatch") ||
				!strings.Contains(logs, `"reason":"label_mismatch"`) {
				t.Fatalf("expected post-dispatch scope mismatch alert for confirmedPairs, got logs:\n%s", logs)
			}
		})
	}
}
