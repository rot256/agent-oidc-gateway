package statuspage

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/idp"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/statusform"
)

// concOrigin is the canonical base URL pinned on handlers built by
// newConcHarness so the Origin check does not depend on the Host header.
const concOrigin = "https://ui.example.com"

var concCSRFRe = regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)

// concSize returns full under a normal run and short under -short.
func concSize(full, short int) int {
	if testing.Short() {
		return short
	}
	return full
}

// concUIAuth is a goroutine-safe UIAuthClient fake. Unlike stubUIAuth it keys
// every login transaction by its state, so many logins can be in flight at
// once. Tests pass the state back as the authorization code.
type concUIAuth struct {
	mu               sync.Mutex
	pending          map[string]concLoginTx
	distinctSubjects bool
}

type concLoginTx struct {
	redirect  string
	nonce     string
	challenge string
}

func newConcUIAuth() *concUIAuth {
	return &concUIAuth{pending: make(map[string]concLoginTx)}
}

func (a *concUIAuth) Issuer() string { return "https://idp.example.com" }

func (a *concUIAuth) LoginAuthorizeURL(_ context.Context, redirectURI, state, nonce, codeChallenge string) (string, error) {
	a.mu.Lock()
	a.pending[state] = concLoginTx{redirect: redirectURI, nonce: nonce, challenge: codeChallenge}
	a.mu.Unlock()
	return "https://idp.example.com/authorize?state=" + url.QueryEscape(state), nil
}

// ExchangeAndVerifyUser deliberately does not consume the code, so replay
// protection observed by tests is the handler's own.
func (a *concUIAuth) ExchangeAndVerifyUser(_ context.Context, code, redirectURI, codeVerifier, expectedNonce string) (idp.User, error) {
	a.mu.Lock()
	tx, ok := a.pending[code]
	a.mu.Unlock()
	if !ok || tx.redirect != redirectURI || tx.nonce != expectedNonce {
		return idp.User{}, idp.ErrIDTokenInvalid
	}
	sum := sha256.Sum256([]byte(codeVerifier))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != tx.challenge {
		return idp.User{}, idp.ErrIDTokenInvalid
	}
	subject := "approver-1"
	if a.distinctSubjects {
		subject = code
	}
	return idp.User{Sub: subject, Username: "approver-1"}, nil
}

// concResp is a transport-independent view of one response.
type concResp struct {
	Code    int
	Body    string
	Header  http.Header
	Cookies []*http.Cookie
}

func (r concResp) cookie(name string) *http.Cookie {
	for _, c := range r.Cookies {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func (r concResp) csrf() string {
	m := concCSRFRe.FindStringSubmatch(r.Body)
	if len(m) != 2 {
		return ""
	}
	return m[1]
}

// concHarness drives a Handler either in-process (ServeHTTP into a recorder,
// the default) or, when srv is set, over a real HTTP connection.
type concHarness struct {
	h      *Handler
	auth   *concUIAuth
	srv    *httptest.Server
	client *http.Client
}

func newConcHarness(svc credservice.Service, log *auditlog.Logger) *concHarness {
	auth := newConcUIAuth()
	return &concHarness{
		h:    NewHandler(svc, auth, log, "gw1", WithBaseURL(concOrigin)),
		auth: auth,
	}
}

func (c *concHarness) do(method, path string, sess *http.Cookie, form url.Values, extra ...*http.Cookie) concResp {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	var req *http.Request
	if c.srv != nil {
		var err error
		req, err = http.NewRequest(method, c.srv.URL+path, body)
		if err != nil {
			return concResp{Code: -1, Body: err.Error()}
		}
	} else {
		req = httptest.NewRequest(method, concOrigin+path, body)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if method == http.MethodPost {
		req.Header.Set("Origin", concOrigin)
	}
	if sess != nil {
		req.AddCookie(sess)
	}
	for _, ck := range extra {
		req.AddCookie(ck)
	}

	if c.srv == nil {
		rec := httptest.NewRecorder()
		c.h.ServeHTTP(rec, req)
		res := rec.Result()
		return concResp{Code: rec.Code, Body: rec.Body.String(), Header: rec.Header(), Cookies: res.Cookies()}
	}
	res, err := c.client.Do(req)
	if err != nil {
		return concResp{Code: -1, Body: err.Error()}
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	return concResp{Code: res.StatusCode, Body: string(b), Header: res.Header, Cookies: res.Cookies()}
}

// startLogin runs GET /login and POST /login and returns the OIDC state and
// the sealed login transaction cookie.
func (c *concHarness) startLogin() (string, *http.Cookie, error) {
	r := c.do(http.MethodGet, "/login", nil, nil)
	tok, lc := r.csrf(), r.cookie(loginCSRFCookieName)
	if r.Code != http.StatusOK || tok == "" || lc == nil {
		return "", nil, fmt.Errorf("GET /login = %d (csrf=%t cookie=%t)", r.Code, tok != "", lc != nil)
	}
	r = c.do(http.MethodPost, "/login", nil, url.Values{"csrf_token": {tok}}, lc)
	tx := r.cookie(loginTxCookieName)
	if r.Code != http.StatusSeeOther || tx == nil {
		return "", nil, fmt.Errorf("POST /login = %d (tx=%t)", r.Code, tx != nil)
	}
	loc, err := url.Parse(r.Header.Get("Location"))
	if err != nil || loc.Query().Get("state") == "" {
		return "", nil, fmt.Errorf("POST /login Location = %q", r.Header.Get("Location"))
	}
	return loc.Query().Get("state"), tx, nil
}

func (c *concHarness) finishLogin(state string, tx *http.Cookie) concResp {
	q := url.Values{"state": {state}, "code": {state}}
	return c.do(http.MethodGet, "/login/callback?"+q.Encode(), nil, nil, tx)
}

func (c *concHarness) login() (*http.Cookie, error) {
	state, tx, err := c.startLogin()
	if err != nil {
		return nil, err
	}
	r := c.finishLogin(state, tx)
	sess := r.cookie(sessionCookieName)
	if r.Code != http.StatusSeeOther || sess == nil || sess.Value == "" {
		return nil, fmt.Errorf("GET /login/callback = %d (session=%t)", r.Code, sess != nil)
	}
	return sess, nil
}

func (c *concHarness) mustLogin(t *testing.T) *http.Cookie {
	t.Helper()
	sess, err := c.login()
	if err != nil {
		t.Fatal(err)
	}
	return sess
}

// csrfFrom renders path for sess and returns the session CSRF token on it.
func (c *concHarness) csrfFrom(sess *http.Cookie, path string) (string, error) {
	r := c.do(http.MethodGet, path, sess, nil)
	if r.Code != http.StatusOK {
		return "", fmt.Errorf("GET %s = %d", path, r.Code)
	}
	tok := r.csrf()
	if tok == "" {
		return "", fmt.Errorf("GET %s: no csrf_token", path)
	}
	return tok, nil
}

func (c *concHarness) mustCSRFTokens(t *testing.T, sess *http.Cookie, path string, n int) []string {
	t.Helper()
	if n > maxSessionCSRFTokens {
		t.Fatalf("cannot hold %d live CSRF tokens in one session (cap %d)", n, maxSessionCSRFTokens)
	}
	toks := make([]string, n)
	for i := range toks {
		tok, err := c.csrfFrom(sess, path)
		if err != nil {
			t.Fatal(err)
		}
		toks[i] = tok
	}
	return toks
}

func (c *concHarness) approvalForms(t *testing.T, sess *http.Cookie, path string, n int) []url.Values {
	t.Helper()
	forms := make([]url.Values, n)
	for i := range forms {
		r := c.do(http.MethodGet, path, sess, nil)
		if r.Code != http.StatusOK {
			t.Fatalf("GET %s = %d", path, r.Code)
		}
		forms[i] = statusform.Approval(t, r.Body)
	}
	return forms
}

func (c *concHarness) sessionCount() int {
	c.h.sessMu.Lock()
	defer c.h.sessMu.Unlock()
	return len(c.h.sessions)
}

func newConcService(t *testing.T) (*credservice.Manager, *auditlog.Logger) {
	t.Helper()
	log := auditlog.New(io.Discard, 4096)
	svc, err := credservice.NewUnlocked(enrolled.Config(t, testStatusConfig(), time.Now()), log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatalf("NewUnlocked: %v", err)
	}
	t.Cleanup(func() { _ = svc.Close() })
	return svc, log
}

func newPendingRequest(t *testing.T, svc *credservice.Manager) *credservice.RequestAccessResult {
	t.Helper()
	res, err := svc.RequestAccess(context.Background(), credservice.RequestAccessInput{Identity: newUIIdentity(t, svc),
		Pairs: []credservice.PairInput{{Permission: "github:contents:read", Target: "example/test-repo"}},
	})
	if err != nil {
		t.Fatalf("RequestAccess: %v", err)
	}
	if res.Status != credservice.RequestPending || res.RequestID == "" || len(res.Pairs) != 1 {
		t.Fatalf("RequestAccess = %+v, want one pending pair", res)
	}
	return res
}

func sessionGrantCount(t *testing.T, svc credservice.Service, sessionID string) (int, bool) {
	t.Helper()
	snap, err := svc.StatusSnapshot(context.Background())
	if err != nil {
		t.Fatalf("StatusSnapshot: %v", err)
	}
	for _, s := range snap.Sessions {
		if s.ID == sessionID {
			return len(s.Grants), true
		}
	}
	return 0, false
}

func countAudit(log *auditlog.Logger, msg, requestID string) int {
	n := 0
	for _, e := range log.Tail() {
		if e.Message != msg {
			continue
		}
		for _, a := range e.Attrs {
			if a.Key == "request" && a.Value == requestID {
				n++
				break
			}
		}
	}
	return n
}

func stateSpan(state credservice.RequestState) string {
	headings := map[credservice.RequestState]string{
		credservice.RequestApproved: "Access Approved",
		credservice.RequestDeclined: "Request Declined",
		credservice.RequestExpired:  "Request Expired",
		credservice.RequestCanceled: "Request Canceled",
	}
	return "<h1>" + headings[state] + "</h1>"
}

// TestConcurrencyApproveDeclineSingleWinner races Approve and Decline POSTs,
// each carrying its own valid CSRF token, on one pending request. Exactly one
// must win; every other POST must observe the terminal state and fail with
// 409, and the service state must match the winner.
func TestConcurrencyApproveDeclineSingleWinner(t *testing.T) {
	rounds := concSize(16, 3)
	const perSide = 6

	svc, log := newConcService(t)
	c := newConcHarness(svc, log)
	sess := c.mustLogin(t)

	for round := range rounds {
		res := newPendingRequest(t, svc)
		path := "/approve/" + res.RequestID
		forms := c.approvalForms(t, sess, path, 2*perSide)

		type outcome struct {
			action string
			resp   concResp
		}
		out := make([]outcome, 2*perSide)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range out {
			action := "continue"
			if i%2 == 1 {
				action = "decline"
			}
			wg.Go(func() {
				<-start
				out[i] = outcome{action, c.do(http.MethodPost, path+"/"+action, sess, forms[i])}
			})
		}
		close(start)
		wg.Wait()

		winner := -1
		for i, o := range out {
			if o.resp.Code == http.StatusOK {
				if winner >= 0 {
					t.Fatalf("round %d: two winners: #%d %s and #%d %s", round, winner, out[winner].action, i, o.action)
				}
				winner = i
			}
		}
		if winner < 0 {
			t.Fatalf("round %d: no POST won", round)
		}
		want := credservice.RequestDeclined
		if out[winner].action == "continue" {
			want = credservice.RequestApproved
		}
		for i, o := range out {
			if i != winner {
				if o.resp.Code != http.StatusConflict {
					t.Fatalf("round %d: loser #%d %s = %d, want 409", round, i, o.action, o.resp.Code)
				}
			}
			// Every response is rendered after its service call returned, so
			// the request is already terminal and must show the winner's state.
			if !strings.Contains(o.resp.Body, stateSpan(want)) {
				t.Fatalf("round %d: #%d %s page does not show final state %q", round, i, o.action, want)
			}
		}

		view, err := svc.ApprovePageView(context.Background(), res.RequestID)
		if err != nil || view.State != want {
			t.Fatalf("round %d: request state = %v (err %v), want %q", round, view, err, want)
		}
		grantsN, ok := sessionGrantCount(t, svc, res.SessionID)
		_, authErr := svc.AuthorizeSession(context.Background(), res.SessionID, res.Pairs[0])
		approvedLogs := countAudit(log, "grant_approved", res.RequestID)
		if want == credservice.RequestApproved {
			if !ok || grantsN != 1 || authErr != nil || approvedLogs != 1 {
				t.Fatalf("round %d: approved: grants=%d (session %t) authorize=%v grant_approved=%d, want 1/nil/1",
					round, grantsN, ok, authErr, approvedLogs)
			}
		} else if grantsN != 0 || authErr == nil || approvedLogs != 0 {
			t.Fatalf("round %d: declined: grants=%d authorize=%v grant_approved=%d, want 0/error/0",
				round, grantsN, authErr, approvedLogs)
		}
	}
}

// TestConcurrencyManyApprovesSingleGrant has many approvers, spread over
// several UI sessions, approve the same request at once: exactly one POST
// succeeds and exactly one grant exists afterwards.
func TestConcurrencyManyApprovesSingleGrant(t *testing.T) {
	rounds := concSize(8, 2)
	const uiSessions, perSession = 4, 8

	svc, log := newConcService(t)
	c := newConcHarness(svc, log)
	cookies := make([]*http.Cookie, uiSessions)
	for i := range cookies {
		cookies[i] = c.mustLogin(t)
	}

	for round := range rounds {
		res := newPendingRequest(t, svc)
		path := "/approve/" + res.RequestID
		forms := make([][]url.Values, uiSessions)
		for i := range forms {
			forms[i] = c.approvalForms(t, cookies[i], path, perSession)
		}

		var ok, notPending, other atomic.Int32
		start := make(chan struct{})
		var wg sync.WaitGroup
		for s := range uiSessions {
			for k := range perSession {
				wg.Go(func() {
					<-start
					r := c.do(http.MethodPost, path+"/continue", cookies[s], forms[s][k])
					switch {
					case r.Code == http.StatusOK && strings.Contains(r.Body, stateSpan(credservice.RequestApproved)):
						ok.Add(1)
					case r.Code == http.StatusConflict && strings.Contains(r.Body, stateSpan(credservice.RequestApproved)):
						notPending.Add(1)
					default:
						other.Add(1)
					}
				})
			}
		}
		close(start)
		wg.Wait()

		if ok.Load() != 1 || other.Load() != 0 || notPending.Load() != uiSessions*perSession-1 {
			t.Fatalf("round %d: ok=%d notPending=%d other=%d, want 1/%d/0",
				round, ok.Load(), notPending.Load(), other.Load(), uiSessions*perSession-1)
		}
		if n, _ := sessionGrantCount(t, svc, res.SessionID); n != 1 {
			t.Fatalf("round %d: session has %d grants, want exactly 1", round, n)
		}
		if n := countAudit(log, "grant_approved", res.RequestID); n != 1 {
			t.Fatalf("round %d: grant_approved logged %d times, want 1", round, n)
		}
	}
}

// TestConcurrencySessionCSRFTokenSingleUse submits one session CSRF token from
// many goroutines at once. Session CSRF tokens are server-side, per-session
// and consumed on first verification, so exactly one submission may pass,
// and only with the session the token was issued to.
func TestConcurrencySessionCSRFTokenSingleUse(t *testing.T) {
	rounds := concSize(30, 5)
	const n = 16

	svc, log := newConcService(t)
	c := newConcHarness(svc, log)
	owner := c.mustLogin(t)
	other := c.mustLogin(t)
	form := func(tok string) url.Values {
		return url.Values{"csrf_token": {tok}, "authority_id": {"s_missing"}, "grant_id": {"gr_missing"}}
	}

	for round := range rounds {
		tok, err := c.csrfFrom(owner, "/")
		if err != nil {
			t.Fatal(err)
		}
		var accepted, acceptedForeign, rejected atomic.Int32
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range n {
			cookie := owner
			if i%2 == 1 {
				cookie = other
			}
			wg.Go(func() {
				<-start
				r := c.do(http.MethodPost, "/revoke/grant", cookie, form(tok))
				switch {
				case r.Code == http.StatusSeeOther && cookie == owner:
					accepted.Add(1)
				case r.Code == http.StatusSeeOther:
					acceptedForeign.Add(1)
				case r.Code == http.StatusForbidden && strings.Contains(r.Body, "Form Expired"):
					rejected.Add(1)
				}
			})
		}
		close(start)
		wg.Wait()

		if accepted.Load() != 1 || acceptedForeign.Load() != 0 || rejected.Load() != n-1 {
			t.Fatalf("round %d: accepted=%d foreign=%d rejected=%d, want 1/0/%d",
				round, accepted.Load(), acceptedForeign.Load(), rejected.Load(), n-1)
		}
		if r := c.do(http.MethodPost, "/revoke/grant", owner, form(tok)); r.Code != http.StatusForbidden {
			t.Fatalf("round %d: replay after race = %d, want 403", round, r.Code)
		}
	}
}

// TestConcurrencyCSRFTokenStoreBounded issues tokens from many concurrent page
// loads on a few sessions. Every token has the same TTL, so afterwards exactly
// maxSessionCSRFTokens of each session's tokens must still be redeemable.
func TestConcurrencyCSRFTokenStoreBounded(t *testing.T) {
	const uiSessions = 3
	workers, perWorker := concSize(8, 6), concSize(16, 12)

	svc, log := newConcService(t)
	c := newConcHarness(svc, log)
	cookies := make([]*http.Cookie, uiSessions)
	for i := range cookies {
		cookies[i] = c.mustLogin(t)
	}

	toks := make([][][]string, uiSessions)
	var wg sync.WaitGroup
	for s := range uiSessions {
		toks[s] = make([][]string, workers)
		for w := range workers {
			wg.Go(func() {
				for range perWorker {
					path := "/"
					if w%2 == 1 {
						path = "/log"
					}
					tok, err := c.csrfFrom(cookies[s], path)
					if err != nil {
						t.Error(err)
						return
					}
					toks[s][w] = append(toks[s][w], tok)
				}
			})
		}
	}
	wg.Wait()
	if t.Failed() {
		return
	}

	for s := range uiSessions {
		c.h.sessMu.Lock()
		live := len(c.h.sessions[sha256.Sum256([]byte(cookies[s].Value))].csrfTokens)
		c.h.sessMu.Unlock()
		want := min(workers*perWorker, maxSessionCSRFTokens)
		if live != want {
			t.Fatalf("session %d holds %d CSRF tokens, want %d", s, live, want)
		}
		redeemed := 0
		for _, wt := range toks[s] {
			for _, tok := range wt {
				r := c.do(http.MethodPost, "/revoke/grant", cookies[s],
					url.Values{"csrf_token": {tok}, "authority_id": {"s_missing"}, "grant_id": {"gr_missing"}})
				if r.Code == http.StatusSeeOther {
					redeemed++
				}
			}
		}
		if redeemed != want {
			t.Fatalf("session %d: %d tokens redeemable, want %d", s, redeemed, want)
		}
	}
}

// TestConcurrencyLoginCallbackReplay replays one completed IdP redirect (same
// state and login transaction cookie) from many goroutines. The handler's
// consumed-state table must let exactly one create a UI session.
func TestConcurrencyLoginCallbackReplay(t *testing.T) {
	rounds := concSize(30, 5)
	const n = 12

	svc, log := newConcService(t)
	c := newConcHarness(svc, log)

	for round := range rounds {
		state, tx, err := c.startLogin()
		if err != nil {
			t.Fatal(err)
		}
		before := c.sessionCount()
		var created, replayRejected atomic.Int32
		start := make(chan struct{})
		var wg sync.WaitGroup
		for range n {
			wg.Go(func() {
				<-start
				r := c.finishLogin(state, tx)
				switch {
				case r.Code == http.StatusSeeOther && r.cookie(sessionCookieName) != nil:
					created.Add(1)
				case r.Code == http.StatusBadRequest && strings.Contains(r.Body, "Sign in expired") &&
					r.cookie(sessionCookieName) == nil:
					replayRejected.Add(1)
				}
			})
		}
		close(start)
		wg.Wait()

		if created.Load() != 1 || replayRejected.Load() != n-1 {
			t.Fatalf("round %d: created=%d replayRejected=%d, want 1/%d", round, created.Load(), replayRejected.Load(), n-1)
		}
		if got := c.sessionCount(); got != before+1 {
			t.Fatalf("round %d: session table grew %d -> %d, want +1", round, before, got)
		}
	}
}

// TestConcurrencyParallelLoginsBrowseLogout runs many complete login, browse
// and logout flows concurrently with a long-lived session that keeps
// browsing. Every login must get its own session, a logged-out cookie must
// never authenticate again, and only the long-lived session may remain.
func TestConcurrencyParallelLoginsBrowseLogout(t *testing.T) {
	users := concSize(24, 6)
	svc, log := newConcService(t)
	c := newConcHarness(svc, log)
	c.auth.distinctSubjects = true
	keeper := c.mustLogin(t)
	pending := newPendingRequest(t, svc)

	var seen sync.Map
	stop := make(chan struct{})
	var bg sync.WaitGroup
	for range 2 {
		bg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				for _, p := range []string{"/", "/log", "/approve/" + pending.RequestID} {
					if r := c.do(http.MethodGet, p, keeper, nil); r.Code != http.StatusOK {
						t.Errorf("keeper GET %s = %d", p, r.Code)
						return
					}
				}
			}
		})
	}

	var wg sync.WaitGroup
	for range users {
		wg.Go(func() {
			sess, err := c.login()
			if err != nil {
				t.Error(err)
				return
			}
			if _, dup := seen.LoadOrStore(sess.Value, true); dup {
				t.Error("two logins received the same session cookie")
				return
			}
			for _, p := range []string{"/", "/log", "/approve/" + pending.RequestID} {
				if r := c.do(http.MethodGet, p, sess, nil); r.Code != http.StatusOK {
					t.Errorf("GET %s = %d", p, r.Code)
					return
				}
			}
			tok, err := c.csrfFrom(sess, "/")
			if err != nil {
				t.Error(err)
				return
			}
			r := c.do(http.MethodPost, "/logout", sess, url.Values{"csrf_token": {tok}})
			if r.Code != http.StatusSeeOther || r.Header.Get("Location") != "/login" {
				t.Errorf("logout = %d %q", r.Code, r.Header.Get("Location"))
				return
			}
			// The logout response has been written, so the session is gone.
			if r := c.do(http.MethodGet, "/", sess, nil); r.Code != http.StatusSeeOther || r.Header.Get("Location") != "/login" {
				t.Errorf("GET / after logout = %d %q, want 303 /login", r.Code, r.Header.Get("Location"))
			}
			if r := c.do(http.MethodPost, "/revoke/all", sess, url.Values{"csrf_token": {tok}}); r.Code != http.StatusUnauthorized {
				t.Errorf("POST after logout = %d, want 401", r.Code)
			}
		})
	}
	wg.Wait()
	close(stop)
	bg.Wait()

	if got := c.sessionCount(); got != 1 {
		t.Fatalf("session table has %d entries, want only the long-lived one", got)
	}
	if r := c.do(http.MethodGet, "/", keeper, nil); r.Code != http.StatusOK {
		t.Fatalf("long-lived session lost: GET / = %d", r.Code)
	}
}

// TestConcurrencyRevokeThenAuthorizeFails revokes grants and sessions through
// the UI while other goroutines keep authorizing against them. Once a revoke
// POST has returned, no Authorize that starts afterwards may succeed.
func TestConcurrencyRevokeThenAuthorizeFails(t *testing.T) {
	rounds := concSize(6, 2)
	const agents, readers = 6, 4

	svc, log := newConcService(t)
	c := newConcHarness(svc, log)
	ui := c.mustLogin(t)
	// Readers render through their own session: every render issues a CSRF
	// token, and enough of them on ui would evict the revoke tokens (the
	// per-session cap is maxSessionCSRFTokens, oldest first).
	viewer := c.mustLogin(t)
	ctx := context.Background()

	for round := range rounds {
		reqs := make([]*credservice.RequestAccessResult, agents)
		grantIDs := make([]string, agents)
		principalIDs := make([]string, agents)
		for i := range reqs {
			reqs[i] = newPendingRequest(t, svc)
			view, err := svc.ApprovePageView(ctx, reqs[i].RequestID)
			if err != nil {
				t.Fatalf("ApprovePageView: %v", err)
			}
			ar, err := svc.ApproveRequest(approveCtx(ctx, view), reqs[i].RequestID, "approver-1", nil)
			if err != nil {
				t.Fatalf("ApproveRequest: %v", err)
			}
			grantIDs[i] = ar.GrantID
			if _, err := svc.AuthorizeSession(ctx, reqs[i].SessionID, reqs[i].Pairs[0]); err != nil {
				t.Fatalf("AuthorizeSession before revoke: %v", err)
			}
		}
		snap, err := svc.StatusSnapshot(ctx)
		if err != nil {
			t.Fatalf("StatusSnapshot: %v", err)
		}
		principalBySession := make(map[string]string, len(snap.Sessions))
		for _, s := range snap.Sessions {
			principalBySession[s.ID] = s.PrincipalID
		}
		for i := range reqs {
			principalIDs[i] = principalBySession[reqs[i].SessionID]
			if principalIDs[i] == "" {
				t.Fatalf("missing principal ID for session %s", reqs[i].SessionID)
			}
		}
		toks := c.mustCSRFTokens(t, ui, "/", agents)

		// finished[i] is closed once agent i's revoke POST has returned;
		// revokedOK[i] is set before that close iff the POST succeeded, so
		// a failed POST is reported as such and never counted as a revoke.
		finished := make([]chan struct{}, agents)
		for i := range finished {
			finished[i] = make(chan struct{})
		}
		revokedOK := make([]atomic.Bool, agents)
		isClosed := func(ch chan struct{}) bool {
			select {
			case <-ch:
				return true
			default:
				return false
			}
		}
		var violations, postRevokeChecks atomic.Int32
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range agents {
			wg.Go(func() {
				<-start
				form := url.Values{"csrf_token": {toks[i]}, "principal_id": {principalIDs[i]}}
				path := "/revoke/identity"
				if i%2 == 0 {
					path = "/revoke/grant"
					form = url.Values{"csrf_token": {toks[i]}, "authority_id": {reqs[i].SessionID}, "grant_id": {grantIDs[i]}}
				}
				if r := c.do(http.MethodPost, path, ui, form); r.Code != http.StatusSeeOther {
					t.Errorf("POST %s = %d %q, want 303", path, r.Code, r.Body)
				} else {
					revokedOK[i].Store(true)
				}
				close(finished[i])
			})
		}
		for range readers {
			wg.Go(func() {
				<-start
				for {
					all := true
					for i := range agents {
						done := isClosed(finished[i])
						all = all && done
						_, err := svc.AuthorizeSession(ctx, reqs[i].SessionID, reqs[i].Pairs[0])
						if done && revokedOK[i].Load() {
							postRevokeChecks.Add(1)
							if err == nil {
								violations.Add(1)
							}
						}
					}
					if all {
						return
					}
					// Exercise snapshot rendering alongside the revokes.
					c.do(http.MethodGet, "/", viewer, nil)
				}
			})
		}
		close(start)
		wg.Wait()
		if t.Failed() {
			t.FailNow()
		}

		if v := violations.Load(); v != 0 {
			t.Fatalf("round %d: %d Authorize calls succeeded after their revoke returned", round, v)
		}
		if postRevokeChecks.Load() < int32(readers*agents) {
			t.Fatalf("round %d: only %d post-revoke checks ran", round, postRevokeChecks.Load())
		}
		for i := range agents {
			if _, err := svc.AuthorizeSession(ctx, reqs[i].SessionID, reqs[i].Pairs[0]); err == nil {
				t.Fatalf("round %d: agent %d still authorized after revoke", round, i)
			}
			n, live := sessionGrantCount(t, svc, reqs[i].SessionID)
			if i%2 == 1 && live {
				t.Fatalf("round %d: revoked session %d still listed", round, i)
			}
			if n != 0 {
				t.Fatalf("round %d: agent %d still lists %d grants", round, i, n)
			}
		}
	}
}

// TestConcurrencyRevokeAllRacesApprovals races approvals of many pending
// requests against one POST /revoke/all. Whatever the interleaving, no agent
// session or grant may survive, and each request is approved at most once.
func TestConcurrencyRevokeAllRacesApprovals(t *testing.T) {
	rounds := concSize(8, 2)
	const pending = 10

	svc, log := newConcService(t)
	c := newConcHarness(svc, log)
	ui := c.mustLogin(t)
	ctx := context.Background()

	for round := range rounds {
		reqs := make([]*credservice.RequestAccessResult, pending)
		forms := make([]url.Values, pending)
		for i := range reqs {
			reqs[i] = newPendingRequest(t, svc)
			forms[i] = c.approvalForms(t, ui, "/approve/"+reqs[i].RequestID, 1)[0]
		}
		revokeTok, err := c.csrfFrom(ui, "/")
		if err != nil {
			t.Fatal(err)
		}

		codes := make([]int, pending)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range reqs {
			wg.Go(func() {
				<-start
				codes[i] = c.do(http.MethodPost, "/approve/"+reqs[i].RequestID+"/continue", ui, forms[i]).Code
			})
		}
		wg.Go(func() {
			<-start
			if r := c.do(http.MethodPost, "/revoke/all", ui, url.Values{"csrf_token": {revokeTok}}); r.Code != http.StatusSeeOther {
				t.Errorf("POST /revoke/all = %d, want 303", r.Code)
			}
		})
		close(start)
		wg.Wait()

		snap, err := svc.StatusSnapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(snap.Sessions) != 0 {
			t.Fatalf("round %d: %d sessions survived revoke-all", round, len(snap.Sessions))
		}
		for i := range reqs {
			// A terminal request retained after revoke-all can no longer be approved.
			n := countAudit(log, "grant_approved", reqs[i].RequestID)
			switch codes[i] {
			case http.StatusOK:
				if n != 1 {
					t.Fatalf("round %d: approve #%d = 200 but grant_approved logged %d times", round, i, n)
				}
			case http.StatusConflict, http.StatusNotFound:
				if n > 1 {
					t.Fatalf("round %d: approve #%d: grant_approved logged %d times", round, i, n)
				}
			default:
				t.Fatalf("round %d: approve #%d = %d, want 200, 409, or 404", round, i, codes[i])
			}
			if _, err := svc.AuthorizeSession(ctx, reqs[i].SessionID, reqs[i].Pairs[0]); err == nil {
				t.Fatalf("round %d: agent %d authorized after revoke-all", round, i)
			}
		}
	}
}

// syncLockableService is a goroutine-safe locked/unlocked service: it wraps
// mockLockableService (whose own lock state is unsynchronised) and counts
// successful unlocks.
type syncLockableService struct {
	*mockLockableService
	mu       sync.Mutex
	isLocked bool
	unlocks  atomic.Int32
}

func newSyncLockable(locked bool, pass string) *syncLockableService {
	return &syncLockableService{
		mockLockableService: &mockLockableService{pass: pass, plan: &config.UnlockPlan{AcceptsPassphrase: true}},
		isLocked:            locked,
	}
}

func (s *syncLockableService) IsLocked() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.isLocked
}

func (s *syncLockableService) Unlock(_ context.Context, in config.UnlockInput) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.isLocked {
		return credservice.ErrAlreadyUnlocked
	}
	if in.HasPassphrase && in.Passphrase.Reveal() == s.pass {
		s.isLocked = false
		s.unlocks.Add(1)
		return nil
	}
	return errors.New("bad unlock credential")
}

func (s *syncLockableService) StatusSnapshot(context.Context) (*credservice.StatusSnapshot, error) {
	if s.IsLocked() {
		return nil, credservice.ErrLocked
	}
	return &credservice.StatusSnapshot{Instance: "gw1", GeneratedAt: time.Now().UTC()}, nil
}

// TestConcurrencyUnlockRace submits correct and wrong passphrases at once
// while other requests keep loading pages. The gateway must unlock exactly
// once, every response must be one the handler defines for its timing, and
// the unlocked UI must be served afterwards.
func TestConcurrencyUnlockRace(t *testing.T) {
	rounds := concSize(20, 4)
	const good, bad = 8, 8
	const passphrase = "unlock-passphrase"

	for round := range rounds {
		svc := newSyncLockable(true, passphrase)
		c := newConcHarness(svc, nil)
		sess := c.mustLogin(t)
		toks := c.mustCSRFTokens(t, sess, "/unlock", good+bad)

		var goodRedirect, unexpected atomic.Int32
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range good + bad {
			wg.Go(func() {
				<-start
				pass := passphrase
				if i >= good {
					pass = "wrong"
				}
				r := c.do(http.MethodPost, "/unlock", sess, url.Values{"csrf_token": {toks[i]}, "passphrase": {pass}})
				redirect := r.Code == http.StatusSeeOther && r.Header.Get("Location") == "/"
				switch {
				case redirect && i < good:
					goodRedirect.Add(1)
				case redirect, r.Code == http.StatusNotFound:
					// Already unlocked: ErrAlreadyUnlocked, or /unlock no
					// longer routed once the handler sees the unlocked state.
				case r.Code == http.StatusForbidden && i >= good && strings.Contains(r.Body, "Unlock failed"):
				default:
					unexpected.Add(1)
				}
			})
		}
		for range 2 {
			wg.Go(func() {
				<-start
				for range 4 {
					if r := c.do(http.MethodGet, "/", sess, nil); r.Code != http.StatusOK {
						unexpected.Add(1)
					}
				}
			})
		}
		close(start)
		wg.Wait()

		if n := svc.unlocks.Load(); n != 1 || svc.IsLocked() {
			t.Fatalf("round %d: unlocks=%d locked=%t, want exactly one unlock", round, n, svc.IsLocked())
		}
		if goodRedirect.Load() < 1 || unexpected.Load() != 0 {
			t.Fatalf("round %d: goodRedirect=%d unexpected=%d", round, goodRedirect.Load(), unexpected.Load())
		}
		if r := c.do(http.MethodGet, "/", sess, nil); r.Code != http.StatusOK || !strings.Contains(r.Body, "<h1>Active Agents</h1>") {
			t.Fatalf("round %d: GET / after unlock = %d", round, r.Code)
		}
	}
}

// settledGoroutineCount waits (up to 2s) for goroutines left behind by earlier
// tests, such as closed servers and service sweepers, to finish exiting, so
// they do not inflate a leak-check baseline. It returns the count once it has
// held steady for several consecutive samples.
func settledGoroutineCount() int {
	n := runtime.NumGoroutine()
	stable := 0
	for deadline := time.Now().Add(2 * time.Second); stable < 5 && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
		m := runtime.NumGoroutine()
		if m == n {
			stable++
		} else {
			n, stable = m, 0
		}
	}
	return n
}

// leakedServerGoroutines returns the stacks of goroutines still running
// credservice code or HTTP server/transport connection loops.
func leakedServerGoroutines() []string {
	buf := make([]byte, 1<<20)
	buf = buf[:runtime.Stack(buf, true)]
	var leaked []string
	for _, g := range strings.Split(string(buf), "\n\n") {
		if strings.Contains(g, "/internal/credservice.") ||
			strings.Contains(g, "net/http.(*conn).serve") ||
			strings.Contains(g, "net/http.(*persistConn)") ||
			strings.Contains(g, "net/http/httptest.") {
			leaked = append(leaked, g)
		}
	}
	return leaked
}

// TestConcurrencyNoGoroutineLeakAfterShutdown runs a concurrent workload over
// real HTTP connections and checks that, once the server and service are shut
// down, the goroutine count returns to its baseline and no server, transport
// or service goroutine remains. The handler itself starts no background
// goroutines; this guards against one being introduced.
func TestConcurrencyNoGoroutineLeakAfterShutdown(t *testing.T) {
	workers := concSize(8, 3)
	baseline := settledGoroutineCount()

	log := auditlog.New(io.Discard, 512)
	svc, err := credservice.NewUnlocked(enrolled.Config(t, testStatusConfig(), time.Now()), log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	c := newConcHarness(svc, log)
	c.auth.distinctSubjects = true
	c.srv = httptest.NewTLSServer(c.h)
	transport := c.srv.Client().Transport.(*http.Transport).Clone()
	c.client = &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	res := newPendingRequest(t, svc)
	view, err := svc.ApprovePageView(context.Background(), res.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	var approved atomic.Int32
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			sess, err := c.login()
			if err != nil {
				t.Error(err)
				return
			}
			// Session CSRF tokens are not bound to a form; once the request is
			// approved its page renders no form, so take one from "/".
			tok, err := c.csrfFrom(sess, "/")
			if err != nil {
				t.Error(err)
				return
			}
			if r := c.do(http.MethodPost, "/approve/"+res.RequestID+"/continue", sess, url.Values{"csrf_token": {tok}, "approval_terms": {view.Terms}, "request_nonce": {view.RequestNonce}}); r.Code == http.StatusOK {
				approved.Add(1)
			}
			if r := c.do(http.MethodGet, "/log", sess, nil); r.Code != http.StatusOK {
				t.Errorf("GET /log = %d", r.Code)
			}
		})
	}
	wg.Wait()
	if approved.Load() != 1 {
		t.Errorf("approved=%d, want exactly 1", approved.Load())
	}

	transport.CloseIdleConnections()
	c.srv.Close()
	if err := svc.Close(); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		n := runtime.NumGoroutine()
		leaked := leakedServerGoroutines()
		if n <= baseline && len(leaked) == 0 {
			return
		}
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<16)
			buf = buf[:runtime.Stack(buf, true)]
			t.Fatalf("goroutines: %d after shutdown, baseline %d, %d server/service goroutines left\n%s", n, baseline, len(leaked), buf)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestTimingUISessionExpiryUnderConcurrentUse checks the exact UI session
// idle boundary with concurrent requests landing just before and exactly at
// expiry, plus a new login that sweeps the expired sessions nobody touched.
func TestTimingUISessionExpiryUnderConcurrentUse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		svc := newSyncLockable(false, "")
		c := newConcHarness(svc, nil)
		idle := c.h.sessionLifetime.Idle
		const n, untouched = 6, 3
		// Each request restarts its session's idle timeout, so the sessions
		// used before the boundary and those used at it are distinct.
		cookies := make([]*http.Cookie, 2*n)
		for i := range cookies {
			cookies[i] = c.mustLogin(t)
		}
		// These sessions are never requested again, so only the sweep in
		// createSession can remove them.
		for range untouched {
			c.mustLogin(t)
		}

		codes := make([]int, 2*n)
		var wg sync.WaitGroup
		for i := range 2 * n {
			wg.Go(func() {
				d := idle - time.Second
				if i >= n {
					d = idle
				}
				time.Sleep(d)
				codes[i] = c.do(http.MethodGet, "/", cookies[i], nil).Code
			})
		}
		wg.Wait()
		for i, code := range codes {
			want := http.StatusOK
			if i >= n {
				want = http.StatusSeeOther
			}
			if code != want {
				t.Fatalf("request %d = %d, want %d", i, code, want)
			}
		}
		// Touching an expired session removes it; the untouched ones stay
		// until the next login sweeps them, and the used ones stay live.
		if got := c.sessionCount(); got != n+untouched {
			t.Fatalf("session table has %d entries after expiry, want the %d used and %d untouched", got, n, untouched)
		}
		fresh := c.mustLogin(t)
		if got := c.sessionCount(); got != n+1 {
			t.Fatalf("session table has %d entries after expiry and new login, want %d", got, n+1)
		}
		if r := c.do(http.MethodGet, "/", fresh, nil); r.Code != http.StatusOK {
			t.Fatalf("fresh session GET / = %d", r.Code)
		}
	})
}

// TestTimingSessionCSRFTokenTTL checks that a session CSRF token is accepted
// until just before csrfTTL and rejected from csrfTTL on.
func TestTimingSessionCSRFTokenTTL(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		svc := newSyncLockable(false, "")
		c := newConcHarness(svc, nil)
		sess := c.mustLogin(t)
		toks := c.mustCSRFTokens(t, sess, "/", 2)
		post := func(tok string) concResp {
			return c.do(http.MethodPost, "/revoke/grant", sess,
				url.Values{"csrf_token": {tok}, "authority_id": {"s1"}, "grant_id": {"g1"}})
		}

		time.Sleep(csrfTTL - time.Second)
		if r := post(toks[0]); r.Code != http.StatusSeeOther {
			t.Fatalf("token before TTL = %d %q, want 303", r.Code, r.Body)
		}
		time.Sleep(time.Second)
		if r := post(toks[1]); r.Code != http.StatusForbidden || !strings.Contains(r.Body, "Form Expired") {
			t.Fatalf("token at TTL = %d %q, want 403 Form Expired", r.Code, r.Body)
		}
	})
}

// TestTimingLoginTransactionTTL checks the pending-login TTL on both the login
// form CSRF cookie and the sealed login transaction, and that consumed login
// states are pruned once they expire.
func TestTimingLoginTransactionTTL(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		svc := newSyncLockable(false, "")
		c := newConcHarness(svc, nil)

		// Two independent login forms (no cookie sent, so each GET seals a
		// fresh token): one is submitted just before the TTL, one at it.
		formEarly := c.do(http.MethodGet, "/login", nil, nil)
		form := c.do(http.MethodGet, "/login", nil, nil)
		if formEarly.csrf() == "" || form.csrf() == "" || formEarly.csrf() == form.csrf() {
			t.Fatal("GET /login did not return two distinct form tokens")
		}
		stateA, txA, err := c.startLogin()
		if err != nil {
			t.Fatal(err)
		}
		stateB, txB, err := c.startLogin()
		if err != nil {
			t.Fatal(err)
		}

		time.Sleep(loginStateTTL - time.Second)
		if r := c.finishLogin(stateA, txA); r.Code != http.StatusSeeOther || r.cookie(sessionCookieName) == nil {
			t.Fatalf("callback before TTL = %d, want 303 with session", r.Code)
		}
		r := c.do(http.MethodPost, "/login", nil, url.Values{"csrf_token": {formEarly.csrf()}}, formEarly.cookie(loginCSRFCookieName))
		if r.Code != http.StatusSeeOther || r.cookie(loginTxCookieName) == nil {
			t.Fatalf("POST /login with form token before TTL = %d %q, want 303 with login transaction", r.Code, r.Body)
		}
		time.Sleep(time.Second)
		if r := c.finishLogin(stateB, txB); r.Code != http.StatusBadRequest || !strings.Contains(r.Body, "Sign in expired") {
			t.Fatalf("callback at TTL = %d, want 400 Sign in expired", r.Code)
		}
		r = c.do(http.MethodPost, "/login", nil, url.Values{"csrf_token": {form.csrf()}}, form.cookie(loginCSRFCookieName))
		if r.Code != http.StatusForbidden || !strings.Contains(r.Body, "Form Expired") {
			t.Fatalf("POST /login with expired form token = %d %q, want 403 Form Expired", r.Code, r.Body)
		}

		// State A was consumed with expiry t0+TTL; once past it, the next
		// callback prunes it.
		if _, err := c.login(); err != nil {
			t.Fatal(err)
		}
		c.h.sessMu.Lock()
		consumed := len(c.h.consumedLoginStates)
		c.h.sessMu.Unlock()
		if consumed != 1 {
			t.Fatalf("consumed login states = %d, want 1 (expired entries pruned)", consumed)
		}
	})
}

// TestTimingCSRFEvictionUnderRenderBurst documents the per-session CSRF token
// cap: a form left open survives up to maxSessionCSRFTokens-1 later page
// renders on the same session (other tabs, polling), and the next render
// evicts it, so its POST fails with 403. The renders are concurrent; the
// open form's token is a second older than all of them, so it is always the
// oldest and the eviction order is deterministic.
func TestTimingCSRFEvictionUnderRenderBurst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		svc := newSyncLockable(false, "")
		c := newConcHarness(svc, nil)
		sess := c.mustLogin(t)
		post := func(tok string) concResp {
			return c.do(http.MethodPost, "/revoke/grant", sess,
				url.Values{"csrf_token": {tok}, "authority_id": {"s1"}, "grant_id": {"g1"}})
		}
		burst := func(n int) []string {
			toks := make([]string, n)
			var wg sync.WaitGroup
			for i := range toks {
				wg.Go(func() {
					tok, err := c.csrfFrom(sess, "/")
					if err != nil {
						t.Error(err)
					}
					toks[i] = tok
				})
			}
			wg.Wait()
			if t.Failed() {
				t.FailNow()
			}
			return toks
		}

		// Up to the cap the open form keeps working.
		kept := c.mustCSRFTokens(t, sess, "/", 1)[0]
		time.Sleep(time.Second)
		burst(maxSessionCSRFTokens - 1)
		if r := post(kept); r.Code != http.StatusSeeOther {
			t.Fatalf("open form after %d renders = %d %q, want 303", maxSessionCSRFTokens-1, r.Code, r.Body)
		}

		// One render more evicts it; every token from the burst still works.
		time.Sleep(time.Second)
		open := c.mustCSRFTokens(t, sess, "/", 1)[0]
		time.Sleep(time.Second)
		fresh := burst(maxSessionCSRFTokens)
		if r := post(open); r.Code != http.StatusForbidden || !strings.Contains(r.Body, "Form Expired") {
			t.Fatalf("open form after %d renders = %d %q, want 403 Form Expired", maxSessionCSRFTokens, r.Code, r.Body)
		}
		for i, tok := range fresh {
			if r := post(tok); r.Code != http.StatusSeeOther {
				t.Fatalf("burst token %d = %d %q, want 303", i, r.Code, r.Body)
			}
		}
	})
}
