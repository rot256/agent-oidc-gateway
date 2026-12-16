package statuspage

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/gitgw/gitpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/idp"
	"github.com/rot256/agent-oidc-gateway/internal/requestid"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

const (
	cspHeaderValue         = "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
	sessionCookieName      = "__Host-gw_session"
	loginCSRFCookieName    = "__Host-gw_login_csrf"
	loginTxCookieName      = "__Host-gw_login_tx"
	loginStateTTL          = 10 * time.Minute
	csrfTTL                = 30 * time.Minute
	maxSessionCSRFTokens   = 64
	maxConsumedLoginStates = 1024
	maxRecentLoginSubjects = 256
	maxUISessions          = 256
	maxSessionsPerSubject  = 32

	// LoginAuthTimeout bounds the combined OIDC round-trips during login start
	// or callback below the UI server's 30s WriteTimeout so a slow IdP still
	// produces an error page instead of a dropped connection.
	LoginAuthTimeout = 20 * time.Second
)

var (
	errSessionCapacity = errors.New("statuspage: session store at capacity")
	errStaleLogin      = errors.New("statuspage: login expired or superseded")
)

// UIAuthClient is the OIDC login client used by the owner UI (§5.6, §10b).
type UIAuthClient interface {
	Issuer() string
	LoginAuthorizeURL(ctx context.Context, redirectURI, state, nonce, codeChallenge string) (string, error)
	ExchangeAndVerifyUser(ctx context.Context, code, redirectURI, codeVerifier, expectedNonce string) (idp.User, error)
}

type uiSession struct {
	key        [32]byte
	issuer     string
	rawSub     string
	sub        string
	display    string   // UI label only; never used for authorization.
	groups     []string // Verified IdP groups from this login session.
	createdAt  time.Time
	lastUsed   time.Time // Last authenticated request; restarts the idle timeout.
	csrfTokens map[string]time.Time
}

// expiresAt is when s ends under lt: lt.Idle after its last authenticated
// use or lt.Max after sign-in, whichever is first. Liveness is computed
// from the current lifetime, so a reload that shortens it applies at once.
func (s *uiSession) expiresAt(lt config.UISessionLifetime) time.Time {
	idle := s.lastUsed.Add(lt.Idle)
	if hard := s.createdAt.Add(lt.Max); hard.Before(idle) {
		return hard
	}
	return idle
}

type loginSubject struct {
	issuer string
	rawSub string
}

type loginAttempt struct {
	sequence  uint64
	expiresAt time.Time
}

type loginCompletion struct {
	sequence  uint64
	expiresAt time.Time
}

type loginCookiePayload struct {
	State        string        `json:"s"`
	CodeVerifier secret.String `json:"v"`
	Nonce        string        `json:"n"`
	RedirectURI  string        `json:"r"`
	NextPath     string        `json:"p"`
	ExpiresUnix  int64         `json:"e"`
	Sequence     uint64        `json:"q"`
}

// HandlerOption configures optional Handler behavior.
type HandlerOption func(*Handler)

// WithBaseURL configures the canonical https://host[:port] base URL used to
// validate request Origin headers and build OIDC redirect_uri values instead of
// trusting the incoming Host header. It panics if rawURL is not a valid HTTPS origin.
func WithBaseURL(rawURL string) HandlerOption {
	trimmed := strings.TrimSpace(rawURL)
	if err := cfgval.ValidateHTTPSOrigin("status-page.base-url", trimmed); err != nil {
		panic("statuspage: " + err.Error())
	}
	u, err := url.Parse(strings.TrimRight(trimmed, "/"))
	if err != nil {
		panic("statuspage: " + err.Error())
	}
	origin := (&url.URL{Scheme: "https", Host: u.Host}).String()
	return func(h *Handler) {
		h.baseOrigin = origin
		h.baseHost = u.Host
	}
}

// WithSessionLifetime sets the sign-in session lifetime (status-page.session)
// in place of the defaults. It panics if either duration is not positive.
func WithSessionLifetime(lt config.UISessionLifetime) HandlerOption {
	checkSessionLifetime(lt)
	return func(h *Handler) { h.sessionLifetime = lt }
}

func checkSessionLifetime(lt config.UISessionLifetime) {
	if lt.Idle <= 0 || lt.Max <= 0 {
		panic("statuspage: session idle and max must be positive")
	}
}

// SetSessionLifetime replaces the sign-in session lifetime, as a config
// reload does. It applies to existing sessions at once: sessions now past
// the new idle timeout or maximum end. Cookies already issued keep their
// Max-Age; the server refuses them once the session has ended.
func (h *Handler) SetSessionLifetime(lt config.UISessionLifetime) {
	checkSessionLifetime(lt)
	now := h.now().UTC()
	h.sessMu.Lock()
	defer h.sessMu.Unlock()
	h.sessionLifetime = lt
	for k := range h.sessions {
		h.liveSessionLocked(k, now)
	}
}

// Handler serves the owner/approver listener: OIDC UI login (/login,
// /login/callback, /logout), unlock form while locked (only when an interactive
// unlock key is configured), Sessions (/), Log (/log), Approve (/approve/<id>),
// and POST revokes once unlocked (§5.2, §5.6, §6a, §10b, §12a).
type Handler struct {
	svc        credservice.Service
	auth       UIAuthClient
	log        *auditlog.Logger
	uiLog      *uiLogTail
	instance   string
	baseOrigin string
	baseHost   string
	now        func() time.Time

	loginTmpl    *template.Template
	unlockTmpl   *template.Template
	approveTmpl  *template.Template
	sessionsTmpl *template.Template
	logTmpl      *template.Template
	storedTmpl   *template.Template
	errorTmpl    *template.Template

	loginAEAD         cipher.AEAD
	nextLoginSequence atomic.Uint64

	sessMu                sync.Mutex
	sessionLifetime       config.UISessionLifetime
	maxSessions           int
	maxSessionsPerSubject int
	sessions              map[[32]byte]*uiSession
	consumedLoginStates   map[[32]byte]time.Time
	recentLogins          map[loginSubject]loginCompletion
	loginSequenceFloor    uint64
}

// NewHandler constructs the owner status/approval HTTP handler requiring
// OIDC UI login via auth (§5.6, §10b).
func NewHandler(svc credservice.Service, auth UIAuthClient, log *auditlog.Logger, instance string, opts ...HandlerOption) *Handler {

	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		panic("statuspage: crypto/rand failed: " + err.Error())
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		panic("statuspage: aes.NewCipher failed: " + err.Error())
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic("statuspage: cipher.NewGCM failed: " + err.Error())
	}

	h := &Handler{
		svc:                   svc,
		auth:                  auth,
		log:                   log,
		uiLog:                 attachUILogTail(log),
		instance:              instance,
		now:                   time.Now,
		loginTmpl:             loginTemplate,
		unlockTmpl:            unlockTemplate,
		approveTmpl:           approveTemplate,
		sessionsTmpl:          sessionsTemplate,
		logTmpl:               logTemplate,
		storedTmpl:            storedTemplate,
		errorTmpl:             errorTemplate,
		loginAEAD:             aead,
		sessionLifetime:       config.UISessionConfig{}.Effective(),
		maxSessions:           maxUISessions,
		maxSessionsPerSubject: maxSessionsPerSubject,
		sessions:              make(map[[32]byte]*uiSession),
		consumedLoginStates:   make(map[[32]byte]time.Time),
		recentLogins:          make(map[loginSubject]loginCompletion),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(h)
		}
	}
	return h
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setSecurityHeaders(w)

	if asset, ok := staticAssets[r.URL.Path]; ok && r.Method == http.MethodGet {
		w.Header().Set("Content-Type", asset.contentType)
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = w.Write(asset.body)
		return
	}

	// Unauthenticated login endpoints (§5.6, §10b).
	switch r.URL.Path {
	case "/theme":
		h.handleTheme(w, r)
		return
	case "/login":
		switch r.Method {
		case http.MethodGet:
			h.renderLogin(w, r, http.StatusOK, h.sanitizeNextPath(r.URL.Query().Get("next")), "")
		case http.MethodPost:
			h.handleStartLogin(w, r)
		default:
			h.renderError(w, r, nil, http.StatusMethodNotAllowed, messageMethod)
		}
		return
	case "/login/callback":
		if r.Method != http.MethodGet {
			h.renderError(w, r, nil, http.StatusMethodNotAllowed, messageMethod)
			return
		}
		h.handleLoginCallback(w, r)
		return
	}

	// Every other page and POST on this listener requires an authenticated
	// OIDC UI session, both while locked and while unlocked (§5.6, §10b).
	sess, ok := h.authenticatedSession(r)
	if !ok {
		h.rejectUnauthenticated(w, r)
		return
	}

	if r.URL.Path == "/logout" {
		if r.Method != http.MethodPost {
			h.renderError(w, r, sess, http.StatusMethodNotAllowed, messageMethod)
			return
		}
		h.handleLogout(w, r, sess)
		return
	}

	// While locked (only possible when HasUnlock() is true): serve ONLY the
	// unlock page and POST /unlock, restricted to cleartext `unlock:` principals (§5.7, §10b, §12a).
	if h.svc.IsLocked() {
		if !h.svc.HasUnlock() {
			h.renderError(w, r, sess, http.StatusNotFound, messageNotFound)
			return
		}
		if !h.svc.CanUnlock(sess.sub, sess.groups) {
			h.renderError(w, r, sess, http.StatusForbidden, "Only authorized operators can unlock this Baxter.")
			return
		}
		switch r.URL.Path {
		case "/", "/unlock":
			if r.Method == http.MethodGet {
				h.renderUnlock(w, r, sess, http.StatusOK, "")
				return
			}
			if r.URL.Path == "/unlock" && r.Method == http.MethodPost {
				h.handleUnlock(w, r, sess)
				return
			}
			h.renderError(w, r, sess, http.StatusMethodNotAllowed, messageMethod)
		default:
			h.renderError(w, r, sess, http.StatusNotFound, messageNotFound)
		}
		return
	}

	// Re-check access using the verified identity and latest groups for this session.
	groups := sess.groups
	if !h.svc.CanAccessUI(sess.sub, groups) {
		h.renderError(w, r, sess, http.StatusForbidden, messageForbidden)
		return
	}

	if strings.HasPrefix(r.URL.Path, "/approve/") {
		h.routeApprove(w, r, sess)
		return
	}

	switch r.URL.Path {
	case "/":
		if r.Method != http.MethodGet {
			h.renderError(w, r, sess, http.StatusMethodNotAllowed, messageMethod)
			return
		}
		if !h.svc.CanViewSessions(sess.sub, groups) {
			h.renderError(w, r, sess, http.StatusForbidden, messageForbidden)
			return
		}
		h.renderSessions(w, r, sess)
	case "/log":
		if r.Method != http.MethodGet {
			h.renderError(w, r, sess, http.StatusMethodNotAllowed, messageMethod)
			return
		}
		if !h.svc.CanViewSessions(sess.sub, groups) {
			h.renderError(w, r, sess, http.StatusForbidden, messageForbidden)
			return
		}
		h.renderLog(w, r, sess)
	case "/secrets":
		if r.Method != http.MethodGet {
			h.renderError(w, r, sess, http.StatusMethodNotAllowed, messageMethod)
			return
		}
		if !h.svc.CanViewSessions(sess.sub, groups) {
			h.renderError(w, r, sess, http.StatusForbidden, messageForbidden)
			return
		}
		h.renderStored(w, r, sess)
	case "/secrets/delete":
		if !h.svc.CanRevokeAll(sess.sub, groups) {
			h.renderError(w, r, sess, http.StatusForbidden, messageForbidden)
			return
		}
		h.handleDeleteStored(w, r, sess)
	case "/agents/name", "/clients/block", "/clients/unblock", "/revoke/client":
		h.handleOperator(w, r, sess)
	case "/revoke/grant":
		h.handleRevoke(w, r, sess, "grant")
	case "/revoke/intent":
		h.handleRevoke(w, r, sess, "intent")
	case "/intents/clear-cache":
		h.handleRevoke(w, r, sess, "intent-cache")
	case "/revoke/identity":
		if !h.svc.CanRevokeAll(sess.sub, groups) {
			h.renderError(w, r, sess, http.StatusForbidden, messageForbidden)
			return
		}
		h.handleRevoke(w, r, sess, "identity")
	case "/revoke/all":
		if !h.svc.CanRevokeAll(sess.sub, groups) {
			h.renderError(w, r, sess, http.StatusForbidden, messageForbidden)
			return
		}
		h.handleRevoke(w, r, sess, "all")
	default:
		h.renderError(w, r, sess, http.StatusNotFound, messageNotFound)
	}
}

// rejectUnauthenticated answers a request that has no live UI session: GETs
// of UI pages are redirected to the login page, anything else gets 401.
func (h *Handler) rejectUnauthenticated(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		if !isUIGETRoute(r.URL.Path) {
			h.renderError(w, r, nil, http.StatusNotFound, messageNotFound)
			return
		}
		next := h.sanitizeNextPath(r.URL.RequestURI())
		target := "/login"
		if next != "" && next != "/" {
			target = "/login?next=" + url.QueryEscape(next)
		}
		http.Redirect(w, r, target, http.StatusSeeOther)
		return
	}
	h.renderError(w, r, nil, http.StatusUnauthorized, "Sign in again and reopen the page to continue.")
}

func setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Security-Policy", cspHeaderValue)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// Use same-origin (not no-referrer): browsers send Origin: null on form
	// POSTs under no-referrer, which would break our same-origin Origin check.
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("Cache-Control", "no-store")
}

func (h *Handler) expectedOrigin(r *http.Request) string {
	if r.TLS == nil {
		return ""
	}
	if h.baseOrigin != "" {
		return h.baseOrigin
	}
	if r.Host == "" {
		return ""
	}
	return "https://" + r.Host
}

func (h *Handler) callbackURL(r *http.Request) (string, bool) {
	origin := h.expectedOrigin(r)
	if origin == "" {
		return "", false
	}
	u, err := url.Parse(origin)
	if err != nil {
		return "", false
	}
	u.Path = "/login/callback"
	return u.String(), true
}

func (h *Handler) displayHost(r *http.Request) string {
	if h.baseHost != "" {
		return h.baseHost
	}
	return r.Host
}

func (h *Handler) verifyOrigin(r *http.Request) bool {
	want := h.expectedOrigin(r)
	return want != "" && r.Header.Get("Origin") == want
}

func randomToken() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

func (h *Handler) authenticatedSession(r *http.Request) (*uiSession, bool) {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil || cookie.Value == "" {
		return nil, false
	}
	sum := sha256.Sum256([]byte(cookie.Value))
	now := h.now().UTC()

	h.sessMu.Lock()
	defer h.sessMu.Unlock()
	sess := h.liveSessionLocked(sum, now)
	if sess == nil {
		return nil, false
	}
	// Each authenticated request restarts the idle timeout; the maximum
	// from sign-in still applies.
	if now.After(sess.lastUsed) {
		sess.lastUsed = now
	}
	cp := *sess
	cp.groups = slices.Clone(sess.groups)
	return &cp, true
}

func (h *Handler) lockLiveSessionGroups(sess *uiSession) ([]string, func(), bool) {
	if sess == nil {
		return nil, nil, false
	}
	h.sessMu.Lock()
	live := h.liveSessionLocked(sess.key, h.now().UTC())
	if live == nil {
		h.sessMu.Unlock()
		return nil, nil, false
	}
	return slices.Clone(live.groups), h.sessMu.Unlock, true
}

func (h *Handler) actorCtx(r *http.Request, sess *uiSession) context.Context {
	ctx := credservice.WithActorIdentity(r.Context(), sess.issuer, sess.rawSub)
	return credservice.WithApproverSessionCheck(ctx, func() ([]string, func(), bool) {
		return h.lockLiveSessionGroups(sess)
	})
}

// liveSessionLocked returns a session that can still authenticate.
func (h *Handler) liveSessionLocked(key [32]byte, now time.Time) *uiSession {
	s := h.sessions[key]
	if s == nil {
		return nil
	}
	if !now.Before(s.expiresAt(h.sessionLifetime)) {
		delete(h.sessions, key)
		return nil
	}
	return s
}

func (h *Handler) installSession(w http.ResponseWriter, issuer string, user idp.User, attempt loginAttempt) error {
	principal := user.Username
	if principal == "" {
		principal = user.Sub
	}
	rawSub := user.Sub
	if rawSub == "" {
		rawSub = principal
	}
	groups := slices.Clone(user.Groups)
	slices.Sort(groups)
	groups = slices.Compact(groups)

	// CanAccessUI takes the service lock. Do not hold sessMu across it:
	// approval mutations check the live session while holding that lock.
	var tok string
	var loginErr error
	if h.svc.CanAccessUI(principal, groups) {
		tok, loginErr = randomToken()
	} else {
		loginErr = credservice.ErrNotAuthorized
	}
	session := &uiSession{
		key:        sha256.Sum256([]byte(tok)),
		issuer:     issuer,
		rawSub:     rawSub,
		sub:        principal,
		display:    user.DisplayName,
		groups:     groups,
		csrfTokens: make(map[string]time.Time),
	}
	cookieMaxAge, err := h.commitLogin(session, attempt, loginErr)
	if err != nil {
		return err
	}

	http.SetCookie(w, &http.Cookie{
		Name:  sessionCookieName,
		Value: tok,
		Path:  "/",
		// The cookie lasts for the session's maximum lifetime. The idle
		// timeout and any shorter lifetime after a reload are enforced on
		// the server, so uses never need to refresh the cookie.
		MaxAge:   cookieMaxAge,
		HttpOnly: true,
		Secure:   true,
		// SameSite=Lax allows top-level cross-site GET redirects from the IdP
		// back to /login/callback while withholding cookies on cross-site POSTs
		// (complemented by Origin + session-bound CSRF checks).
		SameSite: http.SameSiteLaxMode,
	})
	return nil
}

// advanceLoginFloorLocked discards orders covered by the floor. Later
// completions may already be recorded and must not be discarded.
func (h *Handler) advanceLoginFloorLocked(sequence uint64) {
	if sequence <= h.loginSequenceFloor {
		return
	}
	h.loginSequenceFloor = sequence
	for subject, login := range h.recentLogins {
		if login.sequence <= sequence {
			delete(h.recentLogins, subject)
		}
	}
}

func (h *Handler) recordLoginLocked(subject loginSubject, sequence uint64, now time.Time) error {
	var expiredFloor uint64
	for _, login := range h.recentLogins {
		if !now.Before(login.expiresAt) {
			expiredFloor = max(expiredFloor, login.sequence)
		}
	}
	// Do not admit an old callback if the wall clock moves backwards after
	// its ordering record expires.
	h.advanceLoginFloorLocked(expiredFloor)

	previous, tracked := h.recentLogins[subject]
	if sequence <= h.loginSequenceFloor || sequence <= previous.sequence {
		return errStaleLogin
	}
	if !tracked && len(h.recentLogins) >= maxRecentLoginSubjects {
		// Remember this completion without adding a subject slot. Older
		// in-flight callbacks may have to retry, but new starts get higher
		// sequences and this callback can still finish.
		h.advanceLoginFloorLocked(sequence)
		return nil
	}
	// An older flow can still be in flight for a full login lifetime after
	// this completion. Keep the order independently of any session cookie.
	h.recentLogins[subject] = loginCompletion{sequence, now.Add(loginStateTTL + LoginAuthTimeout)}
	return nil
}

// commitLogin orders completion and session changes under the same lock.
// It returns the session cookie's Max-Age in seconds.
func (h *Handler) commitLogin(session *uiSession, attempt loginAttempt, loginErr error) (int, error) {
	h.sessMu.Lock()
	defer h.sessMu.Unlock()
	now := h.now().UTC()
	if err := h.recordLoginLocked(loginSubject{session.issuer, session.rawSub}, attempt.sequence, now); err != nil {
		return 0, err
	}
	if !now.Before(attempt.expiresAt) {
		loginErr = errStaleLogin
	}
	sameSubject := func(s *uiSession) bool {
		return s.issuer == session.issuer && s.rawSub == session.rawSub
	}

	subjectCount := 0
	for k, s := range h.sessions {
		switch {
		case !now.Before(s.expiresAt(h.sessionLifetime)):
			delete(h.sessions, k)
		case !sameSubject(s):
			continue
		case loginErr != nil || s.sub != session.sub || !slices.Equal(s.groups, session.groups):
			delete(h.sessions, k)
		default:
			// Identical claims can keep their existing cookies and CSRF tokens.
			subjectCount++
		}
	}
	if loginErr != nil {
		return 0, loginErr
	}

	limit := h.maxSessions
	if limit <= 0 {
		limit = maxUISessions
	}
	perSubLimit := h.maxSessionsPerSubject
	if perSubLimit <= 0 {
		perSubLimit = maxSessionsPerSubject
	}
	for len(h.sessions) >= limit || subjectCount >= perSubLimit {
		var oldestKey [32]byte
		var oldest *uiSession
		for k, s := range h.sessions {
			if !sameSubject(s) {
				continue
			}
			if oldest == nil || s.createdAt.Before(oldest.createdAt) ||
				(s.createdAt.Equal(oldest.createdAt) && bytes.Compare(k[:], oldestKey[:]) < 0) {
				oldest, oldestKey = s, k
			}
		}
		// Never evict another subject's entry.
		if oldest == nil {
			return 0, errSessionCapacity
		}
		delete(h.sessions, oldestKey)
		subjectCount--
	}

	session.createdAt = now
	session.lastUsed = now
	h.sessions[session.key] = session
	return cookieSeconds(h.sessionLifetime.Max), nil
}

// cookieSeconds is d as a cookie Max-Age, rounded up to whole seconds so the
// browser never drops the cookie before the session's maximum (a sub-second
// d truncated to 0 would omit Max-Age altogether).
func cookieSeconds(d time.Duration) int {
	return int((d + time.Second - 1) / time.Second)
}

func (h *Handler) clearSession(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(sessionCookieName); err == nil && cookie.Value != "" {
		sum := sha256.Sum256([]byte(cookie.Value))
		h.sessMu.Lock()
		if h.liveSessionLocked(sum, h.now().UTC()) != nil {
			delete(h.sessions, sum)
		}
		h.sessMu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
}

// sanitizeNextPath allows ONLY exact known local paths on this listener so no
// open redirect (e.g. //evil, /\evil, /\t/evil, https://evil) is ever possible.
func (h *Handler) sanitizeNextPath(raw string) string {
	return sanitizeNextPath(raw, h.svc != nil && h.svc.HasUnlock())
}

func sanitizeNextPath(raw string, allowUnlock bool) string {
	if raw == "" {
		return "/"
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c <= 0x20 || c == 0x7f || c == '\\' || c == '?' || c == '#' {
			return "/"
		}
	}
	switch raw {
	case "/", "/log", "/secrets":
		return raw
	case "/unlock":
		if allowUnlock {
			return "/unlock"
		}
		return "/"
	}
	if rest, ok := strings.CutPrefix(raw, "/approve/"); ok && requestid.Valid(rest) {
		return "/approve/" + rest
	}
	return "/"
}

func isUIGETRoute(path string) bool {
	switch path {
	case "/", "/log", "/secrets", "/unlock":
		return true
	}
	if rest, ok := strings.CutPrefix(path, "/approve/"); ok && requestid.Valid(rest) {
		return true
	}
	return false
}

// errSessionGone means the UI session was removed (logout, or a sweep of the
// expired session) after the request authenticated.
var errSessionGone = errors.New("session expired")

// pageCSRFToken issues the session CSRF token for a page being rendered. If
// the session has gone since the request authenticated, it answers the
// request as unauthenticated; on any failure it writes the response and
// returns false.
func (h *Handler) pageCSRFToken(w http.ResponseWriter, r *http.Request, sess *uiSession) (string, bool) {
	tok, err := h.issueSessionCSRFToken(sess, false)
	switch {
	case err == nil:
		return tok, true
	case errors.Is(err, errSessionGone):
		h.rejectUnauthenticated(w, r)
	default:
		h.renderError(w, r, nil, http.StatusInternalServerError, messageUnavailable)
	}
	return "", false
}

func (h *Handler) issueSessionCSRFToken(sess *uiSession, reuseExisting bool) (string, error) {
	tok, err := randomToken()
	if err != nil {
		return "", err
	}
	now := h.now().UTC()

	h.sessMu.Lock()
	defer h.sessMu.Unlock()
	live := h.liveSessionLocked(sess.key, now)
	if live == nil {
		return "", errSessionGone
	}
	for k, exp := range live.csrfTokens {
		if !now.Before(exp) {
			delete(live.csrfTokens, k)
		}
	}
	// Error pages only need a logout form. Reuse an existing token so a
	// rejected submission cannot evict other open forms.
	if reuseExisting {
		for token := range live.csrfTokens {
			return token, nil
		}
	}
	if len(live.csrfTokens) >= maxSessionCSRFTokens {
		var oldestKey string
		var oldestExp time.Time
		for k, exp := range live.csrfTokens {
			if oldestKey == "" || exp.Before(oldestExp) {
				oldestKey = k
				oldestExp = exp
			}
		}
		delete(live.csrfTokens, oldestKey)
	}
	live.csrfTokens[tok] = now.Add(csrfTTL)
	return tok, nil
}

func (h *Handler) verifySessionCSRFToken(sess *uiSession, submitted string) bool {
	if submitted == "" {
		return false
	}
	now := h.now().UTC()
	h.sessMu.Lock()
	defer h.sessMu.Unlock()
	live := h.liveSessionLocked(sess.key, now)
	if live == nil {
		return false
	}

	var matchedKey string
	for k, exp := range live.csrfTokens {
		if !now.Before(exp) {
			delete(live.csrfTokens, k)
			continue
		}
		if subtle.ConstantTimeCompare([]byte(k), []byte(submitted)) == 1 {
			matchedKey = k
		}
	}
	if matchedKey == "" {
		return false
	}
	delete(live.csrfTokens, matchedKey)
	return true
}

func (h *Handler) sealLoginCSRFToken() (string, error) {
	var plain [24]byte // 8-byte unix expiry + 16-byte random salt
	exp := h.now().UTC().Add(loginStateTTL).Unix()
	binary.BigEndian.PutUint64(plain[:8], uint64(exp))
	if _, err := rand.Read(plain[8:]); err != nil {
		return "", err
	}
	nonce := make([]byte, h.loginAEAD.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := h.loginAEAD.Seal(nonce, nonce, plain[:], []byte(loginCSRFCookieName))
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

func (h *Handler) validLoginCSRFToken(val string, minRemaining time.Duration) bool {
	raw, err := base64.RawURLEncoding.DecodeString(val)
	ns := h.loginAEAD.NonceSize()
	if err != nil || len(raw) != ns+24+h.loginAEAD.Overhead() {
		return false
	}
	plain, err := h.loginAEAD.Open(nil, raw[:ns], raw[ns:], []byte(loginCSRFCookieName))
	if err != nil || len(plain) != 24 {
		return false
	}
	exp := time.Unix(int64(binary.BigEndian.Uint64(plain[:8])), 0).UTC()
	return h.now().UTC().Add(minRemaining).Before(exp)
}

// issueLoginCSRFToken sets a short-lived AEAD-authenticated double-submit cookie
// for the unauthenticated /login form without allocating server-side memory.
// On GET /login, a valid token already held by the browser with ample remaining
// lifetime is reused so concurrent tabs or background fetches do not invalidate
// an open login form.
func (h *Handler) issueLoginCSRFToken(w http.ResponseWriter, r *http.Request, reuseExisting bool) (string, error) {
	var tok string
	if reuseExisting && r != nil {
		if cookie, err := r.Cookie(loginCSRFCookieName); err == nil && h.validLoginCSRFToken(cookie.Value, loginStateTTL/2) {
			tok = cookie.Value
		}
	}
	if tok == "" {
		var err error
		tok, err = h.sealLoginCSRFToken()
		if err != nil {
			return "", err
		}
	}
	http.SetCookie(w, &http.Cookie{
		Name:     loginCSRFCookieName,
		Value:    tok,
		Path:     "/",
		MaxAge:   int(loginStateTTL / time.Second),
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
	return tok, nil
}

func (h *Handler) verifyLoginCSRFToken(w http.ResponseWriter, r *http.Request, submitted string) bool {
	if submitted == "" {
		return false
	}
	cookie, err := r.Cookie(loginCSRFCookieName)
	if err != nil || cookie.Value == "" {
		return false
	}
	// Clear single-use pre-auth CSRF cookie regardless of match outcome.
	http.SetCookie(w, &http.Cookie{
		Name:     loginCSRFCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
	if !h.validLoginCSRFToken(cookie.Value, 0) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(submitted)) == 1
}

type loginViewData struct {
	pageData
	Host   string
	Prompt string
	Next   string
	Error  string
}

func (h *Handler) renderLogin(w http.ResponseWriter, r *http.Request, status int, nextPath, errMsg string) {
	reuseExisting := r.Method == http.MethodGet && r.URL.Path == "/login"
	tok, err := h.issueLoginCSRFToken(w, r, reuseExisting)
	if err != nil {
		h.renderError(w, r, nil, http.StatusInternalServerError, messageUnavailable)
		return
	}
	next := h.sanitizeNextPath(nextPath)
	prompt := "Sign in to continue."
	switch {
	case h.svc.IsLocked():
		prompt = "Baxter is locked. Sign in to unlock it."
	case strings.HasPrefix(next, "/approve/"):
		prompt = "Sign in to review an access request."
	}
	renderPage(w, status, h.loginTmpl, loginViewData{
		pageData: pageData{Theme: theme(r), NextPath: next, Login: true, Title: "Sign In", Instance: h.instance, CSRFToken: tok},
		Host:     h.displayHost(r),
		Prompt:   prompt,
		Next:     next,
		Error:    errMsg,
	})
}

func (h *Handler) sealLoginCookie(p loginCookiePayload) (string, error) {
	raw, err := json.Marshal(struct {
		State        string `json:"s"`
		CodeVerifier string `json:"v"`
		Nonce        string `json:"n"`
		RedirectURI  string `json:"r"`
		NextPath     string `json:"p"`
		ExpiresUnix  int64  `json:"e"`
		Sequence     uint64 `json:"q"`
	}{
		State:        p.State,
		CodeVerifier: p.CodeVerifier.Reveal(),
		Nonce:        p.Nonce,
		RedirectURI:  p.RedirectURI,
		NextPath:     p.NextPath,
		ExpiresUnix:  p.ExpiresUnix,
		Sequence:     p.Sequence,
	})
	if err != nil {
		return "", err
	}
	nonce := make([]byte, h.loginAEAD.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := h.loginAEAD.Seal(nonce, nonce, raw, []byte(loginTxCookieName))
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

func (h *Handler) openLoginCookie(val string) (loginCookiePayload, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(val)
	if err != nil || len(raw) <= h.loginAEAD.NonceSize() {
		return loginCookiePayload{}, false
	}
	ns := h.loginAEAD.NonceSize()
	plain, err := h.loginAEAD.Open(nil, raw[:ns], raw[ns:], []byte(loginTxCookieName))
	if err != nil {
		return loginCookiePayload{}, false
	}
	var p loginCookiePayload
	if err := json.Unmarshal(plain, &p); err != nil {
		return loginCookiePayload{}, false
	}
	return p, true
}

func (h *Handler) handleStartLogin(w http.ResponseWriter, r *http.Request) {
	if h.auth == nil {
		h.renderError(w, r, nil, http.StatusServiceUnavailable, "Sign in is unavailable. Try again later.")
		return
	}
	if !h.verifyOrigin(r) {
		h.renderFormExpired(w, r, nil)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		h.renderError(w, r, nil, http.StatusBadRequest, messageInvalidForm)
		return
	}
	if !h.verifyLoginCSRFToken(w, r, r.PostForm.Get("csrf_token")) {
		h.renderFormExpired(w, r, nil)
		return
	}

	verifier, challenge, err := idp.GeneratePKCE()
	if err != nil {
		h.renderError(w, r, nil, http.StatusInternalServerError, messageUnavailable)
		return
	}
	state, err := randomToken()
	if err != nil {
		h.renderError(w, r, nil, http.StatusInternalServerError, messageUnavailable)
		return
	}
	nonce, err := randomToken()
	if err != nil {
		h.renderError(w, r, nil, http.StatusInternalServerError, messageUnavailable)
		return
	}

	redirectURI, ok := h.callbackURL(r)
	if !ok {
		h.renderFormExpired(w, r, nil)
		return
	}
	nextPath := h.sanitizeNextPath(r.PostForm.Get("next"))
	now := h.now().UTC()
	exp := now.Add(loginStateTTL)

	// Store the pending login state in an AEAD-sealed __Host- browser cookie
	// so POST /login holds no server-side table that could be filled to lock
	// out sign-in, and the callback is cryptographically bound to this browser.
	sealed, err := h.sealLoginCookie(loginCookiePayload{
		State:        state,
		CodeVerifier: secret.New(verifier),
		Nonce:        nonce,
		RedirectURI:  redirectURI,
		NextPath:     nextPath,
		ExpiresUnix:  exp.Unix(),
		Sequence:     h.nextLoginSequence.Add(1),
	})
	if err != nil {
		h.renderError(w, r, nil, http.StatusInternalServerError, messageUnavailable)
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     loginTxCookieName,
		Value:    sealed,
		Path:     "/",
		MaxAge:   int(loginStateTTL / time.Second),
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})

	authCtx, cancel := context.WithTimeout(r.Context(), LoginAuthTimeout)
	defer cancel()
	authURL, err := h.auth.LoginAuthorizeURL(authCtx, redirectURI, state, nonce, challenge)
	if err != nil {
		if h.log != nil {
			h.log.Warn("ui_login_start_failed", "code", "discovery_failed", auditlog.Unauthenticated())
		}
		h.renderLogin(w, r, http.StatusBadGateway, nextPath, "Identity provider unavailable")
		return
	}
	http.Redirect(w, r, authURL, http.StatusSeeOther)
}

func (h *Handler) handleLoginCallback(w http.ResponseWriter, r *http.Request) {
	if h.auth == nil {
		h.renderError(w, r, nil, http.StatusServiceUnavailable, "Sign in is unavailable. Try again later.")
		return
	}
	txCookie, cookieErr := r.Cookie(loginTxCookieName)
	http.SetCookie(w, &http.Cookie{
		Name:     loginTxCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})

	q := r.URL.Query()
	state := q.Get("state")
	if state == "" {
		h.renderLogin(w, r, http.StatusBadRequest, "/", "Sign in failed")
		return
	}
	if cookieErr != nil || txCookie.Value == "" {
		h.renderLogin(w, r, http.StatusForbidden, "/", "Sign in failed")
		return
	}

	pl, ok := h.openLoginCookie(txCookie.Value)
	if !ok || subtle.ConstantTimeCompare([]byte(pl.State), []byte(state)) != 1 {
		h.renderLogin(w, r, http.StatusForbidden, "/", "Sign in failed")
		return
	}

	now := h.now().UTC()
	exp := time.Unix(pl.ExpiresUnix, 0).UTC()
	if !now.Before(exp) {
		h.renderLogin(w, r, http.StatusBadRequest, "/", "Sign in expired")
		return
	}

	stateHash := sha256.Sum256([]byte(state))
	h.sessMu.Lock()
	for k, e := range h.consumedLoginStates {
		if !now.Before(e) {
			delete(h.consumedLoginStates, k)
		}
	}
	if _, used := h.consumedLoginStates[stateHash]; used {
		h.sessMu.Unlock()
		h.renderLogin(w, r, http.StatusBadRequest, "/", "Sign in expired")
		return
	}
	if len(h.consumedLoginStates) >= maxConsumedLoginStates {
		// Evict oldest entry so consumed-state tracking can never lock out sign-in.
		var oldestKey [32]byte
		var oldestExp time.Time
		first := true
		for k, e := range h.consumedLoginStates {
			if first || e.Before(oldestExp) {
				oldestKey = k
				oldestExp = e
				first = false
			}
		}
		if !first {
			delete(h.consumedLoginStates, oldestKey)
		}
	}
	h.consumedLoginStates[stateHash] = exp
	h.sessMu.Unlock()

	if q.Get("error") != "" {
		if h.log != nil {
			h.log.Warn("ui_login_failed", "code", "provider_denied", auditlog.Unauthenticated())
		}
		h.renderLogin(w, r, http.StatusForbidden, pl.NextPath, "Sign in denied")
		return
	}

	authCtx, cancel := context.WithTimeout(r.Context(), LoginAuthTimeout)
	defer cancel()
	user, err := h.auth.ExchangeAndVerifyUser(authCtx, q.Get("code"), pl.RedirectURI, pl.CodeVerifier.Reveal(), pl.Nonce)
	if err != nil {
		if h.log != nil {
			h.log.Warn("ui_login_failed", "code", "exchange_failed", auditlog.Unauthenticated())
		}
		h.renderLogin(w, r, http.StatusForbidden, pl.NextPath, "Sign in failed")
		return
	}

	principal := user.Username
	if principal == "" {
		principal = user.Sub
	}
	attempt := loginAttempt{sequence: pl.Sequence, expiresAt: exp.Add(LoginAuthTimeout)}
	if err := h.installSession(w, h.auth.Issuer(), user, attempt); err != nil {
		if errors.Is(err, errStaleLogin) {
			h.renderLogin(w, r, http.StatusBadRequest, pl.NextPath, "Sign in expired")
			return
		}
		if errors.Is(err, credservice.ErrNotAuthorized) {
			if h.log != nil {
				h.log.Warn("ui_login_not_authorized", "sub", principal, auditlog.Unauthenticated())
			}
			h.renderLogin(w, r, http.StatusForbidden, "/", "Your account is not authorized to use this Baxter.")
			return
		}
		if errors.Is(err, errSessionCapacity) {
			if h.log != nil {
				h.log.Warn("ui_login_failed", "code", "session_capacity", auditlog.Unauthenticated())
			}
			h.renderError(w, r, nil, http.StatusServiceUnavailable, "Too many active sign-in sessions. Try again later.")
			return
		}
		h.renderError(w, r, nil, http.StatusInternalServerError, messageUnavailable)
		return
	}
	if recorder, ok := h.svc.(interface{ RecordCredentialUse(string) }); ok {
		recorder.RecordCredentialUse("idp_client_secret")
	}
	if h.log != nil {
		h.log.Info("ui_login_succeeded", "sub", principal)
	}
	http.Redirect(w, r, h.sanitizeNextPath(pl.NextPath), http.StatusSeeOther)
}

func (h *Handler) handleLogout(w http.ResponseWriter, r *http.Request, sess *uiSession) {
	if !h.readActionForm(w, r, sess, 4096) {
		return
	}
	h.clearSession(w, r)
	if h.log != nil {
		h.log.Info("ui_logout", "sub", sess.sub)
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

type unlockViewData struct {
	pageData
	Error          string
	Plan           *config.UnlockPlan
	GroupsReady    int
	ShowPassphrase bool
	ShowAgeKey     bool
}

func (h *Handler) renderUnlock(w http.ResponseWriter, r *http.Request, sess *uiSession, status int, errMsg string) {
	if !h.svc.HasUnlock() {
		h.renderError(w, r, sess, http.StatusNotFound, messageNotFound)
		return
	}
	if !h.svc.CanUnlock(sess.sub, sess.groups) {
		h.renderError(w, r, sess, http.StatusForbidden, "Only authorized operators can unlock this Baxter.")
		return
	}
	page, ok := h.authPage(w, r, sess, "Unlock")
	if !ok {
		return
	}
	page.CanViewSessions = false
	data := unlockViewData{pageData: page, Error: errMsg, Plan: h.svc.UnlockPlan(), ShowPassphrase: true}
	if data.Plan != nil {
		data.ShowAgeKey = data.Plan.AcceptsAgeKey
		data.ShowPassphrase = data.Plan.AcceptsPassphrase || !data.ShowAgeKey
		for _, group := range data.Plan.Groups {
			if group.Satisfied {
				data.GroupsReady++
			}
		}
	}
	renderPage(w, status, h.unlockTmpl, data)
}

func (h *Handler) handleUnlock(w http.ResponseWriter, r *http.Request, sess *uiSession) {
	if !h.readActionForm(w, r, sess, 8192) {
		return
	}
	pass := r.PostForm.Get("passphrase")
	ageKey := r.PostForm.Get("age_key")
	// Treat an explicit empty passphrase submission as a passphrase attempt
	// unless the operator pasted an age secret key instead.
	hasPass := r.PostForm.Has("passphrase") && (pass != "" || strings.TrimSpace(ageKey) == "")
	in := config.UnlockInput{
		HasPassphrase: hasPass,
		Passphrase:    secret.New(pass),
		AgeSecretKey:  secret.New(ageKey),
	}
	if err := h.svc.Unlock(r.Context(), in); err != nil {
		if errors.Is(err, credservice.ErrAlreadyUnlocked) {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		msg := "Unlock failed. Check your passphrase or key and try again."
		if errors.Is(err, config.ErrEmbeddedIdentityRecipient) {
			msg = "The decrypted key is not an allowed recipient for this configuration."
		}
		h.renderUnlock(w, r, sess, http.StatusForbidden, msg)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (h *Handler) handleRevoke(w http.ResponseWriter, r *http.Request, sess *uiSession, kind string) {
	if r.Method != http.MethodPost {
		h.renderError(w, r, sess, http.StatusMethodNotAllowed, messageMethod)
		return
	}
	if !h.readActionForm(w, r, sess, 4096) {
		return
	}

	groups := sess.groups
	actCtx := h.actorCtx(r, sess)
	switch kind {
	case "grant":
		sid := r.PostForm.Get("authority_id")
		gid := r.PostForm.Get("grant_id")
		if err := h.svc.RevokeGrant(actCtx, sid, gid, sess.sub, groups); err != nil && !errors.Is(err, credservice.ErrGrantNotFound) {
			if errors.Is(err, credservice.ErrApproverSessionEnded) {
				h.rejectUnauthenticated(w, r)
				return
			}
			if errors.Is(err, credservice.ErrNotAuthorized) {
				h.renderError(w, r, sess, http.StatusForbidden, "Your account cannot revoke these grants.")
				return
			}
			h.renderError(w, r, sess, http.StatusInternalServerError, "Baxter could not revoke access. Try again.")
			return
		}
	case "intent":
		sid := r.PostForm.Get("authority_id")
		iid := r.PostForm.Get("intent_id")
		if err := h.svc.RevokeIntent(actCtx, sid, iid, sess.sub, groups); err != nil && !errors.Is(err, credservice.ErrIntentNotFound) {
			if errors.Is(err, credservice.ErrApproverSessionEnded) {
				h.rejectUnauthenticated(w, r)
				return
			}
			if errors.Is(err, credservice.ErrNotAuthorized) {
				h.renderError(w, r, sess, http.StatusForbidden, "Your account cannot revoke this intent.")
				return
			}
			h.renderError(w, r, sess, http.StatusInternalServerError, "Baxter could not revoke this intent. Try again.")
			return
		}
	case "intent-cache":
		sid := r.PostForm.Get("authority_id")
		iid := r.PostForm.Get("intent_id")
		if _, err := h.svc.ClearIntentCache(actCtx, sid, iid, sess.sub, groups); err != nil && !errors.Is(err, credservice.ErrIntentNotFound) {
			if errors.Is(err, credservice.ErrApproverSessionEnded) {
				h.rejectUnauthenticated(w, r)
				return
			}
			if errors.Is(err, credservice.ErrNotAuthorized) {
				h.renderError(w, r, sess, http.StatusForbidden, "Your account cannot clear this intent's cache.")
				return
			}
			h.renderError(w, r, sess, http.StatusInternalServerError, "Baxter could not clear the intent cache. Try again.")
			return
		}
	case "identity":
		pid := r.PostForm.Get("principal_id")
		if err := h.svc.RevokeIdentity(actCtx, pid, sess.sub, groups); err != nil && !errors.Is(err, credservice.ErrGrantNotFound) {
			if errors.Is(err, credservice.ErrApproverSessionEnded) {
				h.rejectUnauthenticated(w, r)
				return
			}
			if errors.Is(err, credservice.ErrNotAuthorized) {
				h.renderError(w, r, sess, http.StatusForbidden, "Your account cannot revoke these grants.")
				return
			}
			h.renderError(w, r, sess, http.StatusInternalServerError, "Baxter could not revoke access. Try again.")
			return
		}
	case "all":
		if _, err := h.svc.RevokeAll(actCtx, sess.sub, groups); err != nil {
			if errors.Is(err, credservice.ErrApproverSessionEnded) {
				h.rejectUnauthenticated(w, r)
				return
			}
			if errors.Is(err, credservice.ErrNotAuthorized) {
				h.renderError(w, r, sess, http.StatusForbidden, "Your account cannot revoke these grants.")
				return
			}
			h.renderError(w, r, sess, http.StatusInternalServerError, "Baxter could not revoke access. Try again.")
			return
		}
	}

	if h.svc.CanViewSessions(sess.sub, groups) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	title, message := "Grant Revoked", "The agent can no longer use this grant."
	switch kind {
	case "intent":
		title, message = "Intent Revoked", "The agent can no longer receive automatic decisions under this intent."
	case "intent-cache":
		title, message = "Intent Cache Cleared", "Cached automatic decisions for this intent were cleared."
	case "identity":
		title, message = "Agent Access Revoked", "The agent’s current access has ended."
	case "all":
		title, message = "All Access Revoked", "Current access has ended for all agents."
	}
	page, ok := h.authPage(w, r, sess, title)
	if ok {
		renderPage(w, http.StatusOK, h.errorTmpl, errorViewData{pageData: page, Message: message})
	}
}

// coreUILogFields maps listener, UI authentication, and shared SSH refusal
// audit events shown on `/log` to their safe UI attributes; backend and
// authority events are co-located in each package's UILogFields map.
var coreUILogFields = map[string][]string{
	"agent_cert_reload_failed":   {},
	"agent_cert_reloaded":        {},
	"agent_listener_started":     {},
	"gateway_shutting_down":      {},
	"http_handler_panic":         {},
	"ssh_channel_refused":        {"session"},
	"ssh_global_request_refused": {"session"},
	"ssh_request_refused":        {"session"},
	"status_cert_reload_failed":  {},
	"status_cert_reloaded":       {},
	"status_listener_started":    {},
	"ui_login_failed":            {"code"},
	"ui_login_not_authorized":    {"sub"},
	"ui_login_start_failed":      {"code"},
	"ui_login_succeeded":         {"sub"},
	"ui_logout":                  {"sub"},
}

// uiExcludedLogEvents documents audit events intentionally omitted from `/log`
// so `/log` never acts as a pending-request discovery channel (§5.2, §10b) or
// fills with per-request control logs and background provider retries.
var uiExcludedLogEvents = map[string]string{
	"agent_control":                       "per-request control API access log",
	"approval_decline_denied":             "pending-request discovery channel (§5.2)",
	"approval_denied":                     "pending-request discovery channel (§5.2)",
	"audit_events_dropped":                "audit queue overflow diagnostic surfaced via status banner",
	"aws_template_policy_size_warning":    "startup policy sizing diagnostic",
	"cloudflare_api_retry":                "background upstream retry diagnostic",
	"cloudflare_orphan_delete_failed":     "background orphan sweep diagnostic",
	"cloudflare_orphan_deleted":           "background orphan sweep diagnostic",
	"cloudflare_orphan_sweep_failed":      "background orphan sweep diagnostic",
	"cloudflare_permission_groups_failed": "startup permission-group validation diagnostic",
	"cloudflare_retirement_waiting":       "shutdown drain diagnostic",
	"cloudflare_scope_refused":            "startup scope validation diagnostic",
	"cloudflare_token_check_failed":       "background token liveness check diagnostic",
	"cloudflare_token_delete_failed":      "per-attempt deletion retry diagnostic",
	"cloudflare_token_extend_failed":      "background token extension diagnostic",
	"cloudflare_token_gone":               "background token liveness check diagnostic",
	"gateway_startup_failed":              "startup failure diagnostic emitted before listeners run",
	"git_op_refs":                         "continuation chunks for multi-ref git pushes (git_op already appears on /log)",
	"github_invalid_default_branch":       "upstream repository metadata validation diagnostic",
	"github_token_scope_missing":          "startup and reload token scope diagnostic",
	"github_token_scopes":                 "startup and reload token scope diagnostic",
	"github_token_scopes_unchecked":       "startup and reload token scope diagnostic",
	"gw_control_request":                  "per-request enrollment/check access log",
	"hcloud_proxy_stream_aborted":         "low-level proxy stream lifecycle diagnostic",
	"request_cancelled":                   "pending-request discovery channel (§5.2)",
	"request_created":                     "pending-request discovery channel (§5.2)",
	"request_declined":                    "pending-request discovery channel (§5.2)",
	"request_expired":                     "pending-request discovery channel (§5.2)",
	"request_updated":                     "pending-request discovery channel (§5.2)",
	"ssh_channel_idle_timeout":            "per-channel pre-exec idle timeout diagnostic",
	"ssh_channel_limit_reached":           "per-connection/session SSH channel cap diagnostic",
	"ssh_conn_limit_reached":              "per-session SSH connection cap diagnostic",
	"token_proxy_stream_aborted":          "low-level proxy stream lifecycle diagnostic",
	"token_proxy_upgrade":                 "low-level proxy upgrade lifecycle diagnostic",
	"token_proxy_upgrade_closed":          "low-level proxy upgrade lifecycle diagnostic",
}

// Show only the attributes used to identify each allowlisted event. Provider
// payloads and private request terms belong outside the browser audit log.
var uiLogFields = mergeUILogFields(
	coreUILogFields,
	credservice.UILogFields,
	githubpolicy.UILogFields,
	sshpolicy.UILogFields,
	gitpolicy.UILogFields,
	secretpolicy.UILogFields,
	aws.UILogFields,
	hetznerpolicy.UILogFields,
	cloudflare.UILogFields,
)

func mergeUILogFields(sources ...map[string][]string) map[string][]string {
	total := 0
	for _, src := range sources {
		total += len(src)
	}
	merged := make(map[string][]string, total)
	for _, src := range sources {
		for name, fields := range src {
			if _, dup := merged[name]; dup {
				panic("statuspage: duplicate UILogFields entry: " + name)
			}
			merged[name] = slices.Clone(fields)
		}
	}
	return merged
}

func filterLogEntryForUI(e auditlog.Entry) (auditlog.Entry, bool) {
	fields, ok := uiLogFields[e.Message]
	if !ok {
		return auditlog.Entry{}, false
	}
	var attrs []auditlog.Attr
	for _, attr := range e.Attrs {
		if slices.Contains(fields, attr.Key) {
			attrs = append(attrs, attr)
		}
	}
	e.Attrs = attrs
	return e, true
}

func filterLogForUI(entries []auditlog.Entry) []auditlog.Entry {
	out := make([]auditlog.Entry, 0, len(entries))
	for _, e := range entries {
		if filtered, ok := filterLogEntryForUI(e); ok {
			out = append(out, filtered)
		}
	}
	return out
}
