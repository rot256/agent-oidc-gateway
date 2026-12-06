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
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/gitgw/gitpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/idp"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

const (
	cspHeaderValue         = "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
	sessionCookieName      = "__Host-gw_session"
	loginCSRFCookieName    = "__Host-gw_login_csrf"
	loginTxCookieName      = "__Host-gw_login_tx"
	sessionLifetime        = 12 * time.Hour
	loginStateTTL          = 10 * time.Minute
	csrfTTL                = 30 * time.Minute
	maxSessionCSRFTokens   = 64
	maxConsumedLoginStates = 1024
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
	groups     []string // Populated only on the authenticated request copy.
	createdAt  time.Time
	expiresAt  time.Time
	csrfTokens map[string]time.Time
}

type loginCookiePayload struct {
	State        string `json:"s"`
	CodeVerifier string `json:"v"`
	Nonce        string `json:"n"`
	RedirectURI  string `json:"r"`
	NextPath     string `json:"p"`
	ExpiresUnix  int64  `json:"e"`
}

// HandlerOption configures optional Handler behavior.
type HandlerOption func(*Handler)

// WithBaseURL configures the canonical base URL (scheme://host[:port]) used to
// validate request Origin headers and build OIDC redirect_uri values instead of
// trusting the incoming Host header.
func WithBaseURL(rawURL string) HandlerOption {
	return func(h *Handler) {
		rawURL = strings.TrimRight(strings.TrimSpace(rawURL), "/")
		if rawURL == "" {
			return
		}
		u, err := url.Parse(rawURL)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return
		}
		h.baseOrigin = strings.ToLower(u.Scheme) + "://" + u.Host
		h.baseURL = rawURL
		h.baseHost = u.Host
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
	instance   string
	baseOrigin string
	baseURL    string
	baseHost   string
	now        func() time.Time

	loginTmpl    *template.Template
	unlockTmpl   *template.Template
	approveTmpl  *template.Template
	sessionsTmpl *template.Template
	logTmpl      *template.Template

	loginAEAD cipher.AEAD

	sessMu              sync.Mutex
	sessions            map[[32]byte]*uiSession
	consumedLoginStates map[[32]byte]time.Time
}

// NewHandler constructs the owner status/approval HTTP handler requiring
// OIDC UI login via auth (§5.6, §10b).
func NewHandler(svc credservice.Service, auth UIAuthClient, log *auditlog.Logger, instance string, opts ...HandlerOption) *Handler {
	funcMap := template.FuncMap{
		"add1": func(i int) int { return i + 1 },
		"fmtHM": func(t time.Time) string {
			if t.IsZero() {
				return "never"
			}
			return t.UTC().Format("15:04")
		},
		"fmtHMS": func(t time.Time) string {
			if t.IsZero() {
				return "—"
			}
			return t.UTC().Format("15:04:05")
		},
		"fmtDateTime": func(t time.Time) string {
			if t.IsZero() {
				return "never"
			}
			return t.UTC().Format(time.RFC3339)
		},
		"grantPills": func(g credservice.GrantView) lifetimePills {
			return grantLifetimePills(g.Lifetime, g.AccessDuration, g.Refreshable)
		},
		"fmtDur": func(d time.Duration) string {
			if d < time.Second {
				return "0 s"
			}
			if d < time.Minute {
				return fmt.Sprintf("%d s", int(d.Seconds()))
			}
			if d < time.Hour {
				return fmt.Sprintf("%d min", int(d.Minutes()))
			}
			return fmt.Sprintf("%d h %d min", int(d.Hours()), int(d.Minutes())%60)
		},
		"levelClass": func(level string) string {
			switch strings.ToUpper(level) {
			case "WARN":
				return "w"
			case "ERROR":
				return "e"
			default:
				return "ok"
			}
		},
	}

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
		svc:                 svc,
		auth:                auth,
		log:                 log,
		instance:            instance,
		now:                 time.Now,
		loginTmpl:           template.Must(template.New("login").Funcs(funcMap).Parse(loginPageHTML)),
		unlockTmpl:          template.Must(template.New("unlock").Funcs(funcMap).Parse(unlockPageHTML)),
		approveTmpl:         template.Must(template.New("approve").Funcs(funcMap).Parse(approvePageHTML)),
		sessionsTmpl:        template.Must(template.New("sessions").Funcs(funcMap).Parse(sessionsPageHTML)),
		logTmpl:             template.Must(template.New("log").Funcs(funcMap).Parse(logPageHTML)),
		loginAEAD:           aead,
		sessions:            make(map[[32]byte]*uiSession),
		consumedLoginStates: make(map[[32]byte]time.Time),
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

	if r.URL.Path == "/static/style.css" && r.Method == http.MethodGet {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		_, _ = w.Write([]byte(statusCSS))
		return
	}
	if r.URL.Path == "/static/bastion-bg.jpg" && r.Method == http.MethodGet {
		w.Header().Set("Content-Type", "image/jpeg")
		_, _ = w.Write(bastionBgJPG)
		return
	}

	// Unauthenticated login endpoints (§5.6, §10b).
	switch r.URL.Path {
	case "/login":
		switch r.Method {
		case http.MethodGet:
			h.renderLogin(w, r, http.StatusOK, h.sanitizeNextPath(r.URL.Query().Get("next")), "")
		case http.MethodPost:
			h.handleStartLogin(w, r)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
		return
	case "/login/callback":
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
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
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.handleLogout(w, r, sess)
		return
	}

	// While locked (only possible when HasUnlock() is true): serve ONLY the
	// unlock page and POST /unlock, restricted to cleartext `unlock:` principals (§5.7, §10b, §12a).
	if h.svc.IsLocked() {
		if !h.svc.HasUnlock() {
			http.NotFound(w, r)
			return
		}
		if !h.svc.CanUnlock(sess.sub, sess.groups) {
			http.Error(w, "not authorized", http.StatusForbidden)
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
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		default:
			http.NotFound(w, r)
		}
		return
	}

	// Re-check access using the verified identity and latest groups for this session.
	groups := sess.groups
	if !h.svc.CanAccessUI(sess.sub, groups) {
		http.Error(w, "not authorized", http.StatusForbidden)
		return
	}

	if strings.HasPrefix(r.URL.Path, "/approve/") {
		h.routeApprove(w, r, sess)
		return
	}

	switch r.URL.Path {
	case "/":
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !h.svc.CanViewSessions(sess.sub, groups) {
			http.Error(w, "not authorized", http.StatusForbidden)
			return
		}
		h.renderSessions(w, r, sess)
	case "/log":
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !h.svc.CanViewSessions(sess.sub, groups) {
			http.Error(w, "not authorized", http.StatusForbidden)
			return
		}
		h.renderLog(w, r, sess)
	case "/revoke/grant":
		h.handleRevoke(w, r, sess, "grant")
	case "/revoke/session":
		if !h.svc.CanRevokeAll(sess.sub, groups) {
			http.Error(w, "not authorized", http.StatusForbidden)
			return
		}
		h.handleRevoke(w, r, sess, "session")
	case "/revoke/all":
		if !h.svc.CanRevokeAll(sess.sub, groups) {
			http.Error(w, "not authorized", http.StatusForbidden)
			return
		}
		h.handleRevoke(w, r, sess, "all")
	default:
		http.NotFound(w, r)
	}
}

// rejectUnauthenticated answers a request that has no live UI session: GETs
// of UI pages are redirected to the login page, anything else gets 401.
func (h *Handler) rejectUnauthenticated(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		if !isUIGETRoute(r.URL.Path) {
			http.NotFound(w, r)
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
	http.Error(w, "unauthorized", http.StatusUnauthorized)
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
	if h.baseOrigin != "" {
		return h.baseOrigin
	}
	scheme := "https"
	if r.TLS == nil {
		scheme = "http"
	}
	return scheme + "://" + r.Host
}

func (h *Handler) callbackURL(r *http.Request) string {
	if h.baseURL != "" {
		return h.baseURL + "/login/callback"
	}
	return h.expectedOrigin(r) + "/login/callback"
}

func (h *Handler) displayHost(r *http.Request) string {
	if h.baseHost != "" {
		return h.baseHost
	}
	return r.Host
}

func (h *Handler) verifyOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	return origin != "" && origin == h.expectedOrigin(r)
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
	sess, ok := h.sessions[sum]
	if !ok {
		return nil, false
	}
	if !now.Before(sess.expiresAt) {
		delete(h.sessions, sum)
		return nil, false
	}
	username, groups, ok := h.svc.UserIdentity(sess.issuer, sess.rawSub)
	if ok && username != sess.sub {
		delete(h.sessions, sum)
		return nil, false
	}
	cp := *sess
	cp.groups = groups
	return &cp, true
}

func (h *Handler) actorCtx(r *http.Request, sess *uiSession) context.Context {
	return credservice.WithActorIdentity(r.Context(), sess.issuer, sess.rawSub)
}

func (h *Handler) createSession(w http.ResponseWriter, issuer string, user idp.User) error {
	tok, err := randomToken()
	if err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(tok))
	now := h.now().UTC()
	principal := user.Username
	if principal == "" {
		principal = user.Sub
	}
	rawSub := user.Sub
	if rawSub == "" {
		rawSub = principal
	}

	h.sessMu.Lock()
	// Record verified identity even when policy denies the new login.
	// Keep the update, invalidation and cookie creation in callback order.
	h.svc.RecordUserIdentity(issuer, rawSub, principal, user.Groups)
	for k, s := range h.sessions {
		renamed := s.issuer == issuer && s.rawSub == rawSub && s.sub != principal
		if renamed || !now.Before(s.expiresAt) {
			delete(h.sessions, k)
		}
	}
	if !h.svc.CanAccessUI(principal, user.Groups) {
		h.sessMu.Unlock()
		return credservice.ErrNotAuthorized
	}
	h.sessions[sum] = &uiSession{
		key:        sum,
		issuer:     issuer,
		rawSub:     rawSub,
		sub:        principal,
		createdAt:  now,
		expiresAt:  now.Add(sessionLifetime),
		csrfTokens: make(map[string]time.Time),
	}
	h.sessMu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    tok,
		Path:     "/",
		MaxAge:   int(sessionLifetime / time.Second),
		HttpOnly: true,
		Secure:   true,
		// SameSite=Lax allows top-level cross-site GET redirects from the IdP
		// back to /login/callback while withholding cookies on cross-site POSTs
		// (complemented by Origin + session-bound CSRF checks).
		SameSite: http.SameSiteLaxMode,
	})
	return nil
}

func (h *Handler) clearSession(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(sessionCookieName); err == nil && cookie.Value != "" {
		sum := sha256.Sum256([]byte(cookie.Value))
		h.sessMu.Lock()
		delete(h.sessions, sum)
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
	case "/", "/log":
		return raw
	case "/unlock":
		if allowUnlock {
			return "/unlock"
		}
		return "/"
	}
	if rest, ok := strings.CutPrefix(raw, "/approve/"); ok && isHexID(rest) {
		return "/approve/" + rest
	}
	return "/"
}

func isUIGETRoute(path string) bool {
	switch path {
	case "/", "/log", "/unlock":
		return true
	}
	if rest, ok := strings.CutPrefix(path, "/approve/"); ok && isHexID(rest) {
		return true
	}
	return false
}

func isHexID(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// errSessionGone means the UI session was removed (logout, or a sweep of the
// expired session) after the request authenticated.
var errSessionGone = errors.New("session expired")

// pageCSRFToken issues the session CSRF token for a page being rendered. If
// the session has gone since the request authenticated, it answers the
// request as unauthenticated; on any failure it writes the response and
// returns false.
func (h *Handler) pageCSRFToken(w http.ResponseWriter, r *http.Request, sess *uiSession) (string, bool) {
	tok, err := h.issueSessionCSRFToken(sess)
	switch {
	case err == nil:
		return tok, true
	case errors.Is(err, errSessionGone):
		h.rejectUnauthenticated(w, r)
	default:
		http.Error(w, "internal error", http.StatusInternalServerError)
	}
	return "", false
}

func (h *Handler) issueSessionCSRFToken(sess *uiSession) (string, error) {
	tok, err := randomToken()
	if err != nil {
		return "", err
	}
	now := h.now().UTC()

	h.sessMu.Lock()
	defer h.sessMu.Unlock()
	live, ok := h.sessions[sess.key]
	if !ok {
		return "", errSessionGone
	}
	for k, exp := range live.csrfTokens {
		if !now.Before(exp) {
			delete(live.csrfTokens, k)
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
	live, ok := h.sessions[sess.key]
	if !ok {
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
	Host      string
	Instance  string
	Locked    bool
	CSRFToken string
	Next      string
	Error     string
}

func (h *Handler) renderLogin(w http.ResponseWriter, r *http.Request, status int, nextPath, errMsg string) {
	reuseExisting := r.Method == http.MethodGet && r.URL.Path == "/login"
	tok, err := h.issueLoginCSRFToken(w, r, reuseExisting)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	var buf bytes.Buffer
	if err := h.loginTmpl.Execute(&buf, loginViewData{
		Host:      h.displayHost(r),
		Instance:  h.instance,
		Locked:    h.svc.IsLocked(),
		CSRFToken: tok,
		Next:      h.sanitizeNextPath(nextPath),
		Error:     errMsg,
	}); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func (h *Handler) sealLoginCookie(p loginCookiePayload) (string, error) {
	raw, err := json.Marshal(p)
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
		http.Error(w, "login unavailable", http.StatusServiceUnavailable)
		return
	}
	if !h.verifyOrigin(r) {
		http.Error(w, "forbidden: invalid origin", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if !h.verifyLoginCSRFToken(w, r, r.PostForm.Get("csrf_token")) {
		http.Error(w, "forbidden: invalid csrf token", http.StatusForbidden)
		return
	}

	verifier, challenge, err := idp.GeneratePKCE()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	state, err := randomToken()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	nonce, err := randomToken()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	redirectURI := h.callbackURL(r)
	nextPath := h.sanitizeNextPath(r.PostForm.Get("next"))
	now := h.now().UTC()
	exp := now.Add(loginStateTTL)

	// Store the pending login state in an AEAD-sealed __Host- browser cookie
	// so POST /login holds no server-side table that could be filled to lock
	// out sign-in, and the callback is cryptographically bound to this browser.
	sealed, err := h.sealLoginCookie(loginCookiePayload{
		State:        state,
		CodeVerifier: verifier,
		Nonce:        nonce,
		RedirectURI:  redirectURI,
		NextPath:     nextPath,
		ExpiresUnix:  exp.Unix(),
	})
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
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

	authURL, err := h.auth.LoginAuthorizeURL(r.Context(), redirectURI, state, nonce, challenge)
	if err != nil {
		if h.log != nil {
			h.log.Warn("ui_login_start_failed", "code", "discovery_failed")
		}
		h.renderLogin(w, r, http.StatusBadGateway, nextPath, "Identity provider unavailable")
		return
	}
	http.Redirect(w, r, authURL, http.StatusSeeOther)
}

func (h *Handler) handleLoginCallback(w http.ResponseWriter, r *http.Request) {
	if h.auth == nil {
		http.Error(w, "login unavailable", http.StatusServiceUnavailable)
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
			h.log.Warn("ui_login_failed", "code", "provider_denied")
		}
		h.renderLogin(w, r, http.StatusForbidden, pl.NextPath, "Sign in denied")
		return
	}

	user, err := h.auth.ExchangeAndVerifyUser(r.Context(), q.Get("code"), pl.RedirectURI, pl.CodeVerifier, pl.Nonce)
	if err != nil {
		if h.log != nil {
			h.log.Warn("ui_login_failed", "code", "exchange_failed")
		}
		h.renderLogin(w, r, http.StatusForbidden, pl.NextPath, "Sign in failed")
		return
	}

	principal := user.Username
	if principal == "" {
		principal = user.Sub
	}
	if err := h.createSession(w, h.auth.Issuer(), user); err != nil {
		if errors.Is(err, credservice.ErrNotAuthorized) {
			if h.log != nil {
				h.log.Warn("ui_login_not_authorized", "sub", principal)
			}
			h.renderLogin(w, r, http.StatusForbidden, "/", "not authorized")
			return
		}
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if h.log != nil {
		h.log.Info("ui_login_succeeded", "sub", principal)
	}
	http.Redirect(w, r, h.sanitizeNextPath(pl.NextPath), http.StatusSeeOther)
}

func (h *Handler) handleLogout(w http.ResponseWriter, r *http.Request, sess *uiSession) {
	if !h.verifyOrigin(r) {
		http.Error(w, "forbidden: invalid origin", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if !h.verifySessionCSRFToken(sess, r.PostForm.Get("csrf_token")) {
		http.Error(w, "forbidden: invalid csrf token", http.StatusForbidden)
		return
	}
	h.clearSession(w, r)
	if h.log != nil {
		h.log.Info("ui_logout", "sub", sess.sub)
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

type unlockViewData struct {
	Host           string
	CSRFToken      string
	Error          string
	Plan           *config.UnlockPlan
	ShowPassphrase bool
	ShowAgeKey     bool
}

func (h *Handler) renderUnlock(w http.ResponseWriter, r *http.Request, sess *uiSession, status int, errMsg string) {
	tok, ok := h.pageCSRFToken(w, r, sess)
	if !ok {
		return
	}
	plan := h.svc.UnlockPlan()
	showPass := true
	showAge := false
	if plan != nil {
		showPass = plan.AcceptsPassphrase
		showAge = plan.AcceptsAgeKey
		if !showPass && !showAge {
			showPass = true
		}
	}

	var buf bytes.Buffer
	if err := h.unlockTmpl.Execute(&buf, unlockViewData{
		Host:           h.displayHost(r),
		CSRFToken:      tok,
		Error:          errMsg,
		Plan:           plan,
		ShowPassphrase: showPass,
		ShowAgeKey:     showAge,
	}); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func (h *Handler) handleUnlock(w http.ResponseWriter, r *http.Request, sess *uiSession) {
	if !h.verifyOrigin(r) {
		http.Error(w, "forbidden: invalid origin", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if !h.verifySessionCSRFToken(sess, r.PostForm.Get("csrf_token")) {
		http.Error(w, "forbidden: invalid csrf token", http.StatusForbidden)
		return
	}
	pass := r.PostForm.Get("passphrase")
	ageKey := r.PostForm.Get("age_key")
	// Treat an explicit empty passphrase submission as a passphrase attempt
	// unless the operator pasted an age secret key instead.
	hasPass := r.PostForm.Has("passphrase") && (pass != "" || strings.TrimSpace(ageKey) == "")
	in := config.UnlockInput{
		HasPassphrase: hasPass,
		Passphrase:    pass,
		AgeSecretKey:  ageKey,
	}
	if err := h.svc.Unlock(r.Context(), in); err != nil {
		if errors.Is(err, credservice.ErrAlreadyUnlocked) {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		msg := "Unlock failed"
		if errors.Is(err, config.ErrEmbeddedIdentityRecipient) {
			msg = "Unlock failed: " + config.ErrEmbeddedIdentityRecipient.Error()
		}
		h.renderUnlock(w, r, sess, http.StatusForbidden, msg)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

const approvalTargetError = "Unable to display every requested target"

type approveRow struct {
	EscapedTarget string
	Target        string
	Private       bool
	IPLocked      bool
	IPLockLabel   string
	IPLockTitle   string
	SourceIP      string
	PermLabel     string
	Detail        string
	Lifetime      lifetimePills
	Lack          bool
}

type approveViewData struct {
	Host           string
	CSRFToken      string
	Error          string
	View           *credservice.ApprovePageView
	Rows           []approveRow
	AllAllowed     bool
	CanApprove     bool
	TargetsVisible bool
}

func (h *Handler) routeApprove(w http.ResponseWriter, r *http.Request, sess *uiSession) {
	rest := strings.TrimPrefix(r.URL.Path, "/approve/")
	parts := strings.Split(rest, "/")
	if len(parts) == 0 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	reqID := parts[0]

	switch len(parts) {
	case 1:
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.renderApprove(w, r, sess, reqID, http.StatusOK, "")
	case 2:
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !h.verifyOrigin(r) {
			http.Error(w, "forbidden: invalid origin", http.StatusForbidden)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if !h.verifySessionCSRFToken(sess, r.PostForm.Get("csrf_token")) {
			http.Error(w, "forbidden: invalid csrf token", http.StatusForbidden)
			return
		}

		groups := sess.groups
		actCtx := h.actorCtx(r, sess)
		switch parts[1] {
		case "continue":
			view, err := h.svc.ApprovePageView(r.Context(), reqID)
			if err != nil {
				if errors.Is(err, credservice.ErrRequestNotFound) {
					http.NotFound(w, r)
					return
				}
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			for _, pair := range view.Pairs {
				if _, ok := pairToApproveRow(pair, lifetimePills{}); !ok {
					http.Error(w, approvalTargetError, http.StatusBadRequest)
					return
				}
			}
			if !completePairViews(view) {
				http.Error(w, "permission lifetime unavailable", http.StatusServiceUnavailable)
				return
			}
			actCtx = credservice.WithApprovalTerms(actCtx, r.PostForm.Get("approval_terms"))
			if _, err := h.svc.ApproveRequest(actCtx, reqID, sess.sub, groups); err != nil {
				if errors.Is(err, credservice.ErrApprovalTermsChanged) {
					h.renderApprove(w, r, sess, reqID, http.StatusConflict, "Approval terms changed. Reload the page before approving.")
					return
				}
				if errors.Is(err, credservice.ErrRequestNotFound) {
					http.NotFound(w, r)
					return
				}
				if errors.Is(err, credservice.ErrNotAuthorized) {
					http.Error(w, "not authorized", http.StatusForbidden)
					return
				}
				h.renderApprove(w, r, sess, reqID, http.StatusBadRequest, "Unable to approve request")
				return
			}
			h.renderApprove(w, r, sess, reqID, http.StatusOK, "")
		case "decline":
			if err := h.svc.DeclineRequest(actCtx, reqID, sess.sub, groups); err != nil {
				if errors.Is(err, credservice.ErrRequestNotFound) {
					http.NotFound(w, r)
					return
				}
				if errors.Is(err, credservice.ErrNotAuthorized) {
					http.Error(w, "not authorized", http.StatusForbidden)
					return
				}
				h.renderApprove(w, r, sess, reqID, http.StatusBadRequest, "Unable to decline request")
				return
			}
			h.renderApprove(w, r, sess, reqID, http.StatusOK, "")
		default:
			http.NotFound(w, r)
		}
	default:
		http.NotFound(w, r)
	}
}

func completePairViews(view *credservice.ApprovePageView) bool {
	return slices.EqualFunc(view.PairViews, view.Pairs, func(p credservice.ApprovePairView, pair grants.Pair) bool {
		return p.Pair == pair && (p.Lifetime == "never" || p.AccessDuration > 0)
	})
}

func (h *Handler) renderApprove(w http.ResponseWriter, r *http.Request, sess *uiSession, reqID string, status int, errMsg string) {
	view, err := h.svc.ApprovePageView(r.Context(), reqID)
	if err != nil {
		if errors.Is(err, credservice.ErrRequestNotFound) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	tok, ok := h.pageCSRFToken(w, r, sess)
	if !ok {
		return
	}

	groups := sess.groups
	pairViews := view.PairViews
	if !completePairViews(view) {
		http.Error(w, "permission lifetime unavailable", http.StatusServiceUnavailable)
		return
	}

	rows := make([]approveRow, 0, len(pairViews))
	allAllowed, allVerified := true, true
	targetsVisible := true
	for i, pair := range view.Pairs {
		pv := pairViews[i]
		row, ok := pairToApproveRow(pair, grantLifetimePills(pv.Lifetime, pv.AccessDuration, pv.Refresh))
		if !ok {
			targetsVisible = false
			errMsg = approvalTargetError
			row.Target = "Unavailable"
		}
		// Show code-point differences that can look identical in the browser.
		if strings.ContainsFunc(row.Target, func(r rune) bool { return r >= utf8.RuneSelf }) {
			row.EscapedTarget = strconv.QuoteToASCII(row.Target)
		}
		if !h.svc.CanApprovePair(sess.sub, groups, pair) {
			row.Lack = true
			allAllowed = false
			if pv.AWSIPLocked || len(pv.AWSSourceIPs) > 0 || pv.AWSSourceIP != "" {
				row.IPLocked = true
				row.IPLockTitle = "Credentials are IP-restricted"
			}
		} else {
			if len(pv.AWSSourceIPs) > 0 {
				row.IPLocked = true
				row.IPLockLabel, row.IPLockTitle = formatIPLockPill(pv.AWSSourceIPs)
			} else if pv.AWSIPLocked && pv.AWSSourceIP == "" {
				row.IPLocked = true
				row.IPLockTitle = "Credentials restricted to configured source CIDRs"
			}
			row.SourceIP = pv.AWSSourceIP
			if pv.RepoFullName != "" && ok {
				// Keep any branch or PR suffix in the full approval target.
				row.Target = pv.RepoFullName + strings.TrimPrefix(row.Target, pair.Target.Owner+"/"+pair.Target.Repo)
				if pv.RepoID > 0 {
					row.Target += fmt.Sprintf(" (repository ID %d)", pv.RepoID)
				} else {
					row.Target += " (repository identity unverified)"
					row.Lack = true
					allVerified = false
				}
			}
		}
		rows = append(rows, row)
	}

	var buf bytes.Buffer
	if err := h.approveTmpl.Execute(&buf, approveViewData{
		Host:           h.displayHost(r),
		CSRFToken:      tok,
		Error:          errMsg,
		View:           view,
		Rows:           rows,
		AllAllowed:     allAllowed,
		CanApprove:     allAllowed && allVerified,
		TargetsVisible: targetsVisible,
	}); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

type sessionsViewData struct {
	Host         string
	CSRFToken    string
	Snapshot     *credservice.StatusSnapshot
	CanRevokeAll bool
}

func (h *Handler) renderSessions(w http.ResponseWriter, r *http.Request, sess *uiSession) {
	snap, err := h.svc.StatusSnapshot(h.actorCtx(r, sess))
	if err != nil {
		if errors.Is(err, credservice.ErrLocked) && h.svc.HasUnlock() {
			h.renderUnlock(w, r, sess, http.StatusOK, "")
			return
		}
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	tok, ok := h.pageCSRFToken(w, r, sess)
	if !ok {
		return
	}

	var buf bytes.Buffer
	if err := h.sessionsTmpl.Execute(&buf, sessionsViewData{
		Host:         h.displayHost(r),
		CSRFToken:    tok,
		Snapshot:     snap,
		CanRevokeAll: h.svc.CanRevokeAll(sess.sub, sess.groups),
	}); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

type logViewData struct {
	Host      string
	Instance  string
	CSRFToken string
	Logs      []auditlog.Entry
}

func (h *Handler) renderLog(w http.ResponseWriter, r *http.Request, sess *uiSession) {
	snap, err := h.svc.StatusSnapshot(r.Context())
	if err != nil {
		if errors.Is(err, credservice.ErrLocked) && h.svc.HasUnlock() {
			h.renderUnlock(w, r, sess, http.StatusOK, "")
			return
		}
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	tok, ok := h.pageCSRFToken(w, r, sess)
	if !ok {
		return
	}
	var logs []auditlog.Entry
	if h.log != nil {
		logs = filterLogForUI(h.log.Tail())
		slices.Reverse(logs)
	}
	var buf bytes.Buffer
	if err := h.logTmpl.Execute(&buf, logViewData{
		Host:      h.displayHost(r),
		Instance:  snap.Instance,
		CSRFToken: tok,
		Logs:      logs,
	}); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

func (h *Handler) handleRevoke(w http.ResponseWriter, r *http.Request, sess *uiSession, kind string) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.verifyOrigin(r) {
		http.Error(w, "forbidden: invalid origin", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if !h.verifySessionCSRFToken(sess, r.PostForm.Get("csrf_token")) {
		http.Error(w, "forbidden: invalid csrf token", http.StatusForbidden)
		return
	}

	groups := sess.groups
	actCtx := h.actorCtx(r, sess)
	switch kind {
	case "grant":
		sid := r.PostForm.Get("session_id")
		gid := r.PostForm.Get("grant_id")
		if err := h.svc.RevokeGrant(actCtx, sid, gid, sess.sub, groups); err != nil && !errors.Is(err, credservice.ErrGrantNotFound) {
			if errors.Is(err, credservice.ErrNotAuthorized) {
				http.Error(w, "not authorized", http.StatusForbidden)
				return
			}
			http.Error(w, "revoke failed", http.StatusInternalServerError)
			return
		}
	case "session":
		sid := r.PostForm.Get("session_id")
		if err := h.svc.RevokeSession(actCtx, sid, sess.sub, groups); err != nil && !errors.Is(err, credservice.ErrGrantNotFound) {
			if errors.Is(err, credservice.ErrNotAuthorized) {
				http.Error(w, "not authorized", http.StatusForbidden)
				return
			}
			http.Error(w, "revoke failed", http.StatusInternalServerError)
			return
		}
	case "all":
		if _, err := h.svc.RevokeAll(actCtx, sess.sub, groups); err != nil {
			if errors.Is(err, credservice.ErrNotAuthorized) {
				http.Error(w, "not authorized", http.StatusForbidden)
				return
			}
			http.Error(w, "revoke failed", http.StatusInternalServerError)
			return
		}
	}

	if h.svc.CanViewSessions(sess.sub, groups) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("revoked\n"))
}

// uiAllowedLogEvents is the core part of the explicit allowlist of audit
// event names shown on `/log`; backend events come from each backend's
// UILogEvents (see uiLogEventAllowed, the full allowlist). Pending-request
// events (such as request_created, request_declined, request_expired,
// approval_denied, approval_decline_denied) and any unlisted events are
// dropped so `/log` never acts as a pending-request discovery channel (§5.2,
// §10b).
var uiAllowedLogEvents = map[string]struct{}{
	"access_released":             {},
	"agent_cert_reload_failed":    {},
	"agent_cert_reloaded":         {},
	"agent_listener_started":      {},
	"all_revoke_denied":           {},
	"all_revoked":                 {},
	"gateway_locked":              {},
	"gateway_shutting_down":       {},
	"gateway_unlocked":            {},
	"grant_approved":              {},
	"grant_auto_approved":         {},
	"grant_expired":               {},
	"grant_refreshed":             {},
	"grant_revoke_denied":         {},
	"grant_revoked":               {},
	"grant_revoked_policy_change": {},
	"mcp_client_auth_failed":      {},
	"mcp_handler_panic":           {},
	"session_created":             {},
	"session_expired":             {},
	"session_revoke_denied":       {},
	"session_revoked":             {},
	"ssh_channel_refused":         {},
	"ssh_global_request_refused":  {},
	"ssh_request_refused":         {},
	"status_cert_reload_failed":   {},
	"status_cert_reloaded":        {},
	"status_listener_started":     {},
	"ui_login_failed":             {},
	"ui_login_not_authorized":     {},
	"ui_login_start_failed":       {},
	"ui_login_succeeded":          {},
	"ui_logout":                   {},
	"unlock_failed":               {},
}

// uiLogEventAllowed reports whether the audit event name is on the /log
// allowlist: the core events above or a backend's UILogEvents.
func uiLogEventAllowed(name string) bool {
	if _, ok := uiAllowedLogEvents[name]; ok {
		return true
	}
	return slices.Contains(githubpolicy.UILogEvents, name) ||
		slices.Contains(sshpolicy.UILogEvents, name) ||
		slices.Contains(gitpolicy.UILogEvents, name) ||
		slices.Contains(secretpolicy.UILogEvents, name) ||
		slices.Contains(aws.UILogEvents, name)
}

func filterLogForUI(entries []auditlog.Entry) []auditlog.Entry {
	out := make([]auditlog.Entry, 0, len(entries))
	for _, e := range entries {
		if !uiLogEventAllowed(e.Message) {
			continue
		}
		hasRequest := false
		for _, a := range e.Attrs {
			if a.Key == "request" {
				hasRequest = true
				break
			}
		}
		if hasRequest {
			filtered := make([]auditlog.Attr, 0, len(e.Attrs))
			for _, a := range e.Attrs {
				if a.Key == "request" {
					continue
				}
				filtered = append(filtered, a)
			}
			e.Attrs = filtered
		}
		out = append(out, e)
	}
	return out
}

type lifetimePills struct {
	Label        string
	Title        string
	Refresh      bool
	RefreshTitle string
	Never        bool
}

func grantLifetimePills(label string, duration time.Duration, refresh bool) lifetimePills {
	if label == "never" {
		return lifetimePills{Label: "never", Title: "Never expires; ends on revocation, session end or restart", Never: true}
	}
	if duration == 0 {
		return lifetimePills{}
	}
	if label == "" || label == "default" {
		label = duration.String()
		if duration%time.Hour == 0 {
			label = fmt.Sprintf("%dh", duration/time.Hour)
		} else if duration%time.Minute == 0 {
			label = fmt.Sprintf("%dm", duration/time.Minute)
		}
	}
	spoken := label
	if days, ok := strings.CutSuffix(label, "d"); ok {
		switch days {
		case "1":
			spoken = "1 day"
		default:
			spoken = days + " days"
		}
	}
	title := "Expires " + spoken + " after approval"
	if refresh {
		title = "Expires after " + spoken + " without use"
	}
	return lifetimePills{Label: label, Title: title, Refresh: refresh, RefreshTitle: "Each use extends the grant by " + label}
}

func formatIPLockPill(cidrs []string) (label, title string) {
	full := strings.Join(cidrs, ", ")
	title = "Credentials restricted to configured source CIDRs: " + full
	if len(cidrs) <= 2 && len(full) <= 44 {
		return full, title
	}
	if len(cidrs) > 2 && len(cidrs[0])+2+len(cidrs[1]) <= 40 {
		return fmt.Sprintf("%s, %s, +%d more", cidrs[0], cidrs[1], len(cidrs)-2), title
	}
	return fmt.Sprintf("%s, +%d more", cidrs[0], len(cidrs)-1), title
}

func pairToApproveRow(p grants.Pair, lifetime lifetimePills) (approveRow, bool) {
	row := approveRow{Lifetime: lifetime}

	switch p.Target.Kind {
	case grants.TargetRepo, grants.TargetRepoBranch, grants.TargetRepoPR:
		row.Target = githubpolicy.ApproveRow(p.Target)
	case grants.TargetBox:
		row.Target, row.Detail = sshpolicy.ApproveRow(p.Target)
	case grants.TargetAWS:
		row.Target = aws.ApproveRow(p.Target.AWS)
	case grants.TargetDestination:
		row.Target = secretpolicy.ApproveRow(p.Target)
	case grants.TargetCloudflare:
		row.Target = cloudflare.ApproveRow(p.Target)
	case grants.TargetHetznerProject, grants.TargetHCloudDNS:
		row.Target = hetznerpolicy.ApproveRow(p.Target)
	case grants.TargetNone:
		row.Target, row.Detail = sshpolicy.ApproveRow(p.Target)
	default:
		return row, false
	}

	switch {
	case githubpolicy.IsPermission(p.Permission):
		row.PermLabel, row.Private = githubpolicy.PermLabel(p.Permission)
	case p.Permission == sshpolicy.PermSignCommit:
		row.PermLabel = sshpolicy.SignCommitLabel
	case p.Permission == secretpolicy.PermTokenUse:
		row.PermLabel = secretpolicy.PermLabel
	default:
		if strings.HasPrefix(p.Permission, sshpolicy.PermissionPrefix) {
			var account string
			var hasAccount bool
			row.PermLabel, account, hasAccount = sshpolicy.PermLabel(p.Permission)
			if hasAccount {
				row.Detail = account
			}
		} else {
			row.PermLabel = p.Permission
		}
	}

	return row, p.Target.Kind == grants.TargetNone || strings.TrimSpace(row.Target) != ""
}
