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
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/idp"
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

// UIAuthClient is the public OIDC login client used by the owner UI (§10b).
type UIAuthClient interface {
	LoginAuthorizeURL(ctx context.Context, redirectURI, state, nonce, codeChallenge string) (string, error)
	ExchangeAndVerifyUser(ctx context.Context, code, redirectURI, codeVerifier, expectedNonce string) (idp.UIUser, error)
}

type uiSession struct {
	key        [32]byte
	sub        string
	groups     []string
	role       credservice.UIRole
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

// Handler serves the owner/approver listener: Pocket ID UI login (/login,
// /login/callback, /logout), unlock form while locked (only when an interactive
// unlock key is configured), Sessions (/), Log (/log), Approve (/approve/<id>),
// Callback (/callback), and POST revokes once unlocked (§5.2, §6a, §10b, §12a).
type Handler struct {
	svc      credservice.Service
	auth     UIAuthClient
	log      *auditlog.Logger
	instance string
	now      func() time.Time

	loginTmpl    *template.Template
	unlockTmpl   *template.Template
	approveTmpl  *template.Template
	callbackTmpl *template.Template
	sessionsTmpl *template.Template
	logTmpl      *template.Template

	loginAEAD cipher.AEAD

	sessMu              sync.Mutex
	sessions            map[[32]byte]*uiSession
	consumedLoginStates map[[32]byte]time.Time
}

// NewHandler constructs the owner status/approval HTTP handler requiring
// Pocket ID UI login via auth (§10b).
func NewHandler(svc credservice.Service, auth UIAuthClient, log *auditlog.Logger, instance string) *Handler {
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
		"fmtDateHM": func(t, ref time.Time) string {
			if t.IsZero() {
				return "never"
			}
			tu := t.UTC()
			if !ref.IsZero() && tu.Format("2006-01-02") == ref.UTC().Format("2006-01-02") {
				return tu.Format("15:04")
			}
			return tu.Format("Jan 2 15:04")
		},
		"fmtGrantEnd": func(g credservice.GrantView) string {
			end := g.ExpiresAt
			if !g.LeaseEnd.IsZero() && g.LeaseEnd.After(end) {
				end = g.LeaseEnd
			}
			if end.IsZero() {
				return "never"
			}
			eu := end.UTC()
			if !g.ApprovedAt.IsZero() && eu.Format("2006-01-02") == g.ApprovedAt.UTC().Format("2006-01-02") {
				return eu.Format("15:04")
			}
			return eu.Format("Jan 2 15:04")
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

	return &Handler{
		svc:                 svc,
		auth:                auth,
		log:                 log,
		instance:            instance,
		now:                 time.Now,
		loginTmpl:           template.Must(template.New("login").Funcs(funcMap).Parse(loginPageHTML)),
		unlockTmpl:          template.Must(template.New("unlock").Funcs(funcMap).Parse(unlockPageHTML)),
		approveTmpl:         template.Must(template.New("approve").Funcs(funcMap).Parse(approvePageHTML)),
		callbackTmpl:        template.Must(template.New("callback").Funcs(funcMap).Parse(callbackPageHTML)),
		sessionsTmpl:        template.Must(template.New("sessions").Funcs(funcMap).Parse(sessionsPageHTML)),
		logTmpl:             template.Must(template.New("log").Funcs(funcMap).Parse(logPageHTML)),
		loginAEAD:           aead,
		sessions:            make(map[[32]byte]*uiSession),
		consumedLoginStates: make(map[[32]byte]time.Time),
	}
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

	// Unauthenticated login and OAuth callback endpoints (§10b).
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
	case "/callback":
		// Pocket ID's approval callback is bound by single-use 256-bit state,
		// PKCE S256, client secret, introspection, and server-side approver
		// re-check, so it does not depend on the UI session cookie surviving a
		// cross-site redirect (§5.2 step 6).
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if h.svc.IsLocked() {
			http.NotFound(w, r)
			return
		}
		h.handleCallback(w, r)
		return
	}

	// Every other page and POST on this listener requires an authenticated
	// Pocket ID UI session, both while locked and while unlocked (§10b).
	sess, ok := h.authenticatedSession(r)
	if !ok {
		if r.Method == http.MethodGet {
			next := h.sanitizeNextPath(r.URL.RequestURI())
			target := "/login"
			if next != "" && next != "/" {
				target = "/login?next=" + url.QueryEscape(next)
			}
			http.Redirect(w, r, target, http.StatusSeeOther)
			return
		}
		http.Error(w, "unauthorized", http.StatusUnauthorized)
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
	// unlock page and POST /unlock, restricted to owners (§10b, §12a).
	if h.svc.IsLocked() {
		if !h.svc.HasUnlock() {
			http.NotFound(w, r)
			return
		}
		if sess.role != credservice.RoleOwner {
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

	// Refresh effective role once unlocked in case the user logged in while locked.
	role := h.svc.UserRole(sess.sub, sess.groups)
	if role == credservice.RoleNone {
		http.Error(w, "not authorized", http.StatusForbidden)
		return
	}

	// Approvers (non-owners) may ONLY view/act on /approve/<id> pages (§10b).
	if strings.HasPrefix(r.URL.Path, "/approve/") {
		h.routeApprove(w, r, sess)
		return
	}

	// All remaining routes (/, /log, /revoke/*) require the owner role (§10b).
	// Note: /unlock is never registered when !HasUnlock() or once unlocked.
	if role != credservice.RoleOwner {
		http.Error(w, "not authorized", http.StatusForbidden)
		return
	}

	switch r.URL.Path {
	case "/":
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.renderSessions(w, r, sess)
	case "/log":
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.renderLog(w, r, sess)
	case "/revoke/grant":
		h.handleRevoke(w, r, sess, "grant")
	case "/revoke/session":
		h.handleRevoke(w, r, sess, "session")
	case "/revoke/all":
		h.handleRevoke(w, r, sess, "all")
	default:
		http.NotFound(w, r)
	}
}

func setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Security-Policy", cspHeaderValue)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// Use same-origin (not no-referrer): browsers send Origin: null on form
	// POSTs under no-referrer, which would break our same-origin Origin check.
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("Cache-Control", "no-store")
}

func expectedOrigin(r *http.Request) string {
	scheme := "https"
	if r.TLS == nil {
		scheme = "http"
	}
	return scheme + "://" + r.Host
}

func (h *Handler) verifyOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	return origin != "" && origin == expectedOrigin(r)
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
	cp := *sess
	cp.groups = append([]string(nil), sess.groups...)
	return &cp, true
}

func (h *Handler) createSession(w http.ResponseWriter, user idp.UIUser, role credservice.UIRole) error {
	tok, err := randomToken()
	if err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(tok))
	now := h.now().UTC()

	h.sessMu.Lock()
	for k, s := range h.sessions {
		if !now.Before(s.expiresAt) {
			delete(h.sessions, k)
		}
	}
	h.sessions[sum] = &uiSession{
		key:        sum,
		sub:        user.Sub,
		groups:     append([]string(nil), user.Groups...),
		role:       role,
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
		// SameSite=Lax allows top-level cross-site GET redirects from Pocket ID
		// back to /login/callback and /callback while withholding cookies on
		// cross-site POSTs (complemented by Origin + session-bound CSRF checks).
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
		return "", errors.New("session expired")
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

// issueLoginCSRFToken sets a short-lived double-submit cookie for the
// unauthenticated /login form without allocating server-side memory.
func (h *Handler) issueLoginCSRFToken(w http.ResponseWriter) (string, error) {
	tok, err := randomToken()
	if err != nil {
		return "", err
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
	tok, err := h.issueLoginCSRFToken(w)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	var buf bytes.Buffer
	if err := h.loginTmpl.Execute(&buf, loginViewData{
		Host:      r.Host,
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

	redirectURI := expectedOrigin(r) + "/login/callback"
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

	authURL, err := h.auth.LoginAuthorizeURL(r.Context(), redirectURI, state, nonce, challenge)
	if err != nil {
		if h.log != nil {
			h.log.Warn("ui_login_failed", "code", "discovery_failed")
		}
		http.Error(w, "login unavailable", http.StatusBadGateway)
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

	role := h.svc.UserRole(user.Sub, user.Groups)
	if role == credservice.RoleNone {
		if h.log != nil {
			h.log.Warn("ui_login_not_authorized", "sub", user.Sub)
		}
		h.renderLogin(w, r, http.StatusForbidden, "/", "not authorized")
		return
	}

	if err := h.createSession(w, user, role); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if h.log != nil {
		h.log.Info("ui_login_succeeded", "sub", user.Sub)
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
	tok, err := h.issueSessionCSRFToken(sess)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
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
		Host:           r.Host,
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
		h.renderUnlock(w, r, sess, http.StatusForbidden, "Unlock failed")
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

type approveRow struct {
	Target    string
	Private   bool
	PermLabel string
	Detail    string
	Lifetime  string
	Lack      bool
}

type approveViewData struct {
	Host       string
	CSRFToken  string
	Error      string
	View       *credservice.ApprovePageView
	Rows       []approveRow
	AllAllowed bool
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

		switch parts[1] {
		case "continue":
			callbackURL := expectedOrigin(r) + "/callback"
			authURL, err := h.svc.StartApproval(r.Context(), reqID, callbackURL, sess.sub, sess.groups)
			if err != nil {
				if errors.Is(err, credservice.ErrRequestNotFound) {
					http.NotFound(w, r)
					return
				}
				if errors.Is(err, credservice.ErrNotAuthorized) {
					http.Error(w, "not authorized", http.StatusForbidden)
					return
				}
				h.renderApprove(w, r, sess, reqID, http.StatusBadRequest, "Unable to start approval")
				return
			}
			http.Redirect(w, r, authURL, http.StatusSeeOther)
		case "decline":
			if err := h.svc.DeclineRequest(r.Context(), reqID, sess.sub, sess.groups); err != nil {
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
	tok, err := h.issueSessionCSRFToken(sess)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	lifeLabel := formatLifetimeLabel(view.Lifetime, view.Refresh)
	rows := make([]approveRow, 0, len(view.Pairs))
	allAllowed := true
	for _, p := range view.Pairs {
		row := pairToApproveRow(p, lifeLabel)
		if !h.svc.CanApprovePair(sess.sub, sess.groups, p) {
			row.Lack = true
			row.Lifetime = "not allowed"
			allAllowed = false
		}
		rows = append(rows, row)
	}

	var buf bytes.Buffer
	if err := h.approveTmpl.Execute(&buf, approveViewData{
		Host:       r.Host,
		CSRFToken:  tok,
		Error:      errMsg,
		View:       view,
		Rows:       rows,
		AllAllowed: allAllowed,
	}); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

type callbackViewData struct {
	Host         string
	Instance     string
	ShowOwnerNav bool
	CSRFToken    string
	Title        string
	Error        string
	Rows         []approveRow
}

func (h *Handler) handleCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	res, err := h.svc.CompleteApproval(
		r.Context(),
		q.Get("state"),
		q.Get("code"),
		q.Get("error"),
		q.Get("error_description"),
	)

	instance := h.instance
	var tok string
	var showOwnerNav bool
	if sess, ok := h.authenticatedSession(r); ok {
		tok, _ = h.issueSessionCSRFToken(sess)
		showOwnerNav = h.svc.UserRole(sess.sub, sess.groups) == credservice.RoleOwner
	}

	data := callbackViewData{
		Host:         r.Host,
		Instance:     instance,
		ShowOwnerNav: showOwnerNav,
		CSRFToken:    tok,
	}
	status := http.StatusOK
	if err != nil {
		status = http.StatusBadRequest
		data.Title = "Approval failed"
		switch {
		case errors.Is(err, credservice.ErrInvalidState):
			data.Error = "Invalid or expired state"
		case errors.Is(err, credservice.ErrRequestNotPending):
			data.Error = "Request is no longer pending"
		case errors.Is(err, credservice.ErrNotAuthorized):
			status = http.StatusForbidden
			data.Error = "not authorized"
		default:
			data.Error = "Token verification failed"
		}
	} else if res.Status == credservice.RequestDeclined {
		data.Title = "Declined"
	} else {
		data.Title = "Approved"
		for _, p := range res.Pairs {
			data.Rows = append(data.Rows, pairToApproveRow(p, "approved"))
		}
	}

	var buf bytes.Buffer
	if err := h.callbackTmpl.Execute(&buf, data); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

type sessionsViewData struct {
	Host      string
	CSRFToken string
	Snapshot  *credservice.StatusSnapshot
}

func (h *Handler) renderSessions(w http.ResponseWriter, r *http.Request, sess *uiSession) {
	snap, err := h.svc.StatusSnapshot(r.Context())
	if err != nil {
		if errors.Is(err, credservice.ErrLocked) && h.svc.HasUnlock() {
			h.renderUnlock(w, r, sess, http.StatusOK, "")
			return
		}
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	tok, err := h.issueSessionCSRFToken(sess)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	var buf bytes.Buffer
	if err := h.sessionsTmpl.Execute(&buf, sessionsViewData{
		Host:      r.Host,
		CSRFToken: tok,
		Snapshot:  snap,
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
	tok, err := h.issueSessionCSRFToken(sess)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	var logs []auditlog.Entry
	if h.log != nil {
		logs = filterLogForUI(h.log.Tail())
		slices.Reverse(logs)
	}
	var buf bytes.Buffer
	if err := h.logTmpl.Execute(&buf, logViewData{
		Host:      r.Host,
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

	switch kind {
	case "grant":
		sid := r.PostForm.Get("session_id")
		gid := r.PostForm.Get("grant_id")
		if err := h.svc.RevokeGrant(r.Context(), sid, gid, sess.sub); err != nil && !errors.Is(err, credservice.ErrGrantNotFound) {
			http.Error(w, "revoke failed", http.StatusInternalServerError)
			return
		}
	case "session":
		sid := r.PostForm.Get("session_id")
		if err := h.svc.RevokeSession(r.Context(), sid, sess.sub); err != nil && !errors.Is(err, credservice.ErrGrantNotFound) {
			http.Error(w, "revoke failed", http.StatusInternalServerError)
			return
		}
	case "all":
		h.svc.RevokeAll(r.Context(), sess.sub)
	}

	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func filterLogForUI(entries []auditlog.Entry) []auditlog.Entry {
	out := make([]auditlog.Entry, 0, len(entries))
	for _, e := range entries {
		switch e.Message {
		case "request_created",
			"request_expired",
			"request_declined",
			"approval_start_denied",
			"approval_decline_denied",
			"par_failed",
			"approval_unauthorized_subject",
			"token_exchange_failed":
			continue
		}
		hasRequest := false
		hasGrant := false
		for _, a := range e.Attrs {
			if a.Key == "request" {
				hasRequest = true
			}
			if a.Key == "grant" {
				hasGrant = true
			}
		}
		if hasRequest && !hasGrant && e.Message == "introspection_failed" {
			continue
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

func formatLifetimeLabel(lifetime string, refresh bool) string {
	base := "12 h"
	switch lifetime {
	case "", "default":
		base = "12 h"
	case "3d":
		base = "3 d"
	case "7d":
		base = "7 d"
	default:
		base = lifetime
	}
	if refresh {
		return base + " · refresh"
	}
	return base
}

func pairToApproveRow(p grants.Pair, lifetime string) approveRow {
	row := approveRow{Lifetime: lifetime}

	switch p.Target.Kind {
	case grants.TargetRepo:
		row.Target = p.Target.Owner + "/" + p.Target.Repo
	case grants.TargetRepoBranch:
		row.Target = p.Target.Owner + "/" + p.Target.Repo
		row.Detail = p.Target.Branch
	case grants.TargetRepoPR:
		row.Target = p.Target.Owner + "/" + p.Target.Repo
		row.Detail = fmt.Sprintf("#%d", p.Target.PR)
	case grants.TargetBox:
		row.Target = p.Target.Box
	case grants.TargetDestination:
		host := p.Target.Destination
		if u, err := url.Parse(p.Target.Destination); err == nil && u.Host != "" {
			host = u.Host
		}
		row.Target = host
		if p.Target.Secret != "" {
			row.Detail = p.Target.Secret
		}
	case grants.TargetNone:
		row.Target = "commit signing"
	}

	switch p.Permission {
	case "github:read":
		row.PermLabel = "read"
		row.Private = true
	case "github:write":
		row.PermLabel = "write"
	case "github:pr":
		row.PermLabel = "pull requests"
	case "github:comment":
		row.PermLabel = "comment"
	case "github:merge":
		row.PermLabel = "merge"
	case "github:ci-rerun":
		row.PermLabel = "ci re-run"
	case "github:issue":
		row.PermLabel = "issues"
	case "sign:commit":
		row.PermLabel = "sign commits"
	case "token:use":
		row.PermLabel = "api key"
	default:
		if strings.HasPrefix(p.Permission, "ssh:") {
			parts := strings.Split(p.Permission, ":")
			row.PermLabel = "ssh"
			if len(parts) >= 3 {
				row.Detail = parts[2]
			}
			if len(parts) == 4 {
				row.PermLabel = "ssh " + parts[3]
			}
		} else {
			row.PermLabel = p.Permission
		}
	}

	return row
}
