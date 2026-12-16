package statuspage

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/idp"
)

// sessionClock is a handler with a settable clock and one signed-in
// session cookie.
type sessionClock struct {
	t      *testing.T
	h      *Handler
	now    time.Time
	cookie *http.Cookie
}

func newSessionClock(t *testing.T, opts ...HandlerOption) *sessionClock {
	t.Helper()
	svc, err := credservice.NewUnlocked(testStatusConfig(), auditlog.New(&bytes.Buffer{}, 50))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Close() })
	c := &sessionClock{t: t, now: time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)}
	c.h = NewHandler(svc, &stubUIAuth{sub: "approver-1"}, auditlog.New(&bytes.Buffer{}, 50), "test",
		append([]HandlerOption{WithBaseURL("https://ui.example.com")}, opts...)...)
	c.h.now = func() time.Time { return c.now }
	c.cookie = c.signIn()
	return c
}

// signIn creates a session at the current time and returns its cookie.
func (c *sessionClock) signIn() *http.Cookie {
	c.t.Helper()
	rec := httptest.NewRecorder()
	if err := c.h.createSession(rec, "https://idp.example.com", idp.User{Sub: "s1", Username: "approver-1", Groups: []string{"ops"}}); err != nil {
		c.t.Fatalf("createSession: %v", err)
	}
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == sessionCookieName {
			return ck
		}
	}
	c.t.Fatal("sign-in set no session cookie")
	return nil
}

// use makes an authenticated request at offset d from the start and reports
// whether the session was still live.
func (c *sessionClock) use(start time.Time, d time.Duration) bool {
	c.t.Helper()
	c.now = start.Add(d)
	r := httptest.NewRequest(http.MethodGet, "https://ui.example.com/", nil)
	r.AddCookie(c.cookie)
	_, ok := c.h.authenticatedSession(r)
	return ok
}

// TestUISessionDefaultIdleRestartsOnUse checks the default lifetime: each
// use restarts a 24h idle timeout, so a session used every 23h stays signed
// in for days, and one left alone for 24h ends.
func TestUISessionDefaultIdleRestartsOnUse(t *testing.T) {
	c := newSessionClock(t)
	start := c.now
	for i := 1; i <= 10; i++ {
		if !c.use(start, time.Duration(i)*23*time.Hour) {
			t.Fatalf("session used every 23h ended at use %d (%v after sign-in)", i, time.Duration(i)*23*time.Hour)
		}
	}
	last := 10 * 23 * time.Hour
	if c.use(start, last+24*time.Hour) {
		t.Fatal("session still live 24h after its last use")
	}
}

// TestUISessionDefaultIdleBoundary checks a session with no use after sign-in
// is live until just before 24h and ends at 24h.
func TestUISessionDefaultIdleBoundary(t *testing.T) {
	c := newSessionClock(t)
	start := c.now
	if !c.use(start, 24*time.Hour-time.Second) {
		t.Fatal("session ended before the 24h idle timeout")
	}
	other := newSessionClock(t)
	if other.use(other.now, 24*time.Hour) {
		t.Fatal("session unused for 24h is still live")
	}
}

// TestUISessionDefaultMaxCapsActivity checks the default 30d maximum ends a
// session used throughout.
func TestUISessionDefaultMaxCapsActivity(t *testing.T) {
	c := newSessionClock(t)
	start := c.now
	const maxLifetime = 30 * 24 * time.Hour
	for d := 12 * time.Hour; d < maxLifetime; d += 12 * time.Hour {
		if !c.use(start, d) {
			t.Fatalf("active session ended %v after sign-in, before the 30d maximum", d)
		}
	}
	if !c.use(start, maxLifetime-time.Second) {
		t.Fatal("active session ended just before the 30d maximum")
	}
	if c.use(start, maxLifetime) {
		t.Fatal("active session outlived the 30d maximum")
	}
}

// TestUISessionDefaultCookie checks the session cookie's attributes: host-only
// secure cookie lasting the 30d maximum, so the browser keeps it while the
// server-side idle timeout keeps restarting.
func TestUISessionDefaultCookie(t *testing.T) {
	c := newSessionClock(t)
	ck := c.cookie
	if want := int(30 * 24 * time.Hour / time.Second); ck.MaxAge != want {
		t.Fatalf("session cookie MaxAge = %d, want %d (30d)", ck.MaxAge, want)
	}
	if !ck.HttpOnly || !ck.Secure || ck.SameSite != http.SameSiteLaxMode || ck.Path != "/" || ck.Domain != "" {
		t.Fatalf("session cookie attributes = %+v, want HttpOnly, Secure, SameSite=Lax, Path=/, no Domain", ck)
	}
}
