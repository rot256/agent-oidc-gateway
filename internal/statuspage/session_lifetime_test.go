package statuspage

import (
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
)

func (c *sessionClock) sessionCount() int {
	c.h.sessMu.Lock()
	defer c.h.sessMu.Unlock()
	return len(c.h.sessions)
}

// TestUISessionConfiguredIdleAndMax checks a configured lifetime: uses
// restart the idle timeout, and the maximum ends the session regardless.
func TestUISessionConfiguredIdleAndMax(t *testing.T) {
	c := newSessionClock(t, WithSessionLifetime(config.UISessionLifetime{Idle: time.Hour, Max: 3 * time.Hour}))
	if want := int(3 * time.Hour / time.Second); c.cookie.MaxAge != want {
		t.Fatalf("session cookie MaxAge = %d, want %d (the configured max)", c.cookie.MaxAge, want)
	}
	start := c.now
	for d := 50 * time.Minute; d < 3*time.Hour; d += 50 * time.Minute {
		if !c.use(start, d) {
			t.Fatalf("session used every 50m ended %v after sign-in", d)
		}
	}
	if c.use(start, 3*time.Hour) {
		t.Fatal("session used 20m ago outlived the 3h maximum")
	}

	idle := newSessionClock(t, WithSessionLifetime(config.UISessionLifetime{Idle: time.Hour, Max: 3 * time.Hour}))
	if !idle.use(idle.now, 59*time.Minute) {
		t.Fatal("session ended before the 1h idle timeout")
	}
	if idle.use(idle.now, time.Hour) {
		t.Fatal("session unused for 1h is still live")
	}
}

// TestUISessionReloadShortensLiveSessions checks that a shorter lifetime
// applies to existing sessions at once: those now past it end immediately,
// the rest end at the new idle timeout.
func TestUISessionReloadShortensLiveSessions(t *testing.T) {
	c := newSessionClock(t)
	start := c.now
	if !c.use(start, 2*time.Hour) {
		t.Fatal("session ended within the default lifetime")
	}
	c.now = start.Add(150 * time.Minute)
	c.h.SetSessionLifetime(config.UISessionLifetime{Idle: time.Hour, Max: 30 * 24 * time.Hour})
	if !c.use(start, 170*time.Minute) {
		t.Fatal("session used 50m ago ended under a 1h idle timeout")
	}
	if c.use(start, 230*time.Minute) {
		t.Fatal("session unused for 1h outlived the reloaded idle timeout")
	}

	// A new maximum below the session's age ends it during the reload.
	old := newSessionClock(t)
	oldStart := old.now
	if !old.use(oldStart, 5*time.Hour) {
		t.Fatal("session ended within the default lifetime")
	}
	old.now = oldStart.Add(5*time.Hour + time.Minute)
	old.h.SetSessionLifetime(config.UISessionLifetime{Idle: time.Hour, Max: 4 * time.Hour})
	if n := old.sessionCount(); n != 0 {
		t.Fatalf("session table has %d entries after the maximum dropped below their age, want 0", n)
	}
	if old.use(oldStart, 5*time.Hour+2*time.Minute) {
		t.Fatal("session older than the reloaded maximum is still live")
	}
	// New sign-ins get the new maximum as their cookie lifetime.
	if ck := old.signIn(); ck.MaxAge != int(4*time.Hour/time.Second) {
		t.Fatalf("cookie MaxAge after reload = %d, want %d", ck.MaxAge, int(4*time.Hour/time.Second))
	}
}

func TestSessionLifetimeRejectsNonPositive(t *testing.T) {
	for _, lt := range []config.UISessionLifetime{{Idle: 0, Max: time.Hour}, {Idle: time.Hour, Max: 0}, {Idle: -time.Hour, Max: time.Hour}} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("WithSessionLifetime(%+v) did not panic", lt)
				}
			}()
			WithSessionLifetime(lt)
		}()
	}
}

// TestUISessionCookieRoundsUpToWholeSeconds checks that the cookie never
// expires before the session's maximum: a sub-second or fractional max
// rounds up, where truncation gave no Max-Age (500ms) or one too short
// (1.5s gave 1).
func TestUISessionCookieRoundsUpToWholeSeconds(t *testing.T) {
	for _, tc := range []struct {
		max  time.Duration
		want int
	}{
		{time.Nanosecond, 1},
		{500 * time.Millisecond, 1},
		{time.Second, 1},
		{1500 * time.Millisecond, 2},
		{2 * time.Second, 2},
		{time.Hour + time.Millisecond, 3601},
	} {
		c := newSessionClock(t, WithSessionLifetime(config.UISessionLifetime{Idle: tc.max, Max: tc.max}))
		if c.cookie.MaxAge != tc.want {
			t.Errorf("max %v: cookie MaxAge = %d, want %d", tc.max, c.cookie.MaxAge, tc.want)
		}
	}
}
