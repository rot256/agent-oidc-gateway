package statuspage

import (
	"context"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/idp"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

// createSession installs a verified session for tests that do not exercise OIDC.
func (h *Handler) createSession(w http.ResponseWriter, issuer string, user idp.User) error {
	attempt := loginAttempt{sequence: h.nextLoginSequence.Add(1), expiresAt: h.now().Add(LoginAuthTimeout)}
	return h.installSession(w, issuer, user, attempt)
}

type overlappingLoginAuth struct {
	*groupSwitchAuth
	olderCode    string
	olderReady   chan struct{}
	releaseOlder chan struct{}
}

func (a *overlappingLoginAuth) ExchangeAndVerifyUser(ctx context.Context, code, redirectURI, verifier, nonce string) (idp.User, error) {
	user, err := a.groupSwitchAuth.ExchangeAndVerifyUser(ctx, code, redirectURI, verifier, nonce)
	if err != nil || code != a.olderCode {
		return user, err
	}
	close(a.olderReady)
	select {
	case <-a.releaseOlder:
		return user, nil
	case <-ctx.Done():
		return idp.User{}, ctx.Err()
	}
}

func TestOverlappingLoginDoesNotRestoreOlderGroups(t *testing.T) {
	for _, tc := range []struct {
		name          string
		newGroups     []string
		newStatus     int
		sessions      int
		delayCallback bool
	}{
		{"still_authorized", []string{"viewers"}, http.StatusSeeOther, 1, false},
		{"access_removed", nil, http.StatusForbidden, 0, false},
		{"callback_starts_late", []string{"viewers"}, http.StatusSeeOther, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testStatusConfig()
			cfg.Access = map[string]*config.AccessEntry{
				config.BuiltinPermSessions: {Principals: []string{"idp:viewers"}},
				config.BuiltinPermRevoke:   {Principals: []string{"idp:approvers"}},
			}
			log := auditlog.New(io.Discard, 100)
			svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), log)
			if err != nil {
				t.Fatal(err)
			}
			defer svc.Close()
			auth := &overlappingLoginAuth{
				groupSwitchAuth: newGroupSwitchAuth(idp.User{
					Sub: "sub-alice", Username: "alice", Groups: []string{"viewers", "approvers"},
				}),
				olderReady:   make(chan struct{}),
				releaseOlder: make(chan struct{}),
			}
			h := NewHandler(svc, auth, log, "gw1", WithBaseURL(concOrigin))
			c := &concHarness{h: h, auth: auth.base}
			olderState, olderTx, err := c.startLogin()
			if err != nil {
				t.Fatal(err)
			}
			auth.olderCode = olderState
			olderDone := make(chan concResp, 1)
			if !tc.delayCallback {
				go func() { olderDone <- c.finishLogin(olderState, olderTx) }()
				select {
				case <-auth.olderReady:
				case reply := <-olderDone:
					t.Fatalf("older login completed before returning its claims: %d", reply.Code)
				}
			}
			auth.setGroups(tc.newGroups)
			newerState, newerTx, err := c.startLogin()
			if err != nil {
				close(auth.releaseOlder)
				t.Fatal(err)
			}
			newer := c.finishLogin(newerState, newerTx)
			close(auth.releaseOlder)
			if tc.delayCallback {
				// Simulate older claims carried by the earlier authorization.
				auth.setGroups([]string{"viewers", "approvers"})
				olderDone <- c.finishLogin(olderState, olderTx)
			}
			older := <-olderDone
			if newer.Code != tc.newStatus {
				t.Fatalf("newer login = %d, want %d", newer.Code, tc.newStatus)
			}
			if cookie := older.cookie(sessionCookieName); cookie != nil || older.Code == http.StatusSeeOther {
				t.Fatalf("older callback restored a session: HTTP %d, session cookie = %t", older.Code, cookie != nil)
			}
			if n := c.sessionCount(); n != tc.sessions {
				t.Fatalf("active sessions = %d, want %d", n, tc.sessions)
			}
			if sess := newer.cookie(sessionCookieName); tc.sessions == 1 {
				if resp := c.do(http.MethodGet, "/", sess, nil); resp.Code != http.StatusOK {
					t.Fatalf("newer session no longer works: %d", resp.Code)
				}
			}
		})
	}
}
