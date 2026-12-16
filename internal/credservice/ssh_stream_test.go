package credservice

import (
	"context"
	"crypto/tls"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
)

func openTestStream(t *testing.T, id Identity) (*SSHSession, error) {
	t.Helper()
	s, err := id.openStream(t.Context())
	if err == nil {
		t.Cleanup(s.Close)
	}
	return s, err
}

func TestSSHStreamAuthority(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, err := newTestManager(t, concConfig(t), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		a, _ := enrollTestPeer(t, m)
		b, _ := enrollTestPeer(t, m)
		if _, err := m.OpenSSH(t.Context(), nil, gwcompat.Minimum); err == nil {
			t.Fatal("missing peer accepted")
		}
		if _, err := m.OpenSSH(t.Context(), a.TLS, "v0.1.0"); !errors.Is(err, gwcompat.ErrUpgradeRequired) {
			t.Fatalf("old version: %v", err)
		}
		open := func(ctx context.Context, state *tls.ConnectionState) *SSHSession {
			t.Helper()
			s, err := m.OpenSSH(ctx, state, gwcompat.Minimum)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(s.Close)
			return s
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		first, parallel, other := open(ctx, a.TLS), open(t.Context(), a.TLS), open(t.Context(), b.TLS)
		if first.SessionID != parallel.SessionID || first.SessionID == other.SessionID {
			t.Fatal("incorrect session ownership")
		}
		cancel()
		synctest.Wait()
		if first.Context.Err() == nil || parallel.Context.Err() != nil {
			t.Fatal("client cancellation affected another stream")
		}
		first.Close()
		first.Close()
		if _, ok := m.SessionLive(parallel.SessionID); !ok {
			t.Fatal("parallel stream lost its authority")
		}
		if err := m.RevokeSession(t.Context(), parallel.SessionID, concApprover, nil); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if parallel.Context.Err() == nil || other.Context.Err() != nil {
			t.Fatal("revoke did not cancel just the selected identity")
		}
		replacement := open(t.Context(), a.TLS)
		parallel.Close()
		if _, ok := m.SessionLive(replacement.SessionID); !ok {
			t.Fatal("release of old stream deleted replacement")
		}
		replacement.Close()
		if _, ok := m.SessionLive(replacement.SessionID); ok {
			t.Fatal("empty session survived final release")
		}
		time.Sleep(b.TLS.PeerCertificates[0].NotAfter.Sub(time.Now()))
		synctest.Wait()
		if other.Context.Err() == nil {
			t.Fatal("stream survived leaf expiration")
		}
	})
}
