package credservice

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

func TestTimingDerivedBearerFixedDeadline(t *testing.T) {
	for _, test := range []struct {
		name, lifetime string
		want           time.Duration
	}{
		{"configured TTL", "never", time.Hour},
		{"grant deadline", "15m", 15 * time.Minute},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg := testConfig()
				cfg.CredentialGroups["forwarding"] = []string{"token:use openai"}
				cfg.Access["forwarding"] = &config.AccessEntry{None: true}
				ttl := config.Duration(time.Hour)
				cfg.Lifetimes.DerivedTTL = &ttl
				m, err := newTestManager(t, cfg, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer m.Close()
				peer, identity := enrollTestPeer(t, m)
				g, err := m.RequestAccess(t.Context(), RequestAccessInput{Identity: identity, Pairs: []PairInput{
					{Permission: "token:use", Target: "openai@https://api.openai.com", Lifetime: test.lifetime},
				}})
				if err != nil || !g.GrantedImmediately {
					t.Fatalf("grant: %+v, %v", g, err)
				}
				now := time.Now()
				r := httptest.NewRequest(http.MethodPost, enrolled.Origin+routeBearers,
					bytes.NewBufferString(`{"audience":"token/openai@https://api.openai.com"}`))
				r.TLS, r.RemoteAddr = peer.TLS, "192.0.2.1:3456"
				w := httptest.NewRecorder()
				m.AgentHandler().ServeHTTP(w, r)
				if w.Code != http.StatusOK {
					t.Fatalf("issue status %d: %s", w.Code, w.Body)
				}
				var b bearerOutput
				if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil || !b.ExpiresAt.Equal(now.Add(test.want)) {
					t.Fatalf("expiry has offset %v, want %v (%v)", b.ExpiresAt.Sub(now), test.want, err)
				}
				// The token may only be used by the normalized transport peer.
				mapped := httptest.NewRequest(http.MethodGet, enrolled.Origin+"/", nil)
				mapped.RemoteAddr = "[::ffff:192.0.2.1]:12345"
				ctx := bearer.RequestContext(mapped)
				mapped.RemoteAddr = "[2001:db8::1]:12345"
				mapped.Header.Set("X-Forwarded-For", "192.0.2.1")
				if _, err := m.AuthorizeToken(bearer.RequestContext(mapped), b.Token, "https://api.openai.com", nil); !errors.Is(err, ErrInvalidToken) {
					t.Fatalf("different peer admitted: %v", err)
				}
				time.Sleep(test.want - time.Nanosecond)
				use, err := m.AuthorizeToken(ctx, b.Token, "https://api.openai.com", nil)
				if err != nil {
					t.Fatal(err)
				}
				end, err := use.ConfirmUse(ctx)
				if err != nil || !end.Equal(b.ExpiresAt) {
					t.Fatalf("use changed the expiry: offset %v, error %v", end.Sub(now), err)
				}
				time.Sleep(time.Nanosecond)
				synctest.Wait()
				if use.Ctx.Err() == nil {
					t.Fatal("bearer expiry did not cancel its use")
				}
				if _, err := m.AuthorizeToken(ctx, b.Token, "https://api.openai.com", nil); !errors.Is(err, ErrInvalidToken) {
					t.Fatalf("expired bearer admitted: %v", err)
				}
			})
		})
	}
}
