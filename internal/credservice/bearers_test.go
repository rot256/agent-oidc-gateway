package credservice

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	cffake "github.com/rot256/agent-oidc-gateway/internal/testfixture/cloudflare"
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
				statusPath := routeBearers + "/" + b.ID
				statusRequest := func(addr, audience string) *httptest.ResponseRecorder {
					r := httptest.NewRequest(http.MethodGet, enrolled.Origin+statusPath+"?audience="+url.QueryEscape(audience), nil)
					r.TLS, r.RemoteAddr = peer.TLS, addr
					r.Header.Set("X-Forwarded-For", "192.0.2.1")
					w := httptest.NewRecorder()
					m.AgentHandler().ServeHTTP(w, r)
					return w
				}
				const audience = "token/openai@https://api.openai.com"
				status := controlResult[map[string]time.Time](t, statusRequest("[::ffff:192.0.2.1]:12345", audience), http.StatusOK)
				if len(status) != 1 || !status["expires_at"].Equal(b.ExpiresAt) {
					t.Fatal("bearer status did not return only its expiry")
				}
				controlProblem(t, statusRequest("192.0.2.2:12345", audience), http.StatusNotFound)
				controlProblem(t, statusRequest("192.0.2.1:12345", "token/openai@https://other.example"), http.StatusNotFound)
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
				controlProblem(t, statusRequest("192.0.2.1:12345", audience), http.StatusNotFound)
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

func TestCloudflareBearerNearSlidingExpiry(t *testing.T) {
	fake := cffake.New(t, false)
	base := time.Now().Truncate(time.Second).Add(750 * time.Millisecond)
	var advance atomic.Int64
	clock := func() time.Time { return base.Add(time.Duration(advance.Load())) }
	cfg := testConfig()
	cfg.CredentialGroups["dns"] = []string{"cloudflare:dns example.com"}
	cfg.Access["dns"] = &config.AccessEntry{None: true}
	cfg.Cloudflare = &cloudflare.Config{
		AccountID: cffake.AccountID, APIToken: secret.New(cffake.AdminToken), EgressIPs: []string{"127.0.0.1/32"},
		Scopes: map[string]cloudflare.Scope{"dns": {PermissionGroups: []string{cffake.DNSWriteID}}},
	}
	m, err := newTestManager(t, cfg, nil, WithClock(clock), WithCloudflareOptions(
		cloudflare.WithClock(clock), cloudflare.WithBaseURL(fake.BaseURL()), cloudflare.WithUpstreamCA(fake.CAPEM),
	))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	peer, identity := enrollTestPeer(t, m)
	result, err := m.RequestAccess(t.Context(), RequestAccessInput{Identity: identity, Pairs: []PairInput{
		{Permission: "cloudflare:dns", Target: "example.com", Lifetime: "15m"},
	}})
	if err != nil || !result.GrantedImmediately {
		t.Fatalf("grant: %v", err)
	}
	view := func() GrantView {
		t.Helper()
		snapshot, err := m.StatusSnapshot(t.Context())
		if err != nil || len(snapshot.Sessions) != 1 || len(snapshot.Sessions[0].Grants) != 1 {
			t.Fatalf("grant snapshot: %v", err)
		}
		return snapshot.Sessions[0].Grants[0]
	}
	before := view()
	if !before.Refreshable {
		t.Fatal("expected a sliding grant")
	}
	b := controlResult[bearerOutput](t, control(m, t.Context(), peer, http.MethodPost, routeBearers,
		`{"audience":"cloudflare/dns@example.com"}`), http.StatusOK)
	advance.Store(int64(before.ExpiresAt.Add(-250 * time.Millisecond).Sub(base)))
	controlResult[bearerStatus](t, control(m, t.Context(), peer, http.MethodGet,
		routeBearers+"/"+b.ID+"?audience=cloudflare%2Fdns%40example.com", ""), http.StatusOK)
	if got := view(); !got.ExpiresAt.Equal(before.ExpiresAt) {
		t.Fatal("checking bearer status refreshed its backing grant")
	}
	ctx := bearer.RequestContext(httptest.NewRequest(http.MethodGet, enrolled.Origin+"/", nil))
	auth, err := m.AuthorizeToken(ctx, b.Token, fake.Server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	oldValue, _, err := auth.LoadSecret(ctx)
	if err != nil {
		t.Fatalf("live bearer could not prepare a Cloudflare credential during its final second: %v", err)
	}
	if _, err := auth.ConfirmUse(ctx); err != nil {
		t.Fatal(err)
	}
	confirmed := view()
	if !confirmed.ExpiresAt.Equal(before.ExpiresAt) || !confirmed.LastUsedAt.Equal(before.LastUsedAt) {
		t.Fatal("preparing a provider call extended the grant")
	}
	if err := auth.RecordUse(ctx); err != nil {
		t.Fatal(err)
	}
	if !view().ExpiresAt.Equal(clock().Add(15 * time.Minute)) {
		t.Fatal("accepted use did not apply the prospective sliding expiry")
	}

	fresh := controlResult[bearerOutput](t, control(m, t.Context(), peer, http.MethodPost, routeBearers,
		`{"audience":"cloudflare/dns@example.com"}`), http.StatusOK)
	// Advance the clock before the scheduled expiry callback has a chance
	// to run. The new bearer cannot inherit a lease with no live users.
	advance.Store(int64(b.ExpiresAt.Sub(base)))
	next, err := m.AuthorizeToken(ctx, fresh.Token, fake.Server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	newValue, _, err := next.LoadSecret(ctx)
	if err != nil || oldValue == newValue || auth.Ctx.Err() == nil {
		t.Fatal("fresh bearer inherited an expired Cloudflare lease")
	}
}

func TestHetznerProjectBearerSurvivesOnlyWhileGrantsOverlap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := testConfig()
		cfg.Hetzner.Projects = map[string]hetznerpolicy.HetznerProjectConfig{"fixture": {Token: secret.New("project-fixture")}}
		cfg.CredentialGroups["hetzner"] = []string{"hcloud:read fixture", "hetzner:storage:read fixture"}
		cfg.Access["hetzner"] = &config.AccessEntry{None: true}
		m, err := newTestManager(t, cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		peer, identity := enrollTestPeer(t, m)
		grant := func(permission, lifetime string) time.Time {
			t.Helper()
			res, err := m.RequestAccess(t.Context(), RequestAccessInput{Identity: identity, Pairs: []PairInput{
				{Permission: permission, Target: "fixture", Lifetime: lifetime},
			}})
			if err != nil || !res.GrantedImmediately {
				t.Fatalf("grant %s: %v", permission, err)
			}
			return res.ExpiresAt
		}
		cloudEnd := grant("hcloud:read", "15m")
		grant("hetzner:storage:read", "30m")
		b := controlResult[bearerOutput](t, control(m, t.Context(), peer, http.MethodPost, routeBearers,
			`{"audience":"hetzner/fixture"}`), http.StatusOK)
		ctx := bearer.RequestContext(httptest.NewRequest(http.MethodGet, enrolled.Origin+"/", nil))
		live, err := m.AuthorizeHetznerToken(ctx, b.Token, "fixture")
		if err != nil || len(live.Pairs) != 2 || !live.ExpiresAt.After(cloudEnd) {
			t.Fatalf("expected a project bearer with both grants and a longer deadline: %v", err)
		}
		cloud, err := grants.ParsePair("hcloud:read", "fixture", nil)
		if err != nil {
			t.Fatal(err)
		}
		selected, end, ok := live.ConfirmUse(ctx, []grants.Pair{cloud})
		if len(selected) != 1 || !ok || !end.Equal(cloudEnd) {
			t.Fatalf("selected deadline %v, want %v", end, cloudEnd)
		}
		time.Sleep(5 * time.Minute)
		if end, ok := live.FinishUse(ctx, false); !ok || !end.Equal(cloudEnd) {
			t.Fatalf("denied use deadline %v, want %v", end, cloudEnd)
		}
		refreshEnd := time.Now().Add(15 * time.Minute)
		if end, ok := live.FinishUse(ctx, true); !ok || !end.Equal(refreshEnd) {
			t.Fatalf("accepted use deadline %v, want %v", end, refreshEnd)
		}
		time.Sleep(15 * time.Minute)
		synctest.Wait()
		storage, err := m.AuthorizeHetznerToken(ctx, b.Token, "fixture")
		if err != nil || len(storage.Pairs) != 1 || storage.Pairs[0].Permission != "hetzner:storage:read" {
			t.Fatalf("project did not retain just its live grant: %v", err)
		}
		time.Sleep(10 * time.Minute)
		synctest.Wait()
		if live.Ctx.Err() == nil {
			t.Fatal("last grant's expiry did not cancel its project bearer")
		}
		grant("hcloud:read", "15m")
		if _, err := m.AuthorizeHetznerToken(ctx, b.Token, "fixture"); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("new grant revived an ended project bearer: %v", err)
		}
	})
}

func TestDerivedBearerReuse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := testConfig()
		cfg.CredentialGroups["forwarding"] = []string{"token:use openai"}
		cfg.CredentialGroups["hetzner"] = []string{"hcloud:read fixture", "hetzner:storage:read fixture", "hcloud:read other"}
		cfg.Access["forwarding"] = &config.AccessEntry{None: true}
		cfg.Access["hetzner"] = &config.AccessEntry{None: true}
		cfg.Hetzner.Projects = map[string]hetznerpolicy.HetznerProjectConfig{
			"fixture": {Token: secret.New("project-fixture")},
			"other":   {Token: secret.New("project-other")},
		}
		ttl := config.Duration(time.Hour)
		cfg.Lifetimes.DerivedTTL = &ttl
		m, err := newTestManager(t, cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		peer, identity := enrollTestPeer(t, m)
		for _, pair := range []PairInput{
			{Permission: "token:use", Target: "openai@https://api.openai.com", Lifetime: "never"},
			{Permission: "hcloud:read", Target: "fixture", Lifetime: "never"},
			{Permission: "hcloud:read", Target: "other", Lifetime: "never"},
		} {
			res, err := m.RequestAccess(t.Context(), RequestAccessInput{Identity: identity, Pairs: []PairInput{pair}})
			if err != nil || !res.GrantedImmediately {
				t.Fatalf("grant %+v: %v", pair, err)
			}
		}

		postBearer := func(addr, body string) *httptest.ResponseRecorder {
			r := httptest.NewRequest(http.MethodPost, enrolled.Origin+routeBearers, bytes.NewBufferString(body))
			r.TLS, r.RemoteAddr = peer.TLS, addr
			w := httptest.NewRecorder()
			m.AgentHandler().ServeHTTP(w, r)
			return w
		}

		// Concurrent reuse requests under >maxBearers concurrency mint once and share the bearer.
		const workers = 96
		results := make([]bearerOutput, workers)
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := range workers {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				results[idx] = controlResult[bearerOutput](t,
					postBearer("192.0.2.1:3456", `{"audience":"token/openai@https://api.openai.com","reuse":true}`),
					http.StatusOK)
			}(i)
		}
		close(start)
		wg.Wait()
		first := results[0]
		for i := 1; i < workers; i++ {
			if results[i].ID != first.ID || results[i].Token != first.Token || !results[i].ExpiresAt.Equal(first.ExpiresAt) {
				t.Fatalf("worker %d got different bearer %q != %q", i, results[i].ID, first.ID)
			}
		}

		// Different peer IP does not reuse the first peer's bearer.
		otherPeer := controlResult[bearerOutput](t,
			postBearer("192.0.2.2:3456", `{"audience":"token/openai@https://api.openai.com","reuse":true}`),
			http.StatusOK)
		if otherPeer.ID == first.ID || otherPeer.Token == first.Token {
			t.Fatal("reuse returned a bearer bound to a different peer IP")
		}

		// Reuse works even when all 64 slots are occupied by other bearers.
		for range maxBearers - 2 {
			controlResult[bearerOutput](t,
				postBearer("192.0.2.1:3456", `{"audience":"hetzner/other"}`),
				http.StatusOK)
		}
		reusedAtCap := controlResult[bearerOutput](t,
			postBearer("192.0.2.1:3456", `{"audience":"token/openai@https://api.openai.com","reuse":true}`),
			http.StatusOK)
		if reusedAtCap.ID != first.ID {
			t.Fatal("reuse at 64-bearer cap did not return existing bearer")
		}
		// A new audience still hits the 64-bearer cap.
		controlProblem(t,
			postBearer("192.0.2.1:3456", `{"audience":"hetzner/fixture","reuse":true}`),
			http.StatusTooManyRequests)

		deleteBearer := func(id string) {
			t.Helper()
			w := control(m, t.Context(), peer, http.MethodDelete, routeBearers+"/"+id, "")
			if w.Code != http.StatusNoContent {
				t.Fatalf("delete bearer %s: status %d: %s", id, w.Code, w.Body.String())
			}
		}

		// Delete one other bearer so we can test Hetzner grant-set change and expiry margin.
		deleteBearer(otherPeer.ID)
		h1 := controlResult[bearerOutput](t,
			postBearer("192.0.2.1:3456", `{"audience":"hetzner/fixture","reuse":true}`),
			http.StatusOK)
		h1Again := controlResult[bearerOutput](t,
			postBearer("192.0.2.1:3456", `{"audience":"hetzner/fixture","reuse":true}`),
			http.StatusOK)
		if h1Again.ID != h1.ID {
			t.Fatal("Hetzner project bearer was not reused with unchanged grant set")
		}

		// Free another slot and add a second grant to the Hetzner project: grant set changed -> mint new bearer.
		deleteBearer(h1.ID)
		h2 := controlResult[bearerOutput](t,
			postBearer("192.0.2.1:3456", `{"audience":"hetzner/fixture","reuse":true}`),
			http.StatusOK)
		// Delete first to keep room for a new mint after grant set changes.
		deleteBearer(first.ID)
		res, err := m.RequestAccess(t.Context(), RequestAccessInput{Identity: identity, Pairs: []PairInput{
			{Permission: "hetzner:storage:read", Target: "fixture", Lifetime: "never"},
		}})
		if err != nil || !res.GrantedImmediately {
			t.Fatalf("second hetzner grant: %v", err)
		}
		h3 := controlResult[bearerOutput](t,
			postBearer("192.0.2.1:3456", `{"audience":"hetzner/fixture","reuse":true}`),
			http.StatusOK)
		if h3.ID == h2.ID {
			t.Fatal("Hetzner project bearer was reused after grant set changed")
		}

		// Advancing into the last 10% (6m of 1h TTL) stops reuse and mints a fresh bearer.
		time.Sleep(55 * time.Minute)
		deleteBearer(h2.ID)
		h4 := controlResult[bearerOutput](t,
			postBearer("192.0.2.1:3456", `{"audience":"hetzner/fixture","reuse":true}`),
			http.StatusOK)
		if h4.ID == h3.ID {
			t.Fatal("bearer within expiry margin was reused instead of refreshed")
		}
	})
}
