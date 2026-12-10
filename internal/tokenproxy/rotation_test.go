package tokenproxy

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

// rotatingAuth hands out a different secret on every authorization, like a
// minted credential replaced between the proxy's first check and its recheck.
type rotatingAuth struct {
	mu      sync.Mutex
	base    credservice.TokenAuthResult
	secrets []string
	calls   int
	status  []int
}

func (a *rotatingAuth) IsLocked() bool { return false }

func (*rotatingAuth) CloudflareOrigin() string { return "" }

func (a *rotatingAuth) InjectionHeaders() []bearer.HeaderTemplate {
	return []bearer.HeaderTemplate{{Header: "Authorization", Prefix: "Bearer "}}
}

func (a *rotatingAuth) AuthorizeToken(_ context.Context, _, _ string, _ *credservice.TokenAuthResult) (*credservice.TokenAuthResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	res := a.base
	res.SecretValue = secret.New(a.secrets[min(a.calls, len(a.secrets)-1)])
	a.calls++
	res.OnUpstreamStatus = func(s int) {
		a.mu.Lock()
		a.status = append(a.status, s)
		a.mu.Unlock()
	}
	return &res, nil
}

func TestHandler_SecretReplacedBetweenChecks(t *testing.T) {
	const (
		tok       = "gwd_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
		oldSecret = "cfat_old-minted-value-1111111111"
		newSecret = "cfat_new-minted-value-2222222222"
	)
	var (
		mu      sync.Mutex
		gotAuth string
	)
	upstream, origin, caPEM := startTLSServerWithCA(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotAuth = r.Header.Get("Authorization")
		mu.Unlock()
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":"unauthorized"}`)
	}))
	defer upstream.Close()

	auth := &rotatingAuth{
		base: credservice.TokenAuthResult{
			SessionID:   "sess-1",
			GrantID:     "gr-1",
			SecretName:  "cloudflare:dns-edit example.com",
			Destination: origin,
			Inject:      secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
			UpstreamCA:  caPEM,
		},
		secrets: []string{oldSecret, newSecret},
	}
	var logBuf bytes.Buffer
	proxy := NewHandler(auth, auditlog.New(&logBuf, 100))
	defer proxy.CloseIdleConnections()
	gw := httptest.NewTLSServer(proxy)
	defer gw.Close()

	req, _ := http.NewRequest(http.MethodGet, gw.URL+"/fwd/https/"+strings.TrimPrefix(origin, "https://")+"/client/v4/zones", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := gw.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	mu.Lock()
	sent := gotAuth
	mu.Unlock()
	if sent != "Bearer "+newSecret {
		t.Fatalf("upstream got %q, want the final snapshot's secret", sent)
	}
	if string(body) != `{"error":"unauthorized"}` {
		t.Fatalf("body = %q", string(body))
	}
	for _, s := range []string{oldSecret, newSecret, tok} {
		if strings.Contains(logBuf.String(), s) {
			t.Fatalf("audit log leaks %q: %s", s, logBuf.String())
		}
	}
	auth.mu.Lock()
	defer auth.mu.Unlock()
	if len(auth.status) != 1 || auth.status[0] != http.StatusUnauthorized {
		t.Fatalf("OnUpstreamStatus calls = %v", auth.status)
	}
}
