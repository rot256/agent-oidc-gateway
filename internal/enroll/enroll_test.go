package enroll

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/enrollproto"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
	"github.com/rot256/agent-oidc-gateway/internal/namestore"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/quictest"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTestClock(t time.Time) *testClock { return &testClock{now: t.UTC()} }
func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}
func (c *testClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t.UTC()
}
func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type enrollHarness struct {
	t      *testing.T
	clk    *testClock
	logBuf *bytes.Buffer
	svc    *Service
	dir    string
	nsID   string
	ca     *agentpki.CA
	origin tlsutil.CanonicalOrigin
	pins   []tlsutil.PinnedSPKI
	close  func()

	slugMu sync.Mutex
	slug   string
}

// setSlug makes Baxter propose slug for the following enrollments: the
// first gets slug, later ones slug-2, slug-3 and so on.
func (h *enrollHarness) setSlug(slug string) {
	h.slugMu.Lock()
	defer h.slugMu.Unlock()
	h.slug = slug
}

func (h *enrollHarness) pickSlug() (string, error) {
	h.slugMu.Lock()
	defer h.slugMu.Unlock()
	return h.slug, nil
}

func newEnrollHarness(t *testing.T, baseTime time.Time) *enrollHarness {
	t.Helper()
	clk := newTestClock(baseTime)
	var logBuf bytes.Buffer
	log := auditlog.New(&logBuf, 200)

	dir := filepath.Join(t.TempDir(), "names")
	rep, err := namestore.Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := agentpki.GenerateCA("gw client CA", baseTime, 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	h := &enrollHarness{}
	h.setSlug("agent")
	svc := NewService(WithClock(clk.Now), WithLogger(log), WithNamePicker(h.pickSlug))

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             baseTime.Add(-24 * time.Hour),
		NotAfter:              baseTime.Add(2 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, srvTmpl, &srvKey.PublicKey, srvKey)
	if err != nil {
		t.Fatal(err)
	}
	srvCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER})
	srvKeyDER, _ := x509.MarshalPKCS8PrivateKey(srvKey)
	srvKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: srvKeyDER})
	srvPair, err := tls.X509KeyPair(srvCertPEM, srvKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pins, err := tlsutil.ParsePinnedServerCerts(srvCertPEM)
	if err != nil {
		t.Fatal(err)
	}

	ln := quictest.Listen(t)
	tlsCfg, err := tlsutil.AgentServerConfig(srvPair, tlsutil.AgentTLSOptions{
		ClientCAs: svc.ClientCAPool,
		Time:      clk.Now,
	})
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.Handle("/gw/v1/", svc.Handler())
	mux.HandleFunc("/test/whoami", func(w http.ResponseWriter, r *http.Request) {
		p, apiErr := svc.AuthenticateRequest(r)
		if apiErr != nil {
			writeAPIError(w, apiErr)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{
			"id":     p.ID(),
			"name":   p.Name(),
			"client": p.Client(),
			"prefix": p.BranchPrefix().String(),
		})
	})

	srv := quictest.Serve(t, ln, tlsCfg, mux, nil)

	origin, err := tlsutil.CanonicalizeOrigin("https://" + ln.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}

	h.t = t
	h.clk = clk
	h.logBuf = &logBuf
	h.svc = svc
	h.dir = dir
	h.nsID = rep.NamespaceID
	h.ca = ca
	h.origin = origin
	h.pins = pins
	h.close = func() {
		_ = srv.Close()
		_ = ln.Close()
		_ = svc.Close()
	}
	return h
}

// These hooks run once under the service lock. Install and clear them under
// the same lock, even when a previous HTTP/3 handler is still finishing.
func (h *enrollHarness) pauseLocked(hook *func(context.Context)) (<-chan struct{}, chan<- struct{}) {
	entered, release := make(chan struct{}), make(chan struct{})
	h.svc.mu.Lock()
	*hook = func(context.Context) {
		*hook = nil
		close(entered)
		<-release
	}
	h.svc.mu.Unlock()
	return entered, release
}

func (h *enrollHarness) httpClient(cc *tls.Certificate) *http.Client {
	h.t.Helper()
	cli, err := tlsutil.NewPinnedHTTP3Client(h.origin, h.pins, tlsutil.PinnedHTTPClientOptions{
		ClientCert: cc,
		Now:        h.clk.Now,
	})
	if err != nil {
		h.t.Fatal(err)
	}
	return cli
}

func (h *enrollHarness) postJSON(cli *http.Client, path, bearer string, body any) (*http.Response, []byte) {
	h.t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			h.t.Fatal(err)
		}
	}
	req, err := http.NewRequest(http.MethodPost, h.origin.Canonical+path, &buf)
	if err != nil {
		h.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := cli.Do(req)
	if err != nil {
		h.t.Fatalf("POST %s: %v", path, err)
	}
	raw, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		h.t.Fatal(err)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		h.t.Errorf("POST %s Cache-Control = %q, want no-store", path, cc)
	}
	return resp, raw
}

func makeTLSCertFromPEM(t *testing.T, certPEM string, priv *mldsa.PrivateKey) tls.Certificate {
	t.Helper()
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		t.Fatal("failed to decode cert PEM")
	}
	parsed, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{block.Bytes}, PrivateKey: priv, Leaf: parsed}
}

func claimsFromEnrollResp(t *testing.T, e enrollproto.EnrollResponse) agentpki.IdentityClaims {
	t.Helper()
	nonce, err := agentpki.ParseNonceHex(e.Nonce)
	if err != nil {
		t.Fatal(err)
	}
	enrolledAt, err := time.Parse(time.RFC3339Nano, e.EnrolledAt)
	if err != nil {
		t.Fatal(err)
	}
	return agentpki.IdentityClaims{
		Name:               e.Name,
		Client:             e.Client,
		EnrolledAtUnixNano: enrolledAt.UnixNano(),
		Nonce:              nonce,
		IssuerSPKIDigest:   e.IssuerSPKI,
	}
}

func TestEnrollCheckAndClientVerification(t *testing.T) {
	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	h := newEnrollHarness(t, base)
	defer h.close()

	const tok = "gwc_secret_bootstrap_token_never_log_0001_____A"
	cli := h.httpClient(nil)
	defer cli.CloseIdleConnections()

	// Locked Baxter returns 503 locked on /enroll and /enroll/check.
	for _, path := range []string{RouteEnroll, RouteEnrollCheck} {
		resp, raw := h.postJSON(cli, path, tok, map[string]string{"origin": h.origin.Canonical})
		if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(raw), `"locked"`) {
			t.Fatalf("locked %s = %d %s", path, resp.StatusCode, string(raw))
		}
	}

	if err := h.svc.Unlock(RuntimeConfig{
		AdvertisedOrigin: h.origin.Canonical,
		Clients:          map[string]config.ClientConfig{"client-a": {TokenHash: config.HashClientToken(tok)}},
		AgentIdentity: &config.AgentIdentityConfig{
			CACert:       string(h.ca.CertPEM),
			CAKey:        string(h.ca.KeyPEM),
			NameStateDir: h.dir,
			NamespaceID:  h.nsID,
		},
	}); err != nil {
		t.Fatalf("Unlock: %v", err)
	}

	revBeforeCheck := h.svc.store.Inspect().Revision
	resp, raw := h.postJSON(cli, RouteEnrollCheck, tok, enrollproto.CheckRequest{Origin: h.origin.Canonical})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("enroll/check = %d %s", resp.StatusCode, string(raw))
	}
	var chk enrollproto.CheckResponse
	_ = json.Unmarshal(raw, &chk)
	if chk.Origin != h.origin.Canonical || chk.Client != "client-a" || chk.IssuerSPKI != h.ca.SPKIDigest {
		t.Fatalf("unexpected check response: %+v", chk)
	}
	if rev := h.svc.store.Inspect().Revision; rev != revBeforeCheck {
		t.Fatalf("enroll/check mutated snapshot revision (%d -> %d)", revBeforeCheck, rev)
	}

	priv, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	csrPEM, _ := agentpki.CreateCSR(priv)

	// Origin mismatch & issuer precondition mismatch fail BEFORE reserving.
	resp, raw = h.postJSON(cli, RouteEnroll, tok, enrollproto.EnrollRequest{Origin: "https://wrong.internal:8443", CSR: string(csrPEM)})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(raw), `"origin_mismatch"`) {
		t.Fatalf("origin mismatch = %d %s", resp.StatusCode, string(raw))
	}
	resp, raw = h.postJSON(cli, RouteEnroll, tok, enrollproto.EnrollRequest{
		Origin:             h.origin.Canonical,
		CSR:                string(csrPEM),
		ExpectedIssuerSPKI: "sha256:" + strings.Repeat("0", 64),
	})
	if resp.StatusCode != http.StatusConflict || !strings.Contains(string(raw), `"issuer_mismatch"`) {
		t.Fatalf("issuer mismatch = %d %s", resp.StatusCode, string(raw))
	}
	if rev := h.svc.store.Inspect().Revision; rev != revBeforeCheck {
		t.Fatalf("failed prechecks mutated snapshot revision (%d -> %d)", revBeforeCheck, rev)
	}

	// Successful enrollment.
	h.clk.Advance(time.Millisecond)
	resp, raw = h.postJSON(cli, RouteEnroll, tok, enrollproto.EnrollRequest{
		Origin:             h.origin.Canonical,
		CSR:                string(csrPEM),
		ExpectedIssuerSPKI: chk.IssuerSPKI,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("enroll 1 = %d %s", resp.StatusCode, string(raw))
	}
	var e1 enrollproto.EnrollResponse
	_ = json.Unmarshal(raw, &e1)
	if e1.Name != "agent" || e1.Client != "client-a" {
		t.Fatalf("unexpected enroll 1: %+v", e1)
	}
	p1, err := agentpki.VerifyEnrolledLeaf(
		[]byte(e1.Certificate), []byte(e1.IssuerCert),
		priv.PublicKey(), claimsFromEnrollResp(t, e1), e1.PrincipalID, h.clk.Now(),
	)
	if err != nil {
		t.Fatalf("VerifyEnrolledLeaf: %v", err)
	}

	// Re-enrolling same SPKI gets new name and distinct Principal ID.
	h.clk.Advance(time.Millisecond)
	resp, raw = h.postJSON(cli, RouteEnroll, tok, enrollproto.EnrollRequest{Origin: h.origin.Canonical, CSR: string(csrPEM)})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("enroll 2 = %d %s", resp.StatusCode, string(raw))
	}
	var e2 enrollproto.EnrollResponse
	_ = json.Unmarshal(raw, &e2)
	if e2.Name != "agent-2" || e2.PrincipalID == e1.PrincipalID {
		t.Fatalf("same-SPKI re-enroll aliased: e1=(%s,%s) e2=(%s,%s)", e1.Name, e1.PrincipalID, e2.Name, e2.PrincipalID)
	}

	// Bootstrap rejects client cert; mTLS whoami succeeds.
	cc1 := makeTLSCertFromPEM(t, e1.Certificate, priv)
	mtlsCli := h.httpClient(&cc1)
	defer mtlsCli.CloseIdleConnections()
	resp, raw = h.postJSON(mtlsCli, RouteEnrollCheck, tok, enrollproto.CheckRequest{Origin: h.origin.Canonical})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(raw), `"client_cert_forbidden"`) {
		t.Fatalf("enroll/check with client cert = %d %s", resp.StatusCode, string(raw))
	}
	whoResp, err := mtlsCli.Get(h.origin.Canonical + "/test/whoami")
	if err != nil {
		t.Fatal(err)
	}
	whoRaw, _ := io.ReadAll(whoResp.Body)
	_ = whoResp.Body.Close()
	if whoResp.StatusCode != http.StatusOK || !strings.Contains(string(whoRaw), p1.ID()) {
		t.Fatalf("whoami = %d %s", whoResp.StatusCode, string(whoRaw))
	}

	// Audit log must never contain bootstrap token, CSR, or private keys.
	logText := h.logBuf.String()
	for _, forbidden := range []string{tok, "gwc_", "BEGIN CERTIFICATE REQUEST", "BEGIN PRIVATE KEY"} {
		if strings.Contains(logText, forbidden) {
			t.Fatalf("audit log leaked %q", forbidden)
		}
	}
}

func TestDuplicateClientTokenDigestRejectedAtUnlockAndReload(t *testing.T) {
	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	h := newEnrollHarness(t, base)
	defer h.close()

	sharedTok := "gwc_shared_secret_token_never_echo____________A"
	sharedHash := config.HashClientToken(sharedTok)
	ai := &config.AgentIdentityConfig{
		CACert:       string(h.ca.CertPEM),
		CAKey:        string(h.ca.KeyPEM),
		NameStateDir: h.dir,
		NamespaceID:  h.nsID,
	}

	err := h.svc.Unlock(RuntimeConfig{
		Clients:       map[string]config.ClientConfig{"alpha": {TokenHash: sharedHash}, "beta": {TokenHash: sharedHash}},
		AgentIdentity: ai,
	})
	if err == nil || !strings.Contains(err.Error(), "alpha") || !strings.Contains(err.Error(), "beta") {
		t.Fatalf("duplicate unlock = %v, want error naming both clients", err)
	}
	if strings.Contains(err.Error(), sharedTok) || strings.Contains(err.Error(), sharedHash) {
		t.Fatalf("error leaked secret/hash: %v", err)
	}
	if !h.svc.IsLocked() {
		t.Fatal("service should remain locked after failed unlock")
	}

	tokA := "gwc_client_alpha_token_0001___________________A"
	tokB := "gwc_client_beta_token_0002____________________A"
	if err := h.svc.Unlock(RuntimeConfig{
		Clients: map[string]config.ClientConfig{
			"alpha": {TokenHash: config.HashClientToken(tokA)},
			"beta":  {TokenHash: config.HashClientToken(tokB)},
		},
		AgentIdentity: ai,
	}); err != nil {
		t.Fatal(err)
	}
	if err := h.svc.Reload(RuntimeConfig{
		Clients: map[string]config.ClientConfig{
			"alpha": {TokenHash: config.HashClientToken(tokA)},
			"beta":  {TokenHash: config.HashClientToken(tokA)},
		},
		AgentIdentity: ai,
	}); err == nil || !strings.Contains(err.Error(), "alpha") || !strings.Contains(err.Error(), "beta") {
		t.Fatalf("reload duplicate digest = %v, want error naming both clients", err)
	}

	cli := h.httpClient(nil)
	defer cli.CloseIdleConnections()
	resp, raw := h.postJSON(cli, RouteEnrollCheck, tokB, enrollproto.CheckRequest{Origin: h.origin.Canonical})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"beta"`) {
		t.Fatalf("beta check after rejected reload = %d %s", resp.StatusCode, string(raw))
	}
}

func TestEnrollAndCheckRateLimit(t *testing.T) {
	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	h := newEnrollHarness(t, base)
	defer h.close()

	tokA := "gwc_rate_alpha_0001___________________________A"
	tokB := "gwc_rate_beta_0002____________________________A"
	if err := h.svc.Unlock(RuntimeConfig{
		Clients: map[string]config.ClientConfig{
			"alpha": {TokenHash: config.HashClientToken(tokA)},
			"beta":  {TokenHash: config.HashClientToken(tokB)},
		},
		AgentIdentity: &config.AgentIdentityConfig{
			CACert:          string(h.ca.CertPEM),
			CAKey:           string(h.ca.KeyPEM),
			NameStateDir:    h.dir,
			NamespaceID:     h.nsID,
			EnrollRateLimit: 2,
		},
	}); err != nil {
		t.Fatal(err)
	}

	cli := h.httpClient(nil)
	defer cli.CloseIdleConnections()

	for i := range 2 {
		if resp, raw := h.postJSON(cli, RouteEnrollCheck, tokA, enrollproto.CheckRequest{Origin: h.origin.Canonical}); resp.StatusCode != http.StatusOK {
			t.Fatalf("check %d = %d %s", i, resp.StatusCode, string(raw))
		}
	}
	if resp, raw := h.postJSON(cli, RouteEnrollCheck, tokA, enrollproto.CheckRequest{Origin: h.origin.Canonical}); resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("3rd check = %d Retry-After=%q %s", resp.StatusCode, resp.Header.Get("Retry-After"), string(raw))
	}
	if resp, _ := h.postJSON(cli, RouteEnrollCheck, tokB, enrollproto.CheckRequest{Origin: h.origin.Canonical}); resp.StatusCode != http.StatusOK {
		t.Fatalf("beta check = %d, want 200", resp.StatusCode)
	}
	h.clk.Advance(61 * time.Second)
	if resp, _ := h.postJSON(cli, RouteEnrollCheck, tokA, enrollproto.CheckRequest{Origin: h.origin.Canonical}); resp.StatusCode != http.StatusOK {
		t.Fatalf("alpha after window = %d, want 200", resp.StatusCode)
	}
}

func replacement(t *testing.T) (*mldsa.PrivateKey, enrollproto.RenewRequest) {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	csr, err := agentpki.CreateCSR(key)
	if err != nil {
		t.Fatal(err)
	}
	return key, enrollproto.RenewRequest{CSR: string(csr)}
}

func TestRenewThrottleExpiryCrossingLastDayNoOpAndKeyBoundIdentity(t *testing.T) {
	base := time.Date(2026, 6, 1, 12, 0, 0, 500_000_000, time.UTC)
	h := newEnrollHarness(t, base)
	defer h.close()

	tok := "gwc_renew_test_token_0001_____________________A"
	ai := &config.AgentIdentityConfig{
		CACert:         string(h.ca.CertPEM),
		CAKey:          string(h.ca.KeyPEM),
		NameStateDir:   h.dir,
		NamespaceID:    h.nsID,
		CertLifetime:   config.Duration(7 * 24 * time.Hour),
		MaxIdentityAge: config.Duration(30 * 24 * time.Hour),
	}
	if err := h.svc.Unlock(RuntimeConfig{
		Clients:       map[string]config.ClientConfig{"client-a": {TokenHash: config.HashClientToken(tok)}},
		AgentIdentity: ai,
	}); err != nil {
		t.Fatal(err)
	}

	priv, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	csrPEM, _ := agentpki.CreateCSR(priv)
	anonCli := h.httpClient(nil)
	defer anonCli.CloseIdleConnections()

	resp, raw := h.postJSON(anonCli, RouteEnroll, tok, enrollproto.EnrollRequest{Origin: h.origin.Canonical, CSR: string(csrPEM)})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("enroll: %d %s", resp.StatusCode, string(raw))
	}
	var enrolled enrollproto.EnrollResponse
	_ = json.Unmarshal(raw, &enrolled)
	cc := makeTLSCertFromPEM(t, enrolled.Certificate, priv)
	mtlsCli := h.httpClient(&cc)
	defer mtlsCli.CloseIdleConnections()

	// A staged renewal leaves the original key usable until activation.
	revBeforeRenew := h.svc.store.Inspect().Revision
	h.clk.Advance(25 * time.Hour)
	type renewResult struct {
		status int
		body   []byte
	}
	for _, csr := range []string{"", string(csrPEM)} {
		if r, _ := h.postJSON(mtlsCli, RouteRenew, "", enrollproto.RenewRequest{CSR: csr}); r.StatusCode != http.StatusBadRequest {
			t.Fatalf("missing or reused key returned %d", r.StatusCode)
		}
	}
	newKey, nextReq := replacement(t)
	r1, b1 := h.postJSON(mtlsCli, RouteRenew, "", nextReq)
	if r1.StatusCode != http.StatusOK {
		t.Fatalf("first renewal = %d %s, want 200", r1.StatusCode, string(b1))
	}
	var renewed1 enrollproto.RenewResponse
	_ = json.Unmarshal(b1, &renewed1)
	if !renewed1.Renewed || renewed1.PrincipalID != enrolled.PrincipalID || renewed1.Name != enrolled.Name {
		t.Fatalf("unexpected renewed1: %+v", renewed1)
	}
	if rev := h.svc.store.Inspect().Revision; rev != revBeforeRenew+1 {
		t.Fatalf("expected one durable stage (%d -> %d)", revBeforeRenew, rev)
	}

	// Older unexpired cert for the same key and CN remains valid on /test/whoami
	// (so a lost renewal reply never strands the identity).
	if whoResp, err := mtlsCli.Get(h.origin.Canonical + "/test/whoami"); err != nil {
		t.Fatal(err)
	} else {
		whoBody, _ := io.ReadAll(whoResp.Body)
		_ = whoResp.Body.Close()
		if whoResp.StatusCode != http.StatusOK || !strings.Contains(string(whoBody), enrolled.PrincipalID) {
			t.Fatalf("older unexpired leaf whoami = %d %s, want 200 with same PrincipalID", whoResp.StatusCode, string(whoBody))
		}
	}

	// Immediate second renewal (1m later, still within renewal throttle) MUST be blocked with 429!
	h.clk.Advance(time.Minute)
	ccGen2 := makeTLSCertFromPEM(t, renewed1.Certificate, newKey)
	cliGen2 := h.httpClient(&ccGen2)
	defer cliGen2.CloseIdleConnections()
	_, third := replacement(t)
	rThrottle, bThrottle := h.postJSON(cliGen2, RouteRenew, "", third)
	if rThrottle.StatusCode != http.StatusTooManyRequests || rThrottle.Header.Get("Retry-After") == "" {
		t.Fatalf("rapid renewal = %d Retry-After=%q %s, want 429", rThrottle.StatusCode, rThrottle.Header.Get("Retry-After"), string(bThrottle))
	}

	if h.svc.CheckLeaf(cc.Leaf) == nil || h.svc.CheckLeaf(ccGen2.Leaf) != nil {
		t.Fatal("handshake allowlist did not switch")
	}
	if r, _ := h.postJSON(mtlsCli, RouteRenew, "", third); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("retired key renewal returned %d", r.StatusCode)
	}
	// 2. Signed renewal crossing original leaf expiry AFTER signing MUST fail with 401 and NO cert!
	gen2NotAfter, _ := time.Parse(time.RFC3339Nano, renewed1.NotAfter)
	h.clk.Set(gen2NotAfter.Add(-10 * time.Second))
	expEntered, expRelease := h.pauseLocked(&h.svc.afterSignHook)
	expCh := make(chan renewResult, 1)
	go func() {
		r, b := h.postJSON(cliGen2, RouteRenew, "", third)
		expCh <- renewResult{r.StatusCode, b}
	}()
	<-expEntered
	// Advance clock PAST gen2NotAfter AFTER signing!
	h.clk.Set(gen2NotAfter.Add(time.Second))
	close(expRelease)
	expRes := <-expCh
	if expRes.status != http.StatusUnauthorized || strings.Contains(string(expRes.body), "BEGIN CERTIFICATE") {
		t.Fatalf("renewal crossing original leaf expiry post-sign = %d %s, want 401 without cert", expRes.status, string(expRes.body))
	}

	// 3. True last-day (day 29 + 6h) end-of-enrollment no-op AFTER consuming the renewal throttle!
	h.clk.Set(base.Add(time.Minute))
	privLast, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	csrLast, _ := agentpki.CreateCSR(privLast)
	respLast, rawLast := h.postJSON(anonCli, RouteEnroll, tok, enrollproto.EnrollRequest{Origin: h.origin.Canonical, CSR: string(csrLast)})
	if respLast.StatusCode != http.StatusOK {
		t.Fatalf("enroll lastday = %d %s", respLast.StatusCode, string(rawLast))
	}
	var enrLast enrollproto.EnrollResponse
	_ = json.Unmarshal(rawLast, &enrLast)
	curCC := makeTLSCertFromPEM(t, enrLast.Certificate, privLast)
	enrLastBase := base.Add(time.Minute)
	for _, offset := range []time.Duration{
		6 * 24 * time.Hour,
		12 * 24 * time.Hour,
		18 * 24 * time.Hour,
		22*24*time.Hour + 12*time.Hour,
		29*24*time.Hour + 6*time.Hour,
	} {
		h.clk.Set(enrLastBase.Add(offset))
		c := h.httpClient(&curCC)
		key, req := replacement(t)
		r, b := h.postJSON(c, RouteRenew, "", req)
		c.CloseIdleConnections()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("offset %v renew = %d %s", offset, r.StatusCode, string(b))
		}
		var rr enrollproto.RenewResponse
		_ = json.Unmarshal(b, &rr)
		if !rr.Renewed {
			t.Fatalf("offset %v renew unexpectedly no-op: %+v", offset, rr)
		}
		curCC = makeTLSCertFromPEM(t, rr.Certificate, key)
	}
	h.clk.Advance(time.Minute)
	cliLastDay := h.httpClient(&curCC)
	defer cliLastDay.CloseIdleConnections()
	rNoop, bNoop := h.postJSON(cliLastDay, RouteRenew, "", nil)
	if rNoop.StatusCode != http.StatusOK {
		t.Fatalf("last-day no-op after throttle = %d %s, want 200", rNoop.StatusCode, string(bNoop))
	}
	var rrNoop enrollproto.RenewResponse
	_ = json.Unmarshal(bNoop, &rrNoop)
	if rrNoop.Renewed || rrNoop.Certificate != "" || rrNoop.EnrollmentExpiresAt != enrLast.EnrollmentExpiresAt {
		t.Fatalf("unexpected last-day no-op: %+v", rrNoop)
	}

	// 4. Delayed no-op renewal crossing leaf expiry MUST also fail!
	lastNotAfter, _ := time.Parse(time.RFC3339Nano, rrNoop.NotAfter)
	h.clk.Set(lastNotAfter.Add(-5 * time.Second))
	noopEntered, noopRelease := h.pauseLocked(&h.svc.afterSignHook)
	noopCh := make(chan renewResult, 1)
	go func() {
		r, b := h.postJSON(cliLastDay, RouteRenew, "", nil)
		noopCh <- renewResult{r.StatusCode, b}
	}()
	<-noopEntered
	h.clk.Set(lastNotAfter.Add(time.Second))
	close(noopRelease)
	noopRes := <-noopCh
	if noopRes.status != http.StatusUnauthorized {
		t.Fatalf("no-op renewal crossing expiry = %d %s, want 401", noopRes.status, string(noopRes.body))
	}
}

func TestCutoffSameSecondKeepAliveVerifiedReuseTokenRotationAndLock(t *testing.T) {
	base := time.Date(2026, 6, 1, 12, 0, 0, 500_000_000, time.UTC)
	h := newEnrollHarness(t, base)
	defer h.close()

	tok1 := "gwc_cutoff_token_v1_0001______________________A"
	tok2 := "gwc_cutoff_token_v2_0002______________________A"
	ai := &config.AgentIdentityConfig{
		CACert:       string(h.ca.CertPEM),
		CAKey:        string(h.ca.KeyPEM),
		NameStateDir: h.dir,
		NamespaceID:  h.nsID,
	}
	if err := h.svc.Unlock(RuntimeConfig{
		Clients:       map[string]config.ClientConfig{"client-a": {TokenHash: config.HashClientToken(tok1)}},
		AgentIdentity: ai,
	}); err != nil {
		t.Fatal(err)
	}

	anonCli := h.httpClient(nil)
	defer anonCli.CloseIdleConnections()

	enrollOne := func(tok string) (enrollproto.EnrollResponse, tls.Certificate) {
		priv, _ := mldsa.GenerateKey(mldsa.MLDSA65())
		csrPEM, _ := agentpki.CreateCSR(priv)
		resp, raw := h.postJSON(anonCli, RouteEnroll, tok, enrollproto.EnrollRequest{Origin: h.origin.Canonical, CSR: string(csrPEM)})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("enroll failed: %d %s", resp.StatusCode, string(raw))
		}
		var out enrollproto.EnrollResponse
		_ = json.Unmarshal(raw, &out)
		return out, makeTLSCertFromPEM(t, out.Certificate, priv)
	}

	_, cc1 := enrollOne(tok1)
	h.clk.Set(base.Add(1 * time.Nanosecond))
	_, cc2 := enrollOne(tok1)

	keepAlive1 := h.httpClient(&cc1)
	defer keepAlive1.CloseIdleConnections()
	keepAlive2 := h.httpClient(&cc2)
	defer keepAlive2.CloseIdleConnections()

	checkWhoami := func(cli *http.Client, expectReused bool) (int, string) {
		var reused atomic.Bool
		trace := &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) { reused.Store(info.Reused) },
		}
		req, _ := http.NewRequestWithContext(httptrace.WithClientTrace(context.Background(), trace), http.MethodGet, h.origin.Canonical+"/test/whoami", nil)
		resp, err := cli.Do(req)
		if err != nil {
			t.Fatalf("GET /test/whoami: %v", err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if expectReused && !reused.Load() {
			t.Fatalf("expected reused keep-alive connection, got fresh connection")
		}
		return resp.StatusCode, string(b)
	}

	if code, body := checkWhoami(keepAlive1, false); code != http.StatusOK {
		t.Fatalf("initial keepAlive1 = %d %s", code, body)
	}
	if code, body := checkWhoami(keepAlive2, false); code != http.StatusOK {
		t.Fatalf("initial keepAlive2 = %d %s", code, body)
	}

	// Token rotation alone preserves existing identities on reused connection!
	if err := h.svc.Reload(RuntimeConfig{
		Clients:       map[string]config.ClientConfig{"client-a": {TokenHash: config.HashClientToken(tok2)}},
		AgentIdentity: ai,
	}); err != nil {
		t.Fatal(err)
	}
	if code, body := checkWhoami(keepAlive1, true); code != http.StatusOK {
		t.Fatalf("keepAlive1 failed after token rotation: %d %s", code, body)
	}

	// Same-second cutoff at exact watermark (.500000001Z).
	cutoffTime := base.Add(1 * time.Nanosecond)
	if err := h.svc.Reload(RuntimeConfig{
		Clients: map[string]config.ClientConfig{
			"client-a": {
				TokenHash:           config.HashClientToken(tok2),
				IdentitiesNotBefore: config.NewUTCTimestamp(cutoffTime),
			},
		},
		AgentIdentity: ai,
	}); err != nil {
		t.Fatal(err)
	}
	// Assert ACTUAL reused keep-alive connections reject BOTH < cutoff and == cutoff!
	if code, body := checkWhoami(keepAlive1, true); code != http.StatusForbidden {
		t.Fatalf("keepAlive1 (< cutoff) = %d %s, want 403", code, body)
	}
	if code, body := checkWhoami(keepAlive2, true); code != http.StatusForbidden {
		t.Fatalf("keepAlive2 (== cutoff) = %d %s, want 403", code, body)
	}

	// Enroll at cutoff+1ns succeeds; then Lock() rejects reused keep-alive with 503.
	h.clk.Set(cutoffTime.Add(1 * time.Nanosecond))
	_, cc3 := enrollOne(tok2)
	keepAlive3 := h.httpClient(&cc3)
	defer keepAlive3.CloseIdleConnections()
	if code, body := checkWhoami(keepAlive3, false); code != http.StatusOK {
		t.Fatalf("keepAlive3 = %d %s", code, body)
	}
	h.svc.Lock()
	if code, body := checkWhoami(keepAlive3, true); code != http.StatusServiceUnavailable {
		t.Fatalf("keepAlive3 while locked = %d %s, want 503", code, body)
	}
}

func TestEmergencyLockDuringReloadCheckBodyRaceAndSameKeySubjectCheck(t *testing.T) {
	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	h := newEnrollHarness(t, base)
	defer h.close()

	tok := "gwc_lifecycle_token_0001______________________A"
	ai := &config.AgentIdentityConfig{
		CACert:       string(h.ca.CertPEM),
		CAKey:        string(h.ca.KeyPEM),
		NameStateDir: h.dir,
		NamespaceID:  h.nsID,
	}
	if err := h.svc.Unlock(RuntimeConfig{
		Clients:       map[string]config.ClientConfig{"client-a": {TokenHash: config.HashClientToken(tok)}},
		AgentIdentity: ai,
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Same-SPKI CA reload with altered subject MUST be rejected!
	alteredKey := h.ca.Key
	spki, _ := x509.MarshalPKIXPublicKey(alteredKey.PublicKey())
	_ = spki
	altSerial, _ := agentpki.RandomSerial128()
	altTmpl := &x509.Certificate{
		SerialNumber:                altSerial,
		Subject:                     pkix.Name{CommonName: "DIFFERENT-SUBJECT-CA"},
		NotBefore:                   base.Add(-time.Minute),
		NotAfter:                    base.Add(365 * 24 * time.Hour),
		KeyUsage:                    x509.KeyUsageCertSign,
		ExtKeyUsage:                 []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLen:                  0,
		MaxPathLenZero:              true,
		SubjectKeyId:                h.ca.Cert.SubjectKeyId,
		AuthorityKeyId:              h.ca.Cert.AuthorityKeyId,
		SignatureAlgorithm:          x509.MLDSA65,
		PermittedDNSDomainsCritical: true,
		ExcludedDNSDomains:          []string{""},
		ExcludedEmailAddresses:      []string{""},
		ExcludedIPRanges: []*net.IPNet{
			{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)},
			{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
		},
	}
	altDER, err := x509.CreateCertificate(rand.Reader, altTmpl, altTmpl, alteredKey.PublicKey(), alteredKey)
	if err != nil {
		t.Fatal(err)
	}
	altPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: altDER})
	if err := h.svc.Reload(RuntimeConfig{
		Clients: map[string]config.ClientConfig{"client-a": {TokenHash: config.HashClientToken(tok)}},
		AgentIdentity: &config.AgentIdentityConfig{
			CACert:       string(altPEM),
			CAKey:        string(h.ca.KeyPEM),
			NameStateDir: h.dir,
			NamespaceID:  h.nsID,
		},
	}); err == nil {
		t.Fatal("Reload accepted same-SPKI CA with altered subject")
	}

	// 2. /enroll/check paused after decoding body while Reload rotates token -> rejected at publication!
	chkEntered := make(chan struct{})
	chkRelease := make(chan struct{})
	h.svc.afterCheckDecodeHook = func(context.Context) {
		close(chkEntered)
		<-chkRelease
	}
	cli := h.httpClient(nil)
	defer cli.CloseIdleConnections()
	chkStatus := make(chan int, 1)
	go func() {
		r, _ := h.postJSON(cli, RouteEnrollCheck, tok, enrollproto.CheckRequest{Origin: h.origin.Canonical})
		chkStatus <- r.StatusCode
	}()
	<-chkEntered
	if err := h.svc.Reload(RuntimeConfig{
		Clients:       map[string]config.ClientConfig{"client-a": {TokenHash: config.HashClientToken("gwc_rotated_tok_0002__________________________A")}},
		AgentIdentity: ai,
	}); err != nil {
		t.Fatal(err)
	}
	h.svc.afterCheckDecodeHook = nil
	close(chkRelease)
	if code := <-chkStatus; code != http.StatusConflict {
		t.Fatalf("paused /enroll/check after reload = %d, want 409 config_changed", code)
	}

	// 3. Emergency Lock() while Reload() is waiting before storage commit MUST NOT be undone!
	reloadPaused := make(chan struct{})
	reloadContinue := make(chan struct{})
	h.svc.beforeCommitHook = func() {
		close(reloadPaused)
		<-reloadContinue
	}
	reloadErrCh := make(chan error, 1)
	go func() {
		reloadErrCh <- h.svc.Reload(RuntimeConfig{
			Clients:       map[string]config.ClientConfig{"client-a": {TokenHash: config.HashClientToken("gwc_rotated_tok_0003__________________________A")}},
			AgentIdentity: ai,
		})
	}()
	<-reloadPaused
	h.svc.Lock()
	h.svc.beforeCommitHook = nil
	close(reloadContinue)

	if err := <-reloadErrCh; !errors.Is(err, ErrLocked) {
		t.Fatalf("Reload after emergency Lock = %v, want ErrLocked", err)
	}
	// 4. Same-key CA altered subject MUST ALSO be rejected across Lock() -> Unlock()!
	if err := h.svc.Unlock(RuntimeConfig{
		Clients: map[string]config.ClientConfig{"client-a": {TokenHash: config.HashClientToken("gwc_rotated_tok_0003__________________________A")}},
		AgentIdentity: &config.AgentIdentityConfig{
			CACert:       string(altPEM),
			CAKey:        string(h.ca.KeyPEM),
			NameStateDir: h.dir,
			NamespaceID:  h.nsID,
		},
	}); err == nil {
		t.Fatal("Unlock accepted same-SPKI CA with altered subject after Lock()")
	}
	if !h.svc.IsLocked() {
		t.Fatal("service should remain locked after rejected altered-subject Unlock")
	}
}

func TestUnlockRecoveredGatingForFencedAndRestoredStore(t *testing.T) {
	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	dir := filepath.Join(t.TempDir(), "rec-names")
	initRep, err := namestore.Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := agentpki.GenerateCA("gw client CA", base, 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	// Place a persistent fenced marker on disk (simulating crash after uncertain I/O).
	if err := os.WriteFile(filepath.Join(dir, namestore.FencedFilename), []byte("fenced: test\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	rc := RuntimeConfig{
		Clients: map[string]config.ClientConfig{"client-a": {TokenHash: config.HashClientToken("gwc_rec_tok_0001______________________________A")}},
		AgentIdentity: &config.AgentIdentityConfig{
			CACert:       string(ca.CertPEM),
			CAKey:        string(ca.KeyPEM),
			NameStateDir: dir,
			NamespaceID:  initRep.NamespaceID,
		},
	}

	svc := NewService(WithClock(func() time.Time { return base }))
	defer svc.Close()

	// 1. Ordinary Unlock without checkpoint proof MUST fail while fenced!
	if err := svc.Unlock(rc); !errors.Is(err, namestore.ErrFenced) {
		t.Fatalf("Unlock on fenced store = %v, want ErrFenced", err)
	}
	if !svc.IsLocked() {
		t.Fatal("service should remain locked after refused Unlock")
	}

	// 2. UnlockRecovered with partial or stale checkpoint MUST fail!
	if err := svc.UnlockRecovered(rc, namestore.Checkpoint{NamespaceID: initRep.NamespaceID}); !errors.Is(err, namestore.ErrCheckpointMismatch) {
		t.Fatalf("UnlockRecovered partial = %v, want ErrCheckpointMismatch", err)
	}
	if err := svc.UnlockRecovered(rc, namestore.Checkpoint{
		NamespaceID: initRep.NamespaceID,
		Revision:    99,
		HasRevision: true,
		SHA256:      initRep.SHA256,
	}); !errors.Is(err, namestore.ErrCheckpointMismatch) {
		t.Fatalf("UnlockRecovered stale rev = %v, want ErrCheckpointMismatch", err)
	}

	// 3. UnlockRecovered with exact verified checkpoint activates cleanly under retained flock!
	if err := svc.UnlockRecovered(rc, namestore.Checkpoint{
		NamespaceID: initRep.NamespaceID,
		Revision:    initRep.Revision,
		HasRevision: true,
		SHA256:      initRep.SHA256,
	}); err != nil {
		t.Fatalf("UnlockRecovered valid checkpoint: %v", err)
	}
	if svc.IsLocked() {
		t.Fatal("service still locked after verified UnlockRecovered")
	}

	// 4. Retained-handle recovery after Lock(): UnlockRecovered MUST still verify all three checkpoint fields!
	curRep := svc.store.Inspect()
	svc.Lock()
	if err := svc.UnlockRecovered(rc, namestore.Checkpoint{NamespaceID: curRep.NamespaceID}); !errors.Is(err, namestore.ErrCheckpointMismatch) {
		t.Fatalf("retained UnlockRecovered partial = %v, want ErrCheckpointMismatch", err)
	}
	if err := svc.UnlockRecovered(rc, namestore.Checkpoint{
		NamespaceID: curRep.NamespaceID,
		Revision:    curRep.Revision,
		HasRevision: true,
		SHA256:      "sha256:" + strings.Repeat("0", 64),
	}); !errors.Is(err, namestore.ErrCheckpointMismatch) {
		t.Fatalf("retained UnlockRecovered bad sha256 = %v, want ErrCheckpointMismatch", err)
	}
	if err := svc.UnlockRecovered(rc, namestore.Checkpoint{
		NamespaceID: curRep.NamespaceID,
		Revision:    curRep.Revision,
		HasRevision: true,
		SHA256:      curRep.SHA256,
	}); err != nil {
		t.Fatalf("retained UnlockRecovered valid checkpoint: %v", err)
	}

	// 5. Retained-handle fencing: if the dirty fence marker already exists on disk during a write,
	//    the service MUST immediately lock itself and return ErrFenced (surviving restart),
	//    ordinary Unlock MUST fail with ErrFenced, wrong UnlockRecovered MUST fail,
	//    and UnlockRecovered with the exact verified checkpoint clears the fence!
	if err := os.WriteFile(filepath.Join(dir, namestore.FencedFilename), []byte("dirty\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rcAdded := RuntimeConfig{
		Clients: map[string]config.ClientConfig{
			"client-a": {TokenHash: config.HashClientToken("gwc_rec_tok_0001______________________________A")},
			"client-b": {TokenHash: config.HashClientToken("gwc_rec_tok_0002______________________________A")},
		},
		AgentIdentity: rc.AgentIdentity,
	}
	reloadFenceErr := svc.Reload(rcAdded)
	if !errors.Is(reloadFenceErr, namestore.ErrFenced) {
		t.Fatalf("Reload with dirty marker on disk = %v, want ErrFenced", reloadFenceErr)
	}
	if !svc.store.IsFenced() {
		t.Fatal("retained store should be fenced after failed write")
	}
	if !svc.IsLocked() {
		t.Fatal("service must immediately fail closed (locked) when Reload fences the store")
	}
	// Verify private CA signing key was released upon locking while public cert is retained.
	svc.mu.Lock()
	caAfterLock := svc.state.ca
	pubCertAfterLock := svc.lastIssuerCert
	svc.mu.Unlock()
	if caAfterLock != nil || pubCertAfterLock == nil {
		t.Fatalf("after lock: state.ca=%v lastIssuerCert=%v, want nil and non-nil public cert", caAfterLock, pubCertAfterLock)
	}

	fencedRep := svc.store.Inspect()
	if err := svc.Unlock(rc); !errors.Is(err, namestore.ErrFenced) {
		t.Fatalf("ordinary Unlock on fenced retained store = %v, want ErrFenced", err)
	}
	if err := svc.UnlockRecovered(rc, namestore.Checkpoint{
		NamespaceID: fencedRep.NamespaceID,
		Revision:    fencedRep.Revision + 1,
		HasRevision: true,
		SHA256:      fencedRep.SHA256,
	}); !errors.Is(err, namestore.ErrCheckpointMismatch) {
		t.Fatalf("wrong UnlockRecovered on fenced retained store = %v, want ErrCheckpointMismatch", err)
	}
	if err := svc.UnlockRecovered(rc, namestore.Checkpoint{
		NamespaceID: fencedRep.NamespaceID,
		Revision:    fencedRep.Revision,
		HasRevision: true,
		SHA256:      fencedRep.SHA256,
	}); err != nil {
		t.Fatalf("valid UnlockRecovered on fenced retained store failed: %v", err)
	}
	if svc.store.IsFenced() || svc.IsLocked() {
		t.Fatalf("expected unfenced unlocked service after retained recovery, fenced=%v locked=%v", svc.store.IsFenced(), svc.IsLocked())
	}

	// Test maxTrackedRenew hard table bound (protects live cooldowns and reclaims at 1h).
	svc.mu.Lock()
	svc.maxTrackedRenew = 1
	ok1, _ := svc.checkRenewThrottleLocked("p1", base)
	svc.renewLast["p1"] = base
	ok2, _ := svc.checkRenewThrottleLocked("p2", base.Add(time.Minute))
	ok3, _ := svc.checkRenewThrottleLocked("p2", base.Add(time.Hour+time.Second))
	svc.mu.Unlock()
	if !ok1 || ok2 || !ok3 {
		t.Fatalf("maxTrackedRenew bound check = (%v, %v, %v), want (true, false, true)", ok1, ok2, ok3)
	}
}

func TestDelayedEnrollFencedAcrossIssuerRetirementAndRestartOnly(t *testing.T) {
	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	h := newEnrollHarness(t, base)
	defer h.close()

	tok := "gwc_fence_enroll_0001_________________________A"
	ai1 := &config.AgentIdentityConfig{
		CACert:       string(h.ca.CertPEM),
		CAKey:        string(h.ca.KeyPEM),
		NameStateDir: h.dir,
		NamespaceID:  h.nsID,
	}
	if err := h.svc.Unlock(RuntimeConfig{
		Clients:       map[string]config.ClientConfig{"client-a": {TokenHash: config.HashClientToken(tok)}},
		AgentIdentity: ai1,
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Enrollment paused after body/CSR decode while Reload rotates CA -> rejected with 409 before reserving!
	entered := make(chan struct{})
	release := make(chan struct{})
	h.svc.afterEnrollDecodeHook = func(context.Context) {
		close(entered)
		<-release
	}
	priv, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	csrPEM, _ := agentpki.CreateCSR(priv)
	cli := h.httpClient(nil)
	defer cli.CloseIdleConnections()

	type resT struct {
		status int
		body   string
	}
	ch := make(chan resT, 1)
	go func() {
		r, b := h.postJSON(cli, RouteEnroll, tok, enrollproto.EnrollRequest{Origin: h.origin.Canonical, CSR: string(csrPEM)})
		ch <- resT{r.StatusCode, string(b)}
	}()
	<-entered

	ca2, err := agentpki.GenerateCA("gw client CA", base, 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.svc.Reload(RuntimeConfig{
		Clients: map[string]config.ClientConfig{"client-a": {TokenHash: config.HashClientToken(tok)}},
		AgentIdentity: &config.AgentIdentityConfig{
			CACert:       string(ca2.CertPEM),
			CAKey:        string(ca2.KeyPEM),
			NameStateDir: h.dir,
			NamespaceID:  h.nsID,
		},
	}); err != nil {
		t.Fatal(err)
	}
	h.svc.afterEnrollDecodeHook = nil
	close(release)

	got := <-ch
	if got.status != http.StatusConflict || strings.Contains(got.body, "BEGIN CERTIFICATE") {
		t.Fatalf("delayed enroll across CA rotation = %d %s, want 409 without cert", got.status, got.body)
	}

	// 2. Enrollment whose issued cert expires during persistence (after Reserve) burns fenced
	//    and refuses delivery; next enroll gets fenced-2.
	expEntered, expRelease := h.pauseLocked(&h.svc.afterPersistHook)
	ch2 := make(chan resT, 1)
	go func() {
		r, b := h.postJSON(cli, RouteEnroll, tok, enrollproto.EnrollRequest{Origin: h.origin.Canonical, CSR: string(csrPEM)})
		ch2 <- resT{r.StatusCode, string(b)}
	}()
	<-expEntered
	h.clk.Advance(8 * 24 * time.Hour) // past 7-day leaf NotAfter
	close(expRelease)
	got2 := <-ch2
	if got2.status != http.StatusServiceUnavailable || strings.Contains(got2.body, "BEGIN CERTIFICATE") {
		t.Fatalf("enroll expired during persistence = %d %s, want 503 without cert", got2.status, got2.body)
	}

	h.clk.Advance(time.Millisecond)
	r2, b2 := h.postJSON(cli, RouteEnroll, tok, enrollproto.EnrollRequest{Origin: h.origin.Canonical, CSR: string(csrPEM)})
	if r2.StatusCode != http.StatusOK {
		t.Fatalf("enroll after burned reservation = %d %s", r2.StatusCode, string(b2))
	}
	var e2 enrollproto.EnrollResponse
	_ = json.Unmarshal(b2, &e2)
	if e2.Name != "agent-2" {
		t.Fatalf("expected burned reservation (want agent-2), got %q", e2.Name)
	}

	// Changing name_state_dir on Reload fails with ErrRestartRequired.
	if err := h.svc.Reload(RuntimeConfig{
		Clients: map[string]config.ClientConfig{"client-a": {TokenHash: config.HashClientToken(tok)}},
		AgentIdentity: &config.AgentIdentityConfig{
			CACert:       string(ca2.CertPEM),
			CAKey:        string(ca2.KeyPEM),
			NameStateDir: "/var/lib/baxter/other-dir",
			NamespaceID:  h.nsID,
		},
	}); !errors.Is(err, ErrRestartRequired) {
		t.Fatalf("Reload changing name_state_dir = %v, want ErrRestartRequired", err)
	}
}

func TestLoweredMaxIdentityAgeImmediatelyRejectsExistingIdentity(t *testing.T) {
	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	h := newEnrollHarness(t, base)
	defer h.close()

	tok := "gwc_max_age_tok_0001__________________________A"
	ai30d := &config.AgentIdentityConfig{
		CACert:         string(h.ca.CertPEM),
		CAKey:          string(h.ca.KeyPEM),
		NameStateDir:   h.dir,
		NamespaceID:    h.nsID,
		CertLifetime:   config.Duration(7 * 24 * time.Hour),
		MaxIdentityAge: config.Duration(30 * 24 * time.Hour),
	}
	if err := h.svc.Unlock(RuntimeConfig{
		Clients:       map[string]config.ClientConfig{"client-a": {TokenHash: config.HashClientToken(tok)}},
		AgentIdentity: ai30d,
	}); err != nil {
		t.Fatal(err)
	}

	priv, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	csrPEM, _ := agentpki.CreateCSR(priv)
	anonCli := h.httpClient(nil)
	defer anonCli.CloseIdleConnections()
	resp, raw := h.postJSON(anonCli, RouteEnroll, tok, enrollproto.EnrollRequest{Origin: h.origin.Canonical, CSR: string(csrPEM)})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("enroll = %d %s", resp.StatusCode, string(raw))
	}
	var e1 enrollproto.EnrollResponse
	_ = json.Unmarshal(raw, &e1)
	cc := makeTLSCertFromPEM(t, e1.Certificate, priv)
	mtlsCli := h.httpClient(&cc)
	defer mtlsCli.CloseIdleConnections()

	// Advance 3 days (leaf still valid for 4 more days, 30d max age still has 27 days left).
	h.clk.Advance(3 * 24 * time.Hour)
	if who, err := mtlsCli.Get(h.origin.Canonical + "/test/whoami"); err != nil || who.StatusCode != http.StatusOK {
		t.Fatalf("whoami at day 3 = err=%v resp=%v", err, who)
	} else {
		_ = who.Body.Close()
	}

	// Reload lowering max_identity_age to 48h (2 days) -> existing leaf at day 3 MUST be immediately rejected with 403 enrollment_expired!
	ai2d := &config.AgentIdentityConfig{
		CACert:         string(h.ca.CertPEM),
		CAKey:          string(h.ca.KeyPEM),
		NameStateDir:   h.dir,
		NamespaceID:    h.nsID,
		CertLifetime:   config.Duration(48 * time.Hour),
		MaxIdentityAge: config.Duration(48 * time.Hour),
	}
	if err := h.svc.Reload(RuntimeConfig{
		Clients:       map[string]config.ClientConfig{"client-a": {TokenHash: config.HashClientToken(tok)}},
		AgentIdentity: ai2d,
	}); err != nil {
		t.Fatal(err)
	}
	who2, err := mtlsCli.Get(h.origin.Canonical + "/test/whoami")
	if err != nil {
		t.Fatal(err)
	}
	b2, _ := io.ReadAll(who2.Body)
	_ = who2.Body.Close()
	if who2.StatusCode != http.StatusForbidden || !strings.Contains(string(b2), `"enrollment_expired"`) {
		t.Fatalf("whoami after lowered max_identity_age = %d %s, want 403 enrollment_expired", who2.StatusCode, string(b2))
	}
}

func TestNoOpRenewReloadAndLockNoDeadlockAndRejectedReloadConsistency(t *testing.T) {
	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	h := newEnrollHarness(t, base)
	defer h.close()

	tokA := "gwc_deadlock_alpha_0001_______________________A"
	tokB := "gwc_deadlock_beta_0002________________________A"
	ai := &config.AgentIdentityConfig{
		CACert:         string(h.ca.CertPEM),
		CAKey:          string(h.ca.KeyPEM),
		NameStateDir:   h.dir,
		NamespaceID:    h.nsID,
		CertLifetime:   config.Duration(7 * 24 * time.Hour),
		MaxIdentityAge: config.Duration(7 * 24 * time.Hour), // leaf immediately at ceiling -> no-op renewals
	}
	rcBoth := RuntimeConfig{
		Clients: map[string]config.ClientConfig{
			"alpha": {TokenHash: config.HashClientToken(tokA)},
			"beta":  {TokenHash: config.HashClientToken(tokB)},
		},
		AgentIdentity: ai,
	}
	if err := h.svc.Unlock(rcBoth); err != nil {
		t.Fatal(err)
	}

	priv, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	csrPEM, _ := agentpki.CreateCSR(priv)
	anonCli := h.httpClient(nil)
	defer anonCli.CloseIdleConnections()
	resp, raw := h.postJSON(anonCli, RouteEnroll, tokA, enrollproto.EnrollRequest{Origin: h.origin.Canonical, CSR: string(csrPEM)})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("enroll = %d %s", resp.StatusCode, string(raw))
	}
	var enr enrollproto.EnrollResponse
	_ = json.Unmarshal(raw, &enr)
	cc := makeTLSCertFromPEM(t, enr.Certificate, priv)

	// 1. Overlapping Reload that would REMOVE beta, interrupted by a winning Reload:
	//    the rejected Reload MUST NOT write a durable tombstone for beta!
	losingPaused := make(chan struct{})
	losingContinue := make(chan struct{})
	h.svc.beforeCommitHook = func() {
		close(losingPaused)
		<-losingContinue
	}
	losingErrCh := make(chan error, 1)
	go func() {
		losingErrCh <- h.svc.Reload(RuntimeConfig{
			Clients:       map[string]config.ClientConfig{"alpha": {TokenHash: config.HashClientToken(tokA)}},
			AgentIdentity: ai,
		})
	}()
	<-losingPaused
	h.svc.beforeCommitHook = nil
	// Winning reload keeps both alpha and beta (rotates beta token).
	tokB2 := "gwc_deadlock_beta_0003________________________A"
	rcWinning := RuntimeConfig{
		Clients: map[string]config.ClientConfig{
			"alpha": {TokenHash: config.HashClientToken(tokA)},
			"beta":  {TokenHash: config.HashClientToken(tokB2)},
		},
		AgentIdentity: ai,
	}
	if err := h.svc.Reload(rcWinning); err != nil {
		t.Fatalf("winning reload failed: %v", err)
	}
	close(losingContinue)
	if err := <-losingErrCh; !errors.Is(err, ErrConfigRetired) {
		t.Fatalf("losing reload = %v, want ErrConfigRetired", err)
	}
	// Verify beta was NOT durably tombstoned in namestore!
	ins := h.svc.store.Inspect()
	if ins.Clients["beta"].Removed {
		t.Fatal("rejected losing reload durably tombstoned beta!")
	}
	// Beta can still enroll cleanly!
	h.clk.Advance(time.Millisecond)
	rBeta, bBeta := h.postJSON(anonCli, RouteEnroll, tokB2, enrollproto.EnrollRequest{Origin: h.origin.Canonical, CSR: string(csrPEM)})
	if rBeta.StatusCode != http.StatusOK {
		t.Fatalf("beta enroll after rejected reload = %d %s, want 200", rBeta.StatusCode, string(bBeta))
	}

	// 2. Concurrent no-op renewals, Reloads, and Lock/Unlock under a hard timeout MUST NEVER deadlock!
	done := make(chan struct{})
	go func() {
		defer close(done)
		var wg sync.WaitGroup
		wg.Add(3)
		go func() {
			defer wg.Done()
			cli := h.httpClient(&cc)
			defer cli.CloseIdleConnections()
			for range 25 {
				req, _ := http.NewRequest(http.MethodPost, h.origin.Canonical+RouteRenew, nil)
				resp, err := cli.Do(req)
				if err == nil {
					_, _ = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
				}
			}
		}()
		go func() {
			defer wg.Done()
			for range 25 {
				_ = h.svc.Reload(rcWinning)
			}
		}()
		go func() {
			defer wg.Done()
			for range 10 {
				h.svc.Lock()
				_ = h.svc.Unlock(rcWinning)
			}
		}()
		wg.Wait()
	}()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("concurrent no-op renewals, reloads, and lock/unlock deadlocked!")
	}
}

func TestFailedCutoffCommitFailsClosedImmediately(t *testing.T) {
	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	h := newEnrollHarness(t, base)
	defer h.close()

	tok := "gwc_fail_closed_cutoff_0001___________________A"
	ai := &config.AgentIdentityConfig{
		CACert:       string(h.ca.CertPEM),
		CAKey:        string(h.ca.KeyPEM),
		NameStateDir: h.dir,
		NamespaceID:  h.nsID,
	}
	if err := h.svc.Unlock(RuntimeConfig{
		Clients:       map[string]config.ClientConfig{"client-a": {TokenHash: config.HashClientToken(tok)}},
		AgentIdentity: ai,
	}); err != nil {
		t.Fatal(err)
	}

	priv, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	csrPEM, _ := agentpki.CreateCSR(priv)
	anonCli := h.httpClient(nil)
	defer anonCli.CloseIdleConnections()

	resp, raw := h.postJSON(anonCli, RouteEnroll, tok, enrollproto.EnrollRequest{Origin: h.origin.Canonical, CSR: string(csrPEM)})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("enroll = %d %s", resp.StatusCode, string(raw))
	}
	var enr enrollproto.EnrollResponse
	_ = json.Unmarshal(raw, &enr)
	cc := makeTLSCertFromPEM(t, enr.Certificate, priv)
	mtlsCli := h.httpClient(&cc)
	defer mtlsCli.CloseIdleConnections()

	// Warm keep-alive mTLS connection succeeds before failed cutoff.
	if who, err := mtlsCli.Get(h.origin.Canonical + "/test/whoami"); err != nil || who.StatusCode != http.StatusOK {
		t.Fatalf("initial whoami = err=%v resp=%v", err, who)
	} else {
		_, _ = io.Copy(io.Discard, who.Body)
		_ = who.Body.Close()
	}

	// Make namespace dir read-only so advancing cutoff hits definite pre-mutation refusal (ErrWriteRefused).
	rcWithCutoff := RuntimeConfig{
		Clients: map[string]config.ClientConfig{
			"client-a": {
				TokenHash:           config.HashClientToken(tok),
				IdentitiesNotBefore: config.NewUTCTimestamp(base.Add(time.Second)),
			},
		},
		AgentIdentity: ai,
	}
	if err := os.Chmod(h.dir, 0o500); err != nil {
		t.Fatal(err)
	}
	reloadErr := h.svc.Reload(rcWithCutoff)
	_ = os.Chmod(h.dir, 0o700)
	if !errors.Is(reloadErr, namestore.ErrWriteRefused) || errors.Is(reloadErr, namestore.ErrFenced) {
		t.Fatalf("cutoff Reload on read-only dir = %v, want ErrWriteRefused (not ErrFenced)", reloadErr)
	}

	// WITHOUT calling Lock(), running service MUST lock itself and reject authorization,
	// check, enroll, and renew immediately!
	if !h.svc.IsLocked() {
		t.Fatal("service remained unlocked after refused cutoff Reload")
	}
	if h.svc.store.IsFenced() {
		t.Fatal("definite pre-mutation refusal must not claim restart-persistent ErrFenced")
	}
	if who, err := mtlsCli.Get(h.origin.Canonical + "/test/whoami"); err != nil {
		t.Fatal(err)
	} else {
		body, _ := io.ReadAll(who.Body)
		_ = who.Body.Close()
		if who.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("whoami after failed cutoff = %d %s, want 503", who.StatusCode, string(body))
		}
	}
	if r, b := h.postJSON(mtlsCli, RouteRenew, "", nil); r.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("renew after failed cutoff = %d %s, want 503", r.StatusCode, string(b))
	}
	if r, b := h.postJSON(anonCli, RouteEnrollCheck, tok, enrollproto.CheckRequest{Origin: h.origin.Canonical}); r.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("enroll/check after failed cutoff = %d %s, want 503", r.StatusCode, string(b))
	}
	if r, b := h.postJSON(anonCli, RouteEnroll, tok, enrollproto.EnrollRequest{Origin: h.origin.Canonical, CSR: string(csrPEM)}); r.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("enroll after failed cutoff = %d %s, want 503", r.StatusCode, string(b))
	}

	// Fresh process side: close writer, start a new Service with the config containing the
	// newer cutoff, and verify Unlock commits the cutoff BEFORE serving its very first request!
	if err := h.svc.Close(); err != nil {
		t.Fatal(err)
	}
	freshSvc := NewService(WithClock(h.clk.Now))
	defer freshSvc.Close()
	if err := freshSvc.Unlock(rcWithCutoff); err != nil {
		t.Fatalf("fresh Service Unlock with newer cutoff failed: %v", err)
	}
	firstReq := &http.Request{
		TLS: &tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{cc.Leaf},
			VerifiedChains:   [][]*x509.Certificate{{cc.Leaf, h.ca.Cert}},
		},
	}
	if _, apiErr := freshSvc.AuthenticateRequest(firstReq); apiErr == nil || apiErr.Status != http.StatusForbidden || apiErr.Code != errcode.ClientDisabled {
		t.Fatalf("fresh process first request for cut-off identity = %v, want 403 client_disabled", apiErr)
	}
}

func TestMaxIdentityAgeRaiseThenPruneLowerThenRenewAndIssuerTimeChecks(t *testing.T) {
	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	h := newEnrollHarness(t, base)
	defer h.close()

	tokA := "gwc_age_raise_alpha_0001______________________A"
	tokB := "gwc_age_raise_beta_0002_______________________A"
	clients := map[string]config.ClientConfig{
		"alpha": {TokenHash: config.HashClientToken(tokA)},
		"beta":  {TokenHash: config.HashClientToken(tokB)},
	}
	ai2d := &config.AgentIdentityConfig{
		CACert:         string(h.ca.CertPEM),
		CAKey:          string(h.ca.KeyPEM),
		NameStateDir:   h.dir,
		NamespaceID:    h.nsID,
		CertLifetime:   config.Duration(48 * time.Hour),
		MaxIdentityAge: config.Duration(48 * time.Hour),
	}
	if err := h.svc.Unlock(RuntimeConfig{Clients: clients, AgentIdentity: ai2d}); err != nil {
		t.Fatal(err)
	}

	privA, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	csrA, _ := agentpki.CreateCSR(privA)
	anonCli := h.httpClient(nil)
	defer anonCli.CloseIdleConnections()

	// 1. Enroll alpha under 2-day max_identity_age.
	resp, raw := h.postJSON(anonCli, RouteEnroll, tokA, enrollproto.EnrollRequest{Origin: h.origin.Canonical, CSR: string(csrA)})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("enroll alpha = %d %s", resp.StatusCode, string(raw))
	}
	var enrA enrollproto.EnrollResponse
	_ = json.Unmarshal(raw, &enrA)
	ccA1 := makeTLSCertFromPEM(t, enrA.Certificate, privA)

	// 2. Raise max_identity_age to 30 days and cert_lifetime to 7 days, then renew at +25h.
	ai30d := &config.AgentIdentityConfig{
		CACert:         string(h.ca.CertPEM),
		CAKey:          string(h.ca.KeyPEM),
		NameStateDir:   h.dir,
		NamespaceID:    h.nsID,
		CertLifetime:   config.Duration(7 * 24 * time.Hour),
		MaxIdentityAge: config.Duration(30 * 24 * time.Hour),
	}
	if err := h.svc.Reload(RuntimeConfig{Clients: clients, AgentIdentity: ai30d}); err != nil {
		t.Fatal(err)
	}
	h.clk.Set(base.Add(25 * time.Hour))
	cliA1 := h.httpClient(&ccA1)
	defer cliA1.CloseIdleConnections()
	keyA2, reqA2 := replacement(t)
	rRen, bRen := h.postJSON(cliA1, RouteRenew, "", reqA2)
	if rRen.StatusCode != http.StatusOK {
		t.Fatalf("renew alpha after raising max_identity_age = %d %s", rRen.StatusCode, string(bRen))
	}
	var renA enrollproto.RenewResponse
	_ = json.Unmarshal(bRen, &renA)
	if !renA.Renewed {
		t.Fatalf("expected renewed leaf, got %+v", renA)
	}
	ccA2 := makeTLSCertFromPEM(t, renA.Certificate, keyA2)
	cliA2 := h.httpClient(&ccA2)
	defer cliA2.CloseIdleConnections()

	// 3. Advance to day 3 (past the original 2-day max_identity_age!), perform an unrelated
	//    enrollment, and verify alpha's record is retained and STILL gets HTTP 200!
	h.clk.Set(base.Add(72 * time.Hour))
	privB, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	csrB, _ := agentpki.CreateCSR(privB)
	if rB, bB := h.postJSON(anonCli, RouteEnroll, tokB, enrollproto.EnrollRequest{Origin: h.origin.Canonical, CSR: string(csrB)}); rB.StatusCode != http.StatusOK {
		t.Fatalf("unrelated beta enroll = %d %s", rB.StatusCode, string(bB))
	}
	if who, err := cliA2.Get(h.origin.Canonical + "/test/whoami"); err != nil || who.StatusCode != http.StatusOK {
		t.Fatalf("alpha whoami after unrelated enroll on day 3 = err=%v resp=%v", err, who)
	} else {
		_ = who.Body.Close()
	}

	// 4. Restart Service on the same name_state_dir under 30d max-identity-age: alpha MUST STILL authenticate!
	if err := h.svc.Close(); err != nil {
		t.Fatal(err)
	}
	svcRestart := NewService(WithClock(h.clk.Now))
	defer svcRestart.Close()
	if err := svcRestart.Unlock(RuntimeConfig{Clients: clients, AgentIdentity: ai30d}); err != nil {
		t.Fatalf("Unlock restarted service: %v", err)
	}
	fakeReq := &http.Request{
		TLS: &tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{ccA2.Leaf},
			VerifiedChains:   [][]*x509.Certificate{{ccA2.Leaf, h.ca.Cert}},
		},
	}
	if p, apiErr := svcRestart.AuthenticateRequest(fakeReq); apiErr != nil || p.ID() != enrA.PrincipalID {
		t.Fatalf("AuthenticateRequest after restart = (%+v, %v), want %s", p, apiErr, enrA.PrincipalID)
	}

	// 5. Lower max_identity_age back to 48h -> alpha MUST be immediately rejected on BOTH auth AND renew!
	if err := svcRestart.Reload(RuntimeConfig{Clients: clients, AgentIdentity: ai2d}); err != nil {
		t.Fatal(err)
	}
	if _, apiErr := svcRestart.AuthenticateRequest(fakeReq); apiErr == nil || apiErr.Status != http.StatusForbidden || apiErr.Code != errcode.EnrollmentExpired {
		t.Fatalf("AuthenticateRequest after lowering max_identity_age = %v, want 403 enrollment_expired", apiErr)
	}
	rec := &responseRecorder{header: make(http.Header)}
	renewReq := fakeReq.Clone(context.Background())
	renewReq.Method = http.MethodPost
	svcRestart.ServeRenew(rec, renewReq)
	if rec.code != http.StatusForbidden || !strings.Contains(rec.body.String(), `"enrollment_expired"`) {
		t.Fatalf("ServeRenew after lowering max_identity_age = %d %s, want 403 enrollment_expired", rec.code, rec.body.String())
	}

	// 6. Lower-then-restore round trip WITH an unrelated enrollment while the lower limit is active
	//    (below the compaction threshold so enrA survives compaction): restoring max_identity_age
	//    to 30d restores authentication for that surviving binding.
	h.clk.Advance(time.Second)
	privC, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	csrC, _ := agentpki.CreateCSR(privC)
	unrelBody, _ := json.Marshal(enrollproto.EnrollRequest{Origin: h.origin.Canonical, CSR: string(csrC)})
	unrelRec := &responseRecorder{header: make(http.Header)}
	unrelReq, _ := http.NewRequest(http.MethodPost, RouteEnroll, bytes.NewReader(unrelBody))
	unrelReq.Header.Set("Authorization", "Bearer "+tokB)
	svcRestart.ServeEnroll(unrelRec, unrelReq)
	if unrelRec.code != http.StatusOK {
		t.Fatalf("unrelated enroll while max_identity_age lowered = %d %s", unrelRec.code, unrelRec.body.String())
	}
	// Restore max_identity_age back to 30 days and reopen on a fresh Service!
	if err := svcRestart.Reload(RuntimeConfig{Clients: clients, AgentIdentity: ai30d}); err != nil {
		t.Fatal(err)
	}
	if p, apiErr := svcRestart.AuthenticateRequest(fakeReq); apiErr != nil || p.ID() != enrA.PrincipalID {
		t.Fatalf("AuthenticateRequest after lower->unrelated-enroll->restore = (%+v, %v), want %s", p, apiErr, enrA.PrincipalID)
	}
	if err := svcRestart.Close(); err != nil {
		t.Fatal(err)
	}
	svcReopen := NewService(WithClock(h.clk.Now))
	defer svcReopen.Close()
	if err := svcReopen.Unlock(RuntimeConfig{Clients: clients, AgentIdentity: ai30d}); err != nil {
		t.Fatal(err)
	}
	if p, apiErr := svcReopen.AuthenticateRequest(fakeReq); apiErr != nil || p.ID() != enrA.PrincipalID {
		t.Fatalf("AuthenticateRequest after lower->unrelated-enroll->restore+reopen = (%+v, %v), want %s", p, apiErr, enrA.PrincipalID)
	}

	// 7. Expired CA: /gw/v1/enroll/check MUST return 503 issuer_unavailable (never advertise expired CA!).
	h.clk.Set(h.ca.Cert.NotAfter.Add(time.Minute))
	chkRec := &responseRecorder{header: make(http.Header)}
	chkReq, _ := http.NewRequest(http.MethodPost, RouteEnrollCheck, strings.NewReader(`{"origin":"`+h.origin.Canonical+`"}`))
	chkReq.Header.Set("Authorization", "Bearer "+tokA)
	svcReopen.ServeEnrollCheck(chkRec, chkReq)
	if chkRec.code != http.StatusServiceUnavailable || !strings.Contains(chkRec.body.String(), `"issuer_unavailable"`) {
		t.Fatalf("enroll/check with expired CA = %d %s, want 503 issuer_unavailable", chkRec.code, chkRec.body.String())
	}
}

type responseRecorder struct {
	header http.Header
	code   int
	body   bytes.Buffer
}

func (r *responseRecorder) Header() http.Header         { return r.header }
func (r *responseRecorder) WriteHeader(statusCode int)  { r.code = statusCode }
func (r *responseRecorder) Write(p []byte) (int, error) { return r.body.Write(p) }

func TestRefusedEnrollmentWriteLocksService(t *testing.T) {
	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	h := newEnrollHarness(t, base)
	defer h.close()

	tok := "gwc_refused_enroll_write_0001_________________A"
	if err := h.svc.Unlock(RuntimeConfig{
		Clients: map[string]config.ClientConfig{"client-a": {TokenHash: config.HashClientToken(tok)}},
		AgentIdentity: &config.AgentIdentityConfig{
			CACert:       string(h.ca.CertPEM),
			CAKey:        string(h.ca.KeyPEM),
			NameStateDir: h.dir,
			NamespaceID:  h.nsID,
		},
	}); err != nil {
		t.Fatal(err)
	}

	priv, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	csrPEM, _ := agentpki.CreateCSR(priv)
	cli := h.httpClient(nil)
	defer cli.CloseIdleConnections()

	if err := os.Chmod(h.dir, 0o500); err != nil {
		t.Fatal(err)
	}
	resp, raw := h.postJSON(cli, RouteEnroll, tok, enrollproto.EnrollRequest{Origin: h.origin.Canonical, CSR: string(csrPEM)})
	_ = os.Chmod(h.dir, 0o700)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("enroll on read-only store = %d %s, want 503", resp.StatusCode, string(raw))
	}
	if !h.svc.IsLocked() {
		t.Fatal("service remained unlocked after a refused enrollment write")
	}
	if h.svc.store.IsFenced() {
		t.Fatal("a refused write must not fence the store")
	}
	if r, b := h.postJSON(cli, RouteEnroll, tok, enrollproto.EnrollRequest{Origin: h.origin.Canonical, CSR: string(csrPEM)}); r.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("enroll after refused write = %d %s, want 503", r.StatusCode, string(b))
	}
}

func TestRenewalPublicationWaitRejectsExpiredPresentedLeaf(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	h := newEnrollHarness(t, now)
	defer h.close()
	const bearer = "gwc_test_renewal_gate_0123456789______________A"
	if err := h.svc.Unlock(RuntimeConfig{
		Clients: map[string]config.ClientConfig{"agent": {TokenHash: config.HashClientToken(bearer)}},
		AgentIdentity: &config.AgentIdentityConfig{
			CACert: string(h.ca.CertPEM), CAKey: string(h.ca.KeyPEM), NameStateDir: h.dir, NamespaceID: h.nsID,
			CertLifetime: config.Duration(48 * time.Hour),
		},
	}); err != nil {
		t.Fatal(err)
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	csr, err := agentpki.CreateCSR(key)
	if err != nil {
		t.Fatal(err)
	}
	anon := h.httpClient(nil)
	defer anon.CloseIdleConnections()
	resp, raw := h.postJSON(anon, RouteEnroll, bearer, enrollproto.EnrollRequest{Origin: h.origin.Canonical, CSR: string(csr)})
	var enrolled enrollproto.EnrollResponse
	if err := json.Unmarshal(raw, &enrolled); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("enrollment = %d, %v", resp.StatusCode, err)
	}
	pair := makeTLSCertFromPEM(t, enrolled.Certificate, key)
	entered, unlock := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(unlock) })
	defer unblock()
	h.svc.mu.Lock()
	h.svc.renewalGate = func(_ Peer, commit func() (time.Time, *APIError)) (*APIError, func()) {
		close(entered)
		<-unlock
		_, err := commit()
		return err, nil
	}
	h.svc.mu.Unlock()

	h.clk.Set(pair.Leaf.NotAfter.Add(-time.Second))
	_, rotation := replacement(t)
	body, _ := json.Marshal(rotation)
	req := httptest.NewRequest(http.MethodPost, h.origin.Canonical+RouteRenew, bytes.NewReader(body))
	req.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{pair.Leaf},
		VerifiedChains:   [][]*x509.Certificate{{pair.Leaf, h.ca.Cert}},
	}
	rec := httptest.NewRecorder()
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		h.svc.Handler().ServeHTTP(rec, req)
	}()
	select {
	case <-entered:
	case <-finished:
		t.Fatalf("renewal returned before entering the publication gate: %d", rec.Code)
	case <-time.After(5 * time.Second):
		t.Fatal("renewal failed to reach the publication gate")
	}
	h.clk.Set(pair.Leaf.NotAfter)
	unblock()
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("renewal did not finish")
	}
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "certificate_expired") || strings.Contains(rec.Body.String(), "BEGIN CERTIFICATE") {
		t.Fatalf("renewal returned %d after the presented leaf expired", rec.Code)
	}
	h.svc.mu.Lock()
	defer h.svc.mu.Unlock()
	if len(h.svc.renewLast) != 0 {
		t.Fatal("failed renewal consumed the throttle")
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("read failed") }

func TestDecodeStrictJSONInputs(t *testing.T) {
	const limit = 64
	exactBody := `{"origin":"https://gw.internal"}` + strings.Repeat(" ", limit-len(`{"origin":"https://gw.internal"}`))

	cases := []struct {
		name       string
		body       io.Reader
		allowEmpty bool
		wantStatus int
		wantCode   string
		wantMsg    string
		wantOrigin string
	}{
		{name: "nil_disallowed", body: nil, allowEmpty: false, wantStatus: http.StatusBadRequest, wantCode: "invalid_json", wantMsg: "request body is required"},
		{name: "nil_allowed", body: nil, allowEmpty: true},
		{name: "empty_disallowed", body: strings.NewReader(""), allowEmpty: false, wantStatus: http.StatusBadRequest, wantCode: "invalid_json", wantMsg: "request body is required"},
		{name: "empty_allowed", body: strings.NewReader(""), allowEmpty: true},
		{name: "whitespace_disallowed", body: strings.NewReader(" \t\r\n "), allowEmpty: false, wantStatus: http.StatusBadRequest, wantCode: "invalid_json", wantMsg: "request body is required"},
		{name: "whitespace_allowed", body: strings.NewReader(" \t\r\n "), allowEmpty: true},
		{name: "read_error", body: failingReader{}, allowEmpty: true, wantStatus: http.StatusBadRequest, wantCode: "invalid_json", wantMsg: "failed to read request body"},
		{name: "exact_limit_valid", body: strings.NewReader(exactBody), allowEmpty: false, wantOrigin: "https://gw.internal"},
		{name: "oversized_json", body: strings.NewReader(exactBody + " "), allowEmpty: false, wantStatus: http.StatusRequestEntityTooLarge, wantCode: "body_too_large", wantMsg: "request body exceeds size limit"},
		{name: "oversized_whitespace_allowed", body: strings.NewReader(strings.Repeat(" ", limit+1)), allowEmpty: true, wantStatus: http.StatusRequestEntityTooLarge, wantCode: "body_too_large", wantMsg: "request body exceeds size limit"},
		{name: "malformed_json", body: strings.NewReader(`{"origin":`), allowEmpty: false, wantStatus: http.StatusBadRequest, wantCode: "invalid_json", wantMsg: "malformed JSON request"},
		{name: "unknown_field", body: strings.NewReader(`{"origin":"https://gw.internal","extra":1}`), allowEmpty: false, wantStatus: http.StatusBadRequest, wantCode: "invalid_json", wantMsg: "malformed JSON request"},
		{name: "trailing_json", body: strings.NewReader(`{"origin":"https://gw.internal"} {}`), allowEmpty: false, wantStatus: http.StatusBadRequest, wantCode: "invalid_json", wantMsg: "malformed JSON request"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := &http.Request{Method: http.MethodPost}
			if tc.body != nil {
				req.Body = io.NopCloser(tc.body)
			}
			var dst enrollproto.CheckRequest
			apiErr := decodeStrictJSON(req, limit, &dst, tc.allowEmpty)
			if tc.wantStatus == 0 {
				if apiErr != nil {
					t.Fatalf("unexpected error: %v", apiErr)
				}
				if dst.Origin != tc.wantOrigin {
					t.Fatalf("Origin = %q, want %q", dst.Origin, tc.wantOrigin)
				}
				return
			}
			if apiErr == nil || apiErr.Status != tc.wantStatus || apiErr.Code.String() != tc.wantCode || apiErr.Message != tc.wantMsg {
				t.Fatalf("got %+v, want (%d, %q, %q)", apiErr, tc.wantStatus, tc.wantCode, tc.wantMsg)
			}
		})
	}
}

func TestDecodeStrictJSONRejectsStrictViolations(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{name: "duplicate_key", body: `{"origin":"https://gw.internal","origin":"https://other.internal"}`},
		{name: "case_mismatched_key", body: `{"Origin":"https://gw.internal"}`},
		{name: "raw_invalid_utf8", body: "{\"origin\":\"https://gw.internal/\xff\"}"},
		{name: "unpaired_surrogate", body: `{"origin":"https://gw.internal/\ud800"}`},
		{name: "json_null", body: `null`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := &http.Request{
				Method: http.MethodPost,
				Body:   io.NopCloser(strings.NewReader(tc.body)),
			}
			var dst enrollproto.CheckRequest
			apiErr := decodeStrictJSON(req, maxCheckBodyBytes, &dst, false)
			if apiErr == nil || apiErr.Status != http.StatusBadRequest || apiErr.Code != errcode.InvalidJSON {
				t.Fatalf("decodeStrictJSON(%s) = %+v (dst=%+v), want 400 invalid_json", tc.name, apiErr, dst)
			}
		})
	}
}

func TestDecodeStrictJSONRejectsNonJSONWhitespace(t *testing.T) {
	cases := []struct {
		name       string
		body       string
		allowEmpty bool
	}{
		{name: "leading_nbsp_before_object", body: "\u00a0{\"origin\":\"https://gw.internal\"}", allowEmpty: false},
		{name: "trailing_vertical_tab_after_object", body: "{\"origin\":\"https://gw.internal\"}\v", allowEmpty: false},
		{name: "nbsp_only_renewal_body", body: "\u00a0", allowEmpty: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := &http.Request{
				Method: http.MethodPost,
				Body:   io.NopCloser(strings.NewReader(tc.body)),
			}
			var dst enrollproto.CheckRequest
			apiErr := decodeStrictJSON(req, maxCheckBodyBytes, &dst, tc.allowEmpty)
			if apiErr == nil || apiErr.Status != http.StatusBadRequest || apiErr.Code != errcode.InvalidJSON {
				t.Fatalf("decodeStrictJSON(%s) = %+v (dst=%+v), want 400 invalid_json", tc.name, apiErr, dst)
			}
		})
	}

	// RFC 8259 JSON whitespace (space, tab, LF, CR) remains accepted.
	reqObj := &http.Request{
		Method: http.MethodPost,
		Body:   io.NopCloser(strings.NewReader(" \t\r\n{\"origin\":\"https://gw.internal\"}\r\n\t ")),
	}
	var check enrollproto.CheckRequest
	if apiErr := decodeStrictJSON(reqObj, maxCheckBodyBytes, &check, false); apiErr != nil || check.Origin != "https://gw.internal" {
		t.Fatalf("decodeStrictJSON(valid JSON whitespace) = (%+v, %+v), want nil with origin", apiErr, check)
	}
	reqRenew := &http.Request{
		Method: http.MethodPost,
		Body:   io.NopCloser(strings.NewReader(" \t\r\n")),
	}
	var renew enrollproto.RenewRequest
	if apiErr := decodeStrictJSON(reqRenew, maxRenewBodyBytes, &renew, true); apiErr != nil {
		t.Fatalf("decodeStrictJSON(valid whitespace renewal) = %+v, want nil", apiErr)
	}
}

func TestEnrollCompactsRetiredRecordsAndMapsClientCap(t *testing.T) {
	if apiErr := mapReserveError(namestore.ErrClientEnrollmentCap); apiErr.Status != http.StatusConflict || apiErr.Code != errcode.QuotaExceeded {
		t.Fatalf("mapReserveError(ErrClientEnrollmentCap) = %+v, want 409 quota_exceeded", apiErr)
	}
	if apiErr := mapReserveError(namestore.ErrNamesExhausted); apiErr.Status != http.StatusConflict || apiErr.Code != errcode.QuotaExceeded {
		t.Fatalf("mapReserveError(ErrNamesExhausted) = %+v, want 409 quota_exceeded", apiErr)
	}

	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	h := newEnrollHarness(t, base)
	defer h.close()

	tokA := "gwc_compact_test_alpha_00000000000000000000000A"
	tokB := "gwc_compact_test_beta_000000000000000000000000B"
	ai := &config.AgentIdentityConfig{
		CACert:         string(h.ca.CertPEM),
		CAKey:          string(h.ca.KeyPEM),
		NameStateDir:   h.dir,
		NamespaceID:    h.nsID,
		MaxIdentityAge: config.Duration(30 * 24 * time.Hour),
	}
	clients := map[string]config.ClientConfig{
		"alpha": {TokenHash: config.HashClientToken(tokA)},
		"beta":  {TokenHash: config.HashClientToken(tokB)},
	}
	if err := h.svc.Unlock(RuntimeConfig{Clients: clients, AgentIdentity: ai}); err != nil {
		t.Fatal(err)
	}

	cli := h.httpClient(nil)
	defer cli.CloseIdleConnections()
	enrollOnce := func(tok, slug string) enrollproto.EnrollResponse {
		t.Helper()
		h.setSlug(slug)
		h.clk.Advance(time.Second)
		priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		csr, err := agentpki.CreateCSR(priv)
		if err != nil {
			t.Fatal(err)
		}
		resp, body := h.postJSON(cli, RouteEnroll, tok, enrollproto.EnrollRequest{Origin: h.origin.Canonical, CSR: string(csr)})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("enroll %s = %d %s", slug, resp.StatusCode, string(body))
		}
		var out enrollproto.EnrollResponse
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	e0 := enrollOnce(tokA, "work")
	e1 := enrollOnce(tokA, "work")
	if e0.Name != "work" || e1.Name != "work-2" {
		t.Fatalf("unexpected initial names: %s, %s", e0.Name, e1.Name)
	}
	cutoffAt := h.clk.Now()
	clientsReload := map[string]config.ClientConfig{
		"alpha": {TokenHash: config.HashClientToken(tokA), IdentitiesNotBefore: config.NewUTCTimestamp(cutoffAt)},
		"beta":  {TokenHash: config.HashClientToken(tokB)},
	}
	if err := h.svc.Reload(RuntimeConfig{Clients: clientsReload, AgentIdentity: ai}); err != nil {
		t.Fatal(err)
	}
	e2 := enrollOnce(tokA, "work")
	if e2.Name != "work-3" {
		t.Fatalf("post-cutoff name = %q, want work-3 (no reuse)", e2.Name)
	}
	rep := h.svc.store.Inspect()
	if rep.CompactedEnrollments != 2 || rep.EnrollmentCount != 1 {
		t.Fatalf("Inspect after cutoff compaction = (active=%d, compacted=%d), want (1, 2)", rep.EnrollmentCount, rep.CompactedEnrollments)
	}
}

func TestWithdrawAuthorityInterleavedWithActivateCannotRestoreAuthority(t *testing.T) {
	h := newEnrollHarness(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	defer h.close()

	tok := "gwc_withdraw_race_alpha_0000000000000000000000A"
	clients := map[string]config.ClientConfig{
		"alpha": {TokenHash: config.HashClientToken(tok)},
	}
	ai := &config.AgentIdentityConfig{
		CACert:       string(h.ca.CertPEM),
		CAKey:        string(h.ca.KeyPEM),
		NameStateDir: h.dir,
		NamespaceID:  h.nsID,
	}
	if err := h.svc.Unlock(RuntimeConfig{Clients: clients, AgentIdentity: ai}); err != nil {
		t.Fatalf("Unlock: %v", err)
	}

	// Enroll a peer and capture an existing Peer handle before withdrawal.
	h.clk.Advance(time.Second)
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	csrPEM, err := agentpki.CreateCSR(priv)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(enrollproto.EnrollRequest{Origin: h.origin.Canonical, CSR: string(csrPEM)})
	rec := &responseRecorder{header: make(http.Header)}
	req, _ := http.NewRequest(http.MethodPost, RouteEnroll, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	h.svc.ServeEnroll(rec, req)
	if rec.code != http.StatusOK {
		t.Fatalf("ServeEnroll = %d %s", rec.code, rec.body.String())
	}
	var enr enrollproto.EnrollResponse
	if err := json.Unmarshal(rec.body.Bytes(), &enr); err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(enr.Certificate))
	if block == nil {
		t.Fatal("failed to decode leaf certificate PEM")
	}
	leafCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	admitReq := &http.Request{TLS: &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{leafCert},
		VerifiedChains:   [][]*x509.Certificate{{leafCert, h.ca.Cert}},
	}}
	var peer Peer
	if err := h.svc.Admit(admitReq, func(p Peer) error {
		peer = p
		return nil
	}); err != nil {
		t.Fatalf("Admit: %v", err)
	}
	if !peer.AuthorityAvailable() {
		t.Fatal("peer.AuthorityAvailable() = false before WithdrawAuthority, want true")
	}
	emptyPool := x509.NewCertPool()
	if h.svc.ClientCAPool().Equal(emptyPool) {
		t.Fatal("ClientCAPool() unexpectedly empty while unlocked")
	}

	// Deterministically pause Activate right before atomic authority publication.
	entered := make(chan struct{})
	resume := make(chan struct{})
	h.svc.mu.Lock()
	h.svc.beforePublishHook = func() {
		close(entered)
		<-resume
	}
	h.svc.mu.Unlock()

	reloadErrCh := make(chan error, 1)
	go func() {
		reloadErrCh <- h.svc.Reload(RuntimeConfig{Clients: clients, AgentIdentity: ai})
	}()

	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("Reload did not reach beforePublishHook")
	}

	// Withdraw authority while Reload is paused immediately before publication.
	h.svc.WithdrawAuthority()
	if peer.AuthorityAvailable() {
		t.Fatal("peer.AuthorityAvailable() = true immediately after WithdrawAuthority, want false")
	}
	if !h.svc.ClientCAPool().Equal(emptyPool) {
		t.Fatal("ClientCAPool() not empty immediately after WithdrawAuthority")
	}

	// Let Reload attempt to publish: the atomic CAS must reject replacing
	// closedAuthority, leaving both peer liveness and ClientCAPool withdrawn.
	close(resume)
	reloadErr := <-reloadErrCh
	if !errors.Is(reloadErr, ErrLocked) {
		t.Fatalf("Reload interleaved with WithdrawAuthority = %v, want ErrLocked", reloadErr)
	}
	if peer.AuthorityAvailable() {
		t.Fatal("Reload restored peer.AuthorityAvailable() = true after WithdrawAuthority")
	}
	if !h.svc.ClientCAPool().Equal(emptyPool) {
		t.Fatal("Reload restored non-empty ClientCAPool() after WithdrawAuthority")
	}
	if !h.svc.IsLocked() {
		t.Fatal("service not locked after failed post-withdrawal Reload")
	}
}

func TestBootstrapCACertLockedHandshakeUnlockAndRelock(t *testing.T) {
	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clk := newTestClock(base)
	ca, err := agentpki.GenerateCA("bootstrap locked CA", base.Add(-time.Hour), 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	otherCA, err := agentpki.GenerateCA("untrusted CA", base.Add(-time.Hour), 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "ns")
	rep, err := namestore.Init(dir)
	if err != nil {
		t.Fatal(err)
	}

	svc := NewService(WithClock(clk.Now), WithBootstrapCACert(ca.Cert))
	defer svc.Close()

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             base.Add(-24 * time.Hour),
		NotAfter:              base.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, srvTmpl, &srvKey.PublicKey, srvKey)
	if err != nil {
		t.Fatal(err)
	}
	srvCert := tls.Certificate{Certificate: [][]byte{srvDER}, PrivateKey: srvKey}
	srvPool := x509.NewCertPool()
	srvPool.AppendCertsFromPEM(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}))

	ln := quictest.Listen(t)
	tlsCfg, err := tlsutil.AgentServerConfig(srvCert, tlsutil.AgentTLSOptions{
		ClientCAs: svc.ClientCAPool,
		Time:      clk.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	mux := http.NewServeMux()
	mux.Handle(RouteEnroll, svc.Handler())
	mux.Handle(RouteEnrollCheck, svc.Handler())
	mux.Handle(RouteRenew, svc.Handler())
	mux.HandleFunc("/test/whoami", func(w http.ResponseWriter, r *http.Request) {
		p, apiErr := svc.AuthenticateRequest(r)
		if apiErr != nil {
			writeAPIError(w, apiErr)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"principal_id": p.ID()})
	})
	srv := quictest.Serve(t, ln, tlsCfg, mux, nil)
	defer srv.Close()

	origin := "https://" + ln.LocalAddr().String()
	newClient := func(cc *tls.Certificate, forceSend bool) *http.Client {
		cfg := &tls.Config{
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
			RootCAs:          srvPool,
			ServerName:       "127.0.0.1",
			Time:             clk.Now,
		}
		if cc != nil {
			if forceSend {
				certCopy := *cc
				cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
					return &certCopy, nil
				}
			} else {
				cfg.Certificates = []tls.Certificate{*cc}
			}
		}
		return &http.Client{Transport: &http3.Transport{TLSClientConfig: cfg}}
	}

	// Issue a valid leaf under the bootstrap CA and an untrusted leaf under otherCA.
	validKey, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	validPEM, _, err := agentpki.IssueLeaf(ca, agentpki.LeafParams{
		Name: "agent-2", PublicKey: validKey.PublicKey(),
		NotBefore: base.Add(-time.Minute), NotAfter: base.Add(24 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	validCC := makeTLSCertFromPEM(t, string(validPEM), validKey)

	otherKey, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	otherPEM, _, err := agentpki.IssueLeaf(otherCA, agentpki.LeafParams{
		Name: "other-2", PublicKey: otherKey.PublicKey(),
		NotBefore: base.Add(-time.Minute), NotAfter: base.Add(24 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	otherCC := makeTLSCertFromPEM(t, string(otherPEM), otherKey)

	// 1. Locked startup: valid leaf completes mTLS and gets 503 locked on all routes;
	// presenting an untrusted leaf fails the TLS handshake, and omitting a cert gets 401.
	validCli := newClient(&validCC, false)
	defer validCli.CloseIdleConnections()
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/test/whoami"},
		{http.MethodPost, RouteRenew},
		{http.MethodPost, RouteEnroll},
		{http.MethodPost, RouteEnrollCheck},
	} {
		req, _ := http.NewRequest(tc.method, origin+tc.path, strings.NewReader(`{}`))
		resp, err := validCli.Do(req)
		if err != nil {
			t.Fatalf("locked %s %s: %v", tc.method, tc.path, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(raw), `"locked"`) {
			t.Fatalf("locked %s %s = %d %s, want 503 locked", tc.method, tc.path, resp.StatusCode, string(raw))
		}
	}

	otherCli := newClient(&otherCC, true)
	defer otherCli.CloseIdleConnections()
	if resp, err := otherCli.Get(origin + "/test/whoami"); err == nil {
		_ = resp.Body.Close()
		t.Fatal("untrusted client cert completed handshake while locked")
	}
	anonLockedCli := newClient(nil, false)
	defer anonLockedCli.CloseIdleConnections()
	if resp, err := anonLockedCli.Get(origin + "/test/whoami"); err != nil {
		t.Fatalf("anon GET whoami while locked: %v", err)
	} else {
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("anon GET whoami while locked = %d, want 401", resp.StatusCode)
		}
	}

	// 2. Unlock: normal enrollment and mTLS requests work.
	const tok = "gwc_bootstrap_ca_test_token_0123456789________A"
	rc := RuntimeConfig{
		AdvertisedOrigin: origin,
		Clients:          map[string]config.ClientConfig{"client-a": {TokenHash: config.HashClientToken(tok)}},
		AgentIdentity: &config.AgentIdentityConfig{
			CACert: string(ca.CertPEM), CAKey: string(ca.KeyPEM),
			NameStateDir: dir, NamespaceID: rep.NamespaceID,
		},
	}
	if err := svc.Unlock(rc); err != nil {
		t.Fatalf("Unlock: %v", err)
	}

	anonCli := newClient(nil, false)
	defer anonCli.CloseIdleConnections()
	eKey, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	csr, _ := agentpki.CreateCSR(eKey)
	enrollBody, _ := json.Marshal(enrollproto.EnrollRequest{Origin: origin, CSR: string(csr)})
	req, _ := http.NewRequest(http.MethodPost, origin+RouteEnroll, bytes.NewReader(enrollBody))
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := anonCli.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unlocked enroll = %d %s", resp.StatusCode, string(raw))
	}
	var enrolledResp enrollproto.EnrollResponse
	if err := json.Unmarshal(raw, &enrolledResp); err != nil {
		t.Fatal(err)
	}
	enrolledCC := makeTLSCertFromPEM(t, enrolledResp.Certificate, eKey)
	enrolledCli := newClient(&enrolledCC, false)
	defer enrolledCli.CloseIdleConnections()

	whoResp, err := enrolledCli.Get(origin + "/test/whoami")
	if err != nil {
		t.Fatal(err)
	}
	_ = whoResp.Body.Close()
	if whoResp.StatusCode != http.StatusOK {
		t.Fatalf("unlocked whoami = %d, want 200", whoResp.StatusCode)
	}

	// Capture a live Peer before re-locking to confirm live authority retires immediately.
	var peer Peer
	fakeReq := httptest.NewRequest(http.MethodGet, origin+"/test/whoami", nil)
	leafCert := enrolledCC.Leaf
	if leafCert == nil {
		leafCert, _ = x509.ParseCertificate(enrolledCC.Certificate[0])
	}
	chains, err := leafCert.Verify(x509.VerifyOptions{
		Roots:       ca.CertPool(),
		CurrentTime: clk.Now(),
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil {
		t.Fatal(err)
	}
	fakeReq.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leafCert}, VerifiedChains: chains}
	if err := svc.Admit(fakeReq, func(p Peer) error { peer = p; return nil }); err != nil {
		t.Fatalf("Admit unlocked: %v", err)
	}
	if !peer.AuthorityAvailable() {
		t.Fatal("peer.AuthorityAvailable() = false while unlocked")
	}

	// 3. Re-lock: live authority retires and CA private key is dropped, while
	// the public CA stays in ClientCAPool so fresh mTLS handshakes get 503 locked.
	svc.Lock()
	if peer.AuthorityAvailable() {
		t.Fatal("peer.AuthorityAvailable() = true after Lock()")
	}
	svc.mu.Lock()
	hasPrivateCA := svc.state.ca != nil
	svc.mu.Unlock()
	if hasPrivateCA {
		t.Fatal("Lock() retained private CA key in state.ca")
	}
	enrolledCli.CloseIdleConnections()
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/test/whoami"},
		{http.MethodPost, RouteRenew},
	} {
		req, _ := http.NewRequest(tc.method, origin+tc.path, strings.NewReader(`{}`))
		resp, err := enrolledCli.Do(req)
		if err != nil {
			t.Fatalf("relocked %s %s: %v", tc.method, tc.path, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(raw), `"locked"`) {
			t.Fatalf("relocked %s %s = %d %s, want 503 locked", tc.method, tc.path, resp.StatusCode, string(raw))
		}
	}
	otherCli.CloseIdleConnections()
	if resp, err := otherCli.Get(origin + "/test/whoami"); err == nil {
		_ = resp.Body.Close()
		t.Fatal("untrusted client cert completed handshake after re-lock")
	}

	// 4. Close withdraws authority permanently and empties ClientCAPool.
	if err := svc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !svc.ClientCAPool().Equal(x509.NewCertPool()) {
		t.Fatal("ClientCAPool() not empty after Close()")
	}
}

func TestPublishedLockedDoesNotAcquireMutex(t *testing.T) {
	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clk := newTestClock(base)
	ca, err := agentpki.GenerateCA("lock-free test CA", base.Add(-time.Hour), 48*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "ns")
	rep, err := namestore.Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(WithClock(clk.Now), WithBootstrapCACert(ca.Cert))
	defer svc.Close()

	checkWhileHoldingMu := func(stage string, want bool) {
		t.Helper()
		svc.mu.Lock()
		got := svc.PublishedLocked()
		svc.mu.Unlock()
		if got != want {
			t.Fatalf("%s: PublishedLocked() = %v, want %v", stage, got, want)
		}
	}

	checkWhileHoldingMu("initial-locked", true)

	rc := RuntimeConfig{
		Clients: map[string]config.ClientConfig{
			"client-a": {TokenHash: config.HashClientToken("gwc_lockfree_test_token_0123456789____________A")},
		},
		AgentIdentity: &config.AgentIdentityConfig{
			CACert: string(ca.CertPEM), CAKey: string(ca.KeyPEM),
			NameStateDir: dir, NamespaceID: rep.NamespaceID,
		},
	}
	if err := svc.Unlock(rc); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	checkWhileHoldingMu("unlocked", false)

	svc.Lock()
	checkWhileHoldingMu("relocked", true)

	svc.WithdrawAuthority()
	checkWhileHoldingMu("closed", false)
}

func TestUnlockRefusesMismatchingDecryptedCA(t *testing.T) {
	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clk := newTestClock(base)
	ca, err := agentpki.GenerateCA("bootstrap CA", base.Add(-time.Hour), 48*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	otherCA, err := agentpki.GenerateCA("different-key CA", base.Add(-time.Hour), 48*time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	// Build a second CA cert using the SAME key as ca, but a different Subject
	// to verify the same-key renewal check from seeded lastIssuerCert.
	sameKeyTmpl := *ca.Cert
	sameKeyTmpl.SerialNumber = big.NewInt(999)
	sameKeyTmpl.Subject = pkix.Name{CommonName: "renamed same-key CA"}
	sameKeyTmpl.Raw = nil
	sameKeyTmpl.RawSubject = nil
	sameKeyTmpl.RawIssuer = nil
	sameKeyDER, err := x509.CreateCertificate(rand.Reader, &sameKeyTmpl, &sameKeyTmpl, ca.Key.PublicKey(), ca.Key)
	if err != nil {
		t.Fatal(err)
	}
	sameKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: sameKeyDER})

	dir := filepath.Join(t.TempDir(), "ns")
	rep, err := namestore.Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	const tok = "gwc_mismatch_ca_test_token_0123456789_________A"
	clients := map[string]config.ClientConfig{"client-a": {TokenHash: config.HashClientToken(tok)}}

	svc := NewService(WithClock(clk.Now), WithBootstrapCACert(ca.Cert))
	defer svc.Close()

	// 1. Different-key decrypted CA must be refused.
	if err := svc.Unlock(RuntimeConfig{
		Clients: clients,
		AgentIdentity: &config.AgentIdentityConfig{
			CACert: string(otherCA.CertPEM), CAKey: string(otherCA.KeyPEM),
			NameStateDir: dir, NamespaceID: rep.NamespaceID,
		},
	}); !errors.Is(err, ErrBootstrapCAMismatch) {
		t.Fatalf("Unlock with different-key CA = %v, want ErrBootstrapCAMismatch", err)
	}
	if !svc.IsLocked() {
		t.Fatal("service unlocked after different-key CA mismatch")
	}

	// 2. Same-key CA with changed Subject must be refused.
	if err := svc.Unlock(RuntimeConfig{
		Clients: clients,
		AgentIdentity: &config.AgentIdentityConfig{
			CACert: string(sameKeyPEM), CAKey: string(ca.KeyPEM),
			NameStateDir: dir, NamespaceID: rep.NamespaceID,
		},
	}); !errors.Is(err, ErrBootstrapCAMismatch) {
		t.Fatalf("Unlock with renamed same-key CA = %v, want ErrBootstrapCAMismatch", err)
	}
	if !svc.IsLocked() {
		t.Fatal("service unlocked after same-key subject mismatch")
	}

	// 3. Missing AgentIdentity when bootstrap CA was loaded must be refused.
	if err := svc.Unlock(RuntimeConfig{}); !errors.Is(err, ErrBootstrapCAMismatch) {
		t.Fatalf("Unlock with nil AgentIdentity = %v, want ErrBootstrapCAMismatch", err)
	}
	if !svc.IsLocked() {
		t.Fatal("service unlocked after nil AgentIdentity mismatch")
	}

	// 4. Exact matching decrypted CA succeeds.
	if err := svc.Unlock(RuntimeConfig{
		Clients: clients,
		AgentIdentity: &config.AgentIdentityConfig{
			CACert: string(ca.CertPEM), CAKey: string(ca.KeyPEM),
			NameStateDir: dir, NamespaceID: rep.NamespaceID,
		},
	}); err != nil {
		t.Fatalf("Unlock with matching CA failed: %v", err)
	}
}

func TestShuttingDownAndStoreFencedReturnDistinctCodes(t *testing.T) {
	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	h := newEnrollHarness(t, base)
	defer h.close()

	const tok = "gwc_distinct_codes_token_0123456789___________A"
	clients := map[string]config.ClientConfig{"alpha": {TokenHash: config.HashClientToken(tok)}}
	ai := &config.AgentIdentityConfig{
		CACert: string(h.ca.CertPEM), CAKey: string(h.ca.KeyPEM),
		NameStateDir: h.dir, NamespaceID: h.nsID,
	}
	if err := h.svc.Unlock(RuntimeConfig{AdvertisedOrigin: h.origin.Canonical, Clients: clients, AgentIdentity: ai}); err != nil {
		t.Fatalf("Unlock: %v", err)
	}

	// Enroll a leaf so we can test /gw/v1/renew and AuthenticateRequest too.
	h.clk.Advance(time.Second)
	key, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	csr, _ := agentpki.CreateCSR(key)
	enrollBody, _ := json.Marshal(enrollproto.EnrollRequest{Origin: h.origin.Canonical, CSR: string(csr)})
	enrollRec := httptest.NewRecorder()
	enrollReq := httptest.NewRequest(http.MethodPost, h.origin.Canonical+RouteEnroll, bytes.NewReader(enrollBody))
	enrollReq.Header.Set("Authorization", "Bearer "+tok)
	h.svc.ServeEnroll(enrollRec, enrollReq)
	if enrollRec.Code != http.StatusOK {
		t.Fatalf("enroll = %d %s", enrollRec.Code, enrollRec.Body.String())
	}
	var er enrollproto.EnrollResponse
	if err := json.Unmarshal(enrollRec.Body.Bytes(), &er); err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode([]byte(er.Certificate))
	if blk == nil {
		t.Fatal("failed to decode leaf certificate PEM")
	}
	leafCert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	chains, err := leafCert.Verify(x509.VerifyOptions{
		Roots:       h.ca.CertPool(),
		CurrentTime: h.clk.Now(),
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil {
		t.Fatal(err)
	}

	assertCode := func(stage, wantCode string) {
		t.Helper()
		for _, tc := range []struct {
			route string
			mtls  bool
		}{
			{RouteEnroll, false},
			{RouteEnrollCheck, false},
			{RouteRenew, true},
		} {
			req := httptest.NewRequest(http.MethodPost, h.origin.Canonical+tc.route, strings.NewReader(`{}`))
			if tc.mtls {
				req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leafCert}, VerifiedChains: chains}
			}
			rec := httptest.NewRecorder()
			h.svc.Handler().ServeHTTP(rec, req)
			var env struct {
				Error struct {
					Code string `json:"code"`
				} `json:"error"`
			}
			if rec.Code != http.StatusServiceUnavailable || json.Unmarshal(rec.Body.Bytes(), &env) != nil || env.Error.Code != wantCode {
				t.Fatalf("%s %s = %d %s, want 503 %q", stage, tc.route, rec.Code, rec.Body.String(), wantCode)
			}
		}
		authReq := httptest.NewRequest(http.MethodGet, h.origin.Canonical+"/gw/v1/capabilities", nil)
		authReq.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leafCert}, VerifiedChains: chains}
		if _, apiErr := h.svc.AuthenticateRequest(authReq); apiErr == nil || apiErr.Status != http.StatusServiceUnavailable || apiErr.Code.String() != wantCode {
			t.Fatalf("%s AuthenticateRequest = %+v, want 503 %q", stage, apiErr, wantCode)
		}
	}

	// Fence the store via a dirty marker + reload write failure.
	if err := os.WriteFile(filepath.Join(h.dir, namestore.FencedFilename), []byte("dirty\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cutoff := config.NewUTCTimestamp(h.clk.Now().Add(time.Second))
	fencedClients := map[string]config.ClientConfig{
		"alpha": {TokenHash: config.HashClientToken(tok), IdentitiesNotBefore: cutoff},
	}
	if err := h.svc.Reload(RuntimeConfig{AdvertisedOrigin: h.origin.Canonical, Clients: fencedClients, AgentIdentity: ai}); !errors.Is(err, namestore.ErrFenced) {
		t.Fatalf("fenced reload = %v, want ErrFenced", err)
	}
	if h.svc.PublishedLocked() || !h.svc.PublishedFenced() {
		t.Fatalf("after fence: PublishedLocked=%v PublishedFenced=%v, want false/true", h.svc.PublishedLocked(), h.svc.PublishedFenced())
	}
	assertCode("fenced", "store_fenced")

	// Terminal shutdown must report shutting_down (not locked or store_fenced).
	h.svc.WithdrawAuthority()
	if h.svc.PublishedLocked() || h.svc.PublishedFenced() {
		t.Fatalf("after WithdrawAuthority: PublishedLocked=%v PublishedFenced=%v, want false/false", h.svc.PublishedLocked(), h.svc.PublishedFenced())
	}
	assertCode("shutting_down", "shutting_down")
}

func TestEnrollRejectsDigitSuffixAndSerializesConcurrentSameSlug(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	h := newEnrollHarness(t, baseNow)
	defer h.close()

	// Advance the issue clock for every enrollment, before starting requests.
	var clockTick atomic.Int64
	clockTick.Store(baseNow.UnixNano())
	h.svc.now = func() time.Time {
		return time.Unix(0, clockTick.Add(int64(time.Millisecond))).UTC()
	}

	const tok = "gwc_concurrent_slug_test_000000000000000000000A"
	ai := &config.AgentIdentityConfig{
		CACert:          string(h.ca.CertPEM),
		CAKey:           string(h.ca.KeyPEM),
		NameStateDir:    h.dir,
		NamespaceID:     h.nsID,
		EnrollRateLimit: 100,
	}
	if err := h.svc.Unlock(RuntimeConfig{
		AdvertisedOrigin: h.origin.Canonical,
		Clients:          map[string]config.ClientConfig{"client-a": {TokenHash: config.HashClientToken(tok)}},
		AgentIdentity:    ai,
	}); err != nil {
		t.Fatalf("Unlock: %v", err)
	}

	cli := h.httpClient(nil)
	defer cli.CloseIdleConnections()

	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	csrPEM, err := agentpki.CreateCSR(priv)
	if err != nil {
		t.Fatal(err)
	}

	// The client never proposes a name: a request carrying one fails strict
	// decoding like any other unknown field.
	resp, raw := h.postJSON(cli, RouteEnroll, tok, map[string]string{
		"origin": h.origin.Canonical,
		"slug":   "topic",
		"csr":    string(csrPEM),
	})
	var env errorEnvelope
	if resp.StatusCode != http.StatusBadRequest || json.Unmarshal(raw, &env) != nil || env.Error.Code != errcode.InvalidJSON {
		t.Fatalf("enroll with a slug = %d %s, want 400 invalid_json", resp.StatusCode, string(raw))
	}
	h.setSlug("topic")

	// Concurrent enrollments of the same slug get distinct names: topic, topic-2, ..., topic-N.
	const n = 8
	var wg sync.WaitGroup
	names := make(chan string, n)
	errCh := make(chan error, n)
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			k, err := mldsa.GenerateKey(mldsa.MLDSA65())
			if err != nil {
				errCh <- err
				return
			}
			csr, err := agentpki.CreateCSR(k)
			if err != nil {
				errCh <- err
				return
			}
			resp, raw := h.postJSON(cli, RouteEnroll, tok, enrollproto.EnrollRequest{
				Origin: h.origin.Canonical,
				CSR:    string(csr),
			})
			if resp.StatusCode != http.StatusOK {
				errCh <- fmt.Errorf("enroll status %d: %s", resp.StatusCode, string(raw))
				return
			}
			var out enrollproto.EnrollResponse
			if err := json.Unmarshal(raw, &out); err != nil {
				errCh <- err
				return
			}
			names <- out.Name
		}()
	}
	wg.Wait()
	close(names)
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent enroll error: %v", err)
	}
	seen := make(map[string]struct{}, n)
	for name := range names {
		if _, dup := seen[name]; dup {
			t.Fatalf("duplicate concurrent enrollment name %q", name)
		}
		seen[name] = struct{}{}
	}
	if _, ok := seen["topic"]; !ok {
		t.Fatalf("missing bare first enrollment \"topic\" in %v", seen)
	}
	for i := 2; i <= n; i++ {
		want := fmt.Sprintf("topic-%d", i)
		if _, ok := seen[want]; !ok {
			t.Fatalf("missing %q in concurrent enrollments %v", want, seen)
		}
	}
}

func TestEnrollRejectsOldGWBeforeReservingName(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	h := newEnrollHarness(t, baseNow)
	h.setSlug("topic")
	defer h.close()

	const tok = "gwc_old_gw_compat_test_00000000000000000000000A"
	ai := &config.AgentIdentityConfig{
		CACert:          string(h.ca.CertPEM),
		CAKey:           string(h.ca.KeyPEM),
		NameStateDir:    h.dir,
		NamespaceID:     h.nsID,
		EnrollRateLimit: 100,
	}
	if err := h.svc.Unlock(RuntimeConfig{
		AdvertisedOrigin: h.origin.Canonical,
		Clients:          map[string]config.ClientConfig{"client-a": {TokenHash: config.HashClientToken(tok)}},
		AgentIdentity:    ai,
	}); err != nil {
		t.Fatalf("Unlock: %v", err)
	}

	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	csrPEM, err := agentpki.CreateCSR(priv)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(enrollproto.EnrollRequest{
		Origin: h.origin.Canonical,
		CSR:    string(csrPEM),
	})
	if err != nil {
		t.Fatal(err)
	}

	cli := h.httpClient(nil)
	defer cli.CloseIdleConnections()

	// Unauthenticated request with old User-Agent still gets 401 without disclosing 426.
	unauthReq, err := http.NewRequest(http.MethodPost, h.origin.Canonical+RouteEnroll, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	unauthReq.Header.Set("Authorization", "Bearer gwc_wrong_token_000000000000000000000000000000")
	unauthReq.Header.Set("User-Agent", "gw/v0.2.3")
	unauthResp, err := cli.Do(unauthReq)
	if err != nil {
		t.Fatal(err)
	}
	unauthRaw, _ := io.ReadAll(unauthResp.Body)
	unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized || unauthResp.Header.Get(gwcompat.MinimumHeader) != "" {
		t.Fatalf("unauth old gw enroll = %d hdr=%v body=%q, want 401 without %s", unauthResp.StatusCode, unauthResp.Header, string(unauthRaw), gwcompat.MinimumHeader)
	}

	// v0.3.2 always sends a slug. Reject the old client before strict decoding
	// would reject that field or an enrollment could reserve "topic".
	legacyBody, err := json.Marshal(struct {
		enrollproto.EnrollRequest
		Slug string `json:"slug"`
	}{enrollproto.EnrollRequest{Origin: h.origin.Canonical, CSR: string(csrPEM)}, "topic"})
	if err != nil {
		t.Fatal(err)
	}
	oldReq, err := http.NewRequest(http.MethodPost, h.origin.Canonical+RouteEnroll, bytes.NewReader(legacyBody))
	if err != nil {
		t.Fatal(err)
	}
	oldReq.Header.Set("Authorization", "Bearer "+tok)
	oldReq.Header.Set("User-Agent", "gw/v0.3.2")
	oldResp, err := cli.Do(oldReq)
	if err != nil {
		t.Fatal(err)
	}
	oldRaw, _ := io.ReadAll(oldResp.Body)
	oldResp.Body.Close()
	wantBody := "Upgrade bx to " + gwcompat.Minimum + " or later.\n"
	if oldResp.StatusCode != http.StatusUpgradeRequired ||
		oldResp.Header.Get(gwcompat.MinimumHeader) != gwcompat.Minimum ||
		string(oldRaw) != wantBody {
		t.Fatalf("old gw v0.3.2 enroll = %d hdr=%v body=%q, want 426 %s=%s body=%q",
			oldResp.StatusCode, oldResp.Header, string(oldRaw), gwcompat.MinimumHeader, gwcompat.Minimum, wantBody)
	}

	// Current gw enrolling "topic" next still receives the bare slug (old client did not burn it).
	curReq, err := http.NewRequest(http.MethodPost, h.origin.Canonical+RouteEnroll, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	curReq.Header.Set("Authorization", "Bearer "+tok)
	curReq.Header.Set("User-Agent", "bx/"+gwcompat.Minimum)
	curResp, err := cli.Do(curReq)
	if err != nil {
		t.Fatal(err)
	}
	curRaw, _ := io.ReadAll(curResp.Body)
	curResp.Body.Close()
	if curResp.StatusCode != http.StatusOK {
		t.Fatalf("current gw enroll = %d body=%s, want 200", curResp.StatusCode, string(curRaw))
	}
	var out enrollproto.EnrollResponse
	if err := json.Unmarshal(curRaw, &out); err != nil {
		t.Fatalf("decode current enroll: %v", err)
	}
	if out.Name != "topic" {
		t.Fatalf("current gw enrolled name = %q, want bare \"topic\" (old client must not burn name)", out.Name)
	}

	// Released gw < minimum also gets 426 on renewal.
	h.clk.Advance(2 * time.Hour)
	cc := makeTLSCertFromPEM(t, out.Certificate, priv)
	mtlsCli := h.httpClient(&cc)
	defer mtlsCli.CloseIdleConnections()

	oldRenewReq, err := http.NewRequest(http.MethodPost, h.origin.Canonical+RouteRenew, strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	oldRenewReq.Header.Set("User-Agent", "gw/v0.2.3")
	oldRenewResp, err := mtlsCli.Do(oldRenewReq)
	if err != nil {
		t.Fatal(err)
	}
	oldRenewRaw, _ := io.ReadAll(oldRenewResp.Body)
	oldRenewResp.Body.Close()
	if oldRenewResp.StatusCode != http.StatusUpgradeRequired || oldRenewResp.Header.Get(gwcompat.MinimumHeader) != gwcompat.Minimum {
		t.Fatalf("old gw v0.2.3 renew = %d hdr=%v body=%q, want 426", oldRenewResp.StatusCode, oldRenewResp.Header, string(oldRenewRaw))
	}
}
