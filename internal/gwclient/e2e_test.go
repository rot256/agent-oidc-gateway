package gwclient

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/testfixture/quictest"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/enroll"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/namestore"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

type testGateway struct {
	t           *testing.T
	origin      string
	pinFile     string
	token       string
	stateDir    string
	namespaceID string

	mu     sync.Mutex
	now    time.Time
	ca     *agentpki.CA
	maxAge time.Duration

	svc     *enroll.Service
	server  *tlsutil.AgentQUIC
	handler atomic.Value // http.HandlerFunc

	requestHits atomic.Int64
	enrollHits  atomic.Int64
	checkHits   atomic.Int64
	renewHits   atomic.Int64
	capsHits    atomic.Int64
	awsHits     atomic.Int64

	liveGrants               []RequestPairResult
	signingPublicKey         string
	commitIdentity           *CommitIdentityCapability
	signCommitRefused        bool
	signTagRefused           bool
	signCommitRequiresIntent bool
	signTagRequiresIntent    bool
	signHandler              http.HandlerFunc
	renewHandler             http.HandlerFunc
	awsHandler               http.HandlerFunc
	rawHandler               http.HandlerFunc

	onClientHello func(*tls.ClientHelloInfo) error
	onVerifyConn  func(tls.ConnectionState) error

	lastAuthLeafMu  sync.Mutex
	lastAuthLeafDER []byte
}

func startTestGateway(t *testing.T, baseNow time.Time) *testGateway {
	t.Helper()
	return startTestGatewayWithEnrollHook(t, baseNow, nil)
}

func startTestGatewayWithEnrollHook(t *testing.T, baseNow time.Time, onEnroll func(int64)) *testGateway {
	t.Helper()

	dir := t.TempDir()
	nsDir := filepath.Join(dir, "namestore")
	if err := os.Mkdir(nsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rep, err := namestore.Init(nsDir)
	if err != nil {
		t.Fatalf("namestore.Init: %v", err)
	}

	ca, err := agentpki.GenerateCA("test-gw client CA", baseNow, 365*24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}

	// Self-signed ECDSA server leaf cert for 127.0.0.1 with long validity so
	// advancing the test clock by 30+ days stays within server cert validity.
	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate server key: %v", err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             baseNow.Add(-24 * time.Hour),
		NotAfter:              baseNow.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, srvTmpl, srvKey.Public(), srvKey)
	if err != nil {
		t.Fatalf("create server cert: %v", err)
	}
	srvCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER})
	pinFile := filepath.Join(dir, "server-pin.pem")
	if err := os.WriteFile(pinFile, srvCertPEM, 0o600); err != nil {
		t.Fatalf("write server pin: %v", err)
	}
	srvTLSCert := tls.Certificate{
		Certificate: [][]byte{srvDER},
		PrivateKey:  srvKey,
	}

	gw := &testGateway{
		t:           t,
		pinFile:     pinFile,
		token:       "gwc_e2e_bootstrap_token_0123456789abcdef______A",
		stateDir:    nsDir,
		namespaceID: rep.NamespaceID,
		now:         baseNow,
		ca:          ca,
		maxAge:      30 * 24 * time.Hour,
	}

	gw.svc = enroll.NewService(enroll.WithClock(gw.Now))

	tlsCfg, err := tlsutil.AgentServerConfig(srvTLSCert, tlsutil.AgentTLSOptions{
		ClientCAs: gw.svc.ClientCAPool,
		CheckLeaf: gw.svc.CheckLeaf,
		Time:      gw.Now,
	})
	if err != nil {
		t.Fatalf("AgentServerConfig: %v", err)
	}
	baseGetConfig := tlsCfg.GetConfigForClient
	tlsCfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		gw.mu.Lock()
		helloHook := gw.onClientHello
		verifyHook := gw.onVerifyConn
		gw.mu.Unlock()
		if helloHook != nil {
			if err := helloHook(hello); err != nil {
				return nil, err
			}
		}
		cfg, err := baseGetConfig(hello)
		if err != nil || verifyHook == nil {
			return cfg, err
		}
		baseVerify := cfg.VerifyConnection
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if baseVerify != nil {
				if err := baseVerify(cs); err != nil {
					return err
				}
			}
			return verifyHook(cs)
		}
		return cfg, nil
	}
	ln := quictest.Listen(t)
	gw.origin = "https://" + ln.LocalAddr().String()

	if err := gw.svc.Unlock(gw.runtimeConfig(nil, 7*24*time.Hour, 30*24*time.Hour)); err != nil {
		_ = ln.Close()
		t.Fatalf("svc.Unlock: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc(enroll.RouteEnroll, func(w http.ResponseWriter, r *http.Request) {
		count := gw.enrollHits.Add(1)
		if onEnroll != nil {
			onEnroll(count)
		}
		gw.svc.ServeEnroll(w, r)
	})
	mux.HandleFunc(enroll.RouteEnrollCheck, func(w http.ResponseWriter, r *http.Request) {
		gw.checkHits.Add(1)
		gw.svc.ServeEnrollCheck(w, r)
	})
	mux.HandleFunc(enroll.RouteRenew, func(w http.ResponseWriter, r *http.Request) {
		gw.renewHits.Add(1)
		gw.mu.Lock()
		h := gw.renewHandler
		gw.mu.Unlock()
		if h != nil {
			h(w, r)
			return
		}
		gw.svc.ServeRenew(w, r)
	})
	mux.HandleFunc(rawRedeemRoute, func(w http.ResponseWriter, r *http.Request) {
		gw.mu.Lock()
		h := gw.rawHandler
		gw.mu.Unlock()
		if h != nil {
			h(w, r)
			return
		}
		if _, apiErr := gw.svc.AuthenticateRequest(r); apiErr != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(apiErr.Status)
			fmt.Fprintf(w, `{"error":{"code":%q,"message":%q}}`, apiErr.Code, apiErr.Message)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[]}`))
	})
	mux.HandleFunc(RouteCapabilities, func(w http.ResponseWriter, r *http.Request) {
		gw.capsHits.Add(1)
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			_, _ = w.Write([]byte(`{"error":{"code":"method_not_allowed","message":"GET is required"}}`))
			return
		}
		p, apiErr := gw.svc.AuthenticateRequest(r)
		if apiErr != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(apiErr.Status)
			fmt.Fprintf(w, `{"error":{"code":%q,"message":%q}}`, apiErr.Code, apiErr.Message)
			return
		}
		gw.mu.Lock()
		exp := p.EnrolledAt().Add(gw.maxAge)
		if gw.ca != nil && gw.ca.Cert != nil && gw.ca.Cert.NotAfter.Before(exp) {
			exp = gw.ca.Cert.NotAfter
		}
		grants := make([]RequestPairResult, len(gw.liveGrants))
		copy(grants, gw.liveGrants)
		signPub := gw.signingPublicKey
		signCommitRefused := gw.signCommitRefused
		signTagRefused := gw.signTagRefused
		signCommitRequiresIntent := gw.signCommitRequiresIntent
		signTagRequiresIntent := gw.signTagRequiresIntent
		var commitIdent *CommitIdentityCapability
		if gw.commitIdentity != nil {
			cp := *gw.commitIdentity
			commitIdent = &cp
		}
		gw.mu.Unlock()
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(CapabilitiesResponse{
			PrincipalID:              p.ID(),
			Name:                     p.Name(),
			Client:                   p.Client(),
			EnrolledAt:               p.EnrolledAt(),
			NotBefore:                p.NotBefore(),
			NotAfter:                 p.NotAfter(),
			EnrollmentExpiresAt:      exp,
			Permissions:              []PermissionCapability{},
			RepoPolicies:             []RepoPolicyCapability{},
			Boxes:                    []BoxCapability{},
			Secrets:                  []SecretCapability{},
			SigningPublicKey:         signPub,
			CommitIdentity:           commitIdent,
			SignCommitRefused:        signCommitRefused,
			SignTagRefused:           signTagRefused,
			SignCommitRequiresIntent: signCommitRequiresIntent,
			SignTagRequiresIntent:    signTagRequiresIntent,
			Lifetimes: LifetimesCapability{
				Idle: "1h",
				Max:  "365d",
			},
			BranchPrefix: p.BranchPrefix().String(),
			LiveGrants:   grants,
		})
	})
	mux.HandleFunc("POST /gw/v1/sign/", func(w http.ResponseWriter, r *http.Request) {
		gw.mu.Lock()
		h := gw.signHandler
		gw.mu.Unlock()
		if h == nil {
			http.NotFound(w, r)
			return
		}
		h(w, r)
	})
	mux.HandleFunc("/gw/v1/aws/credentials", func(w http.ResponseWriter, r *http.Request) {
		gw.awsHits.Add(1)
		if _, apiErr := gw.svc.AuthenticateRequest(r); apiErr != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(apiErr.Status)
			fmt.Fprintf(w, `{"error":{"code":%q,"message":%q}}`, apiErr.Code, apiErr.Message)
			return
		}
		gw.mu.Lock()
		h := gw.awsHandler
		gw.mu.Unlock()
		if h == nil {
			http.NotFound(w, r)
			return
		}
		h(w, r)
	})
	mux.HandleFunc("/gw/v1/test-auth", func(w http.ResponseWriter, r *http.Request) {
		p, apiErr := gw.svc.AuthenticateRequest(r)
		if apiErr != nil {
			w.WriteHeader(apiErr.Status)
			fmt.Fprintf(w, `{"error":{"code":%q,"message":%q}}`, apiErr.Code, apiErr.Message)
			return
		}
		gw.lastAuthLeafMu.Lock()
		gw.lastAuthLeafDER = p.LeafDER()
		gw.lastAuthLeafMu.Unlock()
		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, `{"name":%q,"principal_id":%q,"leaf_hex":%q}`, p.Name(), p.ID(), hex.EncodeToString(p.LeafDER()))
	})

	gw.handler.Store(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gw.requestHits.Add(1)
		mux.ServeHTTP(w, r)
	}))
	gw.server = quictest.Serve(t, ln, tlsCfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gw.handler.Load().(http.HandlerFunc)(w, r)
	}), nil)

	t.Cleanup(func() {
		_ = gw.server.Close()
		_ = gw.svc.Close()
	})
	return gw
}

// Install the test hook atomically. HTTP/3 serves requests on independent goroutines.
func (g *testGateway) intercept(h func(http.ResponseWriter, *http.Request, http.Handler)) {
	next := g.handler.Load().(http.HandlerFunc)
	g.handler.Store(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h(w, r, next)
	}))
}

func (g *testGateway) Now() time.Time {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.now
}

func (g *testGateway) Advance(d time.Duration) {
	g.mu.Lock()
	g.now = g.now.Add(d)
	g.mu.Unlock()
}

func (g *testGateway) runtimeConfig(cutoff *time.Time, certLife, maxAge time.Duration) enroll.RuntimeConfig {
	g.mu.Lock()
	ca := g.ca
	g.mu.Unlock()
	var cut *config.UTCTimestamp
	if cutoff != nil {
		cut = config.NewUTCTimestamp(*cutoff)
	}
	return enroll.RuntimeConfig{
		AdvertisedOrigin: g.origin,
		Clients: map[string]config.ClientConfig{
			"ci-agent": {
				TokenHash:           config.HashClientToken(g.token),
				IdentitiesNotBefore: cut,
			},
		},
		AgentIdentity: &config.AgentIdentityConfig{
			NameStateDir:    g.stateDir,
			NamespaceID:     g.namespaceID,
			CACert:          string(ca.CertPEM),
			CAKey:           string(ca.KeyPEM),
			CertLifetime:    config.Duration(certLife),
			MaxIdentityAge:  config.Duration(maxAge),
			EnrollRateLimit: 100,
		},
	}
}

func (g *testGateway) reload(ca *agentpki.CA, cutoff *time.Time, certLife, maxAge time.Duration) {
	g.t.Helper()
	g.mu.Lock()
	if ca != nil {
		g.ca = ca
	}
	g.maxAge = maxAge
	g.mu.Unlock()
	if err := g.svc.Reload(g.runtimeConfig(cutoff, certLife, maxAge)); err != nil {
		g.t.Fatalf("svc.Reload: %v", err)
	}
}

func (g *testGateway) env(gwDir string) GetenvFunc {
	return makeMapGetenv(map[string]string{
		EnvOrigin:      g.origin,
		EnvServerCert:  g.pinFile,
		EnvClientToken: g.token,
		EnvDir:         gwDir,
	})
}

func (g *testGateway) envNoToken(gwDir string) GetenvFunc {
	return makeMapGetenv(map[string]string{
		EnvOrigin:     g.origin,
		EnvServerCert: g.pinFile,
		EnvDir:        gwDir,
	})
}

func (g *testGateway) lastAuthLeaf() []byte {
	g.lastAuthLeafMu.Lock()
	defer g.lastAuthLeafMu.Unlock()
	return bytes.Clone(g.lastAuthLeafDER)
}

func TestE2EEnrollRenewWarningsAndTransportSwitch(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)

	workDir := filepath.Join(t.TempDir(), "my-repo")
	if err := os.Mkdir(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	gwDir := filepath.Join(workDir, ".bx")

	// 1. bx init: Baxter chooses the name.
	initRes, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Getenv: gw.env(gwDir),
		Now:    gw.Now,
	})
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if slug, seq, err := agentpki.ValidateName(initRes.Name); err != nil || slug != initRes.Name || seq != 0 {
		t.Fatalf("unexpected enrolled name: %q", initRes.Name)
	}
	if initRes.Client != "ci-agent" || initRes.Origin != gw.origin {
		t.Fatalf("unexpected init result: %+v", initRes)
	}
	// Verify ML-DSA-65 private key permissions (0600).
	keyInfo, err := os.Lstat(filepath.Join(gwDir, "gens", initRes.Generation, "key.pem"))
	if err != nil {
		t.Fatalf("stat key.pem: %v", err)
	}
	if keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("key.pem mode = %04o, want 0600", keyInfo.Mode().Perm())
	}

	// 2. Changed BX_ORIGIN is refused when opening a Baxter session.
	_, err = OpenGatewaySession(context.Background(), SessionOptions{
		Cwd:  workDir,
		Mode: CallModeControl,
		Getenv: makeMapGetenv(map[string]string{
			EnvOrigin:     "https://other.example.com",
			EnvServerCert: gw.pinFile,
			EnvDir:        gwDir,
		}),
		Now: gw.Now,
	})
	if !errors.Is(err, ErrOriginMismatch) {
		t.Fatalf("expected ErrOriginMismatch, got %v", err)
	}

	// 3. Fresh cert (<15m old): OpenGatewaySession does NOT renew, makes no
	// /gw/v1/capabilities call, and emits no warning.
	freshCapsBefore := gw.capsHits.Load()
	var warnBuf bytes.Buffer
	sess, err := OpenGatewaySession(context.Background(), SessionOptions{
		Cwd:      workDir,
		Mode:     CallModeControl,
		Getenv:   gw.envNoToken(gwDir),
		Now:      gw.Now,
		Warnings: &warnBuf,
	})
	if err != nil {
		t.Fatalf("OpenGatewaySession fresh: %v", err)
	}
	if sess.Renewed {
		t.Fatal("expected no renewal for fresh leaf")
	}
	if gw.renewHits.Load() != 0 {
		t.Fatalf("expected 0 renew hits, got %d", gw.renewHits.Load())
	}
	if got := gw.capsHits.Load() - freshCapsBefore; got != 0 {
		t.Fatalf("fresh leaf expected 0 /capabilities calls, got %d", got)
	}
	if warnBuf.Len() != 0 {
		t.Fatalf("unexpected warning on fresh enrollment: %q", warnBuf.String())
	}
	origLeafDER := bytes.Clone(sess.Generation.LeafCert.Raw)
	origNotAfter := sess.Generation.NotAfter

	// Verify mTLS works on authenticated server route.
	resp, err := sess.HTTPClient.Get(gw.origin + "/gw/v1/test-auth")
	if err != nil {
		t.Fatalf("GET /gw/v1/test-auth: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("test-auth status = %d, want 200", resp.StatusCode)
	}
	if !bytes.Equal(gw.lastAuthLeaf(), origLeafDER) {
		t.Fatal("server did not observe original leaf cert")
	}
	_ = sess.Close()

	// 4. Advance clock +15m: OpenGatewaySession renews and switches to a fresh
	// client transport using the NEW leaf certificate.
	gw.Advance(15 * time.Minute)
	warnBuf.Reset()
	sess2, err := OpenGatewaySession(context.Background(), SessionOptions{
		Cwd:      workDir,
		Mode:     CallModeControl,
		Getenv:   gw.envNoToken(gwDir),
		Now:      gw.Now,
		Warnings: &warnBuf,
	})
	if err != nil {
		t.Fatalf("OpenGatewaySession after 15m: %v", err)
	}
	if !sess2.Renewed {
		t.Fatal("expected renewal after 15m")
	}
	if gw.renewHits.Load() != 1 {
		t.Fatalf("expected 1 renew hit, got %d", gw.renewHits.Load())
	}
	if !sess2.Generation.NotAfter.After(origNotAfter) {
		t.Fatalf("renewed NotAfter %s not after original %s", sess2.Generation.NotAfter, origNotAfter)
	}
	if sess2.Generation.Record.PrincipalID != initRes.PrincipalID || sess2.Generation.Record.Name != initRes.Name {
		t.Fatal("renewal changed identity name or principal ID")
	}
	renewedLeafDER := bytes.Clone(sess2.Generation.LeafCert.Raw)
	if sess.Generation.Record.LeafSPKI == sess2.Generation.Record.LeafSPKI {
		t.Fatal("renewal reused the previous key")
	}
	if bytes.Equal(renewedLeafDER, origLeafDER) {
		t.Fatal("renewed leaf DER matches original leaf")
	}

	// Verify fresh transport presents the NEW leaf cert to the server.
	resp2, err := sess2.HTTPClient.Get(gw.origin + "/gw/v1/test-auth")
	if err != nil {
		t.Fatalf("GET /gw/v1/test-auth after renewal: %v", err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("test-auth after renewal status = %d", resp2.StatusCode)
	}
	if !bytes.Equal(gw.lastAuthLeaf(), renewedLeafDER) {
		t.Fatal("fresh transport did not present renewed leaf certificate")
	}
	_ = sess2.Close()

	// 5. Advance to 2 days before enrollment_expires_at (total +28d from baseNow):
	// first renew extends leaf to exact enrollment_expires_at ceiling; then verify
	// <=3d warning is shown ONLY for CallModeControl and NEVER for CallModeWrapper,
	// and subsequent call does NOT hit /gw/v1/renew because NotAfter == ceiling.
	// Step day-by-day within leaf lifetime so cert remains unexpired.
	for i := 0; i < 4; i++ {
		gw.Advance(6 * 24 * time.Hour)
		s, err := OpenGatewaySession(context.Background(), SessionOptions{
			Cwd:    workDir,
			Mode:   CallModeWrapper,
			Getenv: gw.envNoToken(gwDir),
			Now:    gw.Now,
		})
		if err != nil {
			t.Fatalf("step %d OpenGatewaySession: %v", i, err)
		}
		_ = s.Close()
	}
	// Now at baseNow + 24d 15m. Advance to day 27.
	gw.Advance(72 * time.Hour)

	// Control verb emits <=3d warning from the renewal response without an extra
	// GET /gw/v1/capabilities.
	capsBefore := gw.capsHits.Load()
	warnBuf.Reset()
	sCtrl, err := OpenGatewaySession(context.Background(), SessionOptions{
		Cwd:      workDir,
		Mode:     CallModeControl,
		Getenv:   gw.envNoToken(gwDir),
		Now:      gw.Now,
		Warnings: &warnBuf,
	})
	if err != nil {
		t.Fatalf("control session near expiry: %v", err)
	}
	_ = sCtrl.Close()
	if gw.capsHits.Load() != capsBefore {
		t.Fatalf("OpenGatewaySession(CallModeControl) made %d extra /capabilities calls, want 0", gw.capsHits.Load()-capsBefore)
	}
	if !strings.Contains(warnBuf.String(), "warning: enrollment expires in") || !strings.Contains(warnBuf.String(), `run "bx init" after it expires`) {
		t.Fatalf("expected <=3d enrollment warning directing re-enroll after expiry, got %q", warnBuf.String())
	}

	// A control verb that calls GetCapabilities (e.g. bx caps) near enrollment
	// expiry fetches /gw/v1/capabilities exactly once and emits the warning once.
	gw.Advance(10 * time.Minute)
	capsBefore = gw.capsHits.Load()
	warnBuf.Reset()
	sCaps, err := OpenGatewaySession(context.Background(), SessionOptions{
		Cwd:      workDir,
		Mode:     CallModeControl,
		Getenv:   gw.envNoToken(gwDir),
		Now:      gw.Now,
		Warnings: &warnBuf,
	})
	if err != nil {
		t.Fatalf("control session for caps: %v", err)
	}
	if gw.capsHits.Load() != capsBefore {
		_ = sCaps.Close()
		t.Fatalf("OpenGatewaySession(CallModeControl) without renewal made %d /capabilities calls, want 0", gw.capsHits.Load()-capsBefore)
	}
	if _, err := sCaps.GetCapabilities(context.Background()); err != nil {
		_ = sCaps.Close()
		t.Fatalf("GetCapabilities: %v", err)
	}
	_ = sCaps.Close()
	if got := gw.capsHits.Load() - capsBefore; got != 1 {
		t.Fatalf("bx caps flow made %d /capabilities calls, want 1", got)
	}
	if got := strings.Count(warnBuf.String(), "warning: enrollment expires in"); got != 1 {
		t.Fatalf("expected 1 enrollment expiry warning from GetCapabilities, got %d (%q)", got, warnBuf.String())
	}

	// Wrapper mode emits NO warning even near the enrollment deadline.
	warnBuf.Reset()
	sWrap, err := OpenGatewaySession(context.Background(), SessionOptions{
		Cwd:      workDir,
		Mode:     CallModeWrapper,
		Getenv:   gw.envNoToken(gwDir),
		Now:      gw.Now,
		Warnings: &warnBuf,
	})
	if err != nil {
		t.Fatalf("wrapper session near expiry: %v", err)
	}
	_ = sWrap.Close()
	if warnBuf.Len() != 0 {
		t.Fatalf("wrapper mode must never emit enrollment expiry warning, got %q", warnBuf.String())
	}
}

func TestE2EAdvisoryRenewalFailureSilencedForWrapperWarnedForControl(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)

	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".bx")
	if _, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Getenv: gw.env(gwDir),
		Now:    gw.Now,
	}); err != nil {
		t.Fatalf("Init: %v", err)
	}

	// Advance +25h so renewal is due, then lock Baxter so /gw/v1/renew fails
	// with 503 locked / TLS error while local leaf is still valid.
	gw.Advance(25 * time.Hour)
	gw.svc.Lock()

	var ctrlWarn bytes.Buffer
	sCtrl, err := OpenGatewaySession(context.Background(), SessionOptions{
		Cwd:      workDir,
		Mode:     CallModeControl,
		Getenv:   gw.envNoToken(gwDir),
		Now:      gw.Now,
		Warnings: &ctrlWarn,
	})
	if err != nil {
		t.Fatalf("control session should continue on advisory renewal failure: %v", err)
	}
	_ = sCtrl.Close()
	if !strings.Contains(ctrlWarn.String(), "warning: certificate renewal failed") {
		t.Fatalf("expected advisory renewal warning on control verb, got %q", ctrlWarn.String())
	}

	var wrapWarn bytes.Buffer
	sWrap, err := OpenGatewaySession(context.Background(), SessionOptions{
		Cwd:      workDir,
		Mode:     CallModeWrapper,
		Getenv:   gw.envNoToken(gwDir),
		Now:      gw.Now,
		Warnings: &wrapWarn,
	})
	if err != nil {
		t.Fatalf("wrapper session should continue silently on advisory renewal failure: %v", err)
	}
	_ = sWrap.Close()
	if wrapWarn.Len() != 0 {
		t.Fatalf("wrapper session must stay silent on advisory renewal failure, got %q", wrapWarn.String())
	}
}

func TestE2EIssuerRotationAndReplacementSafety(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)

	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".bx")

	first, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Getenv: gw.env(gwDir),
		Now:    gw.Now,
	})
	if err != nil {
		t.Fatalf("initial Init: %v", err)
	}

	// Init must not create a cfg/ directory; plant a generated config file to verify
	// pruning removes cfg/ cleanly on rotation.
	cfgDir := filepath.Join(gwDir, "gens", first.Generation, "cfg")
	if _, err := os.Stat(cfgDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Init unexpectedly created cfg/ directory: %v", err)
	}
	if err := os.Mkdir(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, awsConfigFilename)
	if err := os.WriteFile(cfgPath, []byte("[default]\nregion=us-west-2\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Active same-origin identity: bx init keeps it.
	if res, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Getenv: gw.env(gwDir),
		Now:    gw.Now,
	}); err != nil || res.Outcome != InitKept || res.Generation != first.Generation || res.Name != first.Name {
		t.Fatalf("Init over an active same-origin identity = %+v, %v; want it kept", res, err)
	}
	if gw.checkHits.Load() != 0 {
		t.Fatalf("expected 0 /enroll/check calls for active identity, got %d", gw.checkHits.Load())
	}

	// 2. Same-key CA certificate renewal: existing leaf remains valid; Init keeps it.
	gw.Advance(time.Hour)
	renewedSameKeyCA, err := agentpki.RenewCACertSameKey(gw.ca, gw.Now(), 365*24*time.Hour)
	if err != nil {
		t.Fatalf("RenewCACertSameKey: %v", err)
	}
	gw.reload(renewedSameKeyCA, nil, 7*24*time.Hour, 30*24*time.Hour)
	if res, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Getenv: gw.env(gwDir),
		Now:    gw.Now,
	}); err != nil || res.Outcome != InitKept || res.Generation != first.Generation {
		t.Fatalf("Init after same-key CA renewal = %+v, %v; want the identity kept", res, err)
	}

	// 3. Locked Baxter: Init refuses replacement and preserves active generation.
	gw.svc.Lock()
	if _, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Getenv: gw.env(gwDir),
		Now:    gw.Now,
	}); err == nil {
		t.Fatal("expected Init to refuse replacement while Baxter is locked")
	}
	// Unlock with the same CA again.
	if err := gw.svc.Unlock(gw.runtimeConfig(nil, 7*24*time.Hour, 30*24*time.Hour)); err != nil {
		t.Fatalf("Unlock: %v", err)
	}

	// 4. Wrong server pin: Init refuses immediately without calling /enroll/check
	// and preserves the typed server-cert verification error.
	wrongPin := writeTestServerCertPEM(t, t.TempDir(), "wrong.pem", false)
	checksBeforeWrongPin := gw.checkHits.Load()
	if _, err := Init(context.Background(), InitOptions{
		Cwd: workDir,
		Getenv: makeMapGetenv(map[string]string{
			EnvOrigin:      gw.origin,
			EnvServerCert:  wrongPin,
			EnvClientToken: gw.token,
			EnvDir:         gwDir,
		}),
		Now: gw.Now,
	}); !errors.Is(err, tlsutil.ErrServerCertVerification) {
		t.Fatalf("Init on wrong server pin err = %v, want tlsutil.ErrServerCertVerification", err)
	}
	if gw.checkHits.Load() != checksBeforeWrongPin {
		t.Fatal("wrong server pin must not trigger /enroll/check")
	}

	// 5. Fresh-key client-CA rotation (same subject DN): mTLS probe fails the
	// handshake, server-only /enroll/check confirms new issuer SPKI, and Init
	// atomically replaces with expected_issuer_spki precondition!
	freshCA, err := agentpki.GenerateCA("test-gw client CA", gw.Now(), 365*24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA fresh: %v", err)
	}
	gw.reload(freshCA, nil, 7*24*time.Hour, 30*24*time.Hour)

	checksBefore := gw.checkHits.Load()
	second, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Getenv: gw.env(gwDir),
		Now:    gw.Now,
	})
	if err != nil {
		t.Fatalf("Init after fresh-key CA rotation: %v", err)
	}
	if gw.checkHits.Load() <= checksBefore {
		t.Fatal("expected /enroll/check to run for CA rotation recovery")
	}
	if second.Outcome != InitReplaced || second.Generation == first.Generation || second.Name == first.Name ||
		second.PreviousName != first.Name || !errors.Is(second.ReplacedBecause, ErrIssuerRotated) {
		t.Fatalf("expected fresh generation & name after rotation: first=%+v second=%+v", first, second)
	}

	// Removing the old files preserves the retirement error for bound helpers.
	ws2, err := DiscoverExisting(context.Background(), workDir, gw.envNoToken(gwDir))
	if err != nil {
		t.Fatal(err)
	}
	defer ws2.Close()
	if _, err := ws2.LoadGeneration(first.Generation); !errors.Is(err, ErrGenerationRetired) {
		t.Fatalf("expected ErrGenerationRetired for old generation, got %v", err)
	}
	if _, err := OpenGatewaySession(context.Background(), SessionOptions{
		Cwd:                workDir,
		Mode:               CallModeWrapper,
		ExpectedGeneration: first.Generation,
		Getenv:             gw.envNoToken(gwDir),
		Now:                gw.Now,
	}); !errors.Is(err, ErrGenerationRetired) {
		t.Fatalf("expected ErrGenerationRetired for ExpectedGeneration=%s, got %v", first.Generation, err)
	}
	if _, err := os.Stat(cfgPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("retired generation cfg still exists: %v", err)
	}

	// 6. Client disabled via cutoff: mTLS probe returns 403 client_disabled,
	// Init replaces directly once clock advances past cutoff.
	cutoff := gw.Now()
	gw.reload(nil, &cutoff, 7*24*time.Hour, 30*24*time.Hour)
	gw.Advance(time.Second)

	third, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Getenv: gw.env(gwDir),
		Now:    gw.Now,
	})
	if err != nil {
		t.Fatalf("Init after cutoff disable: %v", err)
	}
	if third.Generation == second.Generation || third.Name == second.Name {
		t.Fatalf("expected new generation after cutoff replacement: %+v vs %+v", second, third)
	}
}

func TestE2ENonRotationHandshakeFailureDoesNotReenroll(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)

	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".bx")

	first, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Getenv: gw.env(gwDir),
		Now:    gw.Now,
	})
	if err != nil {
		t.Fatalf("initial Init: %v", err)
	}

	assertPreserved := func(label string, enrollsBefore int64) {
		t.Helper()
		if gw.enrollHits.Load() != enrollsBefore {
			t.Fatalf("%s triggered /enroll POST (%d -> %d)", label, enrollsBefore, gw.enrollHits.Load())
		}
		ws, err := DiscoverExisting(context.Background(), workDir, gw.envNoToken(gwDir))
		if err != nil {
			t.Fatalf("%s DiscoverExisting: %v", label, err)
		}
		defer ws.Close()
		curID, err := ws.CurrentGenerationID()
		if err != nil || curID != first.Generation {
			t.Fatalf("%s replaced active generation: got %q (%v), want %q", label, curID, err, first.Generation)
		}
	}

	// 1. mTLS handshake fails for a non-rotation reason while server-only
	// /enroll/check still reports the same client issuer SPKI: Init must query
	// /enroll/check, see the matching issuer, and refuse re-enrollment.
	gw.mu.Lock()
	gw.onVerifyConn = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) > 0 {
			return errors.New("simulated non-rotation mTLS handshake failure")
		}
		return nil
	}
	gw.mu.Unlock()

	enrollsBefore := gw.enrollHits.Load()
	checksBefore := gw.checkHits.Load()
	if _, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Getenv: gw.env(gwDir),
		Now:    gw.Now,
	}); err == nil {
		t.Fatal("expected Init to refuse replacement on non-rotation mTLS handshake failure")
	}
	if gw.checkHits.Load() <= checksBefore {
		t.Fatalf("expected /enroll/check to verify current issuer on mTLS handshake failure")
	}
	assertPreserved("same-issuer mTLS handshake failure", enrollsBefore)

	// 2. Server-wide TLS handshake failure (e.g. internal_error alert on every
	// connection): Init must refuse re-enrollment and preserve the generation.
	gw.mu.Lock()
	gw.onVerifyConn = nil
	gw.onClientHello = func(*tls.ClientHelloInfo) error {
		return errors.New("simulated TLS internal error")
	}
	gw.mu.Unlock()

	enrollsBefore = gw.enrollHits.Load()
	if _, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Getenv: gw.env(gwDir),
		Now:    gw.Now,
	}); err == nil {
		t.Fatal("expected Init to refuse replacement on server-wide TLS handshake failure")
	}
	assertPreserved("server-wide TLS handshake failure", enrollsBefore)
}

func TestE2EEnrollmentPrunesGenerations(t *testing.T) {
	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".bx")
	gensDir := filepath.Join(gwDir, gensDirName)
	hookErr := make(chan error, 1)
	gw := startTestGatewayWithEnrollHook(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC), func(count int64) {
		if count != 3 {
			return
		}
		// Make the outgoing generation fail the prune safety check after
		// the pre-enrollment check has already succeeded.
		raw, err := os.ReadFile(filepath.Join(gwDir, currentFilename))
		if err == nil {
			err = os.Chmod(filepath.Join(gensDir, strings.TrimSpace(string(raw))), 0o755)
		}
		hookErr <- err
	})
	var warnings bytes.Buffer
	opts := InitOptions{Cwd: workDir, Getenv: gw.env(gwDir), Now: gw.Now, Warnings: &warnings}
	enroll := func() InitResult {
		t.Helper()
		res, err := Init(t.Context(), opts)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	assertOnly := func(want string) {
		t.Helper()
		entries, err := os.ReadDir(gensDir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 1 || entries[0].Name() != want {
			t.Fatalf("generations = %v, want only %s", entries, want)
		}
	}
	first := enroll()
	ws, err := DiscoverExisting(t.Context(), workDir, gw.envNoToken(gwDir))
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	gen, err := ws.LoadCurrentGeneration()
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := os.ReadFile(filepath.Join(gen.Dir, keyFilename))
	if err != nil {
		t.Fatal(err)
	}
	stagedID, err := newGenerationID()
	if err != nil {
		t.Fatal(err)
	}
	// Simulate stopping after durable publication, before the prune step.
	func() {
		lock, err := ws.LockExclusive()
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Unlock()
		if _, err := ws.stageAndPublishGenerationLocked(stagedID, keyPEM, gen.Record); err != nil {
			t.Fatal(err)
		}
	}()
	abandoned := filepath.Join(gensDir, strings.Repeat("a", 32))
	if err := os.Mkdir(abandoned, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(abandoned, keyFilename), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	outside := filepath.Join(workDir, "outside")
	if err := os.Mkdir(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outside, "keep")
	if err := os.WriteFile(outsideFile, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(abandoned, "symlink")); err != nil {
		t.Fatal(err)
	}

	gw.Advance(8 * 24 * time.Hour)
	func() {
		lock, err := ws.LockShared()
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Unlock()
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		if _, err := Init(ctx, opts); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Init under shared lock = %v, want deadline exceeded", err)
		}
		current, err := ws.loadCurrentGenerationLocked()
		if err != nil || current.ID != stagedID {
			t.Fatalf("active generation changed under shared lock, want %s (error %v)", stagedID, err)
		}
		if _, err := os.Stat(filepath.Join(gensDir, first.Generation)); err != nil {
			t.Fatalf("old generation changed while shared lock held: %v", err)
		}
	}()
	second := enroll()
	assertOnly(second.Generation)
	if data, err := os.ReadFile(outsideFile); err != nil || string(data) != "untouched" {
		t.Fatalf("cleanup touched the symlink target: %q, %v", data, err)
	}

	gw.Advance(8 * 24 * time.Hour)
	third := enroll()
	if err := <-hookErr; err != nil {
		t.Fatal(err)
	}
	retiredDir := filepath.Join(gensDir, second.Generation)
	if got := warnings.String(); !strings.HasPrefix(got, "bx: warning: could not remove old workspace identities") || strings.Count(got, "\n") != 1 {
		t.Fatalf("want one cleanup warning, got %q", got)
	}
	loadedThird, err := ws.LoadGeneration(third.Generation)
	if err != nil {
		t.Fatalf("new generation unusable after prune failure: %v", err)
	}
	if _, err := ws.ensureAWSHome(t.Context(), loadedThird); err != nil {
		t.Fatalf("new AWS home unusable after prune failure: %v", err)
	}
	if _, err := ws.LoadGeneration(second.Generation); !errors.Is(err, ErrGenerationRetired) {
		t.Fatalf("load retired generation = %v, want ErrGenerationRetired", err)
	}
	if _, err := ws.ensureAWSHome(t.Context(), &LoadedGeneration{ID: second.Generation}); !errors.Is(err, ErrGenerationRetired) {
		t.Fatalf("AWS home setup for retired generation = %v, want ErrGenerationRetired", err)
	}
	// An unexpired same-origin identity would normally trigger a capabilities
	// probe. Cleanup refusal must happen before any Baxter request.
	if !gw.Now().Before(third.NotAfter) {
		t.Fatal("expected an unexpired identity for the blocked enrollment")
	}
	hits := gw.requestHits.Load()
	warnings.Reset()
	_, err = Init(t.Context(), opts)
	if got := gw.requestHits.Load() - hits; got != 0 {
		t.Fatalf("blocked enrollment sent %d Baxter requests", got)
	}
	if err == nil || !strings.Contains(err.Error(), retiredDir) ||
		!strings.Contains(err.Error(), "remove leftover generations manually") ||
		strings.Contains(err.Error(), "\n") {
		t.Fatalf("want a one-line manual cleanup error naming %s, got %v", retiredDir, err)
	}
	if _, err := ws.LoadGeneration(third.Generation); err != nil {
		t.Fatalf("active generation changed after refused enrollment: %v", err)
	}
	if err := os.RemoveAll(retiredDir); err != nil {
		t.Fatal(err)
	}
	gw.Advance(8 * 24 * time.Hour)
	fourth := enroll()
	assertOnly(fourth.Generation)
	if warnings.Len() != 0 {
		t.Fatalf("unexpected cleanup warning after retry: %q", warnings.String())
	}
}

func TestE2EConcurrentInitAndRenewal(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)

	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".bx")

	// Two concurrent Init calls serialize under workspace lock: exactly one
	// enrolls and the other sees the active enrollment and keeps it.
	var wg sync.WaitGroup
	errs := make([]error, 2)
	results := make([]InitResult, 2)
	for i := range errs {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx], errs[idx] = Init(context.Background(), InitOptions{
				Cwd:    workDir,
				Getenv: gw.env(gwDir),
				Now:    gw.Now,
			})
		}(i)
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatalf("concurrent Init: %v", err)
		}
	}
	if hits := gw.enrollHits.Load(); hits != 1 {
		t.Fatalf("concurrent Init enrolled %d times, want once (the other keeps that identity)", hits)
	}

	// Advance +25h and run 4 concurrent OpenGatewaySession renewals: all succeed
	// cleanly and only 1 actually calls /gw/v1/renew because the others reread
	// the newly renewed leaf under the workspace lock.
	gw.Advance(25 * time.Hour)
	gw.renewHits.Store(0)
	renewErrs := make([]error, 4)
	for i := range renewErrs {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			s, err := OpenGatewaySession(context.Background(), SessionOptions{
				Cwd:    workDir,
				Mode:   CallModeWrapper,
				Getenv: gw.envNoToken(gwDir),
				Now:    gw.Now,
			})
			if err == nil {
				_, err = s.GetCapabilities(t.Context())
				_ = s.Close()
			}
			renewErrs[idx] = err
		}(i)
	}
	wg.Wait()
	for i, err := range renewErrs {
		if err != nil {
			t.Fatalf("concurrent OpenGatewaySession %d failed: %v", i, err)
		}
	}
	if hits := gw.renewHits.Load(); hits != 1 {
		t.Fatalf("expected exactly 1 /gw/v1/renew call across 4 concurrent callers, got %d", hits)
	}
}

func TestE2ECopiedWorkspaceRejected(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)

	base := t.TempDir()
	origDir := filepath.Join(base, "orig", ".bx")
	if err := os.MkdirAll(filepath.Dir(origDir), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Init(context.Background(), InitOptions{
		Cwd:    filepath.Dir(origDir),
		Getenv: gw.env(origDir),
		Now:    gw.Now,
	}); err != nil {
		t.Fatalf("Init: %v", err)
	}

	// Copy .bx to another directory preserving 0700/0600 permissions.
	copyDir := filepath.Join(base, "copied", ".bx")
	if err := copyTreePrivate(origDir, copyDir); err != nil {
		t.Fatalf("copyTreePrivate: %v", err)
	}

	_, err := OpenGatewaySession(context.Background(), SessionOptions{
		Cwd:    filepath.Dir(copyDir),
		Mode:   CallModeControl,
		Getenv: gw.envNoToken(copyDir),
		Now:    gw.Now,
	})
	if !errors.Is(err, ErrWorkspaceRelocated) {
		t.Fatalf("expected ErrWorkspaceRelocated for copied workspace, got %v", err)
	}
}

func TestE2ELoweredMaxAgeAndDifferentOriginReplacement(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gwA := startTestGateway(t, baseNow)
	gwB := startTestGateway(t, baseNow)

	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".bx")

	first, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Getenv: gwA.env(gwDir),
		Now:    gwA.Now,
	})
	if err != nil {
		t.Fatalf("Init on gwA: %v", err)
	}

	// Lower max_identity_age from 30d to 4d on the server, then advance +25h.
	// Rotation must also shorten the new leaf to the updated ceiling.
	gwA.reload(nil, nil, 7*24*time.Hour, 4*24*time.Hour)
	gwA.Advance(25 * time.Hour)

	var warnBuf bytes.Buffer
	sess, err := OpenGatewaySession(context.Background(), SessionOptions{
		Cwd:      workDir,
		Mode:     CallModeControl,
		Getenv:   gwA.envNoToken(gwDir),
		Now:      gwA.Now,
		Warnings: &warnBuf,
	})
	if err != nil {
		t.Fatalf("OpenGatewaySession after lowered max-identity-age: %v", err)
	}
	if !sess.Renewed || !sess.Generation.NotAfter.Equal(baseNow.Add(4*24*time.Hour)) {
		t.Fatal("replacement leaf did not honor the lowered ceiling")
	}
	if !strings.Contains(warnBuf.String(), "warning: enrollment expires in") {
		t.Fatalf("expected <=3d warning after lowered max_identity_age, got %q", warnBuf.String())
	}
	_ = sess.Close()

	// bx init against a different origin (gwB) refuses without --replace,
	// leaving gen A in place and never contacting gwB's bootstrap endpoints.
	gwB.Advance(25 * time.Hour)
	_, err = Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Getenv: gwB.env(gwDir),
		Now:    gwB.Now,
	})
	var replaceErr *ReplaceRequiredError
	if !errors.As(err, &replaceErr) || replaceErr.Reason != ReplaceOtherOrigin || replaceErr.Name != first.Name {
		t.Fatalf("Init on different origin without --replace = %v, want ReplaceRequiredError(other origin)", err)
	}
	if !strings.Contains(FormatClientError(err), "bx init --replace") {
		t.Fatalf("refusal does not name bx init --replace: %q", FormatClientError(err))
	}
	if gwB.enrollHits.Load() != 0 || gwB.checkHits.Load() != 0 {
		t.Fatal("refused Init contacted the other Baxter")
	}
	if id, err := currentGenerationID(t, workDir, gwB.envNoToken(gwDir)); err != nil || id != first.Generation {
		t.Fatalf("refused Init changed the current generation: %q, %v", id, err)
	}

	// With --replace it replaces cleanly and retires gen A.
	second, err := Init(context.Background(), InitOptions{
		Cwd:     workDir,
		Replace: true,
		Getenv:  gwB.env(gwDir),
		Now:     gwB.Now,
	})
	if err != nil {
		t.Fatalf("Init on different origin gwB: %v", err)
	}
	if second.Outcome != InitReplaced || second.Origin != gwB.origin || second.Generation == first.Generation ||
		second.PreviousOrigin != gwA.origin || !errors.Is(second.ReplacedBecause, ErrOriginMismatch) {
		t.Fatalf("unexpected replacement result: %+v", second)
	}

	wsCheck, err := DiscoverExisting(context.Background(), workDir, gwB.envNoToken(gwDir))
	if err != nil {
		t.Fatal(err)
	}
	defer wsCheck.Close()
	cur, err := wsCheck.LoadCurrentGeneration()
	if err != nil {
		t.Fatal(err)
	}
	if cur.ID != second.Generation || cur.Record.Origin != gwB.origin {
		t.Fatalf("active generation mismatch: %+v", cur.Record)
	}
}

func TestE2ERaisedMaxAgeRestoresRenewalWithoutStaleDeadline(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)

	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".bx")

	first, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Getenv: gw.env(gwDir),
		Now:    gw.Now,
	})
	if err != nil {
		t.Fatalf("Init: %v", err)
	}

	// Lower max_identity_age from 30d to 4d, advance +25h, and rotate under that ceiling.
	gw.reload(nil, nil, 7*24*time.Hour, 4*24*time.Hour)
	gw.Advance(25 * time.Hour)
	s1, err := OpenGatewaySession(context.Background(), SessionOptions{
		Cwd:    workDir,
		Mode:   CallModeWrapper,
		Getenv: gw.envNoToken(gwDir),
		Now:    gw.Now,
	})
	if err != nil {
		t.Fatalf("OpenGatewaySession during lowered ceiling: %v", err)
	}
	_ = s1.Close()

	// Restore the enrollment ceiling while the shortened leaf is live.
	gw.reload(nil, nil, 7*24*time.Hour, 30*24*time.Hour)
	gw.Advance(2 * 24 * time.Hour)

	// Without a cached enrollment_expires_at, OpenGatewaySession asks Baxter,
	// renews cleanly, and emits no stale expiry warning.
	var warnBuf bytes.Buffer
	s2, err := OpenGatewaySession(context.Background(), SessionOptions{
		Cwd:      workDir,
		Mode:     CallModeControl,
		Getenv:   gw.envNoToken(gwDir),
		Now:      gw.Now,
		Warnings: &warnBuf,
	})
	if err != nil {
		t.Fatalf("OpenGatewaySession after restored max-identity-age: %v", err)
	}
	if !s2.Renewed || !s2.Generation.NotAfter.After(baseNow.Add(4*24*time.Hour)) {
		t.Fatal("expected leaf renewal once Baxter restored 30d max_identity_age")
	}
	if warnBuf.Len() != 0 {
		t.Fatalf("unexpected warning after restored 30d max-identity-age: %q", warnBuf.String())
	}
	resp, err := s2.HTTPClient.Get(gw.origin + "/gw/v1/test-auth")
	if err != nil {
		t.Fatalf("test-auth with live leaf: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("test-auth status = %d, want 200", resp.StatusCode)
	}
	_ = s2.Close()

	// bx init MUST probe Baxter and REFUSE replacing this live identity.
	if res, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Getenv: gw.env(gwDir),
		Now:    gw.Now,
	}); err != nil || res.Outcome != InitKept {
		t.Fatalf("expected Init to refuse replacing live identity despite stale advisory deadline, got %v", err)
	}

	// Verify active generation is still first.Generation.
	ws, err := DiscoverExisting(context.Background(), workDir, gw.envNoToken(gwDir))
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	curID, err := ws.CurrentGenerationID()
	if err != nil || curID != first.Generation {
		t.Fatalf("current generation changed: got %q (%v), want %q", curID, err, first.Generation)
	}
}

func TestE2EHTTP503CertificateExpiredDoesNotAuthorizeReplacement(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)

	// Wrap handler so GET /gw/v1/capabilities returns 503 certificate_expired
	// with an untrusted message containing a probe string.
	var inject503 atomic.Bool
	gw.intercept(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		if r.URL.Path == RouteCapabilities && inject503.Load() {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"code":"certificate_expired","message":"UNTRUSTED_SERVER_BODY_LEAK"}}`))
			return
		}
		next.ServeHTTP(w, r)
	})

	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".bx")
	first, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Getenv: gw.env(gwDir),
		Now:    gw.Now,
	})
	if err != nil {
		t.Fatalf("Init: %v", err)
	}

	inject503.Store(true)
	_, err = Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Getenv: gw.env(gwDir),
		Now:    gw.Now,
	})
	if err == nil {
		t.Fatal("expected Init to refuse replacement on 503 certificate_expired")
	}
	if strings.Contains(err.Error(), "UNTRUSTED_SERVER_BODY_LEAK") {
		t.Fatalf("error echoed untrusted server message body: %v", err)
	}

	ws, err := DiscoverExisting(context.Background(), workDir, gw.envNoToken(gwDir))
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	curID, err := ws.CurrentGenerationID()
	if err != nil || curID != first.Generation {
		t.Fatalf("503 certificate_expired replaced active generation: got %q want %q", curID, first.Generation)
	}
}

func TestE2EHTTP403IdentityInactivePreservesGeneration(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)

	var injectInactive atomic.Bool
	gw.intercept(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		if r.URL.Path == RouteCapabilities && injectInactive.Load() {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":{"code":"identity_inactive","message":"This identity no longer has access."}}`))
			return
		}
		next.ServeHTTP(w, r)
	})

	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".bx")
	first, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Getenv: gw.env(gwDir),
		Now:    gw.Now,
	})
	if err != nil {
		t.Fatalf("Init: %v", err)
	}

	enrollsBefore := gw.enrollHits.Load()
	checksBefore := gw.checkHits.Load()
	injectInactive.Store(true)

	_, err = Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Getenv: gw.env(gwDir),
		Now:    gw.Now,
	})
	if err == nil {
		t.Fatal("expected Init to refuse replacement on ambiguous 403 identity_inactive")
	}
	if gw.enrollHits.Load() != enrollsBefore {
		t.Fatalf("403 identity_inactive triggered /enroll POST (%d -> %d)", enrollsBefore, gw.enrollHits.Load())
	}
	if gw.checkHits.Load() != checksBefore {
		t.Fatalf("403 identity_inactive triggered /enroll/check (%d -> %d)", checksBefore, gw.checkHits.Load())
	}

	ws, err := DiscoverExisting(context.Background(), workDir, gw.envNoToken(gwDir))
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	curID, err := ws.CurrentGenerationID()
	if err != nil || curID != first.Generation {
		t.Fatalf("403 identity_inactive replaced active generation: got %q (%v), want %q", curID, err, first.Generation)
	}
}

func TestWorkspaceLockContextCancellation(t *testing.T) {
	ws := createValidTestWorkspace(t, filepath.Join(t.TempDir(), ".bx"))
	defer ws.Close()

	held, err := ws.LockExclusive()
	if err != nil {
		t.Fatalf("LockExclusive: %v", err)
	}
	defer held.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()

	start := time.Now()
	if _, err := ws.LockExclusiveContext(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("LockExclusiveContext err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("LockExclusiveContext took too long to abort: %s", elapsed)
	}

	ctx2, cancel2 := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		_, lErr := ws.LockSharedContext(ctx2)
		errCh <- lErr
	}()
	cancel2()
	if lErr := <-errCh; !errors.Is(lErr, context.Canceled) {
		t.Fatalf("LockSharedContext err = %v, want context.Canceled", lErr)
	}
}

// envAt is Baxter environment for a working directory without BX_DIR,
// so bx discovers .bx from cwd upward. tokenOK selects whether a bootstrap
// token is set.
func (g *testGateway) envAt(tokenOK bool) GetenvFunc {
	return g.wrapperEnv(tokenOK, nil)
}

func TestE2EInitParentDirectoryEnrollmentNeedsReplace(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)

	projectRoot := filepath.Join(t.TempDir(), "project")
	nested := filepath.Join(projectRoot, "sub", "deep")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	parentState := filepath.Join(projectRoot, ".bx")
	first, err := Init(context.Background(), InitOptions{Cwd: projectRoot, Getenv: gw.envAt(true), Now: gw.Now})
	if err != nil {
		t.Fatalf("Init in project root: %v", err)
	}

	// Accepted: bx init in a subdirectory reports the parent's identity and
	// changes nothing.
	kept, err := Init(context.Background(), InitOptions{Cwd: nested, Getenv: gw.envAt(true), Now: gw.Now})
	if err != nil || kept.Outcome != InitKept || kept.Name != first.Name || kept.WorkspacePath != parentState {
		t.Fatalf("Init in subdirectory = %+v, %v; want the parent identity kept", kept, err)
	}

	// Rejected (the leaf expired): neither bx init nor automatic enrollment
	// in the subdirectory replaces the parent's enrollment.
	gw.Advance(8 * 24 * time.Hour)
	enrolls := gw.enrollHits.Load()
	_, err = Init(context.Background(), InitOptions{Cwd: nested, Getenv: gw.envAt(true), Now: gw.Now})
	var replaceErr *ReplaceRequiredError
	if !errors.As(err, &replaceErr) || replaceErr.Reason != ReplaceInherited || replaceErr.WorkspacePath != parentState ||
		!errors.Is(replaceErr.Rejection, ErrCertificateExpired) {
		t.Fatalf("Init over a rejected parent enrollment = %v, want ReplaceRequiredError(inherited)", err)
	}
	if msg := FormatClientError(err); !strings.Contains(msg, "bx init --replace") || !strings.Contains(msg, parentState) {
		t.Fatalf("refusal = %q, want the parent path and bx init --replace", msg)
	}
	var notices bytes.Buffer
	if _, err := OpenGatewaySession(context.Background(), SessionOptions{
		Cwd: nested, Getenv: gw.envAt(true), Now: gw.Now, Notices: &notices,
	}); !errors.As(err, &replaceErr) {
		t.Fatalf("session over a rejected parent enrollment = %v, want ReplaceRequiredError", err)
	}
	if gw.enrollHits.Load() != enrolls || notices.Len() != 0 {
		t.Fatalf("refusals enrolled (%d new) or printed %q", gw.enrollHits.Load()-enrolls, notices.String())
	}
	if id, err := currentGenerationID(t, projectRoot, gw.envAt(false)); err != nil || id != first.Generation {
		t.Fatalf("refusal changed the parent's generation: %q, %v", id, err)
	}
	if _, err := os.Lstat(filepath.Join(nested, ".bx")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("refusal created state in the subdirectory: %v", err)
	}

	// An empty .bx in a parent directory never receives an enrollment: it
	// goes to .bx in the working directory instead.
	emptyRoot := filepath.Join(t.TempDir(), "empty-parent")
	emptyNested := filepath.Join(emptyRoot, "child")
	if err := os.MkdirAll(emptyNested, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(emptyRoot, ".bx"), 0o700); err != nil {
		t.Fatal(err)
	}
	inChild, err := Init(context.Background(), InitOptions{Cwd: emptyNested, Getenv: gw.envAt(true), Now: gw.Now})
	if err != nil || inChild.Outcome != InitEnrolled || inChild.WorkspacePath != filepath.Join(emptyNested, ".bx") {
		t.Fatalf("Init under an empty parent .gw = %+v, %v; want a new .gw in the working directory", inChild, err)
	}
	if entries, rerr := os.ReadDir(filepath.Join(emptyRoot, ".bx")); rerr != nil || len(entries) != 0 {
		t.Fatalf("Init modified the empty parent .bx: entries=%v err=%v", entries, rerr)
	}

	// --replace replaces it in place.
	gw.Advance(time.Second)
	replaced, err := Init(context.Background(), InitOptions{Cwd: nested, Replace: true, Getenv: gw.envAt(true), Now: gw.Now})
	if err != nil || replaced.Outcome != InitReplaced || replaced.WorkspacePath != parentState ||
		replaced.PreviousName != first.Name || replaced.Name == first.Name || !errors.Is(replaced.ReplacedBecause, ErrIdentityRejected) {
		t.Fatalf("Init --replace = %+v, %v", replaced, err)
	}

	// In the directory that holds .bx, a rejected enrollment is replaced
	// without --replace.
	gw.Advance(8 * 24 * time.Hour)
	again, err := Init(context.Background(), InitOptions{Cwd: projectRoot, Getenv: gw.envAt(true), Now: gw.Now})
	if err != nil || again.Outcome != InitReplaced || again.PreviousName != replaced.Name ||
		!errors.Is(again.ReplacedBecause, ErrCertificateExpired) {
		t.Fatalf("Init over a rejected enrollment in cwd = %+v, %v; want it replaced", again, err)
	}
	if want := "bx: Baxter no longer accepts " + replaced.Name + " (its certificate expired); enrolled as " + again.Name; EnrollmentNotice(again) != want {
		t.Fatalf("notice = %q, want %q", EnrollmentNotice(again), want)
	}
}

func TestE2EAutoEnrollOnFirstUse(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)

	// No token: the command fails as "not enrolled" and writes nothing.
	bare := t.TempDir()
	if _, err := OpenGatewaySession(context.Background(), SessionOptions{Cwd: bare, Getenv: gw.envAt(false), Now: gw.Now}); !errors.Is(err, ErrWorkspaceNotFound) {
		t.Fatalf("session without enrollment or token = %v, want ErrWorkspaceNotFound", err)
	}
	gwDir := filepath.Join(t.TempDir(), "state")
	if _, err := OpenGatewaySession(context.Background(), SessionOptions{Cwd: bare, Getenv: gw.envNoToken(gwDir), Now: gw.Now}); !errors.Is(err, ErrWorkspaceNotFound) {
		t.Fatalf("session with an empty BX_DIR and no token = %v, want ErrWorkspaceNotFound", err)
	}
	if _, err := os.Lstat(gwDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("session without a token created BX_DIR: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(bare, ".bx")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("session without a token created .bx: %v", err)
	}
	if gw.enrollHits.Load() != 0 {
		t.Fatal("session without a token enrolled")
	}

	// With a token: the first command enrolls into BX_DIR, says so once, and
	// carries on with the new identity.
	var notices bytes.Buffer
	sess, err := OpenGatewaySession(context.Background(), SessionOptions{Cwd: bare, Getenv: gw.env(gwDir), Now: gw.Now, Notices: &notices})
	if err != nil {
		t.Fatalf("first session: %v", err)
	}
	caps, err := sess.GetCapabilities(context.Background())
	_ = sess.Close()
	if err != nil {
		t.Fatalf("GetCapabilities after automatic enrollment: %v", err)
	}
	if want := "bx: enrolled with Baxter as " + caps.Name + "\n"; notices.String() != want {
		t.Fatalf("notices = %q, want %q", notices.String(), want)
	}
	if sess.Workspace.Path != gwDir {
		t.Fatalf("automatic enrollment went to %s, want BX_DIR %s", sess.Workspace.Path, gwDir)
	}
	notices.Reset()
	sess, err = OpenGatewaySession(context.Background(), SessionOptions{Cwd: bare, Getenv: gw.env(gwDir), Now: gw.Now, Notices: &notices})
	if err != nil {
		t.Fatalf("second session: %v", err)
	}
	if sess.Generation.Record.Name != caps.Name || notices.Len() != 0 || gw.enrollHits.Load() != 1 {
		t.Fatalf("second session re-enrolled: name %q, notices %q, enrollments %d", sess.Generation.Record.Name, notices.String(), gw.enrollHits.Load())
	}
	_ = sess.Close()

	// Without BX_DIR the state goes to .bx in the working directory.
	gw.Advance(time.Second)
	sess, err = OpenGatewaySession(context.Background(), SessionOptions{Cwd: bare, Getenv: gw.envAt(true), Now: gw.Now, Notices: &notices})
	if err != nil {
		t.Fatalf("session without BX_DIR: %v", err)
	}
	if want := filepath.Join(bare, ".bx"); sess.Workspace.Path != want {
		t.Fatalf("automatic enrollment went to %s, want %s", sess.Workspace.Path, want)
	}
	_ = sess.Close()

	// An identity Baxter rejects at session open (here: the leaf
	// expired) is replaced, with a notice naming both identities.
	gw.Advance(8 * 24 * time.Hour)
	if _, err := OpenGatewaySession(context.Background(), SessionOptions{Cwd: bare, Getenv: gw.envNoToken(gwDir), Now: gw.Now}); !errors.Is(err, ErrCertificateExpired) {
		t.Fatalf("expired identity without a token = %v, want ErrCertificateExpired", err)
	}
	notices.Reset()
	sess, err = OpenGatewaySession(context.Background(), SessionOptions{Cwd: bare, Getenv: gw.env(gwDir), Now: gw.Now, Notices: &notices})
	if err != nil {
		t.Fatalf("session over an expired identity: %v", err)
	}
	newName := sess.Generation.Record.Name
	_ = sess.Close()
	if want := "bx: Baxter no longer accepts " + caps.Name + " (its certificate expired); enrolled as " + newName + "\n"; newName == caps.Name || notices.String() != want {
		t.Fatalf("notices = %q, want %q", notices.String(), want)
	}
}

func TestE2EDuplicateInitNearLeafExpiryUsesReadOnlyCapabilitiesProbe(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)

	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".bx")

	first, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Getenv: gw.env(gwDir),
		Now:    gw.Now,
	})
	if err != nil {
		t.Fatalf("initial Init: %v", err)
	}

	// Advance to 10 minutes before the 7-day leaf expires.
	gw.Advance(7*24*time.Hour - 10*time.Minute)

	// Duplicate bx init probes read-only GET /gw/v1/capabilities (never
	// POST /gw/v1/renew), so it does not charge the hourly renewal throttle.
	kept, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Getenv: gw.env(gwDir),
		Now:    gw.Now,
	})
	if err != nil || kept.Outcome != InitKept {
		t.Fatalf("expected the active enrollment to be kept, got %+v, %v", kept, err)
	}
	if gw.capsHits.Load() != 1 {
		t.Fatalf("expected 1 GET /gw/v1/capabilities probe, got %d", gw.capsHits.Load())
	}
	if gw.renewHits.Load() != 0 {
		t.Fatalf("read-only replacement probe must not hit POST /gw/v1/renew, got %d hits", gw.renewHits.Load())
	}

	// Advance +5 minutes (still 5 minutes before original leaf expiry):
	// OpenGatewaySession can renew immediately without hitting any 1h throttle,
	// and remains usable past the original leaf's expiry.
	gw.Advance(5 * time.Minute)
	sess1, err := OpenGatewaySession(context.Background(), SessionOptions{
		Cwd:    workDir,
		Mode:   CallModeControl,
		Getenv: gw.envNoToken(gwDir),
		Now:    gw.Now,
	})
	if err != nil {
		t.Fatalf("OpenGatewaySession near expiry failed: %v", err)
	}
	if !sess1.Renewed || gw.renewHits.Load() != 1 {
		t.Fatalf("expected renewal to succeed unthrottled (Renewed=%v, renewHits=%d)", sess1.Renewed, gw.renewHits.Load())
	}
	_ = sess1.Close()

	// Advance +10 minutes (5 minutes PAST the original leaf's expiry).
	gw.Advance(10 * time.Minute)
	sess, err := OpenGatewaySession(context.Background(), SessionOptions{
		Cwd:    workDir,
		Mode:   CallModeControl,
		Getenv: gw.envNoToken(gwDir),
		Now:    gw.Now,
	})
	if err != nil {
		t.Fatalf("OpenGatewaySession failed after near-expiry renewal: %v", err)
	}
	defer sess.Close()
	if sess.Generation.ID != first.Generation || sess.Generation.Record.Name != first.Name {
		t.Fatalf("identity changed: got gen=%s name=%s, want gen=%s name=%s",
			sess.Generation.ID, sess.Generation.Record.Name, first.Generation, first.Name)
	}
	if !sess.Generation.NotAfter.After(first.NotAfter) {
		t.Fatalf("renewed NotAfter %s was not persisted beyond %s", sess.Generation.NotAfter, first.NotAfter)
	}
	resp, err := sess.HTTPClient.Get(gw.origin + "/gw/v1/test-auth")
	if err != nil {
		t.Fatalf("GET /gw/v1/test-auth: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("test-auth status = %d, want 200", resp.StatusCode)
	}
}

func TestE2ELockedGatewayMTLSAndRawRedemption(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)

	// Enroll a workspace while unlocked.
	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".bx")
	if _, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Getenv: gw.env(gwDir),
		Now:    gw.Now,
	}); err != nil {
		t.Fatalf("Init: %v", err)
	}

	// 1. Lock Baxter: client CA pool stays trusted, so mTLS completes and
	// routes return explicit HTTP 503 "locked", mapped directly to ErrGatewayLocked.
	gw.svc.Lock()

	sess, err := OpenGatewaySession(context.Background(), SessionOptions{
		Cwd:    workDir,
		Mode:   CallModeControl,
		Getenv: gw.envNoToken(gwDir),
		Now:    gw.Now,
	})
	if err != nil {
		t.Fatalf("OpenGatewaySession while locked: %v", err)
	}
	defer sess.Close()

	_, err = sess.GetCapabilities(context.Background())
	if !errors.Is(err, ErrGatewayLocked) {
		t.Fatalf("GetCapabilities while locked err = %v, want ErrGatewayLocked", err)
	}
	if IsAuthenticationError(err) {
		t.Fatalf("locked Baxter error must not be classified as an authentication error: %v", err)
	}
	var remote *RemoteAPIError
	if !errors.As(err, &remote) || remote.Status != http.StatusServiceUnavailable || remote.Code != errcode.Locked {
		t.Fatalf("locked Baxter error = %T %v, want RemoteAPIError 503 locked", err, err)
	}

	// Explicit 503 locked on POST /gw/v1/raw/redeem maps to ErrGatewayLocked (request was not spent).
	refs := []rawReference{{
		runReference: runReference{name: "API_SECRET"},
		item:         rawRedeemItem{Secret: "deploy-key", MaxValueBytes: 1024},
	}}
	in, err := preflightRawRequest(refs, makeMapGetenv(nil))
	if err != nil {
		t.Fatalf("preflightRawRequest: %v", err)
	}
	in.AvailableValueBytes = 4096
	if err := in.encode(); err != nil {
		t.Fatalf("encode raw request: %v", err)
	}
	if _, err := sess.redeemRawForRun(context.Background(), in, refs); !errors.Is(err, ErrGatewayLocked) {
		t.Fatalf("redeemRawForRun while locked err = %v, want ErrGatewayLocked", err)
	}

	// A transport drop/reset during POST /gw/v1/raw/redeem MUST keep the
	// "redemption may have been spent" warning instead of reporting ErrGatewayLocked.
	gw.mu.Lock()
	gw.rawHandler = func(w http.ResponseWriter, r *http.Request) {
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, hijErr := hj.Hijack(); hijErr == nil {
				_ = conn.Close()
				return
			}
		}
		panic(http.ErrAbortHandler)
	}
	gw.mu.Unlock()
	if _, err := sess.redeemRawForRun(context.Background(), in, refs); !errors.Is(err, errRawReply) || errors.Is(err, ErrGatewayLocked) {
		t.Fatalf("redeemRawForRun on dropped connection = %v, want errRawReply (not ErrGatewayLocked)", err)
	}
	gw.mu.Lock()
	gw.rawHandler = nil
	gw.mu.Unlock()

	// 2. Unlock with the same CA: normal service resumes.
	if err := gw.svc.Unlock(gw.runtimeConfig(nil, 7*24*time.Hour, 30*24*time.Hour)); err != nil {
		t.Fatalf("Unlock same CA: %v", err)
	}
	if _, err := sess.GetCapabilities(context.Background()); err != nil {
		t.Fatalf("GetCapabilities after unlock: %v", err)
	}

	// 3. Re-lock and unlock with a rotated client CA: mTLS fails in handshake
	// and must NOT be misreported as ErrGatewayLocked.
	gw.svc.Lock()
	newCA, err := agentpki.GenerateCA("rotated client CA", gw.Now(), 365*24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	gw.mu.Lock()
	gw.ca = newCA
	gw.mu.Unlock()
	if err := gw.svc.Unlock(gw.runtimeConfig(nil, 7*24*time.Hour, 30*24*time.Hour)); err != nil {
		t.Fatalf("Unlock with rotated CA: %v", err)
	}
	sess.HTTPClient.CloseIdleConnections()

	_, err = sess.GetCapabilities(context.Background())
	if err == nil {
		t.Fatal("expected GetCapabilities to fail after client CA rotation")
	}
	if errors.Is(err, ErrGatewayLocked) {
		t.Fatalf("client CA rotation while unlocked must not report ErrGatewayLocked: %v", err)
	}

	// 4. Re-lock after CA rotation: the old workspace cert is untrusted by the
	// new locked CA pool and must be rejected during TLS handshake, not get 503 locked.
	gw.svc.Lock()
	sess.HTTPClient.CloseIdleConnections()
	_, err = sess.GetCapabilities(context.Background())
	if err == nil {
		t.Fatal("expected untrusted cert to fail handshake while locked")
	}
	if errors.Is(err, ErrGatewayLocked) {
		t.Fatalf("untrusted cert while locked must not get ErrGatewayLocked: %v", err)
	}
}

func TestRemoteAPIErrorUnknownCodeShown(t *testing.T) {
	if got := (&RemoteAPIError{Status: http.StatusTeapot, RawCode: "custom_future_code"}).Error(); got != "Baxter error (418 custom_future_code)" {
		t.Fatalf("unknown code diagnostic = %q, want %q", got, "Baxter error (418 custom_future_code)")
	}
	if got := (&RemoteAPIError{Status: http.StatusTeapot}).Error(); got != "Baxter error (HTTP 418)" {
		t.Fatalf("empty code diagnostic = %q, want %q", got, "Baxter error (HTTP 418)")
	}
	longCode := strings.Repeat("a", 80) + "\x1b[31m"
	got := (&RemoteAPIError{Status: http.StatusBadRequest, RawCode: longCode}).Error()
	if strings.Contains(got, "\x1b") || len(got) > len("Baxter error (400 )")+64 {
		t.Fatalf("unknown code was not sanitized and bounded: %q", got)
	}
}

// currentGenerationID reads the workspace's current generation ID.
func currentGenerationID(t *testing.T, cwd string, getenv GetenvFunc) (string, error) {
	t.Helper()
	ws, err := DiscoverExisting(context.Background(), cwd, getenv)
	if err != nil {
		return "", err
	}
	defer ws.Close()
	return ws.CurrentGenerationID()
}

func copyTreePrivate(src, dst string) error {
	return filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o600)
	})
}

func TestRotationLostResponseAndRetry(t *testing.T) {
	start := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, start)
	gw.reload(nil, nil, 0, 30*24*time.Hour)
	work := t.TempDir()
	dir := filepath.Join(work, ".bx")
	initial, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.env(dir), Now: gw.Now})
	if err != nil {
		t.Fatal(err)
	}
	var discarded atomic.Bool
	gw.intercept(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		if r.URL.Path == enroll.RouteRenew && discarded.CompareAndSwap(false, true) {
			rec := httptest.NewRecorder()
			next.ServeHTTP(rec, r)
			if rec.Code != http.StatusOK {
				t.Errorf("staging returned %d", rec.Code)
			}
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		next.ServeHTTP(w, r)
	})
	use := func(renewed bool) *LoadedGeneration {
		t.Helper()
		s, err := OpenGatewaySession(t.Context(), SessionOptions{Cwd: work, Mode: CallModeWrapper, Getenv: gw.envNoToken(dir), Now: gw.Now})
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if s.Renewed != renewed || s.Generation.Record.PrincipalID != initial.PrincipalID {
			t.Fatal("unexpected renewal or changed identity")
		}
		if _, err = s.GetCapabilities(t.Context()); err != nil {
			t.Fatal(err)
		}
		return s.Generation
	}
	gw.Advance(15*time.Minute - time.Second)
	first := use(false)
	if !first.NotAfter.Equal(start.Add(6*time.Hour)) || gw.renewHits.Load() != 0 {
		t.Fatal("unexpected default leaf lifetime or early rotation")
	}
	gw.Advance(time.Second)
	recovered := use(false)
	if !discarded.Load() || recovered.Record.LeafSPKI != first.Record.LeafSPKI {
		t.Fatal("lost response changed active key")
	}
	gw.Advance(15 * time.Minute)
	second := use(true)
	if gw.svc.CheckLeaf(first.LeafCert) == nil {
		t.Fatal("backup still accepted after retry")
	}
	gw.Advance(15 * time.Minute)
	third := use(true)
	if gw.svc.CheckLeaf(second.LeafCert) == nil || gw.svc.CheckLeaf(first.LeafCert) == nil || gw.svc.CheckLeaf(third.LeafCert) != nil {
		t.Fatal("retired key returned after slot reuse")
	}
}

func TestRotationInterruptedPublication(t *testing.T) {
	for _, step := range []string{"key", "record"} {
		t.Run(step, func(t *testing.T) {
			gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
			work := t.TempDir()
			dir := filepath.Join(work, ".bx")
			initial, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.env(dir), Now: gw.Now})
			if err != nil {
				t.Fatal(err)
			}
			opts := SessionOptions{Cwd: work, Mode: CallModeWrapper, Getenv: gw.envNoToken(dir), Now: gw.Now}
			gw.Advance(15 * time.Minute)
			syncDir := fsyncDirFunc
			t.Cleanup(func() { fsyncDirFunc = syncDir })
			interrupted := errors.New("interrupted rotation")
			calls := 0
			fsyncDirFunc = func(fd int) error {
				calls++
				if (step == "key" && calls == 1) || (step == "record" && calls == 2) {
					return interrupted
				}
				return syncDir(fd)
			}
			s, err := OpenGatewaySession(t.Context(), opts)
			fsyncDirFunc = syncDir
			if s != nil {
				_ = s.Close()
			}
			if !errors.Is(err, interrupted) {
				t.Fatalf("expected interrupted publication, got %v", err)
			}
			recovered, err := OpenGatewaySession(t.Context(), opts)
			if err != nil {
				t.Fatal(err)
			}
			defer recovered.Close()
			if recovered.Generation.Record.PrincipalID != initial.PrincipalID || recovered.Generation.Record.AlternateKey != (step == "record") {
				t.Fatal("wrong key slot or identity after interrupted publication")
			}
			if _, err := recovered.GetCapabilities(t.Context()); err != nil {
				t.Fatal(err)
			}
		})
	}
}
