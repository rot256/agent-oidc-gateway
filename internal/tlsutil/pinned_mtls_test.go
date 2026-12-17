package tlsutil

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/tcptest"
)

func TestCanonicalizeOriginAndRedaction(t *testing.T) {
	good := []struct {
		raw       string
		canonical string
		host      string
		port      string
	}{
		{"https://Gateway.Internal", "https://gateway.internal", "gateway.internal", "443"},
		{"https://Gateway.Internal.", "https://gateway.internal", "gateway.internal", "443"},
		{"https://Gateway.Internal.:443", "https://gateway.internal", "gateway.internal", "443"},
		{"https://Gateway.Internal:8443", "https://gateway.internal:8443", "gateway.internal", "8443"},
		{"https://127.0.0.1:443", "https://127.0.0.1", "127.0.0.1", "443"},
		{"https://127.0.0.1:8443", "https://127.0.0.1:8443", "127.0.0.1", "8443"},
		{"https://[2001:0db8::0001]:443", "https://[2001:db8::1]", "2001:db8::1", "443"},
		{"https://[::1]:8443", "https://[::1]:8443", "::1", "8443"},
	}
	for _, tc := range good {
		got, err := CanonicalizeOrigin(tc.raw)
		if err != nil {
			t.Errorf("CanonicalizeOrigin(%q) unexpected error: %v", tc.raw, err)
			continue
		}
		if got.Canonical != tc.canonical || got.Host != tc.host || got.Port != tc.port {
			t.Errorf("CanonicalizeOrigin(%q) = %+v, want canonical=%q host=%q port=%q", tc.raw, got, tc.canonical, tc.host, tc.port)
		}
	}

	bad := []string{
		"",
		"http://gateway.internal",
		"HTTPS://gateway.internal",
		"https://gateway.internal/",
		"https://gateway.internal/path",
		"https://user:supersecret@gateway.internal",
		"https://gateway.internal?x=1",
		"https://gateway.internal?",
		"https://gateway.internal#frag",
		"https://gateway.internal#",
		"https://gateway.internal:",
		"https://gateway.internal:0",
		"https://gateway.internal:0443",
		"https://gateway.internal:65536",
		"https://[fe80::1%25eth0]",
		"https://::1",
		"https://[127.0.0.1]",
		"https://gateway..internal",
		"https://.",
		" https://gateway.internal",
	}
	for _, raw := range bad {
		got, err := CanonicalizeOrigin(raw)
		if err == nil {
			t.Errorf("CanonicalizeOrigin(%q) = %+v, want error", raw, got)
			continue
		}
		if strings.Contains(err.Error(), "supersecret") {
			t.Errorf("CanonicalizeOrigin error leaked credentials: %v", err)
		}
	}
}

func testSignedServerCert(t *testing.T, caCert *x509.Certificate, caKey crypto.Signer, key *ecdsa.PrivateKey, mutate func(*x509.Certificate)) (tls.Certificate, []byte) {
	t.Helper()
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
	}
	if mutate != nil {
		mutate(tmpl)
	}
	parent := tmpl
	signer := crypto.Signer(key)
	if caCert != nil && caKey != nil {
		parent = caCert
		signer = caKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return pair, certPEM
}

func testSelfSignedCA(t *testing.T, cn string) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestParseAndLoadPinnedServerCertsStrictPEM(t *testing.T) {
	caCert, caKey, caPEM := testSelfSignedCA(t, "test-ca")
	k1, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	k2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	k3, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, leaf1PEM := testSignedServerCert(t, caCert, caKey, k1, nil)
	_, leaf2PEM := testSignedServerCert(t, caCert, caKey, k2, nil)
	_, leaf3PEM := testSignedServerCert(t, caCert, caKey, k3, nil)

	if pins, err := ParsePinnedServerCerts(leaf1PEM); err != nil || len(pins) != 1 {
		t.Fatalf("1 leaf pin = (%d, %v)", len(pins), err)
	}
	both := append(append([]byte(nil), leaf1PEM...), leaf2PEM...)
	if pins, err := ParsePinnedServerCerts(both); err != nil || len(pins) != 2 {
		t.Fatalf("2 leaf pins = (%d, %v)", len(pins), err)
	}

	// Regression probes: leading preamble, interleaved junk, malformed first block
	// followed by valid block, PEM headers, CA cert, fullchain, 3 leaves, relative path.
	block1, _ := pem.Decode(leaf1PEM)
	withHeader := pem.EncodeToMemory(&pem.Block{
		Type:    "CERTIFICATE",
		Headers: map[string]string{"Comment": "forbidden"},
		Bytes:   block1.Bytes,
	})
	badInputs := map[string][]byte{
		"empty":           nil,
		"garbage":         []byte("not pem"),
		"leading_junk":    append([]byte("preamble comment\n"), leaf1PEM...),
		"trailing_junk":   append(append([]byte(nil), leaf1PEM...), []byte("junk\n")...),
		"interleaved":     append(append(append([]byte(nil), leaf1PEM...), []byte("middle junk\n")...), leaf2PEM...),
		"malformed_first": append([]byte("-----BEGIN CERTIFICATE-----\n!!!bad-b64!!!\n-----END CERTIFICATE-----\n"), leaf1PEM...),
		"pem_headers":     withHeader,
		"ca_cert":         caPEM,
		"fullchain":       append(append([]byte(nil), leaf1PEM...), caPEM...),
		"three_leaves":    append(append([]byte(nil), both...), leaf3PEM...),
	}
	for name, raw := range badInputs {
		if _, err := ParsePinnedServerCerts(raw); err == nil {
			t.Errorf("ParsePinnedServerCerts accepted %q", name)
		}
	}
	if _, err := LoadPinnedServerCerts("relative/pin.pem"); err == nil {
		t.Error("accepted relative pin file path")
	}

	pinPath := filepath.Join(t.TempDir(), "server.pem")
	if err := os.WriteFile(pinPath, both, 0o600); err != nil {
		t.Fatal(err)
	}
	if pins, err := LoadPinnedServerCerts(pinPath); err != nil || len(pins) != 2 {
		t.Fatalf("LoadPinnedServerCerts = (%d, %v)", len(pins), err)
	}
}

func TestPinnedHTTPClientRejectsPlaintextMismatchedOriginAndHostOverrideWithZeroDials(t *testing.T) {
	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, srvPEM := testSignedServerCert(t, nil, nil, srvKey, nil)
	pins, err := ParsePinnedServerCerts(srvPEM)
	if err != nil {
		t.Fatal(err)
	}

	origin, err := CanonicalizeOrigin("https://127.0.0.1:8443")
	if err != nil {
		t.Fatal(err)
	}
	cli, err := NewPinnedHTTP3Client(origin, pins, PinnedHTTPClientOptions{})
	if err != nil {
		t.Fatal(err)
	}

	var dialCount atomic.Int32
	cli.Transport.(*originBoundTransport).base.Dial = func(context.Context, string, *tls.Config, *quic.Config) (*quic.Conn, error) {
		dialCount.Add(1)
		return nil, errors.New("unexpected dial")
	}
	defer cli.CloseIdleConnections()
	if _, err := cli.Get("http://127.0.0.1:8443/gw/v1/enroll"); err == nil {
		t.Fatal("pinned client accepted plaintext http:// URL")
	}
	if _, err := cli.Get("https://other.internal:8443/gw/v1/enroll"); err == nil {
		t.Fatal("pinned client accepted mismatched host")
	}
	if _, err := cli.Get("https://127.0.0.1:443/gw/v1/enroll"); err == nil {
		t.Fatal("pinned client accepted mismatched port")
	}
	req, err := http.NewRequest(http.MethodGet, origin.Canonical+"/gw/v1/enroll", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "evil.internal:8443"
	if _, err := cli.Do(req); err == nil {
		t.Fatal("pinned client accepted conflicting Host header override")
	}

	if got := dialCount.Load(); got != 0 {
		t.Fatalf("expected 0 outbound dials for rejected requests, got %d", got)
	}
}

func servePinnedQUIC(t *testing.T, cfg *tls.Config, h http.Handler) CanonicalOrigin {
	t.Helper()
	ln, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := ListenQUIC(ln, cfg, h, nil, 0)
	if err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve() }()
	t.Cleanup(func() {
		_ = srv.Close()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	origin, err := CanonicalizeOrigin("https://" + ln.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	return origin
}

func TestPinnedGatewayTLSRedirectsAndBodyTimeout(t *testing.T) {
	caCert, caKey, _ := testSelfSignedCA(t, "srv-ca")
	k1, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	k2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	srvCert1, leaf1PEM := testSignedServerCert(t, caCert, caKey, k1, nil)
	srvCert1Renewed, _ := testSignedServerCert(t, caCert, caKey, k1, func(c *x509.Certificate) {
		c.SerialNumber = big.NewInt(200)
	})
	srvCert2, leaf2PEM := testSignedServerCert(t, caCert, caKey, k2, nil)
	srvExpired, _ := testSignedServerCert(t, caCert, caKey, k1, func(c *x509.Certificate) {
		c.NotBefore = time.Now().UTC().Add(-2 * time.Hour)
		c.NotAfter = time.Now().UTC().Add(-time.Hour)
	})
	srvWrongHost, _ := testSignedServerCert(t, caCert, caKey, k1, func(c *x509.Certificate) {
		c.IPAddresses = nil
		c.DNSNames = []string{"other.internal"}
		c.Subject = pkix.Name{CommonName: "127.0.0.1"}
	})
	srvUnknownEKU, _ := testSignedServerCert(t, caCert, caKey, k1, func(c *x509.Certificate) {
		c.ExtKeyUsage = nil
		c.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 99999, 9}}
	})
	srvNoEKU, _ := testSignedServerCert(t, caCert, caKey, k1, func(c *x509.Certificate) {
		c.ExtKeyUsage = nil
	})

	var activeCert atomic.Pointer[tls.Certificate]
	activeCert.Store(&srvCert1)

	tlsCfg := &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{tls.X25519MLKEM768},
		SessionTicketsDisabled: true,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return activeCert.Load(), nil
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	})
	mux.HandleFunc("/redir", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/ok", http.StatusFound)
	})
	slowDone := make(chan struct{})
	defer close(slowDone)
	mux.HandleFunc("/slow-body", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		// Hold the body open until the test ends so only the client's
		// RequestTimeout can end the read.
		<-slowDone
	})
	mux.HandleFunc("/slow-headers", func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	})
	origin := servePinnedQUIC(t, tlsCfg, mux)
	pin1, _ := ParsePinnedServerCerts(leaf1PEM)
	pinsBoth, _ := ParsePinnedServerCerts(append(append([]byte(nil), leaf1PEM...), leaf2PEM...))
	pin2, _ := ParsePinnedServerCerts(leaf2PEM)

	doGet := func(pins []PinnedSPKI, path string, reqTimeout time.Duration) error {
		client, err := NewPinnedHTTP3Client(origin, pins, PinnedHTTPClientOptions{RequestTimeout: reqTimeout})
		if err != nil {
			return err
		}
		defer client.CloseIdleConnections()
		resp, err := client.Get(origin.Canonical + path)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		_, err = io.ReadAll(resp.Body)
		return err
	}

	if err := doGet(pin1, "/ok", 0); err != nil {
		t.Fatalf("pinned request failed: %v", err)
	}
	activeCert.Store(&srvCert1Renewed)
	if err := doGet(pin1, "/ok", 0); err != nil {
		t.Fatalf("same-key renewed leaf failed: %v", err)
	}
	activeCert.Store(&srvNoEKU)
	if err := doGet(pin1, "/ok", 0); err != nil {
		t.Fatalf("leaf with absent EKU failed: %v", err)
	}

	client, err := NewPinnedHTTP3Client(origin, pin1, PinnedHTTPClientOptions{ResponseHeaderTimeout: 250 * time.Millisecond, RequestTimeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	start := time.Now()
	if _, err := client.Get(origin.Canonical + "/slow-headers"); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) >= 2*time.Second {
		t.Fatalf("waiting for response headers: %v", err)
	}

	// The total request deadline also covers response body reads.
	activeCert.Store(&srvCert1)
	start = time.Now()
	if err := doGet(pin1, "/slow-body", 120*time.Millisecond); err == nil {
		t.Fatal("slow body read succeeded, want timeout")
	} else if time.Since(start) > 2*time.Second {
		t.Fatalf("slow body took too long: %v", time.Since(start))
	}

	if err := doGet(pin1, "/redir", 0); err == nil {
		t.Fatal("redirect succeeded, want refusal")
	}

	activeCert.Store(&srvCert2)
	if err := doGet(pin1, "/ok", 0); err == nil {
		t.Fatal("same-CA wrong key succeeded against pin1")
	}
	if err := doGet(pinsBoth, "/ok", 0); err != nil {
		t.Fatalf("key2 failed during overlap pin: %v", err)
	}
	activeCert.Store(&srvCert1)
	if err := doGet(pinsBoth, "/ok", 0); err != nil {
		t.Fatalf("key1 failed during overlap pin: %v", err)
	}
	if err := doGet(pin2, "/ok", 0); err == nil {
		t.Fatal("old key succeeded after pin removal")
	}

	for name, bad := range map[string]*tls.Certificate{
		"expired":     &srvExpired,
		"wrong_host":  &srvWrongHost,
		"unknown_eku": &srvUnknownEKU,
	} {
		activeCert.Store(bad)
		if err := doGet(pin1, "/ok", 0); err == nil {
			t.Errorf("%s leaf accepted by pinned client", name)
		}
	}
}

func TestAgentMTLSListenerUnconditionalProfileAndSystemRootsIsolation(t *testing.T) {
	now := time.Now().UTC()
	ca1, err := agentpki.GenerateCA("gw client CA", now, 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ca2, err := agentpki.GenerateCA("gw client CA", now, 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	issueClientCert := func(ca *agentpki.CA, name string) tls.Certificate {
		t.Helper()
		priv, _ := mldsa.GenerateKey(mldsa.MLDSA65())
		_, cert, err := agentpki.IssueLeaf(ca, agentpki.LeafParams{
			Name:      name,
			PublicKey: priv.PublicKey(),
			NotBefore: now.Add(-time.Minute),
			NotAfter:  now.Add(24 * time.Hour),
		})
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: priv, Leaf: cert}
	}

	// Chain-valid leaf signed by ca1, but with an extra Subject Organization (bad profile!).
	badProfilePriv, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	badTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(555),
		Subject:               pkix.Name{CommonName: "agent-10", Organization: []string{"ForbiddenOrg"}},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		SignatureAlgorithm:    x509.MLDSA65,
	}
	badDER, err := x509.CreateCertificate(rand.Reader, badTmpl, ca1.Cert, badProfilePriv.PublicKey(), ca1.Key)
	if err != nil {
		t.Fatal(err)
	}
	badLeaf, _ := x509.ParseCertificate(badDER)
	badProfileCert := tls.Certificate{Certificate: [][]byte{badDER}, PrivateKey: badProfilePriv, Leaf: badLeaf}

	leafCA1 := issueClientCert(ca1, "agent")
	leafCA2 := issueClientCert(ca2, "agent-2")

	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvPair, srvPEM := testSignedServerCert(t, nil, nil, srvKey, nil)
	pins, _ := ParsePinnedServerCerts(srvPEM)

	for _, useReloader := range []bool{false, true} {
		mode := "static"
		if useReloader {
			mode = "reloader"
		}
		t.Run(mode, func(t *testing.T) {
			var curPool atomic.Pointer[x509.CertPool]
			opts := AgentTLSOptions{
				ClientCAs: func() *x509.CertPool { return curPool.Load() },
			}

			var (
				tlsCfg *tls.Config
				err    error
			)
			if useReloader {
				dir := t.TempDir()
				certPath := filepath.Join(dir, "srv.crt")
				keyPath := filepath.Join(dir, "srv.key")
				keyDER, _ := x509.MarshalPKCS8PrivateKey(srvKey)
				_ = os.WriteFile(certPath, srvPEM, 0o600)
				_ = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)
				reloader, err := NewCertReloader(certPath, keyPath)
				if err != nil {
					t.Fatal(err)
				}
				tlsCfg, err = AgentServerConfigWithReloader(reloader, opts)
				if err != nil {
					t.Fatal(err)
				}
			} else {
				tlsCfg, err = AgentServerConfig(srvPair, opts)
				if err != nil {
					t.Fatal(err)
				}
			}

			// Directly assert non-nil empty ClientCAs on BOTH base and per-handshake configs while locked!
			if tlsCfg.ClientCAs == nil {
				t.Fatal("base TLS config has nil ClientCAs while locked")
			}
			perConnCfg, err := tlsCfg.GetConfigForClient(&tls.ClientHelloInfo{})
			if err != nil || perConnCfg.ClientCAs == nil {
				t.Fatalf("per-handshake TLS config ClientCAs = %v err=%v, want non-nil empty pool", perConnCfg.ClientCAs, err)
			}

			origin := servePinnedQUIC(t, tlsCfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
					_, _ = io.WriteString(w, "mtls:"+r.TLS.PeerCertificates[0].Subject.CommonName)
					return
				}
				_, _ = io.WriteString(w, "anon")
			}))
			call := func(cc *tls.Certificate) (string, error) {
				client, err := NewPinnedHTTP3Client(origin, pins, PinnedHTTPClientOptions{ClientCert: cc})
				if err != nil {
					return "", err
				}
				defer client.CloseIdleConnections()
				resp, err := client.Get(origin.Canonical + "/")
				if err != nil {
					return "", err
				}
				defer resp.Body.Close()
				b, _ := io.ReadAll(resp.Body)
				return string(b), nil
			}

			// Locked: anon succeeds, presented cert rejected at TLS.
			if body, err := call(nil); err != nil || body != "anon" {
				t.Fatalf("locked anon = (%q, %v)", body, err)
			}
			if _, err := call(&leafCA1); err == nil {
				t.Fatal("locked listener accepted client cert")
			}

			// Unlocked with CA1: valid leaf passes, chain-valid BAD-PROFILE leaf rejected unconditionally on the wire!
			curPool.Store(ca1.CertPool())
			if body, err := call(&leafCA1); err != nil || body != "mtls:agent" {
				t.Fatalf("unlocked ca1 leaf = (%q, %v)", body, err)
			}
			if _, err := call(&badProfileCert); err == nil {
				t.Fatal("agent listener accepted chain-valid leaf with bad profile (extra Subject.O)")
			}
			if _, err := call(&leafCA2); err == nil {
				t.Fatal("listener with CA1 accepted fresh-key rotated CA2 leaf")
			}

			// Reload to CA2: old CA1 leaf rejected, CA2 leaf accepted.
			curPool.Store(ca2.CertPool())
			if _, err := call(&leafCA1); err == nil {
				t.Fatal("listener after CA rotation still accepted old CA1 leaf")
			}
			if body, err := call(&leafCA2); err != nil || body != "mtls:agent-2" {
				t.Fatalf("reloaded ca2 leaf = (%q, %v)", body, err)
			}
		})
	}
}

// TestSystemRootsIgnoredSubprocess installs a real fixture root CA into the
// Go system trust store via SSL_CERT_FILE in an isolated child process and
// verifies that BOTH:
//  1. A locked agent mTLS listener (empty non-nil ClientCAs) rejects a client
//     certificate signed by that system-trusted root CA.
//  2. A pinned Baxter client rejects a server certificate signed by that
//     system-trusted root CA when its leaf SPKI does not match the pin.
func TestSystemRootsIgnoredSubprocess(t *testing.T) {
	if os.Getenv("GW_TEST_SYSTEM_ROOTS_HELPER") == "1" {
		sysRootPEM, err := os.ReadFile(os.Getenv("SSL_CERT_FILE"))
		if err != nil {
			t.Fatal(err)
		}
		sysKeyPEM, err := os.ReadFile(os.Getenv("GW_TEST_SYS_CA_KEY"))
		if err != nil {
			t.Fatal(err)
		}
		rb, _ := pem.Decode(sysRootPEM)
		sysCA, _ := x509.ParseCertificate(rb.Bytes)
		kb, _ := pem.Decode(sysKeyPEM)
		sysKeyAny, _ := x509.ParsePKCS8PrivateKey(kb.Bytes)
		sysKey := sysKeyAny.(*ecdsa.PrivateKey)

		// Confirm Go's system root pool DOES trust sysCA in this subprocess!
		sysPool, err := x509.SystemCertPool()
		if err != nil {
			t.Fatal(err)
		}
		srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		srvPair, srvPEM := testSignedServerCert(t, sysCA, sysKey, srvKey, nil)
		srvCert, _ := x509.ParseCertificate(srvPair.Certificate[0])
		if _, err := srvCert.Verify(x509.VerifyOptions{
			DNSName:   "localhost",
			Roots:     sysPool,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}); err != nil {
			t.Fatalf("fixture root not loaded into system roots: %v", err)
		}

		// 1. Locked agent mTLS listener MUST reject a client cert signed by sysCA.
		cliKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		cliPair, _ := testSignedServerCert(t, sysCA, sysKey, cliKey, func(c *x509.Certificate) {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		})
		tlsCfg, err := AgentServerConfig(srvPair, AgentTLSOptions{
			ClientCAs: func() *x509.CertPool { return nil }, // locked
		})
		if err != nil {
			t.Fatal(err)
		}
		origin := servePinnedQUIC(t, tlsCfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "ok")
		}))
		srvPins, _ := ParsePinnedServerCerts(srvPEM)
		cliLocked, _ := NewPinnedHTTP3Client(origin, srvPins, PinnedHTTPClientOptions{ClientCert: &cliPair})
		if _, err := cliLocked.Get(origin.Canonical + "/"); err == nil {
			t.Fatal("locked agent listener accepted client cert signed by system-trusted root CA")
		}

		// 2. Pinned client with DIFFERENT pin MUST reject server cert signed by sysCA!
		otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		_, otherPEM := testSignedServerCert(t, sysCA, sysKey, otherKey, nil)
		wrongPins, _ := ParsePinnedServerCerts(otherPEM)
		cliWrongPin, _ := NewPinnedHTTP3Client(origin, wrongPins, PinnedHTTPClientOptions{})
		if _, err := cliWrongPin.Get(origin.Canonical + "/"); err == nil {
			t.Fatal("pinned client accepted wrong-pin server cert signed by system-trusted root CA")
		}
		return
	}

	_, sysKey, sysPEM := testSelfSignedCA(t, "fixture-system-root")
	dir := t.TempDir()
	rootFile := filepath.Join(dir, "sysroot.pem")
	keyFile := filepath.Join(dir, "sysroot.key")
	keyDER, _ := x509.MarshalPKCS8PrivateKey(sysKey)
	if err := os.WriteFile(rootFile, sysPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestSystemRootsIgnoredSubprocess$")
	cmd.Env = append(os.Environ(),
		"GW_TEST_SYSTEM_ROOTS_HELPER=1",
		"SSL_CERT_FILE="+rootFile,
		"GW_TEST_SYS_CA_KEY="+keyFile,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("subprocess failed: %v\n%s", err, string(out))
	}
}

func startTestConnectProxy(t *testing.T, proxyTLS *tls.Config, redirectMode bool, targetOverride map[string]string, outerSawClientCert *atomic.Bool, hitCount *atomic.Int32) (string, func()) {
	t.Helper()
	var (
		ln  net.Listener
		err error
	)
	if proxyTLS != nil {
		ln, err = tls.Listen("tcp", "127.0.0.1:0", proxyTLS)
	} else {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		t.Fatal(err)
	}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if tc, ok := c.(*tls.Conn); ok {
					if err := tc.Handshake(); err != nil {
						return
					}
					if len(tc.ConnectionState().PeerCertificates) > 0 && outerSawClientCert != nil {
						outerSawClientCert.Store(true)
					}
				}
				if hitCount != nil {
					hitCount.Add(1)
				}
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				if redirectMode {
					_, _ = io.WriteString(c, "HTTP/1.1 302 Found\r\nLocation: https://evil.example/\r\nContent-Length: 0\r\n\r\n")
					return
				}
				if req.Method != http.MethodConnect {
					_, _ = io.WriteString(c, "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
					return
				}
				dialTarget := req.Host
				if mapped, ok := targetOverride[req.Host]; ok {
					dialTarget = mapped
				}
				up, err := net.DialTimeout("tcp", dialTarget, 5*time.Second)
				if err != nil {
					_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Baxter\r\nContent-Length: 0\r\n\r\n")
					return
				}
				defer up.Close()
				_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(up, br); done <- struct{}{} }()
				go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
				<-done
			}(conn)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestConnectProxyDialerDirectBypassHTTPHTTPSRedactionAndDeadlines(t *testing.T) {
	// Lazy proxy validation: NewProxyDialer succeeds without parsing HTTPS_PROXY;
	// non-bypassed DialContext validates and names supported forms without leaking credentials.
	for _, badProxy := range []string{
		"http://user:s3cr3tpass@bad host:8080",
		"proxy.example:3128",
		"127.0.0.1:3128",
		"[::1]:3128",
		"user:s3cr3tpass@proxy.example:3128",
		"socks5://127.0.0.1:1080",
		"socks5h://user:s3cr3tpass@127.0.0.1:1080",
		"http://",
		"https://",
		"http://127.0.0.1:65536",
		"http://127.0.0.1:0",
		"https://[::1]:65536",
		"http://user:s3cr3tpass@127.0.0.1:65536",
	} {
		dBad, err := NewProxyDialer(ProxyConfig{
			HTTPSProxy: badProxy,
			NOProxy:    "bypass.example:443,.invalid,198.51.100.0/24,203.0.113.10",
		})
		if err != nil {
			t.Fatalf("NewProxyDialer(%q) failed eagerly: %v", badProxy, err)
		}
		if dBad.UsesProxy("bypass.example:443") {
			t.Fatalf("%q: expected bypass.example:443 to bypass proxy", badProxy)
		}
		if err := dBad.ValidateTarget("bypass.example:443"); err != nil {
			t.Fatalf("%q: ValidateTarget on bypassed host failed: %v", badProxy, err)
		}
		if !dBad.UsesProxy("bypass.example:2222") {
			t.Fatalf("%q: expected bypass.example:2222 to require proxy", badProxy)
		}
		if err := dBad.ValidateTarget("bypass.example:2222"); !errors.Is(err, ErrInvalidProxyURL) {
			t.Fatalf("ValidateTarget(%q) = %v, want ErrInvalidProxyURL", badProxy, err)
		}
		if _, err := dBad.DialContext(t.Context(), "tcp", "bypass.example:2222"); err == nil {
			t.Fatalf("DialContext accepted unsupported proxy %q", badProxy)
		} else {
			if !errors.Is(err, ErrInvalidProxyURL) {
				t.Fatalf("proxy error for %q does not match ErrInvalidProxyURL: %v", badProxy, err)
			}
			if strings.Contains(err.Error(), "s3cr3tpass") {
				t.Fatalf("proxy error for %q leaked credentials: %v", badProxy, err)
			}
			if !strings.Contains(err.Error(), "http://host[:port]") || !strings.Contains(err.Error(), "https://host[:port]") {
				t.Fatalf("proxy error for %q missing supported forms: %v", badProxy, err)
			}
		}
	}

	// Standard Go NO_PROXY semantics: leading dot, *, .invalid isolation, port rules, and CIDR/IP rules.
	dLeadDot, err := NewProxyDialer(ProxyConfig{
		HTTPSProxy: "http://127.0.0.1:8080",
		NOProxy:    ".example.internal,.invalid,gw.example:443,198.51.100.0/24,203.0.113.10,2001:db8::/32",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, bypassed := range []string{
		"sub.example.internal:443",
		"probe.invalid:443",
		"gw.example:443",
		"198.51.100.42:443",
		"203.0.113.10:2222",
		"[2001:db8::9]:443",
		"127.0.0.1:8443",
		"[::1]:8443",
		"localhost:8443",
	} {
		if dLeadDot.UsesProxy(bypassed) {
			t.Errorf("expected %s to bypass proxy", bypassed)
		}
	}
	for _, proxied := range []string{
		"example.internal:443",
		"gw.example:2222",
		"checkip.amazonaws.com:443",
		"198.51.101.1:443",
		"203.0.113.11:443",
		"[2001:db9::1]:443",
	} {
		if !dLeadDot.UsesProxy(proxied) {
			t.Errorf("expected %s to use proxy", proxied)
		}
	}
	dStar, err := NewProxyDialer(ProxyConfig{HTTPSProxy: "socks5://127.0.0.1:1080", NOProxy: "*"})
	if err != nil {
		t.Fatal(err)
	}
	if dStar.UsesProxy("any.host:443") {
		t.Error("expected NO_PROXY=* to bypass all hosts")
	}

	// Stalled HTTPS proxy (never sends ServerHello) MUST respect DialTimeout before outer TLS finishes!
	stallLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stallLn.Close()
	go func() {
		for {
			c, err := stallLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				time.Sleep(5 * time.Second)
			}(c)
		}
	}()
	stallDialer, err := NewProxyDialer(ProxyConfig{
		HTTPSProxy:  "https://" + stallLn.Addr().String(),
		DialTimeout: 120 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := stallDialer.DialContext(context.Background(), "tcp", "gateway.internal:443"); err == nil {
		t.Fatal("stalled HTTPS proxy succeeded")
	} else if time.Since(start) > 2*time.Second {
		t.Fatalf("stalled outer HTTPS proxy handshake ignored DialTimeout (%v)", time.Since(start))
	}

	// Full HTTP & HTTPS CONNECT tests with mTLS ML-DSA-65 client cert.
	now := time.Now().UTC()
	clientCA, err := agentpki.GenerateCA("gw client CA", now, 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	leafPriv, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	_, leafCert, err := agentpki.IssueLeaf(clientCA, agentpki.LeafParams{
		Name:      "proxy-test",
		PublicKey: leafPriv.PublicKey(),
		NotBefore: now.Add(-time.Minute),
		NotAfter:  now.Add(24 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	clientTLSCert := tls.Certificate{Certificate: [][]byte{leafCert.Raw}, PrivateKey: leafPriv, Leaf: leafCert}

	gwKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	gwPair, gwPEM := testSignedServerCert(t, nil, nil, gwKey, func(c *x509.Certificate) {
		c.DNSNames = []string{"gateway.internal", "localhost"}
	})
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(gwPEM)
	gwLn := tls.NewListener(tcptest.Listen(t), &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{gwPair},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientCA.CertPool(),
	})
	proxyClient := func(dialer *ProxyDialer) *http.Client {
		client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
			DialContext:     dialer.DialContext,
			TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{clientTLSCert}},
		}}
		t.Cleanup(client.CloseIdleConnections)
		return client
	}
	defer gwLn.Close()
	gwSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "no client cert", http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, "ok:"+r.TLS.PeerCertificates[0].Subject.CommonName)
	})}
	go func() { _ = gwSrv.Serve(gwLn) }()
	defer gwSrv.Close()

	// Use a non-loopback origin for proxy routing (Go's standard httpproxy always
	// bypasses loopback literals) and map it to gwLn inside the test proxy.
	proxiedOrigin, _ := CanonicalizeOrigin("https://gateway.internal:8443")
	directOrigin, _ := CanonicalizeOrigin("https://" + gwLn.Addr().String())
	targetMap := map[string]string{"gateway.internal:8443": gwLn.Addr().String()}

	// 1. Plaintext HTTP CONNECT proxy.
	var httpProxyHits atomic.Int32
	httpProxyAddr, closeHTTPProxy := startTestConnectProxy(t, nil, false, targetMap, nil, &httpProxyHits)
	defer closeHTTPProxy()

	dialerHTTP, _ := NewProxyDialer(ProxyConfig{HTTPSProxy: "http://" + httpProxyAddr})
	cliHTTP := proxyClient(dialerHTTP)
	resp, err := cliHTTP.Get(proxiedOrigin.Canonical + "/")
	if err != nil {
		t.Fatalf("HTTP CONNECT request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "ok:proxy-test" || httpProxyHits.Load() == 0 {
		t.Fatalf("HTTP CONNECT got body=%q hits=%d", string(body), httpProxyHits.Load())
	}

	// 2. NO_PROXY bypass skips proxy completely.
	httpProxyHits.Store(0)
	dialerBypass, _ := NewProxyDialer(ProxyConfig{HTTPSProxy: "http://" + httpProxyAddr, NOProxy: "127.0.0.1"})
	cliBypass := proxyClient(dialerBypass)
	resp, err = cliBypass.Get(directOrigin.Canonical + "/")
	if err != nil {
		t.Fatalf("NO_PROXY bypassed request failed: %v", err)
	}
	_ = resp.Body.Close()
	if httpProxyHits.Load() != 0 {
		t.Fatalf("NO_PROXY did not bypass proxy (hits=%d)", httpProxyHits.Load())
	}

	// 3. CONNECT redirect rejected.
	redirAddr, closeRedir := startTestConnectProxy(t, nil, true, targetMap, nil, nil)
	defer closeRedir()
	dialerRedir, _ := NewProxyDialer(ProxyConfig{HTTPSProxy: "http://" + redirAddr})
	cliRedir := proxyClient(dialerRedir)
	if _, err := cliRedir.Get(proxiedOrigin.Canonical + "/"); err == nil {
		t.Fatal("CONNECT redirect succeeded, want error")
	}

	// 4. HTTPS CONNECT proxy: distinct outer proxy CA, zero client cert at outer TLS.
	proxyCACert, proxyCAKey, proxyCAPEM := testSelfSignedCA(t, "proxy-ca")
	proxyKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	proxyPair, _ := testSignedServerCert(t, proxyCACert, proxyCAKey, proxyKey, nil)
	proxyCAFile := filepath.Join(t.TempDir(), "proxy-ca.pem")
	_ = os.WriteFile(proxyCAFile, proxyCAPEM, 0o600)

	var outerSawClientCert atomic.Bool
	var httpsProxyHits atomic.Int32
	httpsProxyAddr, closeHTTPSProxy := startTestConnectProxy(t, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{proxyPair},
		ClientAuth:   tls.RequestClientCert,
	}, false, targetMap, &outerSawClientCert, &httpsProxyHits)
	defer closeHTTPSProxy()

	dialerHTTPS, err := NewProxyDialer(ProxyConfig{HTTPSProxy: "https://" + httpsProxyAddr, ProxyCAFile: proxyCAFile})
	if err != nil {
		t.Fatal(err)
	}
	cliHTTPS := proxyClient(dialerHTTPS)
	resp, err = cliHTTPS.Get(proxiedOrigin.Canonical + "/")
	if err != nil {
		t.Fatalf("HTTPS CONNECT request failed: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "ok:proxy-test" || httpsProxyHits.Load() == 0 {
		t.Fatalf("HTTPS CONNECT body=%q hits=%d", string(body), httpsProxyHits.Load())
	}
	if outerSawClientCert.Load() {
		t.Fatal("enrollment client cert leaked to outer HTTPS proxy TLS")
	}
}

func TestConnectProxy2xxIgnoresFramingHeaders(t *testing.T) {
	// RFC 9110 §9.3.6: any 2xx response to CONNECT establishes the tunnel and
	// carries no content; Content-Length or Transfer-Encoding headers must be
	// ignored and every byte after the header block belongs to the tunnel.
	for _, tc := range []struct {
		name    string
		headers string
	}{
		{
			name:    "status_200_content_length_1_before_HELLO",
			headers: "HTTP/1.1 200 Connection Established\r\nContent-Length: 1\r\n\r\n",
		},
		{
			name:    "status_201_content_length_1_before_HELLO",
			headers: "HTTP/1.1 201 Created\r\nContent-Length: 1\r\n\r\n",
		},
		{
			name:    "status_299_before_HELLO",
			headers: "HTTP/1.1 299 Tunnel Ready\r\n\r\n",
		},
		{
			name:    "status_200_transfer_encoding_chunked_before_HELLO",
			headers: "HTTP/1.1 200 Connection Established\r\nTransfer-Encoding: chunked\r\n\r\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				br := bufio.NewReader(c)
				if _, err := http.ReadRequest(br); err != nil {
					return
				}
				_, _ = io.WriteString(c, tc.headers+"HELLO")
			}()

			d, err := NewProxyDialer(ProxyConfig{HTTPSProxy: "http://" + ln.Addr().String()})
			if err != nil {
				t.Fatal(err)
			}
			conn, err := d.DialContext(t.Context(), "tcp", "target.example:443")
			if err != nil {
				t.Fatalf("DialContext failed: %v", err)
			}
			got, err := io.ReadAll(conn)
			_ = conn.Close()
			if err != nil || string(got) != "HELLO" {
				t.Fatalf("tunnel payload = %q, err=%v; want \"HELLO\"", string(got), err)
			}
		})
	}

	// Positive Content-Length with a silent server waiting for client bytes
	// (such as TLS waiting for ClientHello) must not block DialContext.
	t.Run("content_length_with_client_first_tunnel", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			br := bufio.NewReader(c)
			if _, err := http.ReadRequest(br); err != nil {
				return
			}
			_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 64\r\n\r\n")
			buf := make([]byte, 4)
			if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "PING" {
				return
			}
			_, _ = io.WriteString(c, "PONG")
		}()

		d, err := NewProxyDialer(ProxyConfig{
			HTTPSProxy:  "http://" + ln.Addr().String(),
			DialTimeout: 500 * time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}
		conn, err := d.DialContext(t.Context(), "tcp", "target.example:443")
		if err != nil {
			t.Fatalf("DialContext blocked or failed: %v", err)
		}
		defer conn.Close()
		if _, err := io.WriteString(conn, "PING"); err != nil {
			t.Fatalf("tunnel write: %v", err)
		}
		reply, err := io.ReadAll(conn)
		if err != nil || string(reply) != "PONG" {
			t.Fatalf("tunnel reply = %q, err=%v; want \"PONG\"", string(reply), err)
		}
	})

	// Non-2xx status boundaries (199 and 300) must still close and reject.
	for _, badLine := range []string{"HTTP/1.1 199 Info\r\n\r\n", "HTTP/1.1 300 Multiple Choices\r\n\r\n"} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func(resp string) {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			br := bufio.NewReader(c)
			if _, err := http.ReadRequest(br); err != nil {
				return
			}
			_, _ = io.WriteString(c, resp+"HELLO")
		}(badLine)

		d, err := NewProxyDialer(ProxyConfig{HTTPSProxy: "http://" + ln.Addr().String()})
		if err != nil {
			t.Fatal(err)
		}
		if conn, err := d.DialContext(t.Context(), "tcp", "target.example:443"); err == nil {
			_ = conn.Close()
			t.Fatalf("accepted non-2xx CONNECT response %q", badLine)
		}
	}
}

func TestConnectProxyResponseHeaderLimitAndBufferedTunnelBytes(t *testing.T) {
	// 1. Exact maxConnectResponseHeaderBytes header block followed immediately in the
	// same write by buffered tunnel bytes + >128 KiB stream must succeed intact.
	const statusAndPrefix = "HTTP/1.1 200 OK\r\nX-Pad: "
	const headerSuffix = "\r\n\r\n"
	padLen := maxConnectResponseHeaderBytes - len(statusAndPrefix) - len(headerSuffix)
	exactHeaders := statusAndPrefix + strings.Repeat("a", padLen) + headerSuffix
	if len(exactHeaders) != maxConnectResponseHeaderBytes {
		t.Fatalf("exactHeaders len = %d, want %d", len(exactHeaders), maxConnectResponseHeaderBytes)
	}
	eagerPrefix := []byte("SSH-2.0-eager-banner\r\n")
	streamTail := bytes.Repeat([]byte("Z"), 2*maxConnectResponseHeaderBytes+512)

	okLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer okLn.Close()
	go func() {
		c, err := okLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		if _, err := http.ReadRequest(br); err != nil {
			return
		}
		firstChunk := append([]byte(exactHeaders), eagerPrefix...)
		if _, err := c.Write(firstChunk); err != nil {
			return
		}
		_, _ = c.Write(streamTail)
	}()

	dOK, err := NewProxyDialer(ProxyConfig{HTTPSProxy: "http://" + okLn.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	tunConn, err := dOK.DialContext(t.Context(), "tcp", "target.example:443")
	if err != nil {
		t.Fatalf("exact header boundary CONNECT failed: %v", err)
	}
	gotStream, err := io.ReadAll(tunConn)
	_ = tunConn.Close()
	if err != nil {
		t.Fatalf("read tunneled stream: %v", err)
	}
	wantStream := append(append([]byte(nil), eagerPrefix...), streamTail...)
	if !bytes.Equal(gotStream, wantStream) {
		t.Fatalf("tunneled bytes mismatch: got %d bytes, want %d bytes", len(gotStream), len(wantStream))
	}

	// 2. Header block of maxConnectResponseHeaderBytes+1 bytes and multi-MiB header flood must fail.
	for _, extra := range []int{1, 256 << 10} {
		badLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer badLn.Close()
		go func(pad int) {
			c, err := badLn.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			br := bufio.NewReader(c)
			if _, err := http.ReadRequest(br); err != nil {
				return
			}
			_, _ = io.WriteString(c, statusAndPrefix+strings.Repeat("b", pad)+headerSuffix)
		}(padLen + extra)

		dBad, err := NewProxyDialer(ProxyConfig{HTTPSProxy: "http://" + badLn.Addr().String()})
		if err != nil {
			t.Fatal(err)
		}
		if conn, err := dBad.DialContext(t.Context(), "tcp", "target.example:443"); err == nil {
			_ = conn.Close()
			t.Fatalf("extra=%d: accepted oversized CONNECT headers", extra)
		} else if !errors.Is(err, ErrProxyConnectHeadersTooLarge) {
			t.Fatalf("extra=%d: unexpected error %v", extra, err)
		}
	}
}
