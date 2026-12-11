package tlsutil

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/testfixture/tcptest"
)

func testLeafCertPEM(t *testing.T, dnsName string) (certPEM, keyPEM []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return testLeafCertPEMWithKey(t, dnsName, priv)
}

func testLeafCertPEMWithKey(t *testing.T, dnsName string, priv crypto.Signer) (certPEM, keyPEM []byte) {
	t.Helper()
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: dnsName},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{dnsName},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

func TestCertReloader_ReloadsOnFileChange(t *testing.T) {
	c1, k1 := testLeafCertPEM(t, "first.internal")
	c2, k2 := testLeafCertPEM(t, "second.internal")

	dir := t.TempDir()
	certPath := filepath.Join(dir, "status.crt")
	keyPath := filepath.Join(dir, "status.key")
	if err := os.WriteFile(certPath, c1, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, k1, 0o600); err != nil {
		t.Fatal(err)
	}

	reloader, err := NewCertReloader(certPath, keyPath)
	if err != nil {
		t.Fatalf("NewCertReloader: %v", err)
	}
	got1, err := reloader.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatal(err)
	}
	p1, err := x509.ParseCertificate(got1.Certificate[0])
	if err != nil || p1.DNSNames[0] != "first.internal" {
		t.Fatalf("initial cert DNSNames = %v err=%v", p1.DNSNames, err)
	}

	// Replace cert and key with a newer mtime and verify automatic reload.
	if err := os.WriteFile(certPath, c2, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, k2, 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(certPath, future, future)
	_ = os.Chtimes(keyPath, future, future)

	got2, err := reloader.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatal(err)
	}
	p2, err := x509.ParseCertificate(got2.Certificate[0])
	if err != nil || p2.DNSNames[0] != "second.internal" {
		t.Fatalf("reloaded cert DNSNames = %v, want [second.internal]", p2.DNSNames)
	}
}

func TestCertReloader_DoesNotLeakInlineKeyInError(t *testing.T) {
	secretPEM := "-----BEGIN PRIVATE KEY-----\nSUPER_SECRET_KEY_MATERIAL_DO_NOT_ECHO\n-----END PRIVATE KEY-----\n"
	_, err := NewCertReloader("/nonexistent/cert.pem", secretPEM)
	if err == nil {
		t.Fatalf("expected error for inline PEM key passed to NewCertReloader")
	}
	if strings.Contains(err.Error(), "SUPER_SECRET_KEY_MATERIAL_DO_NOT_ECHO") || strings.Contains(err.Error(), "BEGIN PRIVATE KEY") {
		t.Fatalf("inline key material leaked in error: %v", err)
	}
}

func TestFileTLSRejectsNonECDSAKey(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "status.crt"), filepath.Join(dir, "status.key")
	writePair := func(cert, key []byte) {
		t.Helper()
		if err := os.WriteFile(certPath, cert, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keyPath, key, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	requireKeyTypeError := func(err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "private key must be ECDSA") {
			t.Fatalf("got %v, want ECDSA key type error", err)
		}
	}

	writePair(testLeafCertPEM(t, "status.internal"))
	reloader, err := NewCertReloader(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	original, err := reloader.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	writePair(testLeafCertPEMWithKey(t, "renewed.internal", priv))
	_, err = LoadKeyPairFromFiles(certPath, keyPath)
	requireKeyTypeError(err)
	_, err = NewCertReloader(certPath, keyPath)
	requireKeyTypeError(err)
	requireKeyTypeError(reloader.Reload())

	// Automatic reload must also keep serving the prior certificate.
	got, err := reloader.GetCertificate(nil)
	if err != nil || got != original {
		t.Fatalf("GetCertificate after invalid renewal = %p, %v, want %p", got, err, original)
	}
}

// testReloader writes a certificate pair to a temporary directory and loads
// it the way the gateway loads its status page certificate.
func testReloader(t *testing.T, certPEM, keyPEM []byte) *CertReloader {
	t.Helper()
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	reloader, err := NewCertReloader(certPath, keyPath)
	if err != nil {
		t.Fatalf("NewCertReloader: %v", err)
	}
	return reloader
}

func TestWrapLimitsCapConnectionsAndPreserveTLS(t *testing.T) {
	certPEM, keyPEM := testLeafCertPEM(t, "gw.internal")
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certPEM) {
		t.Fatal("append cert")
	}

	for _, tc := range []struct {
		name   string
		listen func() (net.Listener, error)
	}{
		{
			name: "WrapWithReloaderLimit",
			listen: func() (net.Listener, error) {
				return WrapWithReloaderLimit(tcptest.Listen(t), testReloader(t, certPEM, keyPEM), 2)
			},
		},
		{
			name: "WrapAgent",
			listen: func() (net.Listener, error) {
				return WrapAgent(tcptest.Listen(t), cert, AgentTLSOptions{MaxConnections: 2})
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := tc.listen()
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			var sawTLS bool
			srv := &http.Server{
				Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.TLS != nil && r.TLS.Version == tls.VersionTLS13 {
						sawTLS = true
					}
					w.WriteHeader(http.StatusOK)
				}),
				ReadHeaderTimeout: 5 * time.Second,
			}
			serveDone := make(chan struct{})
			go func() {
				_ = srv.Serve(ln)
				close(serveDone)
			}()
			t.Cleanup(func() {
				_ = srv.Close()
				<-serveDone
			})

			// Hold 2 live TLS connections open so the listener cap of 2 is saturated.
			dialTLS := func(timeout time.Duration) (*tls.Conn, error) {
				d := &net.Dialer{Timeout: timeout}
				return tls.DialWithDialer(d, "tcp", ln.Addr().String(), GatewayClientConfig("gw.internal", roots))
			}
			c1, err := dialTLS(2 * time.Second)
			if err != nil {
				t.Fatalf("dial c1: %v", err)
			}
			defer c1.Close()
			c2, err := dialTLS(2 * time.Second)
			if err != nil {
				t.Fatalf("dial c2: %v", err)
			}
			defer c2.Close()

			// A 3rd TLS handshake must time out while 2 connections are held.
			c3Ch := make(chan error, 1)
			go func() {
				c3, err := dialTLS(250 * time.Millisecond)
				if err == nil {
					_ = c3.Close()
				}
				c3Ch <- err
			}()
			if err := <-c3Ch; err == nil {
				t.Fatal("3rd TLS connection succeeded while listener at max=2")
			}

			// Releasing c1 lets an HTTPS client complete a request and confirms r.TLS is populated.
			_ = c1.Close()
			hc := &http.Client{
				Timeout: 2 * time.Second,
				Transport: &http.Transport{
					TLSClientConfig: GatewayClientConfig("gw.internal", roots),
				},
			}
			defer hc.CloseIdleConnections()
			resp, err := hc.Get("https://" + ln.Addr().String() + "/")
			if err != nil {
				t.Fatalf("GET after releasing slot: %v", err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK || !sawTLS {
				t.Fatalf("status=%d sawTLS=%v, want 200 and r.TLS populated", resp.StatusCode, sawTLS)
			}
		})
	}
}
