package tlsutil

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func selfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "probe"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// TestProbeClientCertificate: the probe reads the alert of a server that
// rejects the client certificate, and reports nothing for one that accepts
// it.
func TestProbeClientCertificate(t *testing.T) {
	for _, tc := range []struct {
		name   string
		reject bool
	}{{"rejected", true}, {"accepted", false}} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
			srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS13,
				VerifyPeerCertificate: func([][]byte, [][]*x509.Certificate) error {
					if tc.reject {
						return errors.New("issuer not trusted")
					}
					return nil
				}}
			srv.StartTLS()
			defer srv.Close()
			cfg := srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
			cfg.Certificates = []tls.Certificate{selfSignedCert(t)}
			cfg.ServerName = "127.0.0.1"
			dial := func(ctx context.Context) (*tls.Conn, error) {
				raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
				if err != nil {
					return nil, err
				}
				c := tls.Client(raw, cfg)
				if err := c.HandshakeContext(ctx); err != nil {
					_ = raw.Close()
					return nil, err
				}
				return c, nil
			}
			err := probeClientCertificate(t.Context(), dial, 300*time.Millisecond)
			alert, ok := PeerAlert(err)
			if tc.reject != ok || (ok && alert != 42) {
				t.Fatalf("probe = %v (alert %d, %v), want rejected=%v", err, alert, ok, tc.reject)
			}
		})
	}
}
