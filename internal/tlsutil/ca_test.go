package tlsutil

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func parseCertPEM(t *testing.T, certPEM []byte) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatalf("failed to decode PEM block")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return cert
}

func TestPrivateCANameConstraints(t *testing.T) {
	ca, err := GeneratePrivateCA(CAOptions{
		CommonName:          "gateway-private-ca",
		PermittedDNSDomains: []string{"internal"},
	})
	if err != nil {
		t.Fatalf("GeneratePrivateCA failed: %v", err)
	}
	if !ca.Cert.IsCA || !ca.Cert.PermittedDNSDomainsCritical {
		t.Fatalf("expected CA with critical name constraints")
	}

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca.CertPEM) {
		t.Fatalf("failed to add CA cert to pool")
	}

	// Leaf inside the permitted domain verifies cleanly.
	for _, host := range []string{"gateway.internal"} {
		leafPEM, keyPEM, err := ca.IssueLeafCert(LeafOptions{
			DNSNames: []string{host},
		})
		if err != nil {
			t.Fatalf("IssueLeafCert(%q) failed: %v", host, err)
		}
		if len(keyPEM) == 0 {
			t.Fatalf("expected non-empty key PEM for %q", host)
		}
		leaf := parseCertPEM(t, leafPEM)
		if leaf.IsCA {
			t.Errorf("leaf %q must not have IsCA=true", host)
		}
		if len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
			t.Errorf("leaf %q ExtKeyUsage = %v, want [ServerAuth]", host, leaf.ExtKeyUsage)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{
			DNSName:   host,
			Roots:     roots,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}); err != nil {
			t.Errorf("leaf %q failed verification against private CA: %v", host, err)
		}
	}
}

func TestCertReloader_ReloadsOnFileChange(t *testing.T) {
	ca, err := GeneratePrivateCA(CAOptions{PermittedDNSDomains: []string{"internal"}})
	if err != nil {
		t.Fatal(err)
	}
	c1, k1, err := ca.IssueLeafCert(LeafOptions{DNSNames: []string{"first.internal"}})
	if err != nil {
		t.Fatal(err)
	}
	c2, k2, err := ca.IssueLeafCert(LeafOptions{DNSNames: []string{"second.internal"}})
	if err != nil {
		t.Fatal(err)
	}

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
