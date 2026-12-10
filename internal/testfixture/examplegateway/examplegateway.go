// Package examplegateway loads examples/gateway.yaml for tests, with its
// REPLACE_ME key and certificate placeholders filled by fresh test values.
package examplegateway

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
)

// Filled returns examples/gateway.yaml with every key and certificate
// placeholder replaced. root is the path to the repository root.
func Filled(t testing.TB, root string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, "examples", "gateway.yaml"))
	if err != nil {
		t.Fatalf("read examples/gateway.yaml: %v", err)
	}
	clientCA, err := agentpki.GenerateCA("example client CA", time.Now(), agentpki.DefaultCAValidity)
	if err != nil {
		t.Fatal(err)
	}
	replacements := []struct {
		placeholder string
		value       string
	}{
		{"    REPLACE_ME_CLIENT_CA_CERT_PEM", Indent(string(clientCA.CertPEM), "    ")},
		{"    REPLACE_ME_CLIENT_CA_KEY_PEM", Indent(string(clientCA.KeyPEM), "    ")},
		{"    REPLACE_ME_SSH_HOST_ED25519_PRIVATE_KEY", Indent(sshPrivateKeyPEM(t), "    ")},
		{"    REPLACE_ME_SSH_CA_ED25519_PRIVATE_KEY", Indent(sshPrivateKeyPEM(t), "    ")},
		{"    REPLACE_ME_GITHUB_SSH_PRIVATE_KEY", Indent(sshPrivateKeyPEM(t), "    ")},
		{"    REPLACE_ME_SIGNING_PRIVATE_KEY", Indent(sshPrivateKeyPEM(t), "    ")},
		{"          REPLACE_ME_BOX1_AGENT_SSH_PRIVATE_KEY", Indent(sshPrivateKeyPEM(t), "          ")},
		{"          REPLACE_ME_K8S_CA_CERT_PEM", Indent(selfSignedCAPEM(t), "          ")},
	}
	filled := string(raw)
	for _, r := range replacements {
		if !strings.Contains(filled, r.placeholder) {
			t.Fatalf("examples/gateway.yaml missing expected placeholder %q", strings.TrimSpace(r.placeholder))
		}
		filled = strings.Replace(filled, r.placeholder, r.value, 1)
	}
	return []byte(filled)
}

// Indent prefixes every line of text with prefix.
func Indent(text, prefix string) string {
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	for i := range lines {
		lines[i] = prefix + lines[i]
	}
	return strings.Join(lines, "\n")
}

func sshPrivateKeyPEM(t testing.TB) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "test-key")
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block))
}

func selfSignedCAPEM(t testing.TB) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-upstream-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
