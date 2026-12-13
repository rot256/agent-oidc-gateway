package tlsutil

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
)

const (
	maxPinFileBytes = 64 << 10
	maxPinnedCerts  = 2
)

var oidExtensionExtKeyUsage = asn1.ObjectIdentifier{2, 5, 29, 37}

// ErrServerCertVerification indicates the gateway's TLS certificate failed
// pin, validity, hostname, or key-usage verification.
var ErrServerCertVerification = errors.New("gateway server certificate verification failed")

// PinnedSPKI represents one pinned gateway server leaf SubjectPublicKeyInfo.
type PinnedSPKI struct {
	Raw    []byte
	SHA256 [32]byte
	Digest string
}

// LoadPinnedServerCerts reads 1 or 2 pinned server leaf certificates from an
// absolute PEM file path. It rejects relative paths, empty or malformed files,
// leading/interleaved junk, PEM headers, CA certificates, fullchain bundles,
// and more than two certificates.
func LoadPinnedServerCerts(path string) ([]PinnedSPKI, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("tlsutil: server pin path must be absolute (got %q)", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("tlsutil: open server pin file: %w", err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxPinFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("tlsutil: read server pin file: %w", err)
	}
	if len(raw) > maxPinFileBytes {
		return nil, errors.New("tlsutil: server pin file exceeds maximum size")
	}
	return ParsePinnedServerCerts(raw)
}

// ParsePinnedServerCerts strictly parses 1 or 2 PEM-encoded server leaf
// certificates into PinnedSPKI entries, rejecting leading/interleaved garbage,
// malformed blocks, PEM headers, CA certificates, and fullchain bundles.
func ParsePinnedServerCerts(pemData []byte) ([]PinnedSPKI, error) {
	derBlocks, err := agentpki.DecodeStrictPEMBlocks(pemData, "CERTIFICATE", maxPinnedCerts)
	if err != nil {
		return nil, fmt.Errorf("tlsutil: invalid server pin PEM: %w", err)
	}
	if len(derBlocks) == 0 {
		return nil, errors.New("tlsutil: server pin file contains no certificates")
	}
	pins := make([]PinnedSPKI, 0, len(derBlocks))
	for _, der := range derBlocks {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("tlsutil: parse certificate in server pin file: %w", err)
		}
		if cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign != 0 {
			return nil, errors.New("tlsutil: server pin file must contain server leaf certificates only, not CA certificates or fullchain bundles")
		}
		sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
		pins = append(pins, PinnedSPKI{
			Raw:    bytes.Clone(cert.RawSubjectPublicKeyInfo),
			SHA256: sum,
			Digest: "sha256:" + hex.EncodeToString(sum[:]),
		})
	}
	return pins, nil
}

// PinnedTLSOptions configures PinnedGatewayTLSConfig.
type PinnedTLSOptions struct {
	ClientCert *tls.Certificate
	Now        func() time.Time
}

// PinnedGatewayTLSConfig returns a TLS 1.3 + X25519MLKEM768 client config that
// authenticates the gateway solely by pinned leaf SPKI, leaf time validity,
// SAN VerifyHostname against origin, and EKU OID 2.5.29.37 ServerAuth check
// via a mandatory VerifyConnection callback. No system roots, CA chain
// verification, CN fallback, session tickets, or insecure bypass are used.
func PinnedGatewayTLSConfig(origin CanonicalOrigin, pins []PinnedSPKI, opts PinnedTLSOptions) (*tls.Config, error) {
	if origin.Host == "" {
		return nil, errors.New("tlsutil: canonical origin is required")
	}
	if len(pins) == 0 || len(pins) > maxPinnedCerts {
		return nil, fmt.Errorf("tlsutil: 1 or %d pinned server leaf SPKIs are required", maxPinnedCerts)
	}
	pinsCopy := make([]PinnedSPKI, len(pins))
	copy(pinsCopy, pins)

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	cfg := &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{tls.X25519MLKEM768},
		ServerName:             origin.Host,
		InsecureSkipVerify:     true, // disables system-root/CA verification; VerifyConnection enforces pin
		SessionTicketsDisabled: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			return verifyPinnedGatewayConnection(cs, origin.Host, pinsCopy, nowFn().UTC())
		},
	}
	if opts.ClientCert != nil {
		// Present the enrollment's certificate whenever the gateway asks
		// for one, even when its issuer is not among the CAs the gateway
		// lists (a rotated client CA under a new name). Selecting from
		// Certificates would send none then, and the gateway would answer
		// as for a caller without any enrollment; presented, it is refused
		// with a certificate alert gw reports as a stale enrollment.
		cert := *opts.ClientCert
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &cert, nil
		}
	}
	return cfg, nil
}

func verifyPinnedGatewayConnection(cs tls.ConnectionState, expectedHost string, pins []PinnedSPKI, now time.Time) error {
	if cs.Version != tls.VersionTLS13 {
		return fmt.Errorf("%w: expected TLS 1.3 (got 0x%x)", ErrServerCertVerification, cs.Version)
	}
	if len(cs.PeerCertificates) == 0 {
		return fmt.Errorf("%w: server presented no certificate", ErrServerCertVerification)
	}
	leaf := cs.PeerCertificates[0]
	if leaf.IsCA || leaf.KeyUsage&x509.KeyUsageCertSign != 0 {
		return fmt.Errorf("%w: server presented a CA certificate", ErrServerCertVerification)
	}

	gotSum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	matched := 0
	for _, pin := range pins {
		if subtle.ConstantTimeCompare(gotSum[:], pin.SHA256[:]) == 1 {
			matched = 1
		}
	}
	if matched != 1 {
		return fmt.Errorf("%w: server leaf SPKI does not match pinned server certificate", ErrServerCertVerification)
	}

	if now.Before(leaf.NotBefore) {
		return fmt.Errorf("%w: server certificate is not yet valid", ErrServerCertVerification)
	}
	if now.After(leaf.NotAfter) {
		return fmt.Errorf("%w: server certificate has expired", ErrServerCertVerification)
	}
	if err := leaf.VerifyHostname(expectedHost); err != nil {
		return fmt.Errorf("%w: server certificate hostname verification failed: %w", ErrServerCertVerification, err)
	}

	// If EKU extension OID 2.5.29.37 is present at all (even with unknown-only
	// OIDs or an empty sequence), require ExtKeyUsageServerAuth.
	if hasEKUExtension(leaf) && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
		return fmt.Errorf("%w: server certificate EKU extension present without serverAuth", ErrServerCertVerification)
	}
	return nil
}

func hasEKUExtension(cert *x509.Certificate) bool {
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(oidExtensionExtKeyUsage) {
			return true
		}
	}
	return false
}
