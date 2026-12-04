package tlsutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// IsInlinePEM reports whether s looks like inline PEM material (or multi-line
// secret text) rather than a filesystem path.
func IsInlinePEM(s string) bool {
	return strings.Contains(s, "-----BEGIN") || strings.ContainsAny(s, "\r\n")
}

// ServerConfig returns a TLS configuration enforcing TLS 1.3 only with
// X25519MLKEM768 as the sole allowed key exchange curve (§3, §10b).
func ServerConfig(cert tls.Certificate) (*tls.Config, error) {
	if len(cert.Certificate) == 0 || cert.PrivateKey == nil {
		return nil, errors.New("tlsutil: certificate and private key are required")
	}
	if _, ok := cert.PrivateKey.(*ecdsa.PrivateKey); !ok {
		return nil, fmt.Errorf("tlsutil: certificate private key must be ECDSA (got %T)", cert.PrivateKey)
	}
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		Certificates:     []tls.Certificate{cert},
		ClientAuth:       tls.NoClientCert,
	}, nil
}

// Listen opens a TCP listener wrapped with TLS 1.3 and X25519MLKEM768 only.
func Listen(addr string, cert tls.Certificate) (net.Listener, error) {
	cfg, err := ServerConfig(cert)
	if err != nil {
		return nil, err
	}
	return tls.Listen("tcp", addr, cfg)
}

// LoadKeyPairFromFiles loads a TLS certificate and private key from PEM files.
// Used for the owner status page whose Tailscale certificate is loaded outside
// SOPS so HTTPS works while the gateway is locked (§10b).
func LoadKeyPairFromFiles(certPath, keyPath string) (tls.Certificate, error) {
	if IsInlinePEM(keyPath) {
		return tls.Certificate{}, errors.New("load tls key pair: key must be a file path, not inline PEM")
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("load tls key pair from files: %w", redactPathError(err))
	}
	return cert, nil
}

func redactPathError(err error) error {
	var pe *os.PathError
	if errors.As(err, &pe) && IsInlinePEM(pe.Path) {
		return fmt.Errorf("%s <redacted>: %w", pe.Op, pe.Err)
	}
	return err
}

// CertReloader loads a TLS certificate and private key from disk and reloads
// them automatically when either file changes or when Reload is called (e.g. on
// SIGHUP), so Tailscale certificate renewals require no restart (§10b).
type CertReloader struct {
	certPath string
	keyPath  string

	mu          sync.RWMutex
	cert        *tls.Certificate
	certModTime time.Time
	keyModTime  time.Time
	certSize    int64
	keySize     int64
}

// NewCertReloader reads the initial certificate and key pair from disk.
func NewCertReloader(certPath, keyPath string) (*CertReloader, error) {
	if IsInlinePEM(keyPath) {
		return nil, errors.New("tlsutil: key must be a file path, not inline PEM")
	}
	r := &CertReloader{
		certPath: certPath,
		keyPath:  keyPath,
	}
	if err := r.Reload(); err != nil {
		return nil, err
	}
	return r, nil
}

// Reload reads certPath and keyPath from disk and atomically replaces the
// active certificate. On error, the previously loaded certificate stays active.
func (r *CertReloader) Reload() error {
	if IsInlinePEM(r.keyPath) {
		return errors.New("tlsutil: key must be a file path, not inline PEM")
	}
	certInfo, err := os.Stat(r.certPath)
	if err != nil {
		return fmt.Errorf("stat tls cert file: %w", redactPathError(err))
	}
	keyInfo, err := os.Stat(r.keyPath)
	if err != nil {
		return fmt.Errorf("stat tls key file: %w", redactPathError(err))
	}
	cert, err := tls.LoadX509KeyPair(r.certPath, r.keyPath)
	if err != nil {
		return fmt.Errorf("load tls key pair: %w", redactPathError(err))
	}

	r.mu.Lock()
	r.cert = &cert
	r.certModTime = certInfo.ModTime()
	r.keyModTime = keyInfo.ModTime()
	r.certSize = certInfo.Size()
	r.keySize = keyInfo.Size()
	r.mu.Unlock()
	return nil
}

// GetCertificate implements tls.Config.GetCertificate, reloading transparently
// when either file's modification time or size changes.
func (r *CertReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.RLock()
	cur := r.cert
	lastCertMod, lastKeyMod := r.certModTime, r.keyModTime
	lastCertSize, lastKeySize := r.certSize, r.keySize
	r.mu.RUnlock()

	certInfo, errC := os.Stat(r.certPath)
	keyInfo, errK := os.Stat(r.keyPath)
	if errC == nil && errK == nil {
		if !certInfo.ModTime().Equal(lastCertMod) || !keyInfo.ModTime().Equal(lastKeyMod) ||
			certInfo.Size() != lastCertSize || keyInfo.Size() != lastKeySize {
			if err := r.Reload(); err == nil {
				r.mu.RLock()
				cur = r.cert
				r.mu.RUnlock()
			}
		}
	}
	if cur == nil {
		return nil, errors.New("tlsutil: no certificate loaded")
	}
	return cur, nil
}

// ServerConfigWithReloader returns a TLS 1.3 + X25519MLKEM768 server config
// backed by a reloadable certificate (for the Tailscale-cert status page, §10b).
func ServerConfigWithReloader(reloader *CertReloader) (*tls.Config, error) {
	if reloader == nil {
		return nil, errors.New("tlsutil: cert reloader is required")
	}
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		GetCertificate:   reloader.GetCertificate,
		ClientAuth:       tls.NoClientCert,
	}, nil
}

// ListenWithReloader opens a TLS 1.3 + X25519MLKEM768 listener using reloader.
func ListenWithReloader(addr string, reloader *CertReloader) (net.Listener, error) {
	cfg, err := ServerConfigWithReloader(reloader)
	if err != nil {
		return nil, err
	}
	return tls.Listen("tcp", addr, cfg)
}

// LoadCertFileWithKeyPEM loads a certificate PEM from certPath and pairs it
// with an in-memory private key PEM (as stored in the SOPS config for the
// agent-facing listener, §12a).
func LoadCertFileWithKeyPEM(certPath string, keyPEM []byte) (tls.Certificate, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("read tls cert file %q: %w", certPath, err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("parse tls cert/key pair: %w", err)
	}
	return cert, nil
}

// GatewayClientConfig returns a client TLS config for connecting to the gateway
// (requiring TLS 1.3 with X25519MLKEM768).
func GatewayClientConfig(serverName string, rootCAs *x509.CertPool) *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		ServerName:       serverName,
		RootCAs:          rootCAs,
	}
}

// OutboundClientConfig returns a TLS config for outbound calls to Pocket ID,
// GitHub, and registered API destinations: prefers hybrid PQ where offered,
// without requiring it (§3).
func OutboundClientConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.X25519,
			tls.CurveP256,
			tls.CurveP384,
		},
	}
}

// CAOptions configures generation of the private ECDSA root CA (§3, §10b).
type CAOptions struct {
	CommonName          string
	PermittedDNSDomains []string
	Validity            time.Duration
}

// CA holds a parsed private root CA certificate and key along with their PEM encodings.
type CA struct {
	Cert    *x509.Certificate
	Key     *ecdsa.PrivateKey
	CertPEM []byte
	KeyPEM  []byte
}

// GeneratePrivateCA creates an ECDSA P-256 root CA with critical X.509 name
// constraints limiting issued certificates to PermittedDNSDomains (§3).
func GeneratePrivateCA(opts CAOptions) (*CA, error) {
	if len(opts.PermittedDNSDomains) == 0 {
		return nil, errors.New("tlsutil: PermittedDNSDomains is required for the private CA")
	}
	if opts.Validity <= 0 {
		opts.Validity = 10 * 365 * 24 * time.Hour
	}
	if opts.CommonName == "" {
		opts.CommonName = "agent-oidc-gateway-ca"
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ca ecdsa key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	ski, err := subjectKeyID(&priv.PublicKey)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:                serial,
		Subject:                     pkix.Name{CommonName: opts.CommonName},
		NotBefore:                   now.Add(-5 * time.Minute),
		NotAfter:                    now.Add(opts.Validity),
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLenZero:              true,
		SubjectKeyId:                ski,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         append([]string(nil), opts.PermittedDNSDomains...),
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		return nil, fmt.Errorf("create ca certificate: %w", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse ca certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshal ca private key: %w", err)
	}
	defer clear(keyDER)

	return &CA{
		Cert:    parsed,
		Key:     priv,
		CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		KeyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	}, nil
}

// LeafOptions configures issuance of an ECDSA leaf server certificate signed by
// the private CA (§3, §10b).
type LeafOptions struct {
	CommonName string
	DNSNames   []string
	Validity   time.Duration
}

// IssueLeafCert creates an ECDSA P-256 leaf server certificate signed by ca.
// Leaves carry DNS SANs, ExtKeyUsageServerAuth, and IsCA=false so strict
// verifiers such as rustls-webpki accept them.
func (ca *CA) IssueLeafCert(opts LeafOptions) (certPEM, keyPEM []byte, err error) {
	if ca == nil || ca.Cert == nil || ca.Key == nil {
		return nil, nil, errors.New("tlsutil: CA certificate and private key are required")
	}
	if len(opts.DNSNames) == 0 {
		return nil, nil, errors.New("tlsutil: at least one DNS SAN is required")
	}
	if opts.Validity <= 0 {
		opts.Validity = 5 * 365 * 24 * time.Hour
	}
	if opts.CommonName == "" {
		opts.CommonName = opts.DNSNames[0]
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate leaf ecdsa key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	ski, err := subjectKeyID(&priv.PublicKey)
	if err != nil {
		return nil, nil, err
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: opts.CommonName},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(opts.Validity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          ski,
		AuthorityKeyId:        ca.Cert.SubjectKeyId,
		DNSNames:              append([]string(nil), opts.DNSNames...),
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, priv.Public(), ca.Key)
	if err != nil {
		return nil, nil, fmt.Errorf("create leaf certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal leaf private key: %w", err)
	}
	defer clear(keyDER)

	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("generate serial number: %w", err)
	}
	return n, nil
}

func subjectKeyID(pub *ecdsa.PublicKey) ([]byte, error) {
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("marshal public key: %w", err)
	}
	sum := sha256.Sum256(spki)
	return sum[:20], nil
}
