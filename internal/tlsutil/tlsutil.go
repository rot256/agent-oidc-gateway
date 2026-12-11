package tlsutil

import (
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/netutil"
)

// DefaultMaxConnections is the default concurrent connection cap applied to
// TLS listeners when no explicit cap is provided.
const DefaultMaxConnections = 256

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
	if err := requireECDSAKey(cert); err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		Certificates:     []tls.Certificate{cert},
		ClientAuth:       tls.NoClientCert,
	}, nil
}

func requireECDSAKey(cert tls.Certificate) error {
	if _, ok := cert.PrivateKey.(*ecdsa.PrivateKey); !ok {
		return fmt.Errorf("tlsutil: certificate private key must be ECDSA (got %T)", cert.PrivateKey)
	}
	return nil
}

func listenLimitedTLS(addr string, cfg *tls.Config, maxConns int) (net.Listener, error) {
	rawLn, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	return wrapLimitedTLS(rawLn, cfg, maxConns), nil
}

func wrapLimitedTLS(rawLn net.Listener, cfg *tls.Config, maxConns int) net.Listener {
	if maxConns <= 0 {
		maxConns = DefaultMaxConnections
	}
	// Wrap the raw TCP listener before tls.NewListener so Accept returns
	// *tls.Conn directly and net/http preserves r.TLS and mTLS verification.
	return tls.NewListener(netutil.LimitListener(rawLn, maxConns), cfg)
}

// Listen opens a TCP listener wrapped with TLS 1.3 and X25519MLKEM768 only,
// capped at DefaultMaxConnections simultaneous connections.
func Listen(addr string, cert tls.Certificate) (net.Listener, error) {
	return ListenLimit(addr, cert, DefaultMaxConnections)
}

// ListenLimit opens a TLS 1.3 + X25519MLKEM768 listener capped at maxConns
// simultaneous connections (defaulting to DefaultMaxConnections when <= 0).
func ListenLimit(addr string, cert tls.Certificate, maxConns int) (net.Listener, error) {
	cfg, err := ServerConfig(cert)
	if err != nil {
		return nil, err
	}
	return listenLimitedTLS(addr, cfg, maxConns)
}

// LoadKeyPairFromFiles loads a TLS certificate and ECDSA private key from PEM files.
// Used for the owner status page whose certificate is loaded outside SOPS so
// HTTPS works while the gateway is locked (§10b).
func LoadKeyPairFromFiles(certPath, keyPath string) (tls.Certificate, error) {
	if IsInlinePEM(keyPath) {
		return tls.Certificate{}, errors.New("load tls key pair: key must be a file path, not inline PEM")
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("load tls key pair from files: %w", err)
	}
	if err := requireECDSAKey(cert); err != nil {
		return tls.Certificate{}, err
	}
	return cert, nil
}

// CertReloader loads a TLS certificate and private key from disk and reloads
// them automatically when either file changes or when Reload is called (e.g. on
// SIGHUP), so certificate renewals require no restart (§10b).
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

var (
	// ErrInlinePEMNotAllowed indicates an inline PEM private key was passed
	// where a reloadable file path is required.
	ErrInlinePEMNotAllowed = errors.New("tlsutil: key must be a file path, not inline PEM")
	// ErrCertFileStat indicates the TLS certificate file could not be stated.
	ErrCertFileStat = errors.New("tlsutil: stat tls cert file")
	// ErrKeyFileStat indicates the TLS key file could not be stated.
	ErrKeyFileStat = errors.New("tlsutil: stat tls key file")
	// ErrKeyPairLoad indicates the TLS certificate and key pair could not be loaded.
	ErrKeyPairLoad = errors.New("tlsutil: load tls key pair")
)

// NewCertReloader reads the initial certificate and key pair from disk.
func NewCertReloader(certPath, keyPath string) (*CertReloader, error) {
	if IsInlinePEM(keyPath) {
		return nil, ErrInlinePEMNotAllowed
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
		return ErrInlinePEMNotAllowed
	}
	certInfo, err := os.Stat(r.certPath)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrCertFileStat, err)
	}
	keyInfo, err := os.Stat(r.keyPath)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrKeyFileStat, err)
	}
	cert, err := LoadKeyPairFromFiles(r.certPath, r.keyPath)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrKeyPairLoad, err)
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
// backed by a reloadable certificate (§10b).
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

// ListenWithReloader opens a TLS 1.3 + X25519MLKEM768 listener using reloader,
// capped at DefaultMaxConnections simultaneous connections.
func ListenWithReloader(addr string, reloader *CertReloader) (net.Listener, error) {
	return ListenWithReloaderLimit(addr, reloader, DefaultMaxConnections)
}

// ListenWithReloaderLimit opens a TLS 1.3 + X25519MLKEM768 listener using
// reloader, capped at maxConns simultaneous connections (defaulting to
// DefaultMaxConnections when <= 0).
func ListenWithReloaderLimit(addr string, reloader *CertReloader, maxConns int) (net.Listener, error) {
	cfg, err := ServerConfigWithReloader(reloader)
	if err != nil {
		return nil, err
	}
	return listenLimitedTLS(addr, cfg, maxConns)
}

// WrapWithReloaderLimit is ListenWithReloaderLimit for an already bound TCP
// listener, such as one inherited from the process that started the gateway.
func WrapWithReloaderLimit(rawLn net.Listener, reloader *CertReloader, maxConns int) (net.Listener, error) {
	cfg, err := ServerConfigWithReloader(reloader)
	if err != nil {
		return nil, err
	}
	return wrapLimitedTLS(rawLn, cfg, maxConns), nil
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

// OutboundClientConfig returns a TLS config for outbound calls to the identity
// provider, GitHub, and registered API destinations: prefers hybrid PQ where
// offered, without requiring it (§3).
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
