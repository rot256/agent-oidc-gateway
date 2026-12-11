package tlsutil

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
)

// DefaultMaxAgentConnections is the default concurrent connection cap applied
// to agent mTLS listeners when AgentTLSOptions.MaxConnections is <= 0.
const DefaultMaxAgentConnections = 512

// AgentTLSOptions configures the agent-facing mTLS HTTPS listener.
type AgentTLSOptions struct {
	// ClientCAs returns the current client CA pool. A nil callback or nil
	// return value is normalized to an empty non-nil *x509.CertPool so Go
	// never falls back to system roots while locked.
	ClientCAs func() *x509.CertPool
	// Time optionally overrides the handshake verification clock (tests).
	Time func() time.Time
	// MaxConnections caps simultaneous TCP connections on the listener
	// (defaults to DefaultMaxAgentConnections when <= 0).
	MaxConnections int
}

func nonNilClientCAs(fn func() *x509.CertPool) *x509.CertPool {
	if fn != nil {
		if pool := fn(); pool != nil {
			return pool
		}
	}
	return x509.NewCertPool()
}

func buildAgentServerConfig(staticCert *tls.Certificate, reloader *CertReloader, opts AgentTLSOptions) (*tls.Config, error) {
	if staticCert == nil && reloader == nil {
		return nil, errors.New("tlsutil: certificate or reloader is required")
	}

	makeHandshakeConfig := func() *tls.Config {
		cfg := &tls.Config{
			MinVersion:             tls.VersionTLS13,
			MaxVersion:             tls.VersionTLS13,
			CurvePreferences:       []tls.CurveID{tls.X25519MLKEM768},
			NextProtos:             []string{"h2", "http/1.1"},
			SessionTicketsDisabled: true,
			ClientAuth:             tls.VerifyClientCertIfGiven,
			ClientCAs:              nonNilClientCAs(opts.ClientCAs),
			Time:                   opts.Time,
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 {
					return nil
				}
				// Require a directly-issued chain (leaf -> client CA) and unconditionally
				// enforce the strict CN-only SAN-less ML-DSA-65 leaf profile at handshake.
				if len(cs.VerifiedChains) == 0 {
					return errors.New("tlsutil: client certificate was not verified by current client CA")
				}
				directChain := false
				for _, chain := range cs.VerifiedChains {
					if len(chain) == 2 {
						directChain = true
						break
					}
				}
				if !directChain {
					return errors.New("tlsutil: client certificate must chain directly to client CA")
				}
				return agentpki.ValidateLeafProfile(cs.PeerCertificates[0])
			},
		}
		if staticCert != nil {
			cfg.Certificates = []tls.Certificate{*staticCert}
		} else {
			cfg.GetCertificate = reloader.GetCertificate
		}
		return cfg
	}

	base := makeHandshakeConfig()
	base.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		return makeHandshakeConfig(), nil
	}
	return base, nil
}

// AgentServerConfig returns a TLS 1.3 + X25519MLKEM768 agent listener config
// using a static server certificate, VerifyClientCertIfGiven with a never-nil
// dynamic ClientCAs pool via GetConfigForClient, unconditional client leaf
// profile verification, and no session tickets.
func AgentServerConfig(cert tls.Certificate, opts AgentTLSOptions) (*tls.Config, error) {
	if len(cert.Certificate) == 0 || cert.PrivateKey == nil {
		return nil, errors.New("tlsutil: certificate and private key are required")
	}
	if err := requireECDSAKey(cert); err != nil {
		return nil, err
	}
	c := cert
	return buildAgentServerConfig(&c, nil, opts)
}

// AgentServerConfigWithReloader returns a TLS 1.3 + X25519MLKEM768 agent
// listener config backed by a reloadable server certificate,
// VerifyClientCertIfGiven with a never-nil dynamic ClientCAs pool via
// GetConfigForClient, unconditional client leaf profile verification, and no
// session tickets.
func AgentServerConfigWithReloader(reloader *CertReloader, opts AgentTLSOptions) (*tls.Config, error) {
	if reloader == nil {
		return nil, errors.New("tlsutil: cert reloader is required")
	}
	return buildAgentServerConfig(nil, reloader, opts)
}

func effectiveAgentMaxConnections(n int) int {
	if n > 0 {
		return n
	}
	return DefaultMaxAgentConnections
}

// ListenAgent opens an agent mTLS TCP listener using a static server cert.
func ListenAgent(addr string, cert tls.Certificate, opts AgentTLSOptions) (net.Listener, error) {
	cfg, err := AgentServerConfig(cert, opts)
	if err != nil {
		return nil, err
	}
	return listenLimitedTLS(addr, cfg, effectiveAgentMaxConnections(opts.MaxConnections))
}

// ListenAgentWithReloader opens an agent mTLS TCP listener using a reloader.
func ListenAgentWithReloader(addr string, reloader *CertReloader, opts AgentTLSOptions) (net.Listener, error) {
	cfg, err := AgentServerConfigWithReloader(reloader, opts)
	if err != nil {
		return nil, err
	}
	return listenLimitedTLS(addr, cfg, effectiveAgentMaxConnections(opts.MaxConnections))
}

// WrapAgent is ListenAgent for an already bound TCP listener.
func WrapAgent(rawLn net.Listener, cert tls.Certificate, opts AgentTLSOptions) (net.Listener, error) {
	cfg, err := AgentServerConfig(cert, opts)
	if err != nil {
		return nil, err
	}
	return wrapLimitedTLS(rawLn, cfg, effectiveAgentMaxConnections(opts.MaxConnections)), nil
}

// WrapAgentWithReloader is ListenAgentWithReloader for an already bound TCP
// listener.
func WrapAgentWithReloader(rawLn net.Listener, reloader *CertReloader, opts AgentTLSOptions) (net.Listener, error) {
	cfg, err := AgentServerConfigWithReloader(reloader, opts)
	if err != nil {
		return nil, err
	}
	return wrapLimitedTLS(rawLn, cfg, effectiveAgentMaxConnections(opts.MaxConnections)), nil
}
