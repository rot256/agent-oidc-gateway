package tlsutil

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// SSHProtocol identifies one Baxter SSH session over QUIC.
const SSHProtocol = "baxter-ssh/1"

// AgentQUIC shares one UDP socket between HTTP/3 and SSH sessions. Accept
// only completed handshakes, including for operations that change state.
type AgentQUIC struct {
	transport *quic.Transport
	ln        *quic.Listener
	api       *http3.Server
	ssh       func(*quic.Conn)
	slots     chan struct{}
	closeOnce sync.Once
}

// ListenQUIC takes ownership of the socket on success. The caller supplies
// the same agent TLS policy for static or reloadable server certificates.
func ListenQUIC(socket net.PacketConn, cfg *tls.Config, h http.Handler, ssh func(*quic.Conn), limit int) (*AgentQUIC, error) {
	if limit <= 0 {
		limit = DefaultMaxAgentConnections
	}
	tc := cfg.Clone()
	tc.NextProtos = []string{http3.NextProtoH3, SSHProtocol}
	tc.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		c := cfg
		if cfg.GetConfigForClient != nil {
			var err error
			c, err = cfg.GetConfigForClient(hello)
			if err != nil {
				return nil, err
			}
			if c == nil {
				c = cfg
			}
		}
		c = c.Clone()
		c.NextProtos = tc.NextProtos
		// HTTP/3 also carries initial enrollment. An SSH-only connection
		// must be authenticated at the handshake, before reading any stream.
		if !slices.Contains(hello.SupportedProtos, http3.NextProtoH3) {
			c.ClientAuth = tls.RequireAndVerifyClientCert
		}
		return c, nil
	}
	tr := &quic.Transport{Conn: socket}
	ln, err := tr.Listen(tc, &quic.Config{
		HandshakeIdleTimeout:  DefaultHandshakeTimeout,
		MaxIdleTimeout:        2 * time.Minute,
		MaxIncomingStreams:    32,
		MaxIncomingUniStreams: 4,
	})
	if err != nil {
		_ = tr.Close()
		return nil, err
	}
	api := &http3.Server{Handler: h, MaxHeaderBytes: 64 << 10, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	return &AgentQUIC{transport: tr, ln: ln, api: api, ssh: ssh, slots: make(chan struct{}, limit)}, nil
}

func (s *AgentQUIC) Addr() net.Addr { return s.ln.Addr() }

func (s *AgentQUIC) Serve() error {
	var workers sync.WaitGroup
	defer workers.Wait()
	defer s.Close()
	for {
		c, err := s.ln.Accept(context.Background())
		if err != nil {
			if errors.Is(err, quic.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		select {
		case s.slots <- struct{}{}:
		default:
			_ = c.CloseWithError(1, "connection limit")
			continue
		}
		workers.Go(func() {
			defer func() { <-s.slots }()
			defer c.CloseWithError(0, "")
			state := c.ConnectionState().TLS
			switch state.NegotiatedProtocol {
			case http3.NextProtoH3:
				_ = s.api.ServeQUICConn(c)
			case SSHProtocol:
				if s.ssh != nil && len(state.VerifiedChains) > 0 {
					s.ssh(c)
				} else {
					_ = c.CloseWithError(1, "SSH unavailable")
				}
			}
		})
	}
}

// Close interrupts blocked streams as well as future accepts.
func (s *AgentQUIC) Close() error {
	s.closeOnce.Do(func() {
		_ = s.ln.Close()
		_ = s.transport.Close()
		_ = s.transport.Conn.Close()
	})
	return nil
}

// NewPinnedHTTP3Client dials only the configured origin. Each connection
// owns its UDP socket so CloseIdleConnections also releases the socket.
func NewPinnedHTTP3Client(origin CanonicalOrigin, pins []PinnedSPKI, opts PinnedHTTPClientOptions) (*http.Client, error) {
	tc, err := PinnedGatewayTLSConfig(origin, pins, PinnedTLSOptions{ClientCert: opts.ClientCert, Now: opts.Now})
	if err != nil {
		return nil, err
	}
	timeout := opts.RequestTimeout
	if timeout <= 0 {
		timeout = defaultRequestTimeout
	}
	tr := &http3.Transport{
		TLSClientConfig: tc,
		QUICConfig:      &quic.Config{HandshakeIdleTimeout: opts.HandshakeTimeout, MaxIdleTimeout: opts.IdleConnTimeout, KeepAlivePeriod: 15 * time.Second},
		Dial: func(ctx context.Context, _ string, cfg *tls.Config, qcfg *quic.Config) (*quic.Conn, error) {
			return quic.DialAddr(ctx, origin.DialAddr(), cfg, qcfg)
		},
	}
	return &http.Client{Transport: &originBoundTransport{origin: origin, base: tr}, Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("tlsutil: redirects are disallowed for Baxter requests")
		}}, nil
}
