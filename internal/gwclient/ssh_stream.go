package gwclient

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/rot256/agent-oidc-gateway/internal/buildinfo"
	"github.com/rot256/agent-oidc-gateway/internal/sshwire"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

// OpenSSHStream connects only to the pinned agent endpoint. QUIC's TLS
// handshake identifies the caller before any operation bytes are sent.
func (s *GatewaySession) OpenSSHStream(ctx context.Context, req sshwire.Open, network string) (*sshwire.Client, error) {
	gen := s.generation()
	if gen == nil {
		return nil, ErrNotEnrolled
	}
	ep := s.Endpoint
	tc, err := tlsutil.PinnedGatewayTLSConfig(ep.Origin, ep.ServerPins, tlsutil.PinnedTLSOptions{
		ClientCert: &gen.ClientTLSCert, Now: s.nowFn,
	})
	if err != nil {
		return nil, err
	}
	tc.NextProtos = []string{tlsutil.SSHProtocol}
	addr := ep.Origin.DialAddr()
	dialCtx, cancel := context.WithTimeout(ctx, tlsutil.DefaultHandshakeTimeout)
	defer cancel()
	if network == "ip4" || network == "ip6" {
		ips, err := net.DefaultResolver.LookupIP(dialCtx, network, ep.Origin.Host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, errors.New("no Baxter address in requested IP family")
		}
		_, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		addr = net.JoinHostPort(ips[0].String(), port)
	}
	conn, err := quic.DialAddr(dialCtx, addr, tc, &quic.Config{
		HandshakeIdleTimeout: tlsutil.DefaultHandshakeTimeout, KeepAlivePeriod: 15 * time.Second, MaxIdleTimeout: 2 * time.Minute,
		MaxIncomingStreams: -1, MaxIncomingUniStreams: 1,
	})
	if err != nil {
		return nil, wrapTransportError("could not connect to Baxter over QUIC", err)
	}
	req.Version = buildinfo.Version
	// A TLS 1.3 client can finish dialing before the server decides whether
	// to accept its certificate. The first stream can receive that alert.
	stream, err := sshwire.Start(ctx, conn, req)
	return stream, wrapTransportError("could not open a Baxter SSH session", err)
}

// Git already speaks a pipe protocol. Hand its stdin and stdout to the
// relay directly without starting an SSH subprocess.
func (s *GatewaySession) RunGitStream(ctx context.Context, opts SSHExecOptions) (int, error) {
	stream, err := s.OpenSSHStream(ctx, sshwire.Open{Operation: "git", Command: opts.Command, GitProtocol: opts.SendEnv["GIT_PROTOCOL"]}, opts.Network)
	if err != nil {
		return sshExitTransportError, err
	}
	defer stream.Close()
	go func() {
		if opts.Stdin != nil {
			if _, err := io.Copy(stream.Data, opts.Stdin); err != nil {
				_ = stream.Close()
				return
			}
		}
		_ = stream.Data.Close()
	}()
	result, err := stream.Receive(opts.Stdout, opts.Stderr, nil)
	if err != nil {
		var closeErr *quic.ApplicationError
		if errors.Is(err, sshwire.ErrMissingExit) || (errors.As(err, &closeErr) && closeErr.Remote) {
			return sshExitTransportError, ErrSSHConnectionClosed
		}
		return sshExitTransportError, err
	}
	if result.Type != string(sshwire.ReqExitStatus) {
		return sshExitTransportError, errors.New("remote Git process terminated by signal")
	}
	n := binary.BigEndian.Uint32(result.Payload)
	if n > 255 {
		return sshExitTransportError, errors.New("invalid Git exit status")
	}
	return int(n), nil
}
