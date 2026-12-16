package quictest

import (
	"context"
	"crypto/tls"
	"net/http"
	"testing"

	"github.com/quic-go/quic-go"
	"github.com/rot256/agent-oidc-gateway/internal/sshwire"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

// SSH runs an SSH relay on the production QUIC endpoint. Each call opens
// a separate connection with the supplied enrollment.
func SSH(t testing.TB, opts tlsutil.AgentTLSOptions, handle func(*quic.Conn)) func(context.Context, *tls.Certificate, sshwire.Open) (*sshwire.Client, error) {
	t.Helper()
	pair, serverCert := Certificate(t)
	pins, err := tlsutil.ParsePinnedServerCerts(serverCert)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := tlsutil.AgentServerConfig(pair, opts)
	if err != nil {
		t.Fatal(err)
	}
	server := Serve(t, Listen(t), cfg, http.NotFoundHandler(), handle)
	origin, err := tlsutil.CanonicalizeOrigin("https://" + server.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return func(ctx context.Context, key *tls.Certificate, open sshwire.Open) (*sshwire.Client, error) {
		client, err := tlsutil.PinnedGatewayTLSConfig(origin, pins, tlsutil.PinnedTLSOptions{ClientCert: key})
		if err != nil {
			return nil, err
		}
		client.NextProtos = []string{tlsutil.SSHProtocol}
		conn, err := quic.DialAddr(ctx, origin.DialAddr(), client, nil)
		if err != nil {
			return nil, err
		}
		return sshwire.Start(ctx, conn, open)
	}
}
