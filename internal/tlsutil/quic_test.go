package tlsutil

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
)

func TestAgentQUIC(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	now := time.Now().UTC()
	ca, err := agentpki.GenerateCA("Baxter test", now, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	priv, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	_, cert, err := agentpki.IssueLeaf(ca, agentpki.LeafParams{
		Name: "agent", PublicKey: priv.PublicKey(), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	clientCert := tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: priv, Leaf: cert}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pair, pem := testSignedServerCert(t, nil, nil, key, nil)
	pins, err := ParsePinnedServerCerts(pem)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	cfg, err := AgentServerConfig(pair, AgentTLSOptions{ClientCAs: func() *x509.CertPool { return pool }})
	if err != nil {
		t.Fatal(err)
	}
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	pending := make(chan struct{})
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/pending" {
			close(pending)
			<-r.Context().Done()
			return
		}
		name := "bootstrap"
		if len(r.TLS.VerifiedChains) > 0 {
			name = r.TLS.PeerCertificates[0].Subject.CommonName
		}
		fmt.Fprintf(w, "%s/%s", r.TLS.NegotiatedProtocol, name)
	})
	seen := make(chan string, 2)
	server, err := ListenQUIC(socket, cfg, h, func(c *quic.Conn) {
		cs := c.ConnectionState().TLS
		seen <- cs.NegotiatedProtocol + "/" + cs.PeerCertificates[0].Subject.CommonName
		<-c.Context().Done()
	}, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	done := make(chan error, 1)
	go func() { done <- server.Serve() }()
	origin, err := CanonicalizeOrigin("https://" + socket.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		cert *tls.Certificate
		want string
	}{{nil, "h3/bootstrap"}, {&clientCert, "h3/agent"}} {
		client, err := NewPinnedHTTP3Client(origin, pins, PinnedHTTPClientOptions{ClientCert: test.cert})
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequestWithContext(ctx, "GET", origin.Canonical+"/", nil)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		client.CloseIdleConnections()
		if err != nil || string(b) != test.want || resp.ProtoMajor != 3 {
			t.Fatalf("HTTP/3: %q, %v, %s", b, err, resp.Proto)
		}
	}
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, otherPEM := testSignedServerCert(t, nil, nil, otherKey, nil)
	otherPins, err := ParsePinnedServerCerts(otherPEM)
	if err != nil {
		t.Fatal(err)
	}
	untrusted, err := NewPinnedHTTP3Client(origin, otherPins, PinnedHTTPClientOptions{ClientCert: &clientCert})
	if err != nil {
		t.Fatal(err)
	}
	defer untrusted.CloseIdleConnections()
	if resp, err := untrusted.Get(origin.Canonical); err == nil {
		resp.Body.Close()
		t.Fatal("wrong TLS pin accepted")
	}
	dial := func(protocol string, cert *tls.Certificate) (*quic.Conn, error) {
		tc, err := PinnedGatewayTLSConfig(origin, pins, PinnedTLSOptions{ClientCert: cert})
		if err != nil {
			t.Fatal(err)
		}
		tc.NextProtos = []string{protocol}
		return quic.DialAddr(ctx, origin.DialAddr(), tc, nil)
	}
	for _, p := range []string{"unknown", SSHProtocol} {
		if c, err := dial(p, nil); err == nil {
			select {
			case <-c.Context().Done():
			case s := <-seen:
				t.Fatalf("anonymous session reached %s", s)
			case <-ctx.Done():
				t.Fatal("server accepted unexpected peer")
			}
		}
	}
	c, err := dial(SSHProtocol, &clientCert)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseWithError(0, "")
	select {
	case got := <-seen:
		if got != "baxter-ssh/1/agent" {
			t.Fatalf("SSH: %q", got)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	client, err := NewPinnedHTTP3Client(origin, pins, PinnedHTTPClientOptions{ClientCert: &clientCert})
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	reply := make(chan error, 1)
	go func() {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, origin.Canonical+"/pending", nil)
		resp, err := client.Do(req)
		if resp != nil {
			resp.Body.Close()
		}
		reply <- err
	}()
	select {
	case <-pending:
	case <-ctx.Done():
		t.Fatal("HTTP/3 request never reached handler")
	}
	server.Close()
	select {
	case err := <-reply:
		if err == nil {
			t.Fatal("incomplete HTTP/3 request reported success at shutdown")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("HTTP/3 client received no close notification")
	}
	select {
	case <-c.Context().Done():
	case <-time.After(2 * time.Second):
		t.Fatal("SSH client received no close notification")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("shutdown left an SSH worker blocked")
	}
}
