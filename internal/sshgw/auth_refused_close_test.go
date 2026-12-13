package sshgw

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
)

// closeAfterRefusal is a box's side of the connection: once the box has
// refused the login, it closes the connection right after sending the
// refusal.
type closeAfterRefusal struct {
	net.Conn
	refused atomic.Bool
}

func (c *closeAfterRefusal) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if c.refused.Load() {
		_ = c.Conn.Close()
	}
	return n, err
}

// TestLoginRefusedThenClosedIsAuth checks a box that refuses the login and
// closes the connection at once: the gateway's reader may see the end of
// the connection before the client handles the refusal, but the login was
// refused, so the stage is auth.
func TestLoginRefusedThenClosedIsAuth(t *testing.T) {
	acctPEM, _, _ := makeTestSSHKeyPEM(t)
	_, hostSigner, hostPub := makeTestSSHKeyPEM(t)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		c := &closeAfterRefusal{Conn: raw}
		defer c.Close()
		cfg := &ssh.ServerConfig{
			PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
				c.refused.Store(true)
				return nil, errors.New("refused")
			},
		}
		cfg.AddHostKey(hostSigner)
		_, _, _, _ = ssh.NewServerConn(c, cfg)
	}()
	bc := &bastionConn{ctx: context.Background(), srv: &Server{dialTimeout: 3 * time.Second}}
	_, err = bc.dialUpstream(&sshpolicy.BoxCredentials{
		Addr: ln.Addr().String(), Account: "ops", HostKey: hostPub, PrivateKey: secret.New(acctPEM),
	})
	if got := AsUpstreamConnectError(err).Stage; got != ConnectStageAuth {
		t.Fatalf("stage %s for %v, want auth", got, err)
	}
}
