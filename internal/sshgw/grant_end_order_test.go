package sshgw_test

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/sshtest"
)

// readRecordingConn records whether a read has failed.
type readRecordingConn struct {
	net.Conn
	mu     sync.Mutex
	failed bool
}

func (c *readRecordingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err != nil {
		c.mu.Lock()
		c.failed = true
		c.mu.Unlock()
	}
	return n, err
}

func (c *readRecordingConn) readFailed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.failed
}

// heldCloseConn is the gateway's connection to the box. Closing it closes
// the connection, then waits until hold is closed: whatever the gateway does
// before its next step happens first.
type heldCloseConn struct {
	net.Conn
	hold <-chan struct{}
}

func (c *heldCloseConn) Close() error {
	err := c.Conn.Close()
	<-c.hold
	return err
}

// TestGrantEndDropsAgentConnectionFirst checks that when a grant ends
// during a box session, the agent's connection is closed before the box
// connection is, so the agent sees the connection drop (OpenSSH prints
// "Connection to <host> closed by remote host.") and never a session
// channel the gateway closed after the box went away (OpenSSH stays silent).
// The box connection's close is held until the agent's session has ended,
// so a gateway that closes the box connection first ends the session over a
// still-open agent connection.
func TestGrantEndDropsAgentConnectionFirst(t *testing.T) {
	for _, tc := range []struct {
		name string
		end  func(svc *credservice.Manager, s concSession) error
	}{
		{"grant revoked", func(svc *credservice.Manager, s concSession) error {
			return svc.RevokeGrant(context.Background(), s.id, s.grantID, "approver-1", nil)
		}},
		{"session revoked", func(svc *credservice.Manager, s concSession) error {
			return svc.RevokeSession(context.Background(), s.id, "approver-1", nil)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hostPEM, _ := sshtest.GenerateEd25519KeyPair(t)
			caPEM, _ := sshtest.GenerateEd25519KeyPair(t)
			boxHostPEM, boxHostKey := sshtest.GenerateEd25519KeyPair(t)
			acctPEM, acctPubAuth := sshtest.GenerateEd25519KeyPair(t)
			signPEM, _ := sshtest.GenerateEd25519KeyPair(t)
			cfg := concConfig(hostPEM, caPEM, signPEM, "127.0.0.1:1", boxHostKey, acctPEM, time.Hour)
			svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), auditlog.New(io.Discard, 100))
			if err != nil {
				t.Fatal(err)
			}
			defer svc.Close()
			srv, err := sshgw.NewServer(sshgw.Config{HostKeyPEM: hostPEM, CAKeyPEM: caPEM}, svc, nil)
			if err != nil {
				t.Fatal(err)
			}

			boxLn, execStarted, _, closeBox := startPipeBox(t, boxHostPEM, acctPubAuth)
			defer closeBox()
			sessionEnded := make(chan struct{})
			srv.SetDialContextForTest(func(context.Context, string, string) (net.Conn, error) {
				c, err := boxLn.dial()
				if err != nil {
					return nil, err
				}
				return &heldCloseConn{Conn: c, hold: sessionEnded}, nil
			})
			ln := newPipeListener()
			serveDone := make(chan error, 1)
			go func() { serveDone <- srv.Serve(ln) }()
			defer func() {
				_ = srv.Close()
				<-serveDone
			}()

			sess, _ := newConcSession(t, svc)
			raw, err := ln.dial()
			if err != nil {
				t.Fatal(err)
			}
			conn := &readRecordingConn{Conn: raw}
			c, chans, reqs, err := ssh.NewClientConn(conn, "pipe", &ssh.ClientConfig{
				Config:          ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
				User:            concBox + "+" + concAccount,
				Auth:            []ssh.AuthMethod{ssh.PublicKeys(sess.signer)},
				HostKeyCallback: ssh.FixedHostKey(srv.HostPublicKey()),
			})
			if err != nil {
				t.Fatalf("handshake: %v", err)
			}
			client := ssh.NewClient(c, chans, reqs)
			defer client.Close()

			ch, chReqs, err := client.OpenChannel("session", nil)
			if err != nil {
				t.Fatal(err)
			}
			if ok, err := ch.SendRequest("exec", true, ssh.Marshal(struct{ Command string }{"block"})); err != nil || !ok {
				t.Fatalf("exec: ok=%v err=%v", ok, err)
			}
			<-execStarted
			// The session ends when the gateway closes the channel or the
			// connection; note whether the connection had failed by then.
			droppedFirst := make(chan bool, 1)
			go func() {
				for r := range chReqs {
					if r.WantReply {
						_ = r.Reply(false, nil)
					}
				}
				droppedFirst <- conn.readFailed()
				close(sessionEnded)
			}()

			if err := tc.end(svc, sess); err != nil {
				t.Fatal(err)
			}
			select {
			case dropped := <-droppedFirst:
				if !dropped {
					t.Fatal("the gateway closed the agent's session over a live connection; want the connection dropped first")
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the agent's session did not end after the grant ended")
			}
		})
	}
}
