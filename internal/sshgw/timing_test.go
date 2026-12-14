package sshgw_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/sshtest"
)

// pipeListener is an in-memory net.Listener (of memConns) so the gateway can run inside a
// synctest bubble, where real sockets would never count as durably blocked.
type pipeListener struct {
	conns     chan net.Conn
	closed    chan struct{}
	closeOnce sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{conns: make(chan net.Conn), closed: make(chan struct{})}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.closeOnce.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return pipeAddr{} }

func (l *pipeListener) dial() (net.Conn, error) {
	srvSide, clientSide := newMemConnPair()
	select {
	case l.conns <- srvSide:
		return clientSide, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

// memConn is one end of a buffered in-memory connection. Unlike net.Pipe,
// writes do not wait for the peer to read, so both SSH peers can send their
// version banners at once. Blocking uses sync.Cond, which synctest treats as
// durably blocked. Deadlines are accepted and ignored.
type memConn struct {
	rx, tx *memBuf
}

type memBuf struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    bytes.Buffer
	closed bool
}

func newMemBuf() *memBuf {
	b := &memBuf{}
	b.cond = sync.NewCond(&b.mu)
	return b
}

func (b *memBuf) close() {
	b.mu.Lock()
	b.closed = true
	b.cond.Broadcast()
	b.mu.Unlock()
}

func newMemConnPair() (*memConn, *memConn) {
	a, b := newMemBuf(), newMemBuf()
	return &memConn{rx: a, tx: b}, &memConn{rx: b, tx: a}
}

func (c *memConn) Read(p []byte) (int, error) {
	c.rx.mu.Lock()
	defer c.rx.mu.Unlock()
	for c.rx.buf.Len() == 0 && !c.rx.closed {
		c.rx.cond.Wait()
	}
	if c.rx.buf.Len() == 0 {
		return 0, io.EOF
	}
	return c.rx.buf.Read(p)
}

func (c *memConn) Write(p []byte) (int, error) {
	c.tx.mu.Lock()
	defer c.tx.mu.Unlock()
	if c.tx.closed {
		return 0, net.ErrClosed
	}
	c.tx.buf.Write(p)
	c.tx.cond.Broadcast()
	return len(p), nil
}

func (c *memConn) Close() error {
	c.rx.close()
	c.tx.close()
	return nil
}

func (c *memConn) LocalAddr() net.Addr              { return pipeAddr{} }
func (c *memConn) RemoteAddr() net.Addr             { return pipeAddr{} }
func (c *memConn) SetDeadline(time.Time) error      { return nil }
func (c *memConn) SetReadDeadline(time.Time) error  { return nil }
func (c *memConn) SetWriteDeadline(time.Time) error { return nil }

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "pipe" }

// startPipeBox serves a minimal in-memory upstream SSH target over pipeListener
// so active bastion exec sessions can run deterministically inside synctest.
func startPipeBox(t *testing.T, hostPrivPEM, acctPubAuth string) (*pipeListener, <-chan struct{}, <-chan struct{}, func()) {
	t.Helper()
	hostSigner, err := ssh.ParsePrivateKey([]byte(hostPrivPEM))
	if err != nil {
		t.Fatal(err)
	}
	acctPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(acctPubAuth))
	if err != nil {
		t.Fatal(err)
	}
	acctPubBytes := acctPub.Marshal()

	cfg := &ssh.ServerConfig{
		Config: ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(key.Marshal(), acctPubBytes) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("unknown key")
		},
	}
	cfg.AddHostKey(hostSigner)

	ln := newPipeListener()
	execStarted := make(chan struct{})
	execEnded := make(chan struct{})
	var startOnce, endOnce sync.Once

	var mu sync.Mutex
	conns := make(map[net.Conn]struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns[c] = struct{}{}
			mu.Unlock()
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() {
					_ = c.Close()
					mu.Lock()
					delete(conns, c)
					mu.Unlock()
				}()
				sconn, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				defer sconn.Close()
				wg.Add(1)
				go func() {
					defer wg.Done()
					ssh.DiscardRequests(reqs)
				}()
				for nc := range chans {
					if nc.ChannelType() != "session" {
						_ = nc.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, chReqs, err := nc.Accept()
					if err != nil {
						continue
					}
					wg.Add(1)
					go func() {
						defer wg.Done()
						defer ch.Close()
						for req := range chReqs {
							if req.Type != "exec" {
								if req.WantReply {
									_ = req.Reply(false, nil)
								}
								continue
							}
							var p struct{ Command string }
							if err := ssh.Unmarshal(req.Payload, &p); err != nil || p.Command != "block" {
								if req.WantReply {
									_ = req.Reply(false, nil)
								}
								continue
							}
							if req.WantReply {
								_ = req.Reply(true, nil)
							}
							startOnce.Do(func() { close(execStarted) })
							for extra := range chReqs {
								if extra.WantReply {
									_ = extra.Reply(false, nil)
								}
							}
							endOnce.Do(func() { close(execEnded) })
							return
						}
					}()
				}
			}()
		}
	}()

	closeBox := func() {
		_ = ln.Close()
		mu.Lock()
		for c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
		wg.Wait()
	}
	return ln, execStarted, execEnded, closeBox
}

// TestTimingGrantExpiryClosesBastionConnection checks the per-connection and
// active-exec grant watchers on fake time for idle bastion (`box+acct@`),
// active bastion exec (`box+acct@` running a blocking remote command), and
// commit-signing / tag-signing (`sign@`) connections: periodic rechecks keep an
// open connection or running command alive for the grant's whole lifetime,
// expiry closes the connection and interrupts the running command at the exact
// instant the grant expires (not a recheck interval later), and a subsequent
// sign request after expiry is refused with the request hint.
func TestTimingGrantExpiryClosesBastionConnection(t *testing.T) {
	for _, tc := range []struct {
		name    string
		user    string
		exec    bool
		sign    bool
		signTag bool
	}{
		{name: "bastion_idle", user: concBox + "+" + concAccount},
		{name: "bastion_exec", user: concBox + "+" + concAccount, exec: true},
		{name: "sign", user: "sign", sign: true},
		{name: "sign_tag", user: "sign", sign: true, signTag: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const (
					access  = 10 * time.Minute
					recheck = 3 * time.Minute
				)
				hostPEM, _ := sshtest.GenerateEd25519KeyPair(t)
				caPEM, _ := sshtest.GenerateEd25519KeyPair(t)
				boxHostPEM, boxHostKey := sshtest.GenerateEd25519KeyPair(t)
				acctPEM, acctPubAuth := sshtest.GenerateEd25519KeyPair(t)
				signPEM, _ := sshtest.GenerateEd25519KeyPair(t)
				cfg := concConfig(hostPEM, caPEM, signPEM, "127.0.0.1:1", boxHostKey, acctPEM, access)
				if tc.signTag {
					cfg.CredentialGroups["box1"] = append(cfg.CredentialGroups["box1"], sshpolicy.PermSignTag)
				}

				svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), auditlog.New(io.Discard, 100))
				if err != nil {
					t.Fatal(err)
				}
				defer svc.Close()
				srv, err := sshgw.NewServer(sshgw.Config{
					HostKeyPEM:      hostPEM,
					CAKeyPEM:        caPEM,
					RecheckInterval: recheck,
					SignTimeout:     2 * access,
				}, svc, nil)
				if err != nil {
					t.Fatal(err)
				}
				var execStarted, execEnded <-chan struct{}
				if tc.exec {
					var boxLn *pipeListener
					var closeBox func()
					boxLn, execStarted, execEnded, closeBox = startPipeBox(t, boxHostPEM, acctPubAuth)
					defer closeBox()
					srv.SetDialContextForTest(func(context.Context, string, string) (net.Conn, error) {
						return boxLn.dial()
					})
				}
				ln := newPipeListener()
				serveDone := make(chan error, 1)
				go func() { serveDone <- srv.Serve(ln) }()
				defer func() {
					_ = srv.Close()
					<-serveDone
				}()

				var signer ssh.Signer
				var expiresAt time.Time
				if tc.signTag {
					ctx := context.Background()
					hard := false
					identity := newEnrolledIdentity(t, svc)
					req, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{
						Identity: identity,
						Refresh:  &hard,
						Pairs:    []credservice.PairInput{{Permission: sshpolicy.PermSignTag}},
					})
					if err != nil || req.Status != credservice.RequestPending {
						t.Fatalf("sign:tag grant request failed: res=%+v err=%v", req, err)
					}
					view, err := svc.ApprovePageView(ctx, req.RequestID)
					if err != nil {
						t.Fatal(err)
					}
					approveCtx := credservice.WithApprovalTerms(credservice.WithRequestNonce(ctx, view.RequestNonce), view.Terms)
					if res, err := svc.ApproveRequest(approveCtx, req.RequestID, "approver-1", nil); err != nil || res.Status != credservice.RequestApproved {
						t.Fatalf("approve sign:tag grant: res=%+v err=%v", res, err)
					}
					agentPrivPEM, agentPubAuth := sshtest.GenerateEd25519KeyPair(t)
					agentSigner, err := ssh.ParsePrivateKey([]byte(agentPrivPEM))
					if err != nil {
						t.Fatal(err)
					}
					certRes, err := svc.IssueSSHCertificate(ctx, identity, agentPubAuth)
					if err != nil {
						t.Fatal(err)
					}
					pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(certRes.Certificate))
					if err != nil {
						t.Fatal(err)
					}
					signer, err = ssh.NewCertSigner(pub.(*ssh.Certificate), agentSigner)
					if err != nil {
						t.Fatal(err)
					}
					auth, err := svc.AuthorizeSession(credservice.WithoutGrantActivity(ctx), req.SessionID, grants.Pair{
						Permission: sshpolicy.PermSignTag,
						Target:     grants.Target{Kind: grants.TargetNone},
					})
					if err != nil {
						t.Fatal(err)
					}
					expiresAt = auth.ExpiresAt
				} else {
					var sess concSession
					sess, expiresAt = newConcSession(t, svc)
					signer = sess.signer
				}
				if got := time.Until(expiresAt); got != access {
					t.Fatalf("grant lifetime = %s, want %s", got, access)
				}

				dial := func() (*ssh.Client, error) {
					conn, err := ln.dial()
					if err != nil {
						return nil, err
					}
					c, chans, reqs, err := ssh.NewClientConn(conn, "pipe", &ssh.ClientConfig{
						Config:          ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
						User:            tc.user,
						Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
						HostKeyCallback: ssh.FixedHostKey(srv.HostPublicKey()),
					})
					if err != nil {
						_ = conn.Close()
						return nil, err
					}
					return ssh.NewClient(c, chans, reqs), nil
				}

				client, err := dial()
				if err != nil {
					t.Fatalf("handshake: %v", err)
				}
				defer client.Close()
				closed := make(chan struct{})
				go func() {
					_ = client.Wait()
					close(closed)
				}()

				var execDone chan error
				var signOut bytes.Buffer
				if tc.exec {
					s, err := client.NewSession()
					if err != nil {
						t.Fatalf("NewSession: %v", err)
					}
					defer s.Close()
					if err := s.Start("block"); err != nil {
						t.Fatalf("Start block: %v", err)
					}
					<-execStarted
					execDone = make(chan error, 1)
					go func() { execDone <- s.Wait() }()
				}
				if tc.sign {
					// Signing grant watches are scoped to each signing operation,
					// so start an active signing command whose stdin stays open
					// across the expiry boundary.
					s, err := client.NewSession()
					if err != nil {
						t.Fatalf("NewSession: %v", err)
					}
					defer s.Close()
					pr, pw := io.Pipe()
					defer pw.Close()
					cmd := "sign"
					if tc.signTag {
						cmd = "sign-tag"
					}
					s.Stdin = pr
					s.Stdout = &signOut
					if err := s.Start(cmd); err != nil {
						t.Fatalf("Start %s: %v", cmd, err)
					}
					execDone = make(chan error, 1)
					go func() { execDone <- s.Wait() }()
				}

				isClosed := func() bool {
					select {
					case <-closed:
						return true
					default:
						return false
					}
				}

				// Several recheck intervals pass while the grant is live, up to one
				// tick before it expires.
				time.Sleep(time.Until(expiresAt.Add(-time.Nanosecond)))
				synctest.Wait()
				if isClosed() {
					t.Fatalf("connection closed %s before the grant expired", time.Until(expiresAt))
				}
				if execDone != nil {
					select {
					case err := <-execDone:
						t.Fatalf("active command ended %s before grant expiry: %v", time.Until(expiresAt), err)
					default:
					}
				}

				// The expiry timer fires exactly at expiresAt; nothing else may need
				// to elapse before the connection (for box) or active operation (for
				// sign) is closed.
				time.Sleep(time.Nanosecond)
				synctest.Wait()
				if !tc.sign && !isClosed() {
					t.Fatal("connection still open once the grant expired")
				}
				if execDone != nil {
					select {
					case err := <-execDone:
						if err == nil {
							t.Fatal("expected running command to fail on grant expiry")
						}
					default:
						t.Fatal("running command still active once the grant expired")
					}
					if tc.sign && signOut.Len() != 0 {
						t.Fatalf("expired sign produced output: %q", signOut.String())
					}
					if tc.exec {
						select {
						case <-execEnded:
						default:
							t.Fatal("upstream bastion command channel still open once the grant expired")
						}
					}
				}

				if tc.sign {
					checkRefused := func(c *ssh.Client, label string) {
						s, err := c.NewSession()
						if err != nil {
							t.Fatalf("%s NewSession after grant expiry: %v", label, err)
						}
						var stdout, stderr bytes.Buffer
						cmd := "sign"
						wantHint := "gw add 'sign:commit'"
						s.Stdin = strings.NewReader("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n")
						if tc.signTag {
							cmd = "sign-tag"
							wantHint = "gw add 'sign:tag'"
							s.Stdin = strings.NewReader("object 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n")
						}
						s.Stdout = &stdout
						s.Stderr = &stderr
						err = s.Run(cmd)
						_ = s.Close()
						if err == nil || stdout.Len() != 0 || !strings.Contains(stderr.String(), wantHint) {
							t.Fatalf("%s %s after grant expiry: err=%v stdout=%q stderr=%q", label, cmd, err, stdout.String(), stderr.String())
						}
					}
					checkRefused(client, "existing sign@")
					c, err := dial()
					if err != nil {
						t.Fatalf("dial sign@ after grant expiry: %v", err)
					}
					defer c.Close()
					checkRefused(c, "fresh sign@")
				}
			})
		})
	}
}
