package sshgw

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
)

func TestSSHAuthRejectedInvalidUsernameOmitsRawUser(t *testing.T) {
	var out bytes.Buffer
	log := auditlog.New(&out, 10)
	s := &Server{log: log}
	if _, err := s.authenticateUser("unconfirmed-ssh-user", nil); err == nil {
		t.Fatal("expected invalid username rejection")
	}
	if got := out.String(); strings.Contains(got, `"user"`) ||
		!strings.Contains(got, `"reason":"invalid_username"`) {
		t.Fatalf("SSH username refusal audit = %s", got)
	}
	// The peer has not authenticated, so the refusal stays out of the
	// gateway log window.
	if lines := log.Window().Lines; len(lines) != 0 {
		t.Fatalf("SSH username refusal entered the log window: %q", lines)
	}
}

// SSH connections refused for lacking a valid certificate, whether for
// git, a bastion target or signing, are written to the output stream but
// kept out of the gateway log window: anyone who can reach the listener
// can cause them.
func TestSSHInvalidCertificateStaysOutOfWindow(t *testing.T) {
	for _, user := range []string{"git", "box+account", "sign"} {
		t.Run(user, func(t *testing.T) {
			var out bytes.Buffer
			log := auditlog.New(&out, 10)
			s := &Server{log: log, gitHandler: nopGitHandler{}}
			if _, err := s.authenticateUser(user, nil); err == nil {
				t.Fatal("expected invalid certificate rejection")
			}
			if got := out.String(); !strings.Contains(got, `"msg":"ssh_auth_rejected"`) ||
				!strings.Contains(got, `"reason":"invalid_certificate"`) || strings.Contains(got, "unauthenticated") {
				t.Fatalf("SSH certificate refusal output = %s, want the refusal without the window marker", got)
			}
			if lines := log.Window().Lines; len(lines) != 0 {
				t.Fatalf("SSH certificate refusal entered the log window: %q", lines)
			}
		})
	}
}

// nopGitHandler stands in for the git gateway, so the git user is served.
type nopGitHandler struct{}

func (nopGitHandler) HandleExec(context.Context, GitExecRequest) {}

func TestSSHRefusedTypesLogEnumOnly(t *testing.T) {
	const raw = "unconfirmed-ssh-type@example.com"
	var out bytes.Buffer
	s := &Server{log: auditlog.New(&out, 10)}
	bc := &bastionConn{srv: s, sessionID: "test-session", box: "test-box", account: "test-account"}
	bc.logRefused("ssh_global_request_refused", raw)
	bc.logRefused("ssh_channel_refused", raw)

	reqs := make(chan *ssh.Request, 2)
	reqs <- &ssh.Request{Type: raw}
	reqs <- &ssh.Request{Type: "shell"}
	close(reqs)
	handleExecChannelRequests(reqs, bc, nil)

	got := out.String()
	if strings.Contains(got, raw) || strings.Count(got, `"type":"other"`) != 3 ||
		!strings.Contains(got, `"type":"shell"`) {
		t.Fatalf("SSH type refusal audit = %s", got)
	}
}

func makeTestSSHKeyPEM(t *testing.T) (string, ssh.Signer, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	pemStr := string(pem.EncodeToMemory(block))
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	return pemStr, signer, pubLine
}

func TestBastionUpstreamConnectStages(t *testing.T) {
	acctPEM, _, _ := makeTestSSHKeyPEM(t)
	_, hostSigner, hostPubLine := makeTestSSHKeyPEM(t)
	_, _, wrongHostPubLine := makeTestSSHKeyPEM(t)

	startMockSSH := func(t *testing.T, rejectAuth, rejectChannel bool) string {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		srvCfg := &ssh.ServerConfig{
			Config: ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
			PublicKeyCallback: func(_ ssh.ConnMetadata, _ ssh.PublicKey) (*ssh.Permissions, error) {
				if rejectAuth {
					return nil, errors.New("rejected")
				}
				return &ssh.Permissions{}, nil
			},
		}
		srvCfg.AddHostKey(hostSigner)
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					sc, chans, reqs, err := ssh.NewServerConn(c, srvCfg)
					if err != nil {
						return
					}
					defer sc.Close()
					go ssh.DiscardRequests(reqs)
					for ch := range chans {
						if rejectChannel {
							_ = ch.Reject(ssh.Prohibited, "no channels")
							continue
						}
						_ = ch.Reject(ssh.UnknownChannelType, "unused")
					}
				}(conn)
			}
		}()
		return ln.Addr().String()
	}

	t.Run("dial", func(t *testing.T) {
		bc := &bastionConn{
			ctx: context.Background(),
			srv: &Server{
				dialTimeout: time.Second,
				dialContext: func(context.Context, string, string) (net.Conn, error) {
					return nil, errors.New("dial boom")
				},
			},
		}
		_, err := bc.dialUpstream(&sshpolicy.BoxCredentials{
			Addr:       "127.0.0.1:1",
			Account:    "ops",
			HostKey:    hostPubLine,
			PrivateKey: secret.New(acctPEM),
		})
		if got := AsUpstreamConnectError(err).Stage; got != ConnectStageDial {
			t.Fatalf("stage = %q, want %q (err=%v)", got, ConnectStageDial, err)
		}
	})

	t.Run("hostkey_mismatch", func(t *testing.T) {
		addr := startMockSSH(t, false, false)
		bc := &bastionConn{ctx: context.Background(), srv: &Server{dialTimeout: 5 * time.Second}}
		_, err := bc.dialUpstream(&sshpolicy.BoxCredentials{
			Addr:       addr,
			Account:    "ops",
			HostKey:    wrongHostPubLine,
			PrivateKey: secret.New(acctPEM),
		})
		if got := AsUpstreamConnectError(err).Stage; got != ConnectStageHostKeyMismatch {
			t.Fatalf("stage = %q, want %q (err=%v)", got, ConnectStageHostKeyMismatch, err)
		}
	})

	t.Run("auth", func(t *testing.T) {
		addr := startMockSSH(t, true, false)
		bc := &bastionConn{ctx: context.Background(), srv: &Server{dialTimeout: 5 * time.Second}}
		_, err := bc.dialUpstream(&sshpolicy.BoxCredentials{
			Addr:       addr,
			Account:    "ops",
			HostKey:    hostPubLine,
			PrivateKey: secret.New(acctPEM),
		})
		if got := AsUpstreamConnectError(err).Stage; got != ConnectStageAuth {
			t.Fatalf("stage = %q, want %q (err=%v)", got, ConnectStageAuth, err)
		}
	})

	t.Run("open_channel", func(t *testing.T) {
		addr := startMockSSH(t, false, true)
		bc := &bastionConn{ctx: context.Background(), srv: &Server{dialTimeout: 5 * time.Second}}
		up, err := bc.dialUpstream(&sshpolicy.BoxCredentials{
			Addr:       addr,
			Account:    "ops",
			HostKey:    hostPubLine,
			PrivateKey: secret.New(acctPEM),
		})
		if err != nil {
			t.Fatalf("dialUpstream: %v", err)
		}
		defer up.Close()
		_, _, err = up.OpenChannel("session", nil)
		if err == nil {
			t.Fatal("expected OpenChannel rejection")
		}
		wrapped := NewUpstreamConnectError(ConnectStageOpenChannel, err)
		if got := AsUpstreamConnectError(wrapped).Stage; got != ConnectStageOpenChannel {
			t.Fatalf("stage = %q, want %q", got, ConnectStageOpenChannel)
		}
	})
}
