package sshgw

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/logtext"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
)

func TestInvalidSSHUsernameAndRequestTypeLoggedEscapedAndBounded(t *testing.T) {
	var buf bytes.Buffer
	log := auditlog.New(&buf, 10)
	s := &Server{log: log}

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}

	rawUser := "bad\r\nuser\x1b[31m"
	if _, err := s.authenticateUser(rawUser, sshPub); err == nil {
		t.Fatal("expected invalid username rejection")
	}

	var entry struct {
		Msg  string `json:"msg"`
		User string `json:"user"`
	}
	if err := json.Unmarshal(buf.Bytes(), &entry); err != nil {
		t.Fatalf("unmarshal log: %v (%s)", err, buf.String())
	}
	if entry.Msg != "ssh_auth_rejected" {
		t.Fatalf("msg = %q, want ssh_auth_rejected", entry.Msg)
	}
	if entry.User != `bad\x0d\x0auser\x1b[31m` {
		t.Fatalf("user = %q, want escaped username", entry.User)
	}
	if strings.Contains(buf.String(), `"username_bytes"`) {
		t.Fatalf("unexpected username_bytes field: %s", buf.String())
	}

	// Long rejected SSH usernames truncate with a 128-bit SHA-256 hash suffix so
	// distinct long usernames never log identically.
	longUserA := strings.Repeat("u", 300) + "a"
	longUserB := strings.Repeat("u", 300) + "b"
	buf.Reset()
	if _, err := s.authenticateUser(longUserA, sshPub); err == nil {
		t.Fatal("expected long username A rejection")
	}
	var entryA struct {
		User string `json:"user"`
	}
	if err := json.Unmarshal(buf.Bytes(), &entryA); err != nil {
		t.Fatalf("unmarshal log A: %v", err)
	}
	buf.Reset()
	if _, err := s.authenticateUser(longUserB, sshPub); err == nil {
		t.Fatal("expected long username B rejection")
	}
	var entryB struct {
		User string `json:"user"`
	}
	if err := json.Unmarshal(buf.Bytes(), &entryB); err != nil {
		t.Fatalf("unmarshal log B: %v", err)
	}
	wantSuffixA := `\...#` + logtext.HashPrefix(longUserA)
	wantSuffixB := `\...#` + logtext.HashPrefix(longUserB)
	if len(entryA.User) > maxLoggedSSHFieldLen || !strings.HasSuffix(entryA.User, wantSuffixA) {
		t.Fatalf("long user A = %q (len=%d), want suffix %q", entryA.User, len(entryA.User), wantSuffixA)
	}
	if len(entryB.User) > maxLoggedSSHFieldLen || !strings.HasSuffix(entryB.User, wantSuffixB) {
		t.Fatalf("long user B = %q (len=%d), want suffix %q", entryB.User, len(entryB.User), wantSuffixB)
	}
	if entryA.User == entryB.User {
		t.Fatalf("distinct long usernames logged identically: %q", entryA.User)
	}

	// Custom SSH request type is logged as given (escaped & bounded), not "other".
	if got := safeSSHRequestType("custom-req@example.com"); got != "custom-req@example.com" {
		t.Fatalf("safeSSHRequestType(custom) = %q, want verbatim", got)
	}
	if got := safeSSHRequestType("bad\ntype"); got != `bad\x0atype` {
		t.Fatalf("safeSSHRequestType(ctrl) = %q", got)
	}
	longReqA := strings.Repeat("x", 300) + "1"
	longReqB := strings.Repeat("x", 300) + "2"
	gotA := safeSSHRequestType(longReqA)
	gotB := safeSSHRequestType(longReqB)
	if len(gotA) > maxLoggedSSHFieldLen || !strings.HasSuffix(gotA, `\...#`+logtext.HashPrefix(longReqA)) {
		t.Fatalf("safeSSHRequestType(longA) = %q (len=%d)", gotA, len(gotA))
	}
	if len(gotB) > maxLoggedSSHFieldLen || !strings.HasSuffix(gotB, `\...#`+logtext.HashPrefix(longReqB)) {
		t.Fatalf("safeSSHRequestType(longB) = %q (len=%d)", gotB, len(gotB))
	}
	if gotA == gotB {
		t.Fatalf("distinct long SSH request types logged identically: %q", gotA)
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
		if got := upstreamConnectStage(err); got != ConnectStageDial {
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
		if got := upstreamConnectStage(err); got != ConnectStageHostKeyMismatch {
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
		if got := upstreamConnectStage(err); got != ConnectStageAuth {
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
		wrapped := &upstreamConnectError{stage: ConnectStageOpenChannel, err: err}
		if got := upstreamConnectStage(wrapped); got != ConnectStageOpenChannel {
			t.Fatalf("stage = %q, want %q", got, ConnectStageOpenChannel)
		}
	})
}
