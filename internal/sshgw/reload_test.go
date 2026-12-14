package sshgw

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
)

type liveBoxCredentials struct {
	Authority
	value *sshpolicy.BoxCredentials
}

func (s *liveBoxCredentials) BoxCredentials(_, _ string) (*sshpolicy.BoxCredentials, error) {
	return s.value, nil
}

func testBoxEndpoint(t *testing.T) *sshpolicy.BoxCredentials {
	t.Helper()
	clientPub, clientKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, serverKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	host, err := ssh.NewSignerFromKey(serverKey)
	if err != nil {
		t.Fatal(err)
	}
	allowed, err := ssh.NewPublicKey(clientPub)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.MarshalPrivateKey(clientKey, "")
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	cfg := &ssh.ServerConfig{
		Config: ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
		PublicKeyCallback: func(meta ssh.ConnMetadata, presented ssh.PublicKey) (*ssh.Permissions, error) {
			return nil, ssh.FixedHostKey(allowed)(meta.User(), meta.RemoteAddr(), presented)
		},
	}
	cfg.AddHostKey(host)
	go func() {
		raw, err := listener.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		conn, channels, requests, err := ssh.NewServerConn(raw, cfg)
		if err != nil {
			return
		}
		defer conn.Close()
		go ssh.DiscardRequests(requests)
		for ch := range channels {
			_ = ch.Reject(ssh.Prohibited, "test endpoint")
		}
	}()
	return &sshpolicy.BoxCredentials{Addr: listener.Addr().String(), Account: "agent",
		HostKey: string(ssh.MarshalAuthorizedKey(host.PublicKey())), PrivateKey: secret.New(string(pem.EncodeToMemory(key)))}
}

func TestBoxConnectionRedialsWithReloadedCredentials(t *testing.T) {
	before, after := testBoxEndpoint(t), testBoxEndpoint(t)
	svc := &liveBoxCredentials{value: before}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bc := &bastionConn{srv: &Server{svc: svc, dialTimeout: 2 * time.Second}, ctx: ctx}
	old, err := bc.getUpstream()
	if err != nil {
		t.Fatal(err)
	}
	defer bc.releaseUpstream(old)
	reused, err := bc.getUpstream()
	if err != nil || reused != old {
		t.Fatalf("unchanged credentials redialed: %v", err)
	}
	defer bc.releaseUpstream(reused)
	svc.value = after
	current, err := bc.getUpstream()
	if err != nil || current == old {
		t.Fatalf("updated credentials did not redial: %v", err)
	}
	defer current.Close()
	defer bc.releaseUpstream(current)
	closed := make(chan struct{})
	go func() { _ = old.Wait(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("previous SSH client stayed open")
	}
}
