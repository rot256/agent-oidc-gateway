package main

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

// TestShutdownReleasesSSHListener starts the SSH listener and shuts the
// gateway down at once: shutdown must release the listener before it
// returns (the address can be bound again), and the SSH server stopping
// must not be reported as a listener failure.
func TestShutdownReleasesSSHListener(t *testing.T) {
	host, _, _ := testSSHKeyPair(t)
	ca, _, _ := testSSHKeyPair(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()
	cfg := enrolled.Config(t, &config.Config{Instance: "gw-test", SSH: sshpolicy.SSHConfig{
		Addr: addr, HostKey: secret.New(host), CAKey: secret.New(ca),
	}}, time.Now())
	log := auditlog.New(io.Discard, 50)
	mgr, err := credservice.NewUnlocked(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	gw := &runningGateway{svc: mgr, errCh: make(chan error, 4), doneCh: make(chan struct{}), inheritedSSH: ln}
	if err := gw.startSSH(cfg, log); err != nil {
		t.Fatal(err)
	}
	if err := gw.shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	rebound, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("SSH listener still bound after shutdown: %v", err)
	}
	_ = rebound.Close()
	select {
	case err := <-gw.errCh:
		t.Fatalf("shutdown reported as a listener failure: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
}
