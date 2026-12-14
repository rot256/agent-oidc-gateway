package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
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
// Bastion down at once: shutdown must release the listener before it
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

// TestLockedShutdownReleasesListeners shuts down a Bastion instance that is still
// locked and was given an inherited SSH listener (-ssh-fd), with the
// agent listener's key as a file path or a cleartext inline PEM: every
// address it holds, the SSH one included, can be bound again once
// shutdown returns.
func TestLockedShutdownReleasesListeners(t *testing.T) {
	for _, inline := range []bool{false, true} {
		t.Run(fmt.Sprintf("inline listen.key=%v", inline), func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			addr := ln.Addr().String()
			host, _, _ := testSSHKeyPair(t)
			ca, _, _ := testSSHKeyPair(t)
			idp := newTestOIDCDiscoveryServer(t, []string{"S256"})
			enc, _ := makeGatewayFixture(t, idp.URL, [][]string{{testSymRecipient}}, 0, map[string]string{testSymRecipient: "test-lock-ssh"}, func(plain []byte) []byte {
				if inline {
					_, text, _ := strings.Cut(string(plain), "\n  key: ")
					path, _, _ := strings.Cut(text, "\n")
					key, err := os.ReadFile(path)
					if err != nil {
						t.Fatal(err)
					}
					plain = []byte(strings.Replace(string(plain), "  key: "+path, fmt.Sprintf("  key: %q", string(key)), 1))
				}
				plain = append(plain, []byte(fmt.Sprintf("\nssh:\n  addr: %s\n  host-key: %q\n  ca-key: %q\n", addr, host, ca))...)
				if _, err := config.ParseStrict(plain); err != nil {
					t.Fatal(err)
				}
				return plain
			})
			gw, err := startGateway(gatewayOptions{rawYAML: enc, allowedTypes: []string{"age"}, allowedRecipients: []string{testSymRecipient}, inherited: inheritedListeners{ssh: ln}, oidcHTTPClient: idp.Client(), githubHTTPClient: stubGitHubHTTPClient(t), log: auditlog.New(io.Discard, 50)})
			if err != nil {
				t.Fatal(err)
			}
			if !gw.svc.IsLocked() {
				t.Fatal("Bastion started unlocked")
			}
			if err := gw.shutdown(t.Context()); err != nil {
				t.Fatal(err)
			}
			for _, a := range []string{gw.statusAddr, gw.agentAddr, addr} {
				rebound, err := net.Listen("tcp", a)
				if err != nil {
					t.Errorf("address %s (ssh: %v) still bound after shutdown: %v", a, a == addr, err)
					continue
				}
				_ = rebound.Close()
			}
		})
	}
}

// TestShutdownDuringSSHBindReleasesListener shuts down while unlock is
// binding the SSH listener: right after the bind, before the listener is
// published. Shutdown must not return with that listener still bound.
func TestShutdownDuringSSHBindReleasesListener(t *testing.T) {
	host, _, _ := testSSHKeyPair(t)
	ca, _, _ := testSSHKeyPair(t)
	idp := newTestOIDCDiscoveryServer(t, []string{"S256"})
	_, gitHostKey, _ := testSSHKeyPair(t)
	enc, _ := makeGatewayFixture(t, idp.URL, [][]string{{testSymRecipient}}, 0, map[string]string{testSymRecipient: "test-lock-ssh"}, func(plain []byte) []byte {
		// A valid pinned GitHub host key, so unlock can start the SSH
		// listener with its git handler.
		plain = []byte(strings.Replace(string(plain), `"ssh-ed25519 AAAA"`, fmt.Sprintf("%q", gitHostKey), 1))
		return append(plain, []byte(fmt.Sprintf("\nssh:\n  addr: 127.0.0.1:0\n  host-key: %q\n  ca-key: %q\n", host, ca))...)
	})
	gw, err := startGateway(gatewayOptions{rawYAML: enc, allowedTypes: []string{"age"}, allowedRecipients: []string{testSymRecipient}, oidcHTTPClient: idp.Client(), githubHTTPClient: stubGitHubHTTPClient(t), log: auditlog.New(io.Discard, 50)})
	if err != nil {
		t.Fatal(err)
	}
	bound := make(chan string, 1)
	resume := make(chan struct{})
	gw.sshBound = func(addr string) {
		bound <- addr
		<-resume
	}
	if err := gw.svc.Unlock(t.Context(), config.UnlockInput{HasPassphrase: true, Passphrase: secret.New("test-lock-ssh")}); err != nil {
		t.Fatal(err)
	}
	var addr string
	select {
	case addr = <-bound:
	case err := <-gw.errCh:
		t.Fatal(err)
	case <-time.After(10 * time.Second):
		t.Fatal("unlock did not bind the SSH listener")
	}
	done := make(chan error, 1)
	go func() { done <- gw.shutdown(t.Context()) }()
	// Shutdown may wait for the bind to be published; it must not return
	// before the listener is released.
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
		if rebound, err := net.Listen("tcp", addr); err != nil {
			close(resume)
			t.Fatalf("shutdown returned with the SSH listener still bound: %v", err)
		} else {
			_ = rebound.Close()
		}
		close(resume)
	case <-time.After(300 * time.Millisecond):
		close(resume)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		rebound, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatalf("SSH listener still bound after shutdown: %v", err)
		}
		_ = rebound.Close()
	}
}
