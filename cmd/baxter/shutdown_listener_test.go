package main

import (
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
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

func TestLockedShutdownReleasesListeners(t *testing.T) {
	for _, inline := range []bool{false, true} {
		t.Run(fmt.Sprintf("inline listen.key=%v", inline), func(t *testing.T) {
			ln, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			addr := ln.LocalAddr().String()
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
				plain = []byte(strings.Replace(string(plain), "addr: 127.0.0.1:0", "addr: "+addr, 1))
				if _, err := config.ParseStrict(plain); err != nil {
					t.Fatal(err)
				}
				return plain
			})
			gw, err := startGateway(gatewayOptions{rawYAML: enc, allowedTypes: []string{"age"}, allowedRecipients: []string{testSymRecipient}, inherited: inheritedListeners{agent: ln}, oidcHTTPClient: idp.Client(), githubHTTPClient: stubGitHubHTTPClient(t), log: auditlog.New(io.Discard, 50)})
			if err != nil {
				t.Fatal(err)
			}
			if !gw.svc.IsLocked() {
				t.Fatal("Baxter started unlocked")
			}
			if tcp, err := net.Listen("tcp", gw.agentAddr); err != nil {
				t.Errorf("agent endpoint also occupied TCP: %v", err)
			} else {
				_ = tcp.Close()
			}
			if err := gw.shutdown(t.Context()); err != nil {
				t.Fatal(err)
			}
			udp, err := net.ListenPacket("udp4", addr)
			if err != nil {
				t.Fatalf("agent socket still bound: %v", err)
			}
			_ = udp.Close()
			status, err := net.Listen("tcp", gw.statusAddr)
			if err != nil {
				t.Fatalf("status listener still bound: %v", err)
			}
			_ = status.Close()
		})
	}
}

func TestShutdownDuringRelayStart(t *testing.T) {
	cfg := enrolled.Config(t, &config.Config{Instance: "gw-test"}, time.Now())
	log := auditlog.New(io.Discard, 50)
	mgr, err := credservice.NewUnlocked(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	gw := &runningGateway{svc: mgr, errCh: make(chan error, 4), doneCh: make(chan struct{})}
	started := make(chan error, 1)
	go func() { started <- gw.startSSH(cfg, log) }()
	if err := gw.shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	if gw.sshServer != nil || gw.gitHandler != nil {
		t.Fatal("published a relay after shutdown")
	}
}
