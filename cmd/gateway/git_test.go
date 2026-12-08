package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

func testSSHKeyPair(t *testing.T) (privPEM string, pubAuth string, signer ssh.Signer) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	privPEM = string(pem.EncodeToMemory(block))
	signer, err = ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pubAuth = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	return privPEM, pubAuth, signer
}

func reserveLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestGitRequiresExplicitSSHUpstreamForCustomAPI(t *testing.T) {
	cfg := &config.Config{GitHub: githubpolicy.GitHubConfig{
		Token: "fixture-token", APIBaseURL: "https://api.example.com",
		SSHKey: "fixture-key",
	}}
	gw := &runningGateway{}
	h, err := gw.newGitHandler(cfg, nil)
	if err == nil || !strings.Contains(err.Error(), "github.ssh_upstream_addr") || h != nil {
		t.Fatalf("expected custom API to be refused before git setup, got %v", err)
	}
}

func TestGitRequiresDataDir(t *testing.T) {
	if defaultDataDir != "/var/lib/gateway" {
		t.Fatalf("defaultDataDir = %q, want /var/lib/gateway", defaultDataDir)
	}
	gitKey, _, _ := testSSHKeyPair(t)
	_, gitHostPub, _ := testSSHKeyPair(t)
	cfg := &config.Config{GitHub: githubpolicy.GitHubConfig{
		Token:    "fixture-token",
		SSHKey:   gitKey,
		HostKeys: []string{gitHostPub},
	}}
	gw := &runningGateway{}
	h, err := gw.newGitHandler(cfg, nil)
	if err == nil || !strings.Contains(err.Error(), "-data-dir") || h != nil {
		t.Fatalf("expected empty dataDir to be refused, got (%v, %v)", h, err)
	}
}

func TestSSHStartupWithGitDisabledDoesNotPanic(t *testing.T) {
	hostPEM, _, hostSigner := testSSHKeyPair(t)
	caPEM, _, _ := testSSHKeyPair(t)
	signPEM, _, _ := testSSHKeyPair(t)
	_, _, userSigner := testSSHKeyPair(t)
	_, boxHostPub, _ := testSSHKeyPair(t)
	boxAcctPEM, _, _ := testSSHKeyPair(t)

	sshAddr := reserveLoopbackAddr(t)
	baseCfg := &config.Config{
		Instance: "gw-test",
		SSH: sshpolicy.SSHConfig{
			Addr:    sshAddr,
			HostKey: hostPEM,
			CAKey:   caPEM,
		},
		Signing: sshpolicy.SigningConfig{Key: signPEM},
		Boxes: map[string]sshpolicy.BoxConfig{
			"box": {
				Host:    "127.0.0.1:22",
				HostKey: boxHostPub,
				Accounts: map[string]sshpolicy.BoxAccountConfig{
					"ops": {Key: boxAcctPEM},
				},
			},
		},
		GitHub: githubpolicy.GitHubConfig{
			Identity: githubpolicy.GitIdentity{Name: "Owner", Email: "owner@example.com"},
		},
		CredentialGroups: map[string][]string{
			"ssh-ops": {"sign:commit", "ssh:box:ops:exec"},
		},
		Access: map[string]*config.AccessEntry{
			config.BuiltinPermRevoke: {Principals: []string{"user:ops"}},
			"ssh-ops":                {Principals: []string{"none"}},
		},
		Lifetimes: config.LifetimesConfig{Access: config.Duration(time.Hour)},
		LoadedAt:  time.Now().UTC(),
	}
	cfgNoGit := enrolled.Config(t, baseCfg, time.Now())

	log := auditlog.New(&bytes.Buffer{}, 50)
	mgr, err := credservice.NewUnlocked(cfgNoGit, log)
	if err != nil {
		t.Fatalf("NewUnlocked: %v", err)
	}
	defer mgr.Close()

	gw := &runningGateway{
		svc:   mgr,
		errCh: make(chan error, 4),
	}
	if err := gw.startSSH(cfgNoGit, log); err != nil {
		t.Fatalf("startSSH without Git: %v", err)
	}
	defer func() {
		gw.sshMu.Lock()
		gw.sshClosed = true
		srv := gw.sshServer
		gh := gw.gitHandler
		gw.sshMu.Unlock()
		if srv != nil {
			_ = srv.Close()
		}
		closeGitHandler(gh)
	}()
	if gw.gitHandler != nil {
		t.Fatal("expected nil gitHandler when github.ssh_key is unset")
	}

	peer, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token, "worker")
	identity, err := mgr.Admit(peer)
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}
	userPubAuth := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(userSigner.PublicKey())))
	certRes, err := mgr.IssueSSHCertificate(context.Background(), identity, userPubAuth)
	if err != nil {
		t.Fatalf("IssueSSHCertificate: %v", err)
	}
	parsedPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(certRes.Certificate))
	if err != nil {
		t.Fatalf("ParseAuthorizedKey: %v", err)
	}
	certSigner, err := ssh.NewCertSigner(parsedPub.(*ssh.Certificate), userSigner)
	if err != nil {
		t.Fatalf("NewCertSigner: %v", err)
	}

	dial := func(user string) (*ssh.Client, error) {
		return ssh.Dial("tcp", sshAddr, &ssh.ClientConfig{
			User:            user,
			Auth:            []ssh.AuthMethod{ssh.PublicKeys(certSigner)},
			HostKeyCallback: ssh.FixedHostKey(hostSigner.PublicKey()),
			Config:          ssh.Config{KeyExchanges: []string{"mlkem768x25519-sha256"}},
			Timeout:         5 * time.Second,
		})
	}

	// git@ must be refused cleanly at handshake without panicking on a nil handler.
	if c, err := dial("git"); err == nil {
		_ = c.Close()
		t.Fatal("git@ authenticated even though Git SSH is disabled")
	}
	// sign@ and box+ops@ still authenticate cleanly on the same SSH server.
	for _, user := range []string{"sign", "box+ops"} {
		c, err := dial(user)
		if err != nil {
			t.Fatalf("%s@ failed when Git SSH is disabled: %v", user, err)
		}
		_ = c.Close()
	}
}

func TestGitSSHKeyRotationReload(t *testing.T) {
	hostPEM, _, _ := testSSHKeyPair(t)
	caPEM, _, _ := testSSHKeyPair(t)
	gitKey1, _, _ := testSSHKeyPair(t)
	gitKey2, _, _ := testSSHKeyPair(t)
	_, gitHostPub, _ := testSSHKeyPair(t)
	_, boxHostPub, _ := testSSHKeyPair(t)
	boxAcctPEM, _, _ := testSSHKeyPair(t)

	sshAddr := reserveLoopbackAddr(t)
	sshBlock := fmt.Sprintf(`ssh:
  addr: %q
  host_key: %q
  ca_key: %q
boxes:
  box:
    host: "127.0.0.1:22"
    host_key: %q
    accounts:
      ops:
        key: %q
`, sshAddr, hostPEM, caPEM, boxHostPub, boxAcctPEM)

	replaceGitHubSection := func(plain, section string) string {
		start := strings.Index(plain, "\ngithub:\n")
		end := strings.Index(plain, "\nsigning:\n")
		if start < 0 || end < 0 || end <= start {
			t.Fatalf("unexpected fixture layout:\n%s", plain)
		}
		return plain[:start] + section + plain[end:]
	}

	gh1 := fmt.Sprintf("\ngithub:\n  token: ghp_test\n  ssh_key: %q\n  host_keys: [%q]\n  identity: { name: Owner, email: owner@example.com }", gitKey1, gitHostPub)
	gh2 := fmt.Sprintf("\ngithub:\n  token: ghp_test\n  ssh_key: %q\n  host_keys: [%q]\n  identity: { name: Owner, email: owner@example.com }", gitKey2, gitHostPub)

	f := startReloadFixture(t, false, func(opts *gatewayOptions, plain *string) {
		opts.dataDir = t.TempDir()
		*plain = replaceGitHubSection(*plain, gh1) + sshBlock
	})
	if f.gateway.gitHandler == nil {
		t.Fatal("expected non-nil gitHandler when github.ssh_key is set")
	}
	if err := f.gateway.svc.Reload(f.encrypted(t, replaceGitHubSection(f.plaintext, gh2))); err != nil {
		t.Fatalf("reload rotating Git SSH key failed: %v", err)
	}
}
