//go:build e2e

package e2e_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/mcpserver"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
)

type integrationKey struct {
	private, public string
	signer          ssh.Signer
}

func makeIntegrationKey(t *testing.T) integrationKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return integrationKey{
		private: string(pem.EncodeToMemory(block)),
		public:  strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))),
		signer:  signer,
	}
}

type integrationSSH struct {
	addr, account     string
	host, ca, signing integrationKey
	box               sshpolicy.BoxConfig
}

func configureIntegrationSSH(t *testing.T, f *integration) integrationScenario {
	s := newIntegrationSSH(t, f)
	f.ssh = s
	return integrationScenario{
		config: map[string]any{
			"ssh":     sshpolicy.SSHConfig{Addr: s.addr, HostKey: s.host.private, CAKey: s.ca.private},
			"signing": sshpolicy.SigningConfig{Key: s.signing.private},
			"boxes":   map[string]sshpolicy.BoxConfig{"box": s.box},
		},
		automatic: []mcpserver.PairArg{{Permission: "sign:commit"}},
		approval:  []mcpserver.PairArg{s.pair()},
		probe: func(t *testing.T, session *integrationSession, allowed bool) {
			s.checkBox(t, f, session, allowed)
			s.checkSigning(t, f, session, allowed)
		},
	}
}

func newIntegrationSSH(t *testing.T, f *integration) *integrationSSH {
	t.Helper()
	key, err := os.ReadFile(integrationEnv(t, "SSHGW_E2E_PRIVATE_KEY_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	account := integrationEnv(t, "SSHGW_E2E_USER")
	s := &integrationSSH{
		addr: fmtPort(reserveTCPPort(t)), account: account,
		host: makeIntegrationKey(t), ca: makeIntegrationKey(t), signing: makeIntegrationKey(t),
		box: sshpolicy.BoxConfig{
			Host:     integrationEnv(t, "SSHGW_E2E_HOST"),
			HostKey:  integrationEnv(t, "SSHGW_E2E_HOST_KEY"),
			Accounts: map[string]sshpolicy.BoxAccountConfig{account: {Key: string(key)}},
		},
	}
	f.private = append(f.private, string(key), s.host.private, s.ca.private, s.signing.private)
	return s
}

func (s *integrationSSH) pair() mcpserver.PairArg {
	return mcpserver.PairArg{Permission: "ssh:box:" + s.account, Target: "box"}
}

func (s *integrationSSH) waitForListener(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", s.addr, 250*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("SSH listener did not start after unlock")
}

type agentSSH struct {
	key  integrationKey
	cert *ssh.Certificate
}

func (s *integrationSSH) issue(t *testing.T, f *integration, session *integrationSession) *agentSSH {
	t.Helper()
	key := makeIntegrationKey(t)
	out := integrationTool[mcpserver.SSHCertificateOutput](t, f, session.client, "ssh_certificate", mcpserver.SSHCertificateArgs{
		SessionKey: session.key, PublicKey: key.public,
	})
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(out.Certificate))
	cert, ok := pub.(*ssh.Certificate)
	if err != nil || !ok {
		t.Fatal("ssh_certificate did not return an OpenSSH certificate")
	}
	return &agentSSH{key: key, cert: cert}
}

func (s *integrationSSH) dial(identity *agentSSH, user string) (*ssh.Client, error) {
	signer, err := ssh.NewCertSigner(identity.cert, identity.key.signer)
	if err != nil {
		return nil, err
	}
	conn, err := net.DialTimeout("tcp", s.addr, 3*time.Second)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(12 * time.Second))
	cfg := &ssh.ClientConfig{
		Config: ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
		User:   user, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.FixedHostKey(s.host.signer.PublicKey()),
	}
	c, channels, requests, err := ssh.NewClientConn(conn, s.addr, cfg)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return ssh.NewClient(c, channels, requests), nil
}

func (s *integrationSSH) run(f *integration, identity *agentSSH, user, command string, input []byte) (string, error) {
	client, err := s.dial(identity, user)
	if err != nil {
		return "", err
	}
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer session.Close()
	session.Stdin = bytes.NewReader(input)
	var stderr bytes.Buffer
	session.Stderr = &stderr
	out, err := session.Output(command)
	f.record(string(out) + stderr.String())
	return string(out), err
}

func (s *integrationSSH) checkBox(t *testing.T, f *integration, session *integrationSession, allowed bool) {
	t.Helper()
	out, err := s.run(f, session.ssh, "box+"+s.account, "printf 'box-fixture'", nil)
	if allowed {
		if err != nil || out != "box-fixture" {
			t.Errorf("SSH target did not execute fixture command: %v", err)
		}
	} else if err == nil {
		t.Error("SSH box accepted a connection without a live grant")
	}
}

func (s *integrationSSH) openShell(t *testing.T, f *integration, identity *agentSSH) func() {
	t.Helper()
	client, err := s.dial(identity, "box+"+s.account)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := session.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdin, err := session.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	session.Stderr = &stderr
	if err := session.Start("printf ready; read input; printf survived"); err != nil {
		t.Fatal(err)
	}
	ready := make([]byte, len("ready"))
	if _, err := io.ReadFull(stdout, ready); err != nil || string(ready) != "ready" {
		t.Fatal("long-running SSH command did not become ready")
	}
	f.record(string(ready))
	return func() {
		done := make(chan error, 1)
		go func() {
			rest, _ := io.ReadAll(stdout)
			err := session.Wait()
			f.record(string(rest) + stderr.String())
			done <- err
		}()
		select {
		case err := <-done:
			if err == nil {
				t.Error("live SSH command completed normally after revocation")
			}
		case <-time.After(5 * time.Second):
			_ = client.Close()
			<-done
			t.Error("live SSH connection survived grant revocation")
		}
		_ = stdin.Close()
	}
}

const signingIdentity = "owner@example.com"

func (s *integrationSSH) allowedSigners(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "allowed_signers")
	writeIntegrationFile(t, path, []byte(signingIdentity+" "+s.signing.public+"\n"))
	return path
}

func (s *integrationSSH) checkSigning(t *testing.T, f *integration, session *integrationSession, allowed bool) {
	t.Helper()
	payload := []byte("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n" +
		"author Fixture Owner <owner@example.com> 1700000000 +0000\n" +
		"committer Fixture Owner <owner@example.com> 1700000000 +0000\n\n" +
		"integration signing fixture\n")
	signature, err := s.run(f, session.ssh, "sign", "sign", payload)
	if !allowed {
		if err == nil || strings.Contains(signature, "BEGIN SSH SIGNATURE") {
			t.Error("signing accepted a request without a live grant")
		}
		return
	}
	if err != nil {
		t.Fatalf("SSH signing: %v", err)
	}
	sigFile := filepath.Join(t.TempDir(), "payload.sig")
	writeIntegrationFile(t, sigFile, []byte(signature))
	cmd := exec.CommandContext(f.ctx, "ssh-keygen", "-Y", "verify", "-f", s.allowedSigners(t),
		"-I", signingIdentity, "-n", "git", "-s", sigFile)
	cmd.Stdin = bytes.NewReader(payload)
	out, err := cmd.CombinedOutput()
	f.record(string(out))
	if err != nil {
		t.Fatalf("ssh-keygen rejected gateway signature: %s", scrubSecrets(string(out), f.private...))
	}
}

func (s *integrationSSH) gitEnv(t *testing.T, identity *agentSSH) []string {
	t.Helper()
	dir := t.TempDir()
	host, port, err := net.SplitHostPort(s.addr)
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "id_ed25519")
	cert := key + "-cert.pub"
	knownHosts := filepath.Join(dir, "known_hosts")
	cfg := filepath.Join(dir, "ssh_config")
	writeIntegrationFile(t, key, []byte(identity.key.private))
	writeIntegrationFile(t, cert, ssh.MarshalAuthorizedKey(identity.cert))
	writeIntegrationFile(t, knownHosts, []byte(fmt.Sprintf("[%s]:%s %s\n", host, port, s.host.public)))
	writeIntegrationFile(t, cfg, fmt.Appendf(nil, `Host gateway.internal
  HostName %s
  Port %s
  IdentityFile %s
  CertificateFile %s
  UserKnownHostsFile %s
  StrictHostKeyChecking yes
  IdentitiesOnly yes
  BatchMode yes
  ConnectTimeout 5
  KexAlgorithms mlkem768x25519-sha256
  SendEnv GIT_PROTOCOL
`, host, port, key, cert, knownHosts))
	return []string{"GIT_SSH_COMMAND=ssh -F " + cfg}
}
