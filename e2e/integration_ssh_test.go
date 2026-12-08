//go:build e2e

package e2e_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

type sshKeyPair struct {
	privPEM string
	pubAuth string
	signer  ssh.Signer
}

func makeSSHKeyPair(t *testing.T) sshKeyPair {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	privPEM := string(pem.EncodeToMemory(block))
	signer, err := ssh.ParsePrivateKey([]byte(privPEM))
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return sshKeyPair{
		privPEM: privPEM,
		pubAuth: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))),
		signer:  signer,
	}
}

type agentSSHCred struct {
	key        sshKeyPair
	cert       *ssh.Certificate
	certAuth   string
	certSigner ssh.Signer
}

func mintSSHCert(t *testing.T, f lifecycle, client *http.Client) *agentSSHCred {
	t.Helper()
	kp := makeSSHKeyPair(t)
	var out struct {
		Certificate string    `json:"certificate"`
		ValidAfter  time.Time `json:"valid_after"`
		ValidBefore time.Time `json:"valid_before"`
	}
	f.expect(t, client, "/gw/v1/ssh/cert", "", map[string]string{"public_key": kp.pubAuth}, http.StatusOK, &out)
	if dur := out.ValidBefore.Sub(out.ValidAfter); dur <= 0 || dur > 15*time.Minute {
		t.Fatalf("SSH certificate lifetime = %v, want (0, 15m]", dur)
	}
	parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(out.Certificate))
	if err != nil {
		t.Fatalf("parse minted SSH cert: %v", err)
	}
	cert, ok := parsed.(*ssh.Certificate)
	if !ok {
		t.Fatalf("minted key is %T, want *ssh.Certificate", parsed)
	}
	cs, err := ssh.NewCertSigner(cert, kp.signer)
	if err != nil {
		t.Fatalf("NewCertSigner: %v", err)
	}
	return &agentSSHCred{
		key:        kp,
		cert:       cert,
		certAuth:   out.Certificate,
		certSigner: cs,
	}
}

func dialGatewaySSH(addr string, hostPub ssh.PublicKey, cred *agentSSHCred, user string) (*ssh.Client, error) {
	return ssh.Dial("tcp", addr, &ssh.ClientConfig{
		Config:          ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(cred.certSigner)},
		HostKeyCallback: ssh.FixedHostKey(hostPub),
		Timeout:         5 * time.Second,
	})
}

func runGatewaySSHExec(addr string, hostPub ssh.PublicKey, cred *agentSSHCred, user, command string, stdin []byte) (stdout, stderr string, err error) {
	c, err := dialGatewaySSH(addr, hostPub, cred, user)
	if err != nil {
		return "", "", err
	}
	defer c.Close()
	s, err := c.NewSession()
	if err != nil {
		return "", "", err
	}
	defer s.Close()
	var outBuf, errBuf bytes.Buffer
	s.Stdout = &outBuf
	s.Stderr = &errBuf
	if stdin != nil {
		s.Stdin = bytes.NewReader(stdin)
	}
	err = s.Run(command)
	return outBuf.String(), errBuf.String(), err
}

func waitForTCPAddr(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("TCP listener %s did not become ready in time", addr)
}

type fakeBoxServer struct {
	addr    string
	hostKey sshKeyPair
	acctKey sshKeyPair
}

func startFakeBoxServer(t *testing.T, account string) *fakeBoxServer {
	t.Helper()
	hostKey := makeSSHKeyPair(t)
	acctKey := makeSSHKeyPair(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		Config: ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
		PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if meta.User() != account || !bytes.Equal(key.Marshal(), acctKey.signer.PublicKey().Marshal()) {
				return nil, fmt.Errorf("unauthorized box key")
			}
			return &ssh.Permissions{}, nil
		},
	}
	cfg.AddHostKey(hostKey.signer)

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				serveFakeBoxConn(ctx, conn, cfg)
			}(raw)
		}
	}()
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
		wg.Wait()
	})
	return &fakeBoxServer{
		addr:    ln.Addr().String(),
		hostKey: hostKey,
		acctKey: acctKey,
	}
}

func serveFakeBoxConn(ctx context.Context, raw net.Conn, cfg *ssh.ServerConfig) {
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	sconn, chans, reqs, err := ssh.NewServerConn(raw, cfg)
	if err != nil {
		return
	}
	defer sconn.Close()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.Prohibited, "only session")
			continue
		}
		ch, chReqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go func(c ssh.Channel, rs <-chan *ssh.Request) {
			defer c.Close()
			for r := range rs {
				if r.Type != "exec" {
					if r.WantReply {
						_ = r.Reply(false, nil)
					}
					continue
				}
				var payload struct{ Command string }
				if err := ssh.Unmarshal(r.Payload, &payload); err != nil {
					if r.WantReply {
						_ = r.Reply(false, nil)
					}
					return
				}
				if r.WantReply {
					_ = r.Reply(true, nil)
				}
				var status uint32
				switch payload.Command {
				case "echo ok":
					_, _ = io.WriteString(c, "box-ok\n")
					_, _ = io.WriteString(c.Stderr(), "box-err\n")
				case "exit 42":
					_, _ = io.WriteString(c, "failing\n")
					status = 42
				case "block":
					_, _ = io.WriteString(c, "ready\n")
					for range rs {
					}
					return
				default:
					_, _ = io.WriteString(c, "cmd:"+payload.Command+"\n")
				}
				_ = c.CloseWrite()
				var buf [4]byte
				binary.BigEndian.PutUint32(buf[:], status)
				_, _ = c.SendRequest("exit-status", false, buf[:])
				return
			}
		}(ch, chReqs)
	}
}

func startFakeGitHubAPI(t *testing.T, pki *e2ePKI, token, owner, repo string, repoID int64) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.EqualFold(r.URL.Path, "/repos/"+owner+"/"+repo) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":             repoID,
				"full_name":      owner + "/" + repo,
				"default_branch": "main",
			})
			return
		}
		http.NotFound(w, r)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pki.leafCert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL
}

func unlockGatewayUI(t *testing.T, f lifecycle, passphrase string) {
	t.Helper()
	ui := f.pki.httpClient(t, "localhost")
	ui.Jar, _ = cookiejar.New(nil)
	login := loadForm(t, ui, f.uiOrigin+"/unlock", "/login")
	submitForm(t, ui, f.uiOrigin, login, http.StatusOK)
	unlock := loadForm(t, ui, f.uiOrigin+"/unlock", "/unlock")
	unlock.Fields.Set("passphrase", passphrase)
	submitForm(t, ui, f.uiOrigin, unlock, http.StatusOK)
}

func assertSignAndVerify(t *testing.T, sshAddr string, hostPub ssh.PublicKey, cred *agentSSHCred, allowedSigners string) {
	t.Helper()
	payload := []byte("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n" +
		"author Fixture Owner <owner@example.com> 1700000000 +0000\n" +
		"committer Fixture Owner <owner@example.com> 1700000000 +0000\n\n" +
		"integration signed commit\n")
	stdout, stderr, err := runGatewaySSHExec(sshAddr, hostPub, cred, "sign", "sign", payload)
	if err != nil {
		t.Fatalf("sign@ exec failed: %v (stderr=%q)", err, stderr)
	}
	if !strings.HasPrefix(stdout, "-----BEGIN SSH SIGNATURE-----\n") {
		t.Fatalf("unexpected SSHSIG output: %q", stdout)
	}
	sigFile := filepath.Join(t.TempDir(), "commit.sig")
	enrolled.WritePrivateFile(t, sigFile, []byte(stdout))
	cmd := exec.CommandContext(t.Context(), "ssh-keygen", "-Y", "verify",
		"-f", allowedSigners, "-I", "owner@example.com", "-n", "git", "-s", sigFile)
	cmd.Stdin = bytes.NewReader(payload)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen -Y verify failed: %v\n%s", err, string(out))
	}
}

func runIntegrationSSHGitSignBox(t *testing.T, bin string, pki *e2ePKI, issuer string) {
	t.Helper()
	const (
		ghToken    = "ghp_ssh_git_e2e_token_0123456789"
		repoOwner  = "acme"
		repoName   = "widgets"
		repoSlug   = repoOwner + "/" + repoName
		boxAccount = "ops"
		repoID     = int64(4242)
	)

	f := newLifecycle(t, pki)
	sshPort := reserveTCPPort(t)
	sshAddr := fmt.Sprintf("127.0.0.1:%d", sshPort)

	gwHost := makeSSHKeyPair(t)
	gwCA := makeSSHKeyPair(t)
	signKey := makeSSHKeyPair(t)
	boxSrv := startFakeBoxServer(t, boxAccount)
	upGit := startIntegrationUpstreamGit(t, repoOwner, repoName)
	ghAPI := startFakeGitHubAPI(t, pki, ghToken, repoOwner, repoName, repoID)

	ca := enrolled.Namespace(t, time.Now())
	token := enrolled.Token
	realDataDir := filepath.Join(t.TempDir(), "data-real")
	if err := os.MkdirAll(realDataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(t.TempDir(), "data-link")
	if err := os.Symlink(realDataDir, dataDir); err != nil {
		t.Fatal(err)
	}
	knownHostsPath := filepath.Join(t.TempDir(), "known_hosts")
	enrolled.WritePrivateFile(t, knownHostsPath, []byte(fmt.Sprintf("[127.0.0.1]:%d %s\n", sshPort, gwHost.pubAuth)))

	allowedSigners := filepath.Join(t.TempDir(), "allowed_signers")
	enrolled.WritePrivateFile(t, allowedSigners, []byte("owner@example.com "+signKey.pubAuth+"\n"))

	plainYAML := fmt.Sprintf(`# gateway-bootstrap
instance: ssh-git-e2e
# gateway-bootstrap
listen: {addr: %q, cert: %q, key: %q}
# gateway-bootstrap
status_page: {addr: %q, cert: %q, key: %q, base_url: %q}
agent:
  https_origin: %q
  ssh_host: 127.0.0.1
  ssh_port: %d
  known_hosts_path: %q
lifetimes: {access: 1h}
ssh:
  addr: %q
  host_key: %q
  ca_key: %q
signing:
  key: %q
github:
  token: %q
  api_base_url: %q
  ssh_key: %q
  ssh_upstream_addr: %q
  host_keys: [%q]
  identity: {name: Fixture Owner, email: owner@example.com}
boxes:
  box:
    host: %q
    host_key: %q
    accounts:
      %s:
        key: %q
# gateway-bootstrap
idp:
  issuer: %q
  client_id: gateway-enrollment
  groups_claim: groups
  groups_scope: groups
  username_claim: preferred_username
  username_claim_unique: true
credential_groups:
  ssh-all:
    - "github:read %s"
    - "github:write %s"
    - "sign:commit"
    - "ssh:box:%s:exec"
access:
  "gateway:sessions": ["idp:ops"]
  "gateway:revoke": ["idp:ops"]
  ssh-all: none
# gateway-bootstrap
unlock: ["idp:ops"]
clients:
  test-agent:
    token_hash: %q
`, strings.TrimPrefix(f.agentOrigin, "https://"), f.pki.leafCertFn, f.pki.leafKeyFn,
		strings.TrimPrefix(f.uiOrigin, "https://"), f.pki.leafCertFn, f.pki.leafKeyFn, f.uiOrigin,
		f.agentOrigin, sshPort, knownHostsPath,
		sshAddr, gwHost.privPEM, gwCA.privPEM,
		signKey.privPEM,
		ghToken, ghAPI, upGit.owner.privPEM, upGit.addr, upGit.host.pubAuth,
		boxSrv.addr, boxSrv.hostKey.pubAuth, boxAccount, boxSrv.acctKey.privPEM,
		issuer,
		repoSlug, repoSlug, boxAccount,
		config.HashClientToken(token)) + enrolled.YAML(ca)

	if _, err := config.ParseStrict([]byte(plainYAML)); err != nil {
		t.Fatalf("ParseStrict integration SSH config: %v", err)
	}
	cfgPath := filepath.Join(t.TempDir(), "gateway.sops.yaml")
	encrypted := encryptSOPSConfig(t, []byte(plainYAML), []string{testSymRecipient},
		map[string]string{testSymRecipient: lifecyclePassphrase})
	enrolled.WritePrivateFile(t, cfgPath, encrypted)

	secrets := []string{
		token, lifecyclePassphrase, ghToken,
		gwHost.privPEM, gwCA.privPEM, signKey.privPEM,
		upGit.owner.privPEM, boxSrv.acctKey.privPEM, "BEGIN OPENSSH PRIVATE KEY", "BEGIN PRIVATE KEY",
	}
	startProc := func(logSuffix string) *gatewayProc {
		t.Helper()
		args := []string{
			"-config", cfgPath,
			"-allowed-key-types", "age",
			"-allowed-recipients", testSymRecipient,
			"-data-dir", dataDir,
		}
		return runGatewayProcess(t, bin, pki, args, secrets, strings.ReplaceAll(t.Name(), "/", "_")+"_"+logSuffix)
	}

	proc1 := startProc("run1")
	f.wait(t)
	unlockGatewayUI(t, f, lifecyclePassphrase)
	waitForTCPAddr(t, sshAddr)

	bootstrap := f.agent(t, nil)
	issued, cert := f.enroll(t, bootstrap, token)
	if issued.Name != "workspace-00000000" {
		t.Fatalf("enrolled name = %q, want workspace-00000000", issued.Name)
	}
	agentClient := f.agent(t, cert)

	// Verify capabilities advertise typed branch prefix, SSH facts, and signing identity.
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.agentOrigin+"/gw/v1/capabilities", nil)
	if err != nil {
		t.Fatal(err)
	}
	capResp, err := agentClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	capBody, err := io.ReadAll(capResp.Body)
	_ = capResp.Body.Close()
	if err != nil || capResp.StatusCode != http.StatusOK {
		t.Fatalf("capabilities: status=%d err=%v body=%s", capResp.StatusCode, err, capBody)
	}
	var caps struct {
		BranchPrefix           string `json:"branch_prefix"`
		SSHCertificateLifetime string `json:"ssh_certificate_lifetime"`
		SigningPublicKey       string `json:"signing_public_key"`
		CommitIdentity         *struct {
			Name  string `json:"name"`
			Email string `json:"email"`
		} `json:"commit_identity"`
		Agent *struct {
			SSHHost        string `json:"ssh_host"`
			SSHPort        int    `json:"ssh_port"`
			KnownHostsPath string `json:"known_hosts_path"`
		} `json:"agent"`
	}
	if err := json.Unmarshal(capBody, &caps); err != nil {
		t.Fatal(err)
	}
	wantPrefix := "agent/" + issued.Name + "/"
	if caps.BranchPrefix != wantPrefix || caps.SSHCertificateLifetime != "15m0s" ||
		caps.SigningPublicKey != signKey.pubAuth || caps.CommitIdentity == nil ||
		caps.CommitIdentity.Name != "Fixture Owner" || caps.CommitIdentity.Email != "owner@example.com" ||
		caps.Agent == nil || caps.Agent.SSHHost != "127.0.0.1" || caps.Agent.SSHPort != sshPort {
		t.Fatalf("unexpected SSH/Git capabilities: %+v", caps)
	}

	// Mint SSH cert with ZERO grants.
	cert1 := mintSSHCert(t, f, agentClient)
	gitEnv1 := integrationGitSSHEnv(t, sshAddr, gwHost.pubAuth, cert1)

	assertNoGrantHints := func(cred *agentSSHCred, gitEnv []string) {
		t.Helper()
		// 1. git@ fetch without github:read
		out, err := runIntegrationGit("", gitEnv, "-c", "protocol.version=2", "ls-remote", "git@gateway.internal:"+repoSlug+".git")
		if err == nil || !strings.Contains(out, "gw request github:read="+repoSlug) {
			t.Fatalf("no-grant git fetch: err=%v out=%q", err, out)
		}
		// 2. git@ push without github:write (direct git-receive-pack exec)
		_, stderr, err := runGatewaySSHExec(sshAddr, gwHost.signer.PublicKey(), cred, "git", "git-receive-pack '"+repoSlug+".git'", nil)
		var exitErr *ssh.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitStatus() == 0 || !strings.Contains(stderr, "gw request github:write="+repoSlug) {
			t.Fatalf("no-grant git push: err=%v stderr=%q", err, stderr)
		}
		// 3. sign@ without sign:commit
		stdout, stderr, err := runGatewaySSHExec(sshAddr, gwHost.signer.PublicKey(), cred, "sign", "sign", []byte("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n"))
		if !errors.As(err, &exitErr) || exitErr.ExitStatus() == 0 || stdout != "" || !strings.Contains(stderr, "gw request sign:commit") {
			t.Fatalf("no-grant sign: err=%v stdout=%q stderr=%q", err, stdout, stderr)
		}
		// 4. box+ops@ without ssh:box:ops:exec
		stdout, stderr, err = runGatewaySSHExec(sshAddr, gwHost.signer.PublicKey(), cred, "box+"+boxAccount, "echo ok", nil)
		if !errors.As(err, &exitErr) || exitErr.ExitStatus() == 0 || stdout != "" || !strings.Contains(stderr, "gw request ssh:box:"+boxAccount+":exec=box") {
			t.Fatalf("no-grant box exec: err=%v stdout=%q stderr=%q", err, stdout, stderr)
		}
	}

	assertNoGrantHints(cert1, gitEnv1)

	grantPairs := func(pairs ...map[string]string) {
		t.Helper()
		f.expect(t, agentClient, "/gw/v1/requests", "", map[string]any{"pairs": pairs}, http.StatusOK, nil)
	}
	grantAll := func() {
		t.Helper()
		grantPairs(
			map[string]string{"permission": "github:read", "target": repoSlug},
			map[string]string{"permission": "github:write", "target": repoSlug},
			map[string]string{"permission": "sign:commit"},
			map[string]string{"permission": "ssh:box:" + boxAccount + ":exec", "target": "box"},
		)
	}
	grantAll()

	// Exercise Git protocol v2 + --filter + lazy fetch + typed branch prefix + deleted-ref reachability.
	cloneDir := verifyIntegrationGit(t, upGit, gitEnv1, repoSlug, wantPrefix, cert1.cert.KeyId)

	// Exercise sign@.
	assertSignAndVerify(t, sshAddr, gwHost.signer.PublicKey(), cert1, allowedSigners)
	badCommit := []byte("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n" +
		"author Fixture Owner <owner@example.com> 1700000000 +0000\n" +
		"committer Other Person <other@example.com> 1700000000 +0000\n\nwrong committer\n")
	if stdout, _, err := runGatewaySSHExec(sshAddr, gwHost.signer.PublicKey(), cert1, "sign", "sign", badCommit); err == nil || stdout != "" {
		t.Fatalf("sign@ accepted mismatched committer: err=%v stdout=%q", err, stdout)
	}

	// Exercise box+ops@ exec, nonzero status, and live cancellation on grant release.
	stdout, stderr, err := runGatewaySSHExec(sshAddr, gwHost.signer.PublicKey(), cert1, "box+"+boxAccount, "echo ok", nil)
	if err != nil || stdout != "box-ok\n" || stderr != "box-err\n" {
		t.Fatalf("box exec: err=%v stdout=%q stderr=%q", err, stdout, stderr)
	}
	stdout, _, err = runGatewaySSHExec(sshAddr, gwHost.signer.PublicKey(), cert1, "box+"+boxAccount, "exit 42", nil)
	var exitErr *ssh.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitStatus() != 42 || stdout != "failing\n" {
		t.Fatalf("box exit 42: err=%v stdout=%q", err, stdout)
	}
	// Box listener is exec-only: subsystems such as sftp must be refused.
	if sftpConn, err := dialGatewaySSH(sshAddr, gwHost.signer.PublicKey(), cert1, "box+"+boxAccount); err != nil {
		t.Fatalf("dial box for sftp refusal check: %v", err)
	} else {
		if sess, err := sftpConn.NewSession(); err != nil {
			_ = sftpConn.Close()
			t.Fatalf("NewSession for sftp refusal check: %v", err)
		} else {
			if err := sess.RequestSubsystem("sftp"); err == nil {
				_ = sess.Close()
				_ = sftpConn.Close()
				t.Fatal("box listener accepted sftp subsystem")
			}
			_ = sess.Close()
		}
		_ = sftpConn.Close()
	}

	liveBox, err := dialGatewaySSH(sshAddr, gwHost.signer.PublicKey(), cert1, "box+"+boxAccount)
	if err != nil {
		t.Fatalf("dial live box: %v", err)
	}
	defer liveBox.Close()
	blockSess, err := liveBox.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	blockOut, err := blockSess.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := blockSess.Start("block"); err != nil {
		t.Fatal(err)
	}
	readyBuf := make([]byte, len("ready\n"))
	if _, err := io.ReadFull(blockOut, readyBuf); err != nil || string(readyBuf) != "ready\n" {
		t.Fatalf("live box block did not become ready: %q, %v", readyBuf, err)
	}
	blockDone := make(chan error, 1)
	go func() { blockDone <- blockSess.Wait() }()

	// Release only the box grant: live exec must terminate promptly, and new exec gets hint.
	f.expect(t, agentClient, "/gw/v1/release", "", map[string]any{
		"pairs": []map[string]string{{"permission": "ssh:box:" + boxAccount + ":exec", "target": "box"}},
	}, http.StatusOK, nil)
	select {
	case err := <-blockDone:
		if err == nil {
			t.Fatal("live box exec exited cleanly after grant release")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("live box exec survived grant release")
	}
	if _, stderr, err := runGatewaySSHExec(sshAddr, gwHost.signer.PublicKey(), cert1, "box+"+boxAccount, "echo ok", nil); err == nil || !strings.Contains(stderr, "gw request ssh:box:"+boxAccount+":exec=box") {
		t.Fatalf("box exec after release: err=%v stderr=%q", err, stderr)
	}

	// Generation fence: release all, re-grant, verify cert1 is refused at SSH handshake.
	f.expect(t, agentClient, "/gw/v1/release", "", map[string]any{"all": true}, http.StatusOK, nil)
	grantAll()
	for _, user := range []string{"git", "sign", "box+" + boxAccount} {
		if c, err := dialGatewaySSH(sshAddr, gwHost.signer.PublicKey(), cert1, user); err == nil {
			_ = c.Close()
			t.Fatalf("old SSH cert1 authenticated as %s after generation reset and recreate", user)
		}
	}
	cert2 := mintSSHCert(t, f, agentClient)
	if cert2.cert.KeyId == cert1.cert.KeyId {
		t.Fatal("recreated generation reused SSH cert KeyId")
	}
	if stdout, _, err := runGatewaySSHExec(sshAddr, gwHost.signer.PublicKey(), cert2, "box+"+boxAccount, "echo ok", nil); err != nil || stdout != "box-ok\n" {
		t.Fatalf("new SSH cert2 box exec failed: err=%v stdout=%q", err, stdout)
	}

	// Restart gateway with the same durable namespace and config.
	proc1.stop()
	for _, secret := range secrets {
		if strings.Contains(proc1.logs.String(), secret) {
			t.Fatal("gateway run1 logs leaked a secret")
		}
	}

	proc2 := startProc("run2")
	defer proc2.stop()
	f.wait(t)
	unlockGatewayUI(t, f, lifecyclePassphrase)
	waitForTCPAddr(t, sshAddr)

	// Old SSH cert2 from before restart must be refused at handshake.
	for _, user := range []string{"git", "sign", "box+" + boxAccount} {
		if c, err := dialGatewaySSH(sshAddr, gwHost.signer.PublicKey(), cert2, user); err == nil {
			_ = c.Close()
			t.Fatalf("pre-restart SSH cert2 authenticated as %s after restart", user)
		}
	}

	// Existing enrolled identity stays valid across restart; mint fresh cert3 and check no-grant hints.
	cert3 := mintSSHCert(t, f, agentClient)
	gitEnv3 := integrationGitSSHEnv(t, sshAddr, gwHost.pubAuth, cert3)
	assertNoGrantHints(cert3, gitEnv3)

	// Re-grant after restart and verify git@ (same agent/<name>/ prefix), sign@, and box+ops@ work.
	grantAll()
	restartBranch := wantPrefix + "after-restart"
	mustIntegrationGit(t, cloneDir, nil, "checkout", "-b", restartBranch, "origin/main")
	if err := os.WriteFile(filepath.Join(cloneDir, "restart.txt"), []byte("after restart\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustIntegrationGit(t, cloneDir, nil, "add", "restart.txt")
	mustIntegrationGit(t, cloneDir, nil, "commit", "-m", "commit after restart")
	restartOID := strings.TrimSpace(mustIntegrationGit(t, cloneDir, nil, "rev-parse", "HEAD"))
	mustIntegrationGit(t, cloneDir, gitEnv3, "push", "origin", "HEAD:refs/heads/"+restartBranch)
	if got := strings.TrimSpace(mustIntegrationGit(t, upGit.bare, nil, "rev-parse", "refs/heads/"+restartBranch)); got != restartOID {
		t.Fatalf("upstream %s after restart = %q, want %s", restartBranch, got, restartOID)
	}
	assertSignAndVerify(t, sshAddr, gwHost.signer.PublicKey(), cert3, allowedSigners)
	if stdout, _, err := runGatewaySSHExec(sshAddr, gwHost.signer.PublicKey(), cert3, "box+"+boxAccount, "echo ok", nil); err != nil || stdout != "box-ok\n" {
		t.Fatalf("post-restart box exec failed: err=%v stdout=%q", err, stdout)
	}

	proc2.stop()
	for _, secret := range secrets {
		if strings.Contains(proc2.logs.String(), secret) {
			t.Fatal("gateway run2 logs leaked a secret")
		}
	}
}
