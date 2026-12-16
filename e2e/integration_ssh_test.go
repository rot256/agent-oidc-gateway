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
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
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

// waitForSSHListener waits until an SSH server sends its version banner on
// addr. A TCP connect alone is not enough: the test holds the listening socket
// Bxtion inherits, so connects succeed before Bxtion serves.
func waitForSSHListener(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if sshBannerReady(addr) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("SSH listener %s did not become ready in time", addr)
}

func sshBannerReady(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	banner := make([]byte, len("SSH-"))
	_, err = io.ReadFull(c, banner)
	return err == nil && string(banner) == "SSH-"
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
		if r.Method == http.MethodGet && r.URL.Path == "/rate_limit" {
			_ = json.NewEncoder(w).Encode(map[string]any{"resources": map[string]any{}})
			return
		}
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

func unlockGatewayUI(t *testing.T, f lifecycle, passphrase string) *http.Client {
	t.Helper()
	ui := f.pki.httpClient(t, "localhost")
	ui.Jar, _ = cookiejar.New(nil)
	login := loadForm(t, ui, f.uiOrigin+"/unlock", "/login")
	submitForm(t, ui, f.uiOrigin, login, http.StatusOK)
	unlock := loadForm(t, ui, f.uiOrigin+"/unlock", "/unlock")
	unlock.Fields.Set("passphrase", passphrase)
	submitForm(t, ui, f.uiOrigin, unlock, http.StatusOK)
	return ui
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
	sshPort := f.sshPort(t)
	sshAddr := fmt.Sprintf("127.0.0.1:%d", sshPort)

	gwHost := makeSSHKeyPair(t)
	gwCA := makeSSHKeyPair(t)
	signKey := makeSSHKeyPair(t)
	boxSrv := startFakeBoxServer(t, boxAccount)
	upGit := startIntegrationUpstreamGit(t, repoOwner, repoName)
	ghAPI := startFakeGitHubAPI(t, pki, ghToken, repoOwner, repoName, repoID)

	ca := enrolled.Namespace(t, time.Now())
	token := enrolled.Token
	knownHostsPath := filepath.Join(t.TempDir(), "known_hosts")
	enrolled.WritePrivateFile(t, knownHostsPath, []byte(fmt.Sprintf("[127.0.0.1]:%d %s\n", sshPort, gwHost.pubAuth)))

	allowedSigners := filepath.Join(t.TempDir(), "allowed_signers")
	enrolled.WritePrivateFile(t, allowedSigners, []byte("owner@example.com "+signKey.pubAuth+"\n"))

	plainYAML := fmt.Sprintf(`# bxtion-bootstrap
instance: ssh-git-e2e
# bxtion-bootstrap
listen: {addr: %q, cert: %q, key: %q}
# bxtion-bootstrap
status-page: {addr: %q, cert: %q, key: %q, base-url: %q}
agent:
  https-origin: %q
  ssh-host: 127.0.0.1
  ssh-port: %d
  known-hosts-path: %q
lifetimes: {idle: 1h}
ssh:
  addr: %q
  host-key: %q
  ca-key: %q
signing:
  key: %q
github:
  token: %q
  api-base-url: %q
  ssh-key: %q
  ssh-upstream-addr: %q
  host-keys: [%q]
  identity: {name: Fixture Owner, email: owner@example.com}
boxes:
  box:
    host: %q
    host-key: %q
    accounts:
      %s:
        key: %q
# bxtion-bootstrap
idp:
  issuer: %q
  client-id: gateway-enrollment
  groups-claim: groups
  groups-scope: groups
  username-claim: preferred_username
  username-claim-unique: true
credential-groups:
  ssh-all:
    - "github:contents:read %s"
    - "github:contents:write %s@agent/{agent}/*"
    - "github:contents:write %s@agent/other/*"
    - "github:contents:write %s@release/* delete"
    - "github:contents:write %s@tag:v*"
    - "github:contents:write %s@tag:mutable-* update"
    - "sign:commit"
    - "ssh:box:%s:exec"
access:
  "gateway:sessions": ["idp:ops"]
  "gateway:revoke": ["idp:ops"]
  ssh-all: ["idp:ops"]
# bxtion-bootstrap
unlock: ["idp:ops"]
clients:
  test-agent:
    token-hash: %q
`, strings.TrimPrefix(f.agentOrigin, "https://"), f.pki.leafCertFn, f.pki.leafKeyFn,
		strings.TrimPrefix(f.uiOrigin, "https://"), f.pki.leafCertFn, f.pki.leafKeyFn, f.uiOrigin,
		f.agentOrigin, sshPort, knownHostsPath,
		sshAddr, gwHost.privPEM, gwCA.privPEM,
		signKey.privPEM,
		ghToken, ghAPI, upGit.owner.privPEM, upGit.addr, upGit.host.pubAuth,
		boxSrv.addr, boxSrv.hostKey.pubAuth, boxAccount, boxSrv.acctKey.privPEM,
		issuer,
		repoSlug, repoSlug, repoSlug, repoSlug, repoSlug, repoSlug, boxAccount,
		config.HashClientToken(token)) + enrolled.YAML(ca)

	if _, err := config.ParseStrict([]byte(plainYAML)); err != nil {
		t.Fatalf("ParseStrict integration SSH config: %v", err)
	}
	cfgPath := filepath.Join(t.TempDir(), "bxtion.sops.yaml")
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
		}
		return runGatewayProcess(t, bin, f, args, strings.ReplaceAll(t.Name(), "/", "_")+"_"+logSuffix)
	}

	proc1 := startProc("run1")
	f.wait(t)
	ui1 := unlockGatewayUI(t, f, lifecyclePassphrase)
	waitForSSHListener(t, sshAddr)

	bootstrap := f.agent(t, nil)
	issued, cert := f.enroll(t, bootstrap, token)
	if issued.Name == "" {
		t.Fatal("enrollment returned no name")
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
		// 1. git@ fetch without github:contents:read
		out, err := runIntegrationGit("", gitEnv, "-c", "protocol.version=2", "ls-remote", "git@gateway.internal:"+repoSlug+".git")
		if err == nil || !strings.Contains(out, "bx add 'github:contents:read="+repoSlug+"'") {
			t.Fatalf("no-grant git fetch: err=%v out=%q", err, out)
		}
		// 2. git@ push without github:contents:write (direct git-receive-pack exec)
		_, stderr, err := runGatewaySSHExec(sshAddr, gwHost.signer.PublicKey(), cred, "git", "git-receive-pack '"+repoSlug+".git'", nil)
		var exitErr *ssh.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitStatus() == 0 || !strings.Contains(stderr, "bx add 'github:contents:write="+repoSlug+"@agent/") {
			t.Fatalf("no-grant git push: err=%v stderr=%q", err, stderr)
		}
		// 3. sign@ without sign:commit
		stdout, stderr, err := runGatewaySSHExec(sshAddr, gwHost.signer.PublicKey(), cred, "sign", "sign", []byte("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n"))
		if !errors.As(err, &exitErr) || exitErr.ExitStatus() == 0 || stdout != "" || !strings.Contains(stderr, "bx add 'sign:commit'") {
			t.Fatalf("no-grant sign: err=%v stdout=%q stderr=%q", err, stdout, stderr)
		}
		// 4. box+ops@ without ssh:box:ops:exec
		stdout, stderr, err = runGatewaySSHExec(sshAddr, gwHost.signer.PublicKey(), cred, "box+"+boxAccount, "echo ok", nil)
		if !errors.As(err, &exitErr) || exitErr.ExitStatus() == 0 || stdout != "" || !strings.Contains(stderr, "bx add 'ssh:box:"+boxAccount+":exec=box'") {
			t.Fatalf("no-grant box exec: err=%v stdout=%q stderr=%q", err, stdout, stderr)
		}
	}

	assertNoGrantHints(cert1, gitEnv1)

	// Approved grants, not standing access: the test covers refusals before
	// each grant exists and after revocation.
	grantPairs := func(pairs ...map[string]string) {
		t.Helper()
		var added struct {
			RequestID string `json:"request_id"`
			Status    string `json:"status"`
		}
		f.expect(t, agentClient, "/gw/v1/requests", "", map[string]any{"pairs": pairs}, http.StatusOK, &added)
		if added.Status != "pending" {
			return
		}
		path := "/approve/" + added.RequestID
		form := loadForm(t, ui1, f.uiOrigin+path, path+"/continue")
		if body := submitForm(t, ui1, f.uiOrigin, form, http.StatusOK); !strings.Contains(body, "Access Approved") {
			t.Fatal("approval page did not confirm approval")
		}
	}
	grantAll := func() {
		t.Helper()
		grantPairs(
			map[string]string{"permission": "github:contents:read", "target": repoSlug},
			map[string]string{"permission": "github:contents:write", "target": repoSlug + "@" + wantPrefix + "*"},
			map[string]string{"permission": "sign:commit"},
			map[string]string{"permission": "ssh:box:" + boxAccount + ":exec", "target": "box"},
		)
	}
	grantAll()

	// Exercise Git protocol v2 + --filter + lazy fetch + typed branch prefix + deleted-ref reachability.
	cloneDir := verifyIntegrationGit(t, upGit, gitEnv1, repoSlug, wantPrefix, cert1.cert.KeyId)

	// Exercise policy-driven foreign branch takeover, branch delete, and tag create/update options.
	verifyIntegrationGitPolicyGrants(t, upGit, gitEnv1, cloneDir, repoSlug, grantPairs)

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
	if _, stderr, err := runGatewaySSHExec(sshAddr, gwHost.signer.PublicKey(), cert1, "box+"+boxAccount, "echo ok", nil); err == nil || !strings.Contains(stderr, "bx add 'ssh:box:"+boxAccount+":exec=box'") {
		t.Fatalf("box exec after release: err=%v stderr=%q", err, stderr)
	}

	// Release all removes only grants: cert1 remains valid with no-grant hints.
	f.expect(t, agentClient, "/gw/v1/release", "", map[string]any{"all": true}, http.StatusOK, nil)
	assertNoGrantHints(cert1, gitEnv1)

	// Generation fence: owner revocation resets authority, re-granting refuses cert1 at SSH handshake.
	revokeForm := loadForm(t, ui1, f.uiOrigin+"/", "/revoke/identity")
	submitForm(t, ui1, f.uiOrigin, revokeForm, http.StatusOK)
	grantAll()
	for _, user := range []string{"git", "sign", "box+" + boxAccount} {
		if c, err := dialGatewaySSH(sshAddr, gwHost.signer.PublicKey(), cert1, user); err == nil {
			_ = c.Close()
			t.Fatalf("old SSH cert1 authenticated as %s after owner revoke and recreate", user)
		}
	}
	cert2 := mintSSHCert(t, f, agentClient)
	if cert2.cert.KeyId == cert1.cert.KeyId {
		t.Fatal("recreated generation reused SSH cert KeyId")
	}
	if stdout, _, err := runGatewaySSHExec(sshAddr, gwHost.signer.PublicKey(), cert2, "box+"+boxAccount, "echo ok", nil); err != nil || stdout != "box-ok\n" {
		t.Fatalf("new SSH cert2 box exec failed: err=%v stdout=%q", err, stdout)
	}

	// Restart Bxtion with the same durable namespace and config.
	proc1.stop()
	for _, secret := range secrets {
		if strings.Contains(proc1.logs.String(), secret) {
			t.Fatal("Bxtion run1 logs leaked a secret")
		}
	}

	proc2 := startProc("run2")
	defer proc2.stop()
	f.wait(t)
	ui1 = unlockGatewayUI(t, f, lifecyclePassphrase)
	waitForSSHListener(t, sshAddr)

	// Old SSH cert2 from before restart must be refused at handshake.
	for _, user := range []string{"git", "sign", "box+" + boxAccount} {
		if c, err := dialGatewaySSH(sshAddr, gwHost.signer.PublicKey(), cert2, user); err == nil {
			_ = c.Close()
			t.Fatalf("pre-restart SSH cert2 authenticated as %s after restart", user)
		}
	}

	// A new certificate for the enrolled identity can use its restored
	// human approvals without another request or approval.
	cert3 := mintSSHCert(t, f, agentClient)
	gitEnv3 := integrationGitSSHEnv(t, sshAddr, gwHost.pubAuth, cert3)
	mustIntegrationGit(t, cloneDir, gitEnv3, "fetch", "origin", "main")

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
	f.expect(t, agentClient, "/gw/v1/release", "", map[string]any{"all": true}, http.StatusOK, nil)
	assertNoGrantHints(cert3, gitEnv3)

	proc2.stop()
	for _, secret := range secrets {
		if strings.Contains(proc2.logs.String(), secret) {
			t.Fatal("Bxtion run2 logs leaked a secret")
		}
	}
}

func TestIntegrationGWGitLazySigning(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not found in PATH")
	}
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen binary not found in PATH")
	}

	root := t.TempDir()
	gatewayBin := buildGatewayBinary(t)
	gwBin := buildRunGW(t, root)
	pki := newE2EPKI(t, t.TempDir())
	f := newLifecycle(t, pki)
	issuer := integrationIssuer(t, pki)
	ca := enrolled.Namespace(t, time.Now())

	gwHost := makeSSHKeyPair(t)
	gwCA := makeSSHKeyPair(t)
	signKey := makeSSHKeyPair(t)

	sshPort := f.sshPort(t)
	sshAddr := fmt.Sprintf("127.0.0.1:%d", sshPort)
	token := enrolled.Token
	ghToken := "ghp_e2e_lazy_sign_fixture"

	knownHostsPath := filepath.Join(root, "known_hosts")
	enrolled.WritePrivateFile(t, knownHostsPath, []byte(fmt.Sprintf("[127.0.0.1]:%d %s\n", sshPort, gwHost.pubAuth)))
	allowedSigners := filepath.Join(root, "allowed_signers")
	enrolled.WritePrivateFile(t, allowedSigners, []byte("owner@example.com "+signKey.pubAuth+"\n"))

	plainYAML := fmt.Sprintf(`# bxtion-bootstrap
instance: lazy-sign-e2e
# bxtion-bootstrap
listen: {addr: %q, cert: %q, key: %q}
# bxtion-bootstrap
status-page: {addr: %q, cert: %q, key: %q, base-url: %q}
agent:
  https-origin: %q
  ssh-host: 127.0.0.1
  ssh-port: %d
  known-hosts-path: %q
lifetimes: {idle: 1h}
ssh:
  addr: %q
  host-key: %q
  ca-key: %q
signing:
  key: %q
github:
  token: %q
  api-base-url: %q
  ssh-key: %q
  ssh-upstream-addr: "127.0.0.1:1"
  identity: {name: Fixture Owner, email: owner@example.com}
# bxtion-bootstrap
idp:
  issuer: %q
  client-id: gateway-enrollment
  groups-claim: groups
  groups-scope: groups
  username-claim: preferred_username
  username-claim-unique: true
credential-groups:
  sign-only:
    - "sign:commit"
  sign-tag-only:
    - "sign:tag"
access:
  "gateway:sessions": ["idp:ops"]
  "gateway:revoke": ["idp:ops"]
  sign-only: ["idp:ops"]
  sign-tag-only: ["idp:ops"]
# bxtion-bootstrap
unlock: ["idp:ops"]
clients:
  test-agent:
    token-hash: %q
`, strings.TrimPrefix(f.agentOrigin, "https://"), f.pki.leafCertFn, f.pki.leafKeyFn,
		strings.TrimPrefix(f.uiOrigin, "https://"), f.pki.leafCertFn, f.pki.leafKeyFn, f.uiOrigin,
		f.agentOrigin, sshPort, knownHostsPath,
		sshAddr, gwHost.privPEM, gwCA.privPEM,
		signKey.privPEM,
		ghToken, f.githubOrigin, gwHost.privPEM,
		issuer,
		config.HashClientToken(token)) + enrolled.YAML(ca)

	if _, err := config.ParseStrict([]byte(plainYAML)); err != nil {
		t.Fatalf("ParseStrict lazy sign config: %v", err)
	}
	cfgPath := filepath.Join(root, "bxtion.sops.yaml")
	encrypted := encryptSOPSConfig(t, []byte(plainYAML), []string{testSymRecipient},
		map[string]string{testSymRecipient: lifecyclePassphrase})
	enrolled.WritePrivateFile(t, cfgPath, encrypted)

	secrets := []string{token, lifecyclePassphrase, ghToken, gwHost.privPEM, gwCA.privPEM, signKey.privPEM}
	startProc := func(suffix string) *gatewayProc {
		t.Helper()
		return runGatewayProcess(t, gatewayBin, f, []string{
			"-config", cfgPath,
			"-allowed-key-types", "age",
			"-allowed-recipients", testSymRecipient,
		}, "TestIntegrationGWGitLazySigning_"+suffix)
	}

	wsDir := filepath.Join(root, "ws")
	repoDir := filepath.Join(wsDir, "repo")
	homeDir := filepath.Join(root, "home")
	for _, d := range []string{wsDir, homeDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	localIdentCfg := filepath.Join(homeDir, "local.gitconfig")
	if err := os.WriteFile(localIdentCfg, []byte("[user]\n\tname = Local Dev\n\temail = local@example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gwIdentCfg := filepath.Join(homeDir, "gw-ident.gitconfig")
	if err := os.WriteFile(gwIdentCfg, []byte(
		"[user]\n\tname = Fixture Owner\n\temail = owner@example.com\n\tsigningKey = "+gwclient.GitSigningKeySentinel+"\n"+
			"[gpg]\n\tformat = ssh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gwSignCfg := filepath.Join(homeDir, "gw-sign.gitconfig")
	if err := os.WriteFile(gwSignCfg, []byte(
		"[user]\n\tname = Fixture Owner\n\temail = owner@example.com\n\tsigningKey = "+gwclient.GitSigningKeySentinel+"\n"+
			"[gpg]\n\tformat = ssh\n[commit]\n\tgpgSign = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mismatchSignCfg := filepath.Join(homeDir, "mismatch-sign.gitconfig")
	if err := os.WriteFile(mismatchSignCfg, []byte(
		"[user]\n\tname = Local Dev\n\temail = local@example.com\n\tsigningKey = "+gwclient.GitSigningKeySentinel+"\n"+
			"[gpg]\n\tformat = ssh\n[commit]\n\tgpgSign = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	makeEnv := func(globalCfg string) []string {
		return []string{
			"PATH=/usr/bin:/bin",
			"HOME=" + homeDir,
			"LC_ALL=C",
			"TZ=UTC",
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=" + globalCfg,
			"GIT_TERMINAL_PROMPT=0",
			"BX_ORIGIN=" + f.agentOrigin,
			"BX_SERVER_CERT=" + f.pki.leafCertFn,
			// Never find a .gw enclosing the test's directory.
			"BX_CEILING_DIRECTORIES=" + root,
		}
	}
	baseEnv := makeEnv(gwIdentCfg)
	localIdentEnv := makeEnv(localIdentCfg)
	gwSignEnv := makeEnv(gwSignCfg)
	mismatchSignEnv := makeEnv(mismatchSignCfg)

	// 1. Start and unlock Bxtion, enroll workspace via real `bx init`.
	proc1 := startProc("run1")
	f.wait(t)
	unlockGatewayUI(t, f, lifecyclePassphrase)
	waitForSSHListener(t, sshAddr)

	initRes := runCommand(t, wsDir, append(slices.Clone(baseEnv), "BX_CLIENT_TOKEN="+token), gwBin, "init")
	if initRes.code != 0 {
		t.Fatalf("bx init failed: code=%d out=%q err=%q", initRes.code, initRes.out, initRes.err)
	}

	mustIntegrationGit(t, wsDir, nil, "init", "-b", "main", repoDir)
	if err := os.WriteFile(filepath.Join(repoDir, "a.txt"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustIntegrationGit(t, repoDir, nil, "add", "a.txt")

	// 2. Without sign:commit:
	//    - unsigned commit (commit.gpgSign unset) makes zero Bxtion calls and
	//      preserves the user's own git identity unchanged.
	//    - explicit `-S` or `commit.gpgSign=true` fails with descriptive error
	//      naming the operation, `bx add sign:commit`, and `--no-gpg-sign`.
	logsBeforeUnsigned := proc1.logs.String()
	res := runCommand(t, repoDir, localIdentEnv, gwBin, "git", "commit", "-m", "unsigned initial")
	if res.code != 0 {
		t.Fatalf("unsigned bx git commit failed: code=%d out=%q err=%q", res.code, res.out, res.err)
	}
	if delta := proc1.logs.String()[len(logsBeforeUnsigned):]; strings.Contains(delta, "/gw/v1/") {
		t.Fatalf("unsigned commit unexpectedly contacted Bxtion:\n%s", delta)
	}
	if raw := mustIntegrationGit(t, repoDir, nil, "cat-file", "commit", "HEAD"); strings.Contains(raw, "gpgsig ") {
		t.Fatalf("commit unexpectedly signed when commit.gpgSign unset:\n%s", raw)
	} else if !strings.Contains(raw, "author Local Dev <local@example.com>") || !strings.Contains(raw, "committer Local Dev <local@example.com>") {
		t.Fatalf("unsigned commit identity was altered by bx git:\n%s", raw)
	}

	for _, tc := range []struct {
		name string
		env  []string
		args []string
	}{
		{"explicit -S", baseEnv, []string{"git", "commit", "-S", "--allow-empty", "-m", "no grant -S"}},
		{"commit.gpgSign=true", gwSignEnv, []string{"git", "commit", "--allow-empty", "-m", "no grant cfg"}},
	} {
		res = runCommand(t, repoDir, tc.env, gwBin, tc.args...)
		if res.code == 0 {
			t.Fatalf("%s without sign:commit unexpectedly succeeded", tc.name)
		}
		for _, want := range []string{"commit signing", "bx add sign:commit", "git commit --no-gpg-sign", "commit.gpgSign=false"} {
			if !strings.Contains(res.err, want) {
				t.Fatalf("%s missing-grant stderr missing %q:\n%s", tc.name, want, res.err)
			}
		}
	}

	// 3. Restart Bxtion in LOCKED state (do NOT unlock):
	//    - status, diff, log, and unsigned commits MUST work while locked with
	//      zero Bxtion calls and user's own identity unchanged.
	//    - signing MUST fail closed reporting locked.
	proc1.stop()
	proc2 := startProc("locked")
	defer proc2.stop()
	f.wait(t)

	for _, tc := range []struct {
		env  []string
		args []string
	}{
		{baseEnv, []string{"git", "status", "--short"}},
		{baseEnv, []string{"git", "diff"}},
		{baseEnv, []string{"git", "log", "-n", "1", "--oneline"}},
		{localIdentEnv, []string{"git", "commit", "--allow-empty", "-m", "unsigned no signing config while locked"}},
		{gwSignEnv, []string{"git", "commit", "--no-gpg-sign", "--allow-empty", "-m", "unsigned opt-out while locked"}},
	} {
		r := runCommand(t, repoDir, tc.env, gwBin, tc.args...)
		if r.code != 0 {
			t.Fatalf("gw %v failed while Bxtion locked: code=%d out=%q err=%q", tc.args, r.code, r.out, r.err)
		}
	}
	lockedSign := runCommand(t, repoDir, baseEnv, gwBin, "git", "commit", "-S", "--allow-empty", "-m", "sign while locked")
	if lockedSign.code == 0 || !strings.Contains(lockedSign.err, "locked") {
		t.Fatalf("bx git commit -S while locked: code=%d err=%q", lockedSign.code, lockedSign.err)
	}

	// 4. Unlock Bxtion, request sign:commit, and verify signing respects config
	//    and never injects user.name/user.email.
	ui := unlockGatewayUI(t, f, lifecyclePassphrase)
	waitForSSHListener(t, sshAddr)

	// An operator approves the grant: sign:commit is not standing access here.
	reqRes := runCommand(t, wsDir, baseEnv, gwBin, "add", "sign:commit")
	_, rest, _ := strings.Cut(reqRes.out, "request_id: ")
	reqID, _, _ := strings.Cut(rest, "\n")
	if reqRes.code != 10 || reqID == "" {
		t.Fatalf("bx add sign:commit failed: code=%d out=%q err=%q", reqRes.code, reqRes.out, reqRes.err)
	}
	approveForm := loadForm(t, ui, f.uiOrigin+"/approve/"+reqID, "/approve/"+reqID+"/continue")
	if body := submitForm(t, ui, f.uiOrigin, approveForm, http.StatusOK); !strings.Contains(body, "Access Approved") {
		t.Fatal("approval page did not confirm approval")
	}

	// No signing config (even with sign:commit held): unsigned commit makes no
	// Bxtion call and keeps the user's own identity unchanged.
	logsBeforeNoSign := proc2.logs.String()
	res = runCommand(t, repoDir, localIdentEnv, gwBin, "git", "commit", "--allow-empty", "-m", "unsigned with grant")
	if res.code != 0 {
		t.Fatalf("unsigned commit with grant failed: code=%d out=%q err=%q", res.code, res.out, res.err)
	}
	if delta := proc2.logs.String()[len(logsBeforeNoSign):]; strings.Contains(delta, "/gw/v1/") {
		t.Fatalf("unsigned commit with grant contacted Bxtion:\n%s", delta)
	}
	if raw := mustIntegrationGit(t, repoDir, nil, "cat-file", "commit", "HEAD"); strings.Contains(raw, "gpgsig ") {
		t.Fatalf("commit unexpectedly signed when commit.gpgSign unset:\n%s", raw)
	} else if !strings.Contains(raw, "author Local Dev <local@example.com>") || !strings.Contains(raw, "committer Local Dev <local@example.com>") {
		t.Fatalf("unsigned commit identity altered with grant:\n%s", raw)
	}

	// Without opt-in, bx git does not inject gpg.format, gpg.ssh.defaultKeyCommand,
	// user.signingKey, user.name, user.email, or commit.gpgSign.
	for _, key := range []string{"gpg.format", "gpg.ssh.defaultKeyCommand", "user.signingKey", "commit.gpgSign"} {
		if got := runCommand(t, repoDir, localIdentEnv, gwBin, "git", "config", "--get", key); got.code == 0 {
			t.Fatalf("bx git unexpectedly injected %s=%q", key, got.out)
		}
	}

	// commit.gpgSign=true with user.signingKey=bx:bxtion signs via Bxtion,
	// keeps user's identity unchanged, and writes nothing into .git/config.
	res = runCommand(t, repoDir, gwSignEnv, gwBin, "git", "commit", "--allow-empty", "-m", "signed via bx:bxtion")
	if res.code != 0 {
		t.Fatalf("signed bx git commit failed: code=%d out=%q err=%q", res.code, res.out, res.err)
	}
	if raw := mustIntegrationGit(t, repoDir, nil, "cat-file", "commit", "HEAD"); !strings.Contains(raw, "author Fixture Owner <owner@example.com>") || !strings.Contains(raw, "committer Fixture Owner <owner@example.com>") {
		t.Fatalf("signed commit missing expected identity:\n%s", raw)
	}
	mustIntegrationGit(t, repoDir, nil, "-c", "gpg.format=ssh", "-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "verify-commit", "HEAD")
	for _, key := range []string{"gpg.format", "gpg.ssh.program", "gpg.ssh.defaultKeyCommand", "user.signingKey", "user.name", "user.email", "commit.gpgSign"} {
		if got := runCommand(t, repoDir, baseEnv, "git", "config", "--local", "--get", key); got.code == 0 {
			t.Fatalf("bx git commit persisted %s=%q into .git/config", key, got.out)
		}
	}

	// commit.gpgSign=false + -S signs with user.signingKey=bx:bxtion.
	res = runCommand(t, repoDir, baseEnv, gwBin, "git", "-c", "commit.gpgSign=false", "commit", "-S", "--allow-empty", "-m", "signed via -S")
	if res.code != 0 {
		t.Fatalf("bx git commit -S failed: code=%d out=%q err=%q", res.code, res.out, res.err)
	}
	mustIntegrationGit(t, repoDir, nil, "-c", "gpg.format=ssh", "-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "verify-commit", "HEAD")

	// Explicit user.signingKey=bx:bxtion and user.signingKey=key::bx:bxtion
	// both sign via Bxtion; plain git fails to sign with either sentinel.
	for _, sentinelVal := range []string{gwclient.GitSigningKeySentinel, "key::" + gwclient.GitSigningKeySentinel} {
		sRes := runCommand(t, repoDir, gwSignEnv, gwBin, "git", "-c", "user.signingKey="+sentinelVal, "commit", "--allow-empty", "-m", "signed via "+sentinelVal)
		if sRes.code != 0 {
			t.Fatalf("bx git commit with user.signingKey=%s failed: code=%d out=%q err=%q", sentinelVal, sRes.code, sRes.out, sRes.err)
		}
		mustIntegrationGit(t, repoDir, nil, "-c", "gpg.format=ssh", "-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "verify-commit", "HEAD")

		plainRes := runCommand(t, repoDir, gwSignEnv, "git", "-c", "gpg.format=ssh", "-c", "user.signingKey="+sentinelVal, "commit", "--allow-empty", "-m", "plain git sentinel")
		if plainRes.code == 0 {
			t.Fatalf("plain git unexpectedly succeeded with user.signingKey=%s", sentinelVal)
		}
	}

	// bx caps --full displays both the real signing_public_key and the opt-in config line.
	capsRes := runCommand(t, wsDir, baseEnv, gwBin, "caps", "--full")
	if capsRes.code != 0 {
		t.Fatalf("bx caps failed: code=%d err=%q", capsRes.code, capsRes.err)
	}
	for _, want := range []string{
		"signing_public_key: " + signKey.pubAuth,
		"git_signing_config: git config --global gpg.format ssh && git config --global user.signingKey " + gwclient.GitSigningKeySentinel,
	} {
		if !strings.Contains(capsRes.out, want) {
			t.Fatalf("bx caps output missing %q:\n%s", want, capsRes.out)
		}
	}

	// Without sign:tag (even while sign:commit is held), tag signing fails
	// naming bx add sign:tag, git tag --no-sign, and tag.gpgSign=false.
	tagRes := runCommand(t, repoDir, baseEnv, gwBin, "git", "-c", "tag.gpgSign=true", "tag", "-a", "v1", "-m", "signed tag")
	if tagRes.code == 0 {
		t.Fatalf("tag.gpgSign=true without sign:tag unexpectedly succeeded")
	}
	for _, want := range []string{"tag signing", "bx add sign:tag", "git tag --no-sign", "tag.gpgSign=false"} {
		if !strings.Contains(tagRes.err, want) {
			t.Fatalf("tag.gpgSign=true without sign:tag stderr missing %q:\n%s", want, tagRes.err)
		}
	}

	// Request and approve sign:tag, then verify tag -s and tag.gpgSign=true
	// produce Bxtion signatures verified by plain git verify-tag.
	tagReqRes := runCommand(t, wsDir, baseEnv, gwBin, "add", "sign:tag")
	_, tagRest, _ := strings.Cut(tagReqRes.out, "request_id: ")
	tagReqID, _, _ := strings.Cut(tagRest, "\n")
	if tagReqRes.code != 10 || tagReqID == "" {
		t.Fatalf("bx add sign:tag failed: code=%d out=%q err=%q", tagReqRes.code, tagReqRes.out, tagReqRes.err)
	}
	tagApproveForm := loadForm(t, ui, f.uiOrigin+"/approve/"+tagReqID, "/approve/"+tagReqID+"/continue")
	if body := submitForm(t, ui, f.uiOrigin, tagApproveForm, http.StatusOK); !strings.Contains(body, "Access Approved") {
		t.Fatal("tag approval page did not confirm approval")
	}

	if r := runCommand(t, repoDir, baseEnv, gwBin, "git", "tag", "-s", "v1", "-m", "signed tag"); r.code != 0 {
		t.Fatalf("bx git tag -s failed: code=%d out=%q err=%q", r.code, r.out, r.err)
	}
	mustIntegrationGit(t, repoDir, nil, "-c", "gpg.format=ssh", "-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "verify-tag", "v1")

	if r := runCommand(t, repoDir, baseEnv, gwBin, "git", "-c", "tag.gpgSign=true", "tag", "-a", "v2", "-m", "auto signed tag"); r.code != 0 {
		t.Fatalf("bx git -c tag.gpgSign=true tag -a failed: code=%d out=%q err=%q", r.code, r.out, r.err)
	}
	mustIntegrationGit(t, repoDir, nil, "-c", "gpg.format=ssh", "-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "verify-tag", "v2")

	// Mismatched tagger identity fails with typed identity-mismatch error naming
	// user.name, user.email, and --no-sign.
	badTag := runCommand(t, repoDir, append(slices.Clone(baseEnv), "GIT_COMMITTER_NAME=Other Person", "GIT_COMMITTER_EMAIL=other@example.com"), gwBin, "git", "tag", "-s", "v-bad", "-m", "bad tagger")
	if badTag.code == 0 {
		t.Fatal("tag -s with mismatched tagger unexpectedly succeeded")
	}
	for _, want := range []string{
		"tagger does not match Bxtion commit identity",
		"tagger must be Fixture Owner <owner@example.com>",
		`git config user.name "Fixture Owner"`,
		`git config user.email "owner@example.com"`,
		"--no-sign",
	} {
		if !strings.Contains(badTag.err, want) {
			t.Fatalf("mismatched tagger stderr missing %q:\n%s", want, badTag.err)
		}
	}

	// Releasing sign:commit leaves sign:tag active: commits fail missing
	// sign:commit while tag signing still succeeds.
	if r := runCommand(t, wsDir, baseEnv, gwBin, "rm", "sign:commit"); r.code != 0 {
		t.Fatalf("bx rm sign:commit failed: code=%d err=%q", r.code, r.err)
	}
	commitWithTagOnly := runCommand(t, repoDir, baseEnv, gwBin, "git", "commit", "-S", "--allow-empty", "-m", "commit with sign:tag only")
	if commitWithTagOnly.code == 0 || !strings.Contains(commitWithTagOnly.err, "bx add sign:commit") {
		t.Fatalf("commit -S with only sign:tag: code=%d err=%q", commitWithTagOnly.code, commitWithTagOnly.err)
	}
	if r := runCommand(t, repoDir, baseEnv, gwBin, "git", "tag", "-s", "v3", "-m", "tag with sign:tag only"); r.code != 0 {
		t.Fatalf("bx git tag -s with only sign:tag failed: code=%d out=%q err=%q", r.code, r.out, r.err)
	}
	mustIntegrationGit(t, repoDir, nil, "-c", "gpg.format=ssh", "-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "verify-tag", "v3")

	// Re-approve sign:commit for the remaining commit-identity checks below.
	reReqRes := runCommand(t, wsDir, baseEnv, gwBin, "add", "sign:commit")
	_, reRest, _ := strings.Cut(reReqRes.out, "request_id: ")
	reReqID, _, _ := strings.Cut(reRest, "\n")
	if reReqRes.code != 10 || reReqID == "" {
		t.Fatalf("re-add sign:commit failed: code=%d out=%q err=%q", reReqRes.code, reReqRes.out, reReqRes.err)
	}
	reApproveForm := loadForm(t, ui, f.uiOrigin+"/approve/"+reReqID, "/approve/"+reReqID+"/continue")
	if body := submitForm(t, ui, f.uiOrigin, reApproveForm, http.StatusOK); !strings.Contains(body, "Access Approved") {
		t.Fatal("re-approval page did not confirm approval")
	}

	// Mismatched identity (via git config user.name/user.email, GIT_AUTHOR_*,
	// or --author) refuses signing with the typed identity-mismatch error naming
	// the identity the user must use, --reset-author, and --no-gpg-sign.
	for _, tc := range []struct {
		name string
		env  []string
		args []string
	}{
		{
			name: "git-config-identity",
			env:  mismatchSignEnv,
			args: []string{"git", "commit", "--allow-empty", "-m", "wrong config identity"},
		},
		{
			name: "git-author-env",
			env:  append(slices.Clone(baseEnv), "GIT_AUTHOR_NAME=Other Person", "GIT_AUTHOR_EMAIL=other@example.com"),
			args: []string{"git", "commit", "-S", "--allow-empty", "-m", "wrong author env"},
		},
		{
			name: "git-author-flag",
			env:  gwSignEnv,
			args: []string{"git", "commit", "--author=Other Author <other@example.com>", "--allow-empty", "-m", "wrong author flag"},
		},
	} {
		badRes := runCommand(t, repoDir, tc.env, gwBin, tc.args...)
		if badRes.code == 0 {
			t.Fatalf("%s unexpectedly succeeded", tc.name)
		}
		for _, want := range []string{
			"does not match Bxtion commit identity",
			"both author and committer must be Fixture Owner <owner@example.com>",
			`git config user.name "Fixture Owner"`,
			`git config user.email "owner@example.com"`,
			"--author",
			"--reset-author",
			"--no-gpg-sign",
		} {
			if !strings.Contains(badRes.err, want) {
				t.Fatalf("%s stderr missing %q:\n%s", tc.name, want, badRes.err)
			}
		}
	}

	// Personal key passthrough (key file and ssh-agent) under bx git signs
	// with the personal key exactly as plain git does (verified with
	// ssh-keygen -Y verify) and makes ZERO Bxtion calls.
	personalKey := makeSSHKeyPair(t)
	personalKeyPath := filepath.Join(root, "personal_ed25519")
	enrolled.WritePrivateFile(t, personalKeyPath, []byte(personalKey.privPEM))
	personalAllowed := filepath.Join(root, "personal_allowed")
	enrolled.WritePrivateFile(t, personalAllowed, []byte("local@example.com "+personalKey.pubAuth+"\n"))
	personalSignCfg := filepath.Join(homeDir, "personal-enrolled.gitconfig")
	if err := os.WriteFile(personalSignCfg, []byte(
		"[user]\n\tname = Local Dev\n\temail = local@example.com\n\tsigningKey = "+personalKeyPath+"\n"+
			"[gpg]\n\tformat = ssh\n[commit]\n\tgpgSign = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	personalSignEnv := makeEnv(personalSignCfg)
	logsBeforePersonal := proc2.logs.String()
	personalCommit := runCommand(t, repoDir, personalSignEnv, gwBin, "git", "commit", "--allow-empty", "-m", "personal key file")
	if personalCommit.code != 0 {
		t.Fatalf("personal key file commit failed: code=%d out=%q err=%q", personalCommit.code, personalCommit.out, personalCommit.err)
	}
	if delta := proc2.logs.String()[len(logsBeforePersonal):]; strings.Contains(delta, "/gw/v1/") {
		t.Fatalf("personal key file commit contacted Bxtion:\n%s", delta)
	}
	verifyCommitWithSSHKeygen(t, repoDir, personalAllowed, "local@example.com")

	t.Run("personal-ssh-agent-passthrough", func(t *testing.T) {
		agentKey := makeSSHKeyPair(t)
		sock := startIntegrationSSHAgentWithKey(t, agentKey.privPEM)
		agentAllowed := filepath.Join(t.TempDir(), "agent_allowed")
		enrolled.WritePrivateFile(t, agentAllowed, []byte("agent@example.com "+agentKey.pubAuth+"\n"))
		agentCfg := filepath.Join(homeDir, "personal-agent.gitconfig")
		if err := os.WriteFile(agentCfg, []byte(
			"[user]\n\tname = Agent Dev\n\temail = agent@example.com\n\tsigningKey = key::"+agentKey.pubAuth+"\n"+
				"[gpg]\n\tformat = ssh\n[commit]\n\tgpgSign = true\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		agentEnv := append(makeEnv(agentCfg), "SSH_AUTH_SOCK="+sock)
		logsBeforeAgent := proc2.logs.String()
		agentCommit := runCommand(t, repoDir, agentEnv, gwBin, "git", "commit", "--allow-empty", "-m", "personal ssh-agent key")
		if agentCommit.code != 0 {
			t.Fatalf("personal ssh-agent commit failed: code=%d out=%q err=%q", agentCommit.code, agentCommit.out, agentCommit.err)
		}
		if delta := proc2.logs.String()[len(logsBeforeAgent):]; strings.Contains(delta, "/gw/v1/") {
			t.Fatalf("personal ssh-agent commit contacted Bxtion:\n%s", delta)
		}
		verifyCommitWithSSHKeygen(t, repoDir, agentAllowed, "agent@example.com")
	})

	// User's own gpg.ssh.program (in repo-local config, via `git -C <repo>` from
	// another cwd, and via `git -c`), gpg.ssh.defaultKeyCommand, and
	// gpg.format=openpgp/x509 are preserved with ZERO Bxtion calls.
	t.Run("user-signing-config-preserved", func(t *testing.T) {
		logsBefore := proc2.logs.String()

		// Repo-local gpg.ssh.program (e.g. op-ssh-sign) receives personal signing
		// requests both from inside the repo and via `git -C <repo>` from another cwd.
		progDir := t.TempDir()
		localLog := filepath.Join(progDir, "repo-local-prog.log")
		localProg := filepath.Join(progDir, "op-ssh-sign")
		if err := os.WriteFile(localProg, []byte("#!/bin/sh\nprintf '%s\\n' \"$*\" >> '"+localLog+"'\nexec ssh-keygen \"$@\"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		localProgRepo := filepath.Join(root, "local-prog-repo")
		mustIntegrationGit(t, root, nil, "init", "-b", "main", localProgRepo)
		mustIntegrationGit(t, localProgRepo, nil, "config", "--local", "user.name", "Local Dev")
		mustIntegrationGit(t, localProgRepo, nil, "config", "--local", "user.email", "local@example.com")
		mustIntegrationGit(t, localProgRepo, nil, "config", "--local", "user.signingKey", personalKeyPath)
		mustIntegrationGit(t, localProgRepo, nil, "config", "--local", "gpg.format", "ssh")
		mustIntegrationGit(t, localProgRepo, nil, "config", "--local", "gpg.ssh.program", localProg)
		mustIntegrationGit(t, localProgRepo, nil, "config", "--local", "commit.gpgSign", "true")

		gwDirEnv := append(makeEnv("/dev/null"), "BX_DIR="+filepath.Join(wsDir, ".bx"))
		if r := runCommand(t, localProgRepo, gwDirEnv, gwBin, "git", "commit", "--allow-empty", "-m", "repo-local gpg.ssh.program"); r.code != 0 {
			t.Fatalf("repo-local gpg.ssh.program commit failed: code=%d err=%q", r.code, r.err)
		}
		// Run from wsDir (another cwd) via `git -C <repo>`.
		if r := runCommand(t, wsDir, gwDirEnv, gwBin, "git", "-C", localProgRepo, "commit", "--allow-empty", "-m", "repo-local gpg.ssh.program via -C"); r.code != 0 {
			t.Fatalf("git -C repo-local gpg.ssh.program commit failed: code=%d err=%q", r.code, r.err)
		}
		if data, err := os.ReadFile(localLog); err != nil || strings.Count(string(data), "-Y sign -n git -f "+personalKeyPath) != 2 {
			t.Fatalf("repo-local gpg.ssh.program expected 2 sign calls (cwd + -C): err=%v data=%q", err, data)
		}
		verifyCommitWithSSHKeygen(t, localProgRepo, personalAllowed, "local@example.com")

		// Custom gpg.ssh.program via `git -c` is also used.
		dashCLog := filepath.Join(progDir, "dash-c-prog.log")
		dashCProg := filepath.Join(progDir, "dash-c-ssh-sign")
		if err := os.WriteFile(dashCProg, []byte("#!/bin/sh\nprintf '%s\\n' \"$*\" >> '"+dashCLog+"'\nexec ssh-keygen \"$@\"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		if r := runCommand(t, wsDir, gwDirEnv, gwBin, "git", "-C", localProgRepo, "-c", "gpg.ssh.program="+dashCProg, "commit", "--allow-empty", "-m", "dash-c gpg.ssh.program"); r.code != 0 {
			t.Fatalf("-c gpg.ssh.program commit failed: code=%d err=%q", r.code, r.err)
		}
		if data, err := os.ReadFile(dashCLog); err != nil || !strings.Contains(string(data), "-Y sign -n git -f "+personalKeyPath) {
			t.Fatalf("-c gpg.ssh.program not invoked: err=%v data=%q", err, data)
		}
		verifyCommitWithSSHKeygen(t, localProgRepo, personalAllowed, "local@example.com")

		// User gpg.ssh.defaultKeyCommand with gpg.format=ssh works unchanged.
		dkcKey := makeSSHKeyPair(t)
		dkcSock := startIntegrationSSHAgentWithKey(t, dkcKey.privPEM)
		dkcAllowed := filepath.Join(t.TempDir(), "dkc_allowed")
		enrolled.WritePrivateFile(t, dkcAllowed, []byte("dkc@example.com "+dkcKey.pubAuth+"\n"))
		dkcScript := filepath.Join(t.TempDir(), "dkc.sh")
		if err := os.WriteFile(dkcScript, []byte("#!/bin/sh\nprintf 'key::%s\\n' '"+dkcKey.pubAuth+"'\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		dkcCfg := filepath.Join(homeDir, "dkc.gitconfig")
		if err := os.WriteFile(dkcCfg, []byte(
			"[user]\n\tname = DKC Dev\n\temail = dkc@example.com\n"+
				"[gpg]\n\tformat = ssh\n[gpg \"ssh\"]\n\tdefaultKeyCommand = "+dkcScript+"\n[commit]\n\tgpgSign = true\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if r := runCommand(t, repoDir, append(makeEnv(dkcCfg), "SSH_AUTH_SOCK="+dkcSock), gwBin, "git", "commit", "--allow-empty", "-m", "user defaultKeyCommand"); r.code != 0 {
			t.Fatalf("user defaultKeyCommand commit failed: code=%d err=%q", r.code, r.err)
		}
		verifyCommitWithSSHKeygen(t, repoDir, dkcAllowed, "dkc@example.com")

		// User gpg.format=openpgp and gpg.format=x509 are unaffected (no gpg.format injected).
		for _, fmtVal := range []string{"openpgp", "x509"} {
			fmtCfg := filepath.Join(homeDir, fmtVal+".gitconfig")
			if err := os.WriteFile(fmtCfg, []byte("[gpg]\n\tformat = "+fmtVal+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if r := runCommand(t, repoDir, makeEnv(fmtCfg), gwBin, "git", "config", "--get", "gpg.format"); r.code != 0 || strings.TrimSpace(r.out) != fmtVal {
				t.Fatalf("gpg.format=%s overridden: code=%d out=%q err=%q", fmtVal, r.code, r.out, r.err)
			}
		}

		if delta := proc2.logs.String()[len(logsBefore):]; strings.Contains(delta, "/gw/v1/") {
			t.Fatalf("user signing config paths contacted Bxtion:\n%s", delta)
		}
	})

	// Invalid GIT_CONFIG_COUNT in an enrolled workspace is left untouched so
	// native git runs (--version) or reports its own error (commit) identically.
	badCountEnv := append(slices.Clone(baseEnv), "GIT_CONFIG_COUNT=bogus")
	for _, gitArgs := range [][]string{
		{"--version"},
		{"commit", "--allow-empty", "-m", "bad git config count"},
	} {
		nativeRes := runCommand(t, repoDir, badCountEnv, "git", gitArgs...)
		gwRes := runCommand(t, repoDir, badCountEnv, gwBin, append([]string{"git"}, gitArgs...)...)
		if gwRes.code != nativeRes.code || gwRes.out != nativeRes.out || gwRes.err != nativeRes.err {
			t.Fatalf("invalid GIT_CONFIG_COUNT %v mismatch:\nnative: code=%d out=%q err=%q\nbx git: code=%d out=%q err=%q",
				gitArgs, nativeRes.code, nativeRes.out, nativeRes.err, gwRes.code, gwRes.out, gwRes.err)
		}
	}

	// Missing capabilities cache while Bxtion is locked or stopped/unreachable:
	// status, diff, log, unsigned commits, and personal-key signed commits all
	// succeed with ZERO Bxtion calls and without writing capabilities.json.
	curGenBytes, err := os.ReadFile(filepath.Join(wsDir, ".bx", "current"))
	if err != nil {
		t.Fatal(err)
	}
	cacheFile := filepath.Join(wsDir, ".bx", "gens", strings.TrimSpace(string(curGenBytes)), "capabilities.json")
	proc2.stop()
	proc3 := startProc("locked-missing-cache")
	defer proc3.stop()
	f.wait(t)
	if _, statErr := os.Stat(cacheFile); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("bx init unexpectedly wrote capabilities.json (statErr=%v)", statErr)
	}
	logsBeforeLocked := proc3.logs.String()
	for _, tc := range []struct {
		env  []string
		args []string
	}{
		{baseEnv, []string{"git", "status", "--short"}},
		{baseEnv, []string{"git", "diff"}},
		{baseEnv, []string{"git", "log", "-n", "1", "--oneline"}},
		{personalSignEnv, []string{"git", "commit", "--allow-empty", "-m", "personal while locked"}},
	} {
		r := runCommand(t, repoDir, tc.env, gwBin, tc.args...)
		if r.code != 0 {
			t.Fatalf("missing cache while locked `gw %v` failed: code=%d err=%q", tc.args, r.code, r.err)
		}
	}
	if delta := proc3.logs.String()[len(logsBeforeLocked):]; strings.Contains(delta, "/gw/v1/") {
		t.Fatalf("missing cache while locked contacted Bxtion:\n%s", delta)
	}
	if _, statErr := os.Stat(cacheFile); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("offline bx git unexpectedly wrote capabilities.json (statErr=%v)", statErr)
	}

	proc3.stop()
	for _, tc := range []struct {
		env  []string
		args []string
	}{
		{baseEnv, []string{"git", "status", "--short"}},
		{baseEnv, []string{"git", "diff"}},
		{baseEnv, []string{"git", "log", "-n", "1", "--oneline"}},
		{localIdentEnv, []string{"git", "commit", "--allow-empty", "-m", "unsigned while unreachable"}},
		{personalSignEnv, []string{"git", "commit", "--allow-empty", "-m", "personal while unreachable"}},
	} {
		r := runCommand(t, repoDir, tc.env, gwBin, tc.args...)
		if r.code != 0 {
			t.Fatalf("missing cache with unreachable Bxtion `gw %v` failed: code=%d err=%q", tc.args, r.code, r.err)
		}
	}
	for _, secret := range secrets {
		if strings.Contains(proc1.logs.String(), secret) || strings.Contains(proc2.logs.String(), secret) || strings.Contains(proc3.logs.String(), secret) {
			t.Fatal("Bxtion logs leaked a secret")
		}
	}
}

func verifyCommitWithSSHKeygen(t *testing.T, repoDir, allowedSigners, email string) {
	t.Helper()
	raw := mustIntegrationGit(t, repoDir, nil, "cat-file", "commit", "HEAD")
	var payBuf, sigBuf strings.Builder
	inSig := false
	for _, line := range strings.SplitAfter(raw, "\n") {
		if !inSig {
			if rest, ok := strings.CutPrefix(line, "gpgsig "); ok {
				inSig = true
				sigBuf.WriteString(rest)
				continue
			}
			payBuf.WriteString(line)
			continue
		}
		if rest, ok := strings.CutPrefix(line, " "); ok {
			sigBuf.WriteString(rest)
			continue
		}
		inSig = false
		payBuf.WriteString(line)
	}
	if sigBuf.Len() == 0 {
		t.Fatalf("no gpgsig header found in commit:\n%s", raw)
	}
	sigTmp := filepath.Join(t.TempDir(), "commit.sig")
	if err := os.WriteFile(sigTmp, []byte(sigBuf.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("ssh-keygen", "-Y", "verify", "-f", allowedSigners, "-I", email, "-n", "git", "-s", sigTmp)
	cmd.Stdin = strings.NewReader(payBuf.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen -Y verify failed: %v\n%s", err, out)
	}
}

func startIntegrationSSHAgentWithKey(t *testing.T, keyPEM string) string {
	t.Helper()
	agentBin, err := exec.LookPath("ssh-agent")
	if err != nil {
		t.Skipf("ssh-agent unavailable: %v", err)
	}
	addBin, err := exec.LookPath("ssh-add")
	if err != nil {
		t.Skipf("ssh-add unavailable: %v", err)
	}
	sockDir, err := os.MkdirTemp("", "gw-e2e-agent-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sock := filepath.Join(sockDir, "s")

	agentCmd := exec.Command(agentBin, "-D", "-a", sock)
	var agentErr bytes.Buffer
	agentCmd.Stderr = &agentErr
	if err := agentCmd.Start(); err != nil {
		t.Skipf("start ssh-agent: %v", err)
	}
	// agentDone is closed when ssh-agent has exited, so the cleanup and
	// the early-exit check below can both wait for it.
	agentDone := make(chan struct{})
	var agentWaitErr error
	go func() {
		agentWaitErr = agentCmd.Wait()
		close(agentDone)
	}()
	t.Cleanup(func() {
		if agentCmd.Process != nil {
			_ = agentCmd.Process.Kill()
		}
		<-agentDone
	})

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		select {
		case <-agentDone:
			t.Skipf("ssh-agent exited early (%v): %s", agentWaitErr, agentErr.String())
		default:
			time.Sleep(20 * time.Millisecond)
		}
	}
	if _, err := os.Stat(sock); err != nil {
		t.Skipf("ssh-agent socket not created: %v (%s)", err, agentErr.String())
	}

	tmpKey := filepath.Join(sockDir, "id")
	if err := os.WriteFile(tmpKey, []byte(keyPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	addCmd := exec.Command(addBin, tmpKey)
	addCmd.Env = []string{"PATH=" + os.Getenv("PATH"), "SSH_AUTH_SOCK=" + sock}
	if out, err := addCmd.CombinedOutput(); err != nil {
		t.Fatalf("ssh-add failed: %v\n%s", err, out)
	}
	if err := os.Remove(tmpKey); err != nil {
		t.Fatal(err)
	}
	return sock
}
