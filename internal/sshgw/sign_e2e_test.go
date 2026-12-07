package sshgw_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/idp"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/statuspage"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/sshtest"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/statusui"
)

var ownerTestRSA = sync.OnceValues(func() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 3072)
})

func TestSSHCommitSigningEndToEnd(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Fatalf("ssh-keygen binary is required: %v", err)
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Fatalf("git binary is required: %v", err)
	}

	for _, tc := range []struct {
		name     string
		generate func() (crypto.Signer, error)
	}{
		{"ed25519", func() (crypto.Signer, error) {
			_, key, err := ed25519.GenerateKey(rand.Reader)
			return key, err
		}},
		{"ecdsa-p256", func() (crypto.Signer, error) { return ecdsa.GenerateKey(elliptic.P256(), rand.Reader) }},
		{"rsa-3072", func() (crypto.Signer, error) { return ownerTestRSA() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ownerKey, err := tc.generate()
			if err != nil {
				t.Fatal(err)
			}
			testSSHCommitSigningEndToEnd(t, ownerKey)
		})
	}
}

func testSSHCommitSigningEndToEnd(t *testing.T, ownerKey crypto.Signer) {
	t.Helper()
	gwHostPrivPEM, _ := sshtest.GenerateEd25519KeyPair(t)
	gwCAPrivPEM, _ := sshtest.GenerateEd25519KeyPair(t)
	ownerBlock, err := ssh.MarshalPrivateKey(ownerKey, "")
	if err != nil {
		t.Fatal(err)
	}
	ownerPub, err := ssh.NewPublicKey(ownerKey.Public())
	if err != nil {
		t.Fatal(err)
	}
	ownerSignPrivPEM := string(pem.EncodeToMemory(ownerBlock))
	ownerSignPubAuth := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(ownerPub)))

	var logBuf sshtest.SyncBuffer
	log := auditlog.New(&logBuf, 500)
	uiAuth := &statusui.Auth{}

	cfg := &config.Config{
		Instance: "gw1",
		SSH: sshpolicy.SSHConfig{
			Addr:    "127.0.0.1:0",
			HostKey: gwHostPrivPEM,
			CAKey:   gwCAPrivPEM,
		},
		StatusPage: config.StatusPageConfig{
			Addr:    "127.0.0.1:8444",
			Cert:    "/tmp/status.crt",
			Key:     "/tmp/status.key",
			BaseURL: "https://ui.example.internal",
		},
		IDP: config.IDPConfig{
			Issuer:   "https://idp.example.com",
			ClientID: "gateway-gw1",
		},
		Clients: map[string]config.ClientConfig{
			"test-agent": {TokenHash: config.HashClientToken("gwc_sshgw_sign_e2e_token_0123456789abcdef")},
		},
		CredentialGroups: map[string][]string{
			"signing":     {"sign:commit"},
			"github-read": {"github:read acme/*"},
		},
		Access: map[string]*config.AccessEntry{
			config.BuiltinPermSessions: {Principals: []string{"user:approver-1"}},
			config.BuiltinPermRevoke:   {Principals: []string{"user:approver-1"}},
			"signing":                  {Principals: []string{"user:approver-1"}},
			"github-read":              {Principals: []string{"user:approver-1"}},
		},
		Lifetimes: config.LifetimesConfig{
			Access: config.Duration(12 * time.Hour),
		},
		Signing: sshpolicy.SigningConfig{
			Key: ownerSignPrivPEM,
		},
		GitHub: githubpolicy.GitHubConfig{
			Identity: githubpolicy.GitIdentity{Name: "Alice Example", Email: "alice@example.com"},
		},
		LoadedAt: time.Now().UTC(),
	}

	svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatalf("NewUnlocked: %v", err)
	}
	defer svc.Close()

	statusTS := httptest.NewTLSServer(statuspage.NewHandler(svc, uiAuth, log, "gw1"))
	defer statusTS.Close()

	sshSrv, err := sshgw.NewServer(sshgw.Config{
		HostKeyPEM: gwHostPrivPEM,
		CAKeyPEM:   gwCAPrivPEM,
	}, svc, log)
	if err != nil {
		t.Fatalf("sshgw.NewServer: %v", err)
	}
	sshLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ssh: %v", err)
	}
	sshAddr := sshLn.Addr().String()
	_, _, err = net.SplitHostPort(sshAddr)
	if err != nil {
		t.Fatalf("split ssh addr: %v", err)
	}
	go func() { _ = sshSrv.Serve(sshLn) }()
	defer sshSrv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Sign in to statuspage UI for real approval handler flow.
	httpClient := statusTS.Client()
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	uiCookie := statusui.SignIn(t, httpClient, statusTS.URL, uiAuth, idp.User{Sub: "approver-1", Username: "approver-1"})

	// Helper to issue a session cert for an agent key.
	issueCert := func(identity credservice.Identity) (privPEM string, certStr string, signer ssh.Signer) {
		t.Helper()
		agentPrivPEM, agentPubAuth := sshtest.GenerateEd25519KeyPair(t)
		agentSigner, err := ssh.ParsePrivateKey([]byte(agentPrivPEM))
		if err != nil {
			t.Fatal(err)
		}
		certOut, err := svc.IssueSSHCertificate(ctx, identity, agentPubAuth)
		if err != nil {
			t.Fatal(err)
		}
		parsedPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(certOut.Certificate))
		if err != nil {
			t.Fatalf("parse cert: %v", err)
		}
		certSigner, err := ssh.NewCertSigner(parsedPub.(*ssh.Certificate), agentSigner)
		if err != nil {
			t.Fatalf("NewCertSigner: %v", err)
		}
		return agentPrivPEM, certOut.Certificate, certSigner
	}

	dialSign := func(certSigner ssh.Signer) (*ssh.Client, error) {
		return ssh.Dial("tcp", sshAddr, &ssh.ClientConfig{
			Config:          ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
			User:            "sign",
			Auth:            []ssh.AuthMethod{ssh.PublicKeys(certSigner)},
			HostKeyCallback: ssh.FixedHostKey(sshSrv.HostPublicKey()),
			Timeout:         5 * time.Second,
		})
	}

	// 1. Identity without sign:commit grant authenticates to sign@, then fails at
	//    exec admission with the exact gw request hint on stderr.
	t.Run("without_sign_grant_refused", func(t *testing.T) {
		identity := newEnrolledIdentity(t, svc)
		outNoSign, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{Identity: identity, Pairs: []credservice.PairInput{
			{Permission: "github:read", Target: "acme/widgets"},
		}})
		if err != nil {
			t.Fatal(err)
		}
		statusui.Approve(t, httpClient, statusTS.URL, uiCookie, outNoSign.RequestID)
		_, _, noSignCert := issueCert(identity)
		c, err := dialSign(noSignCert)
		if err != nil {
			t.Fatalf("dial sign@ without sign:commit grant: %v", err)
		}
		defer c.Close()
		s, err := c.NewSession()
		if err != nil {
			t.Fatalf("NewSession without sign:commit grant: %v", err)
		}
		defer s.Close()
		var stdout, stderr bytes.Buffer
		s.Stdin = strings.NewReader("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n")
		s.Stdout = &stdout
		s.Stderr = &stderr
		err = s.Run("sign")
		var exitErr *ssh.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitStatus() == 0 {
			t.Fatalf("sign without grant: err=%v, want nonzero *ssh.ExitError", err)
		}
		if stdout.Len() != 0 {
			t.Errorf("sign without grant wrote stdout: %q", stdout.String())
		}
		if !strings.Contains(stderr.String(), "gw request sign:commit") {
			t.Errorf("sign without grant stderr = %q, want gw request sign:commit", stderr.String())
		}
	})

	// 2. Request sign:commit -> approve via statuspage -> ssh_certificate -> sign payload -> ssh-keygen -Y verify.
	identity := newEnrolledIdentity(t, svc)
	reqOut, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{Identity: identity, Pairs: []credservice.PairInput{{Permission: "sign:commit"}}})
	if err != nil {
		t.Fatal(err)
	}
	statusui.Approve(t, httpClient, statusTS.URL, uiCookie, reqOut.RequestID)
	_, _, certSigner := issueCert(identity)
	client, err := dialSign(certSigner)
	if err != nil {
		t.Fatalf("ssh.Dial sign@ failed: %v", err)
	}
	defer client.Close()

	tmpDir := t.TempDir()
	allowedSigners := filepath.Join(tmpDir, "allowed_signers")
	if err := os.WriteFile(allowedSigners, []byte("alice@example.com "+ownerSignPubAuth+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	const payloadCanary = "SENSITIVE_COMMIT_PAYLOAD_CANARY_DO_NOT_LOG_9f8e7d"
	commitPayload := []byte("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n" +
		"author Alice Example <alice@example.com> 1700000000 +0000\n" +
		"committer Alice Example <alice@example.com> 1700000000 +0000\n\n" +
		payloadCanary + "\n")
	payloadSum := sha256.Sum256(commitPayload)
	wantPayloadSHA256 := hex.EncodeToString(payloadSum[:])

	t.Run("sign_and_verify_with_ssh_keygen", func(t *testing.T) {
		sess, err := client.NewSession()
		if err != nil {
			t.Fatalf("NewSession: %v", err)
		}
		defer sess.Close()

		var stdout, stderr bytes.Buffer
		sess.Stdin = bytes.NewReader(commitPayload)
		sess.Stdout = &stdout
		sess.Stderr = &stderr
		if err := sess.Run("sign"); err != nil {
			t.Fatalf("exec sign failed: %v (stderr=%q)", err, stderr.String())
		}
		sig := stdout.String()
		if !strings.HasPrefix(sig, "-----BEGIN SSH SIGNATURE-----\n") || !strings.HasSuffix(sig, "-----END SSH SIGNATURE-----\n") {
			t.Fatalf("unexpected SSHSIG armor:\n%s", sig)
		}

		sigFile := filepath.Join(tmpDir, "commit.sig")
		if err := os.WriteFile(sigFile, []byte(sig), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("ssh-keygen", "-Y", "verify",
			"-f", allowedSigners,
			"-I", "alice@example.com",
			"-n", "git",
			"-s", sigFile,
		)
		cmd.Stdin = bytes.NewReader(commitPayload)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen -Y verify failed: %v\n%s", err, string(out))
		}
	})

	t.Run("wrong_identity_refused", func(t *testing.T) {
		sess, err := client.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		defer sess.Close()
		var stdout, stderr bytes.Buffer
		sess.Stdin = bytes.NewReader(bytes.Replace(commitPayload,
			[]byte("committer Alice Example"), []byte("committer Another Person"), 1))
		sess.Stdout = &stdout
		sess.Stderr = &stderr
		err = sess.Run("sign")
		if err == nil || stdout.Len() != 0 {
			t.Fatalf("wrong committer: stdout length = %d, err = %v", stdout.Len(), err)
		}
		if !strings.Contains(stderr.String(), "does not match configured commit identity") {
			t.Fatalf("wrong committer stderr = %q, want clear identity mismatch message", stderr.String())
		}
	})

	// 4. Refusals: other commands, pty, shell, subsystem, env, forwarding, oversized payload.
	t.Run("disallowed_commands_channels_requests_and_oversized_payload_refused", func(t *testing.T) {
		for _, badCmd := range []string{"id", "sh", "", "sign extra", "git-upload-pack 'acme/infra.git'"} {
			s, err := client.NewSession()
			if err != nil {
				t.Fatalf("NewSession(%q): %v", badCmd, err)
			}
			if err := s.Run(badCmd); err == nil {
				t.Errorf("expected command %q on sign@ to be refused", badCmd)
			}
			_ = s.Close()
		}

		sShell, err := client.NewSession()
		if err != nil {
			t.Fatalf("NewSession shell: %v", err)
		}
		if err := sShell.Shell(); err == nil {
			t.Errorf("expected shell on sign@ to be refused")
		}
		_ = sShell.Close()

		sSub, err := client.NewSession()
		if err != nil {
			t.Fatalf("NewSession subsystem: %v", err)
		}
		if err := sSub.RequestSubsystem("sftp"); err == nil {
			t.Errorf("expected sftp subsystem on sign@ to be refused")
		}
		_ = sSub.Close()

		sReq, err := client.NewSession()
		if err != nil {
			t.Fatalf("NewSession reqs: %v", err)
		}
		if err := sReq.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err == nil {
			t.Errorf("expected pty-req on sign@ to be refused")
		}
		if err := sReq.Setenv("FOO", "bar"); err == nil {
			t.Errorf("expected env on sign@ to be refused")
		}
		if ok, err := sReq.SendRequest("auth-agent-req@openssh.com", true, nil); err == nil && ok {
			t.Errorf("expected agent forwarding on sign@ to be refused")
		}
		if ok, err := sReq.SendRequest("x11-req", true, nil); err == nil && ok {
			t.Errorf("expected x11-req on sign@ to be refused")
		}
		_ = sReq.Close()

		// Local and remote port forwarding refused.
		if fwdConn, err := client.Dial("tcp", "127.0.0.1:80"); err == nil {
			_ = fwdConn.Close()
			t.Errorf("expected direct-tcpip on sign@ to be refused")
		}
		if fwdLn, err := client.Listen("tcp", "127.0.0.1:0"); err == nil {
			_ = fwdLn.Close()
			t.Errorf("expected tcpip-forward on sign@ to be refused")
		}

		// Exact max size (1 MiB) succeeds.
		exactPayload := bytes.Repeat([]byte("a"), sshpolicy.MaxSignPayloadBytes)
		copy(exactPayload, commitPayload)
		exactPayload[len(exactPayload)-1] = '\n'
		sExact, err := client.NewSession()
		if err != nil {
			t.Fatalf("NewSession exact max: %v", err)
		}
		sExact.Stdin = bytes.NewReader(exactPayload)
		outExact, err := sExact.Output("sign")
		_ = sExact.Close()
		if err != nil || !strings.HasPrefix(string(outExact), "-----BEGIN SSH SIGNATURE-----\n") {
			t.Fatalf("exact 1 MiB payload failed: err=%v len=%d", err, len(outExact))
		}

		// Oversized payload (1 MiB + 1 byte) refused with non-zero exit and no signature.
		oversized := bytes.Repeat([]byte("b"), sshpolicy.MaxSignPayloadBytes+1)
		sBig, err := client.NewSession()
		if err != nil {
			t.Fatalf("NewSession oversized: %v", err)
		}
		var bigOut, bigErr bytes.Buffer
		sBig.Stdin = bytes.NewReader(oversized)
		sBig.Stdout = &bigOut
		sBig.Stderr = &bigErr
		err = sBig.Run("sign")
		_ = sBig.Close()
		if err == nil {
			t.Fatalf("expected oversized payload to be refused")
		}
		if bigOut.Len() != 0 {
			t.Fatalf("expected empty stdout on oversized payload, got %q", bigOut.String())
		}
		if !strings.Contains(bigErr.String(), "maximum size") {
			t.Errorf("expected maximum size error on stderr, got %q", bigErr.String())
		}
	})

	// 5. Revoked grant closes live sign@ connection and refuses new sign@ connections.
	t.Run("revoked_grant_refused", func(t *testing.T) {
		snap, err := svc.StatusSnapshot(ctx)
		if err != nil {
			t.Fatalf("StatusSnapshot: %v", err)
		}
		var signSessID, signGrantID string
		for _, sv := range snap.Sessions {
			for _, g := range sv.Grants {
				for _, p := range g.Pairs {
					if p.Permission == "sign:commit" {
						signSessID = sv.ID
						signGrantID = g.ID
					}
				}
			}
		}
		if signSessID == "" || signGrantID == "" {
			t.Fatalf("could not find sign:commit grant in status snapshot")
		}

		liveClient, err := dialSign(certSigner)
		if err != nil {
			t.Fatalf("dial liveClient: %v", err)
		}
		defer liveClient.Close()

		// Exercise the grant on this connection so it is definitely watched
		// before RevokeGrant races with connection startup.
		warm, err := liveClient.NewSession()
		if err != nil {
			t.Fatalf("warm NewSession: %v", err)
		}
		warm.Stdin = bytes.NewReader(commitPayload)
		if out, err := warm.Output("sign"); err != nil || !strings.HasPrefix(string(out), "-----BEGIN SSH SIGNATURE-----\n") {
			_ = warm.Close()
			t.Fatalf("warm sign failed: err=%v len=%d", err, len(out))
		}
		_ = warm.Close()

		connClosed := make(chan error, 1)
		go func() {
			connClosed <- liveClient.Wait()
		}()

		if err := svc.RevokeGrant(ctx, signSessID, signGrantID, "approver-1", nil); err != nil {
			t.Fatalf("RevokeGrant: %v", err)
		}

		select {
		case <-connClosed:
		case <-time.After(3 * time.Second):
			t.Fatalf("live sign@ connection was not closed after grant revocation")
		}

		if c, err := dialSign(certSigner); err != nil {
			t.Fatalf("dial sign@ after grant revocation: %v", err)
		} else {
			s, err := c.NewSession()
			if err != nil {
				_ = c.Close()
				t.Fatalf("NewSession after grant revocation: %v", err)
			}
			var stdout, stderr bytes.Buffer
			s.Stdin = bytes.NewReader(commitPayload)
			s.Stdout = &stdout
			s.Stderr = &stderr
			err = s.Run("sign")
			_ = s.Close()
			_ = c.Close()
			if err == nil || stdout.Len() != 0 || !strings.Contains(stderr.String(), "gw request sign:commit") {
				t.Fatalf("sign after grant revocation: err=%v stdout=%q stderr=%q", err, stdout.String(), stderr.String())
			}
		}
	})

	// Wait for all server goroutines to finish flushing audit logs before inspecting them.
	_ = sshSrv.Close()

	// 6. Audit logs contain session, grant, payload_bytes, payload_sha256, and NO secrets or payload bytes.
	logs := logBuf.String()
	for _, want := range []string{
		`"msg":"commit_signed"`,
		fmt.Sprintf(`"payload_bytes":%d`, len(commitPayload)),
		`"payload_sha256":"` + wantPayloadSHA256 + `"`,
		`"grant":"gr_`,
		`"tree":"4b825dc642cb6eb9a060e54bf8d69288fbee4904"`,
	} {
		if !strings.Contains(logs, want) {
			t.Errorf("audit log missing %s", want)
		}
	}
	for _, secret := range []string{
		payloadCanary,
		"BEGIN OPENSSH PRIVATE KEY",
		"BEGIN SSH SIGNATURE",
		ownerSignPrivPEM,
		gwHostPrivPEM,
		gwCAPrivPEM,
	} {
		if strings.Contains(logs, secret) {
			t.Errorf("audit log leaked sensitive content")
		}
	}
}

func TestSSHSignRefusedWithoutSigningKeyConfigured(t *testing.T) {
	gwHostPrivPEM, _ := sshtest.GenerateEd25519KeyPair(t)
	gwCAPrivPEM, _ := sshtest.GenerateEd25519KeyPair(t)

	log := auditlog.New(&bytes.Buffer{}, 100)
	cfg := &config.Config{
		Instance: "gw1",
		SSH: sshpolicy.SSHConfig{
			Addr:    "127.0.0.1:0",
			HostKey: gwHostPrivPEM,
			CAKey:   gwCAPrivPEM,
		},
		StatusPage: config.StatusPageConfig{
			Addr:    "127.0.0.1:8444",
			Cert:    "/tmp/status.crt",
			Key:     "/tmp/status.key",
			BaseURL: "https://ui.example.internal",
		},
		IDP: config.IDPConfig{
			Issuer:   "https://idp.example.com",
			ClientID: "gateway-gw1",
		},
		Clients: map[string]config.ClientConfig{
			"test-agent": {TokenHash: config.HashClientToken("gwc_sshgw_sign_e2e_token_0123456789abcdef")},
		},
		CredentialGroups: map[string][]string{
			"sign-auto": {"sign:commit"},
		},
		Access: map[string]*config.AccessEntry{
			"sign-auto": {None: true},
		},
		Lifetimes: config.LifetimesConfig{
			Access: config.Duration(time.Hour),
		},
		// Signing.Key intentionally empty.
		LoadedAt: time.Now().UTC(),
	}

	svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	sshSrv, err := sshgw.NewServer(sshgw.Config{
		HostKeyPEM: gwHostPrivPEM,
		CAKeyPEM:   gwCAPrivPEM,
	}, svc, log)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = sshSrv.Serve(ln) }()
	defer sshSrv.Close()

	ctx := context.Background()
	identity := newEnrolledIdentity(t, svc)
	reqRes, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{Identity: identity,
		Pairs: []credservice.PairInput{{Permission: "sign:commit"}},
	})
	if err != nil || !reqRes.GrantedImmediately {
		t.Fatalf("auto-grant sign:commit failed: res=%+v err=%v", reqRes, err)
	}

	agentPrivPEM, agentPubAuth := sshtest.GenerateEd25519KeyPair(t)
	agentSigner, _ := ssh.ParsePrivateKey([]byte(agentPrivPEM))
	certRes, err := svc.IssueSSHCertificate(ctx, identity, agentPubAuth)
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(certRes.Certificate))
	if err != nil {
		t.Fatal(err)
	}
	certSigner, err := ssh.NewCertSigner(pub.(*ssh.Certificate), agentSigner)
	if err != nil {
		t.Fatal(err)
	}

	if c, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{
		Config:          ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
		User:            "sign",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(certSigner)},
		HostKeyCallback: ssh.FixedHostKey(sshSrv.HostPublicKey()),
		Timeout:         5 * time.Second,
	}); err == nil {
		_ = c.Close()
		t.Fatalf("expected sign@ to be refused when signing.key is not configured")
	}
}

func TestSSHSignClosesAndRefusesOnGrantExpiry(t *testing.T) {
	gwHostPrivPEM, _ := sshtest.GenerateEd25519KeyPair(t)
	gwCAPrivPEM, _ := sshtest.GenerateEd25519KeyPair(t)
	ownerSignPrivPEM, _ := sshtest.GenerateEd25519KeyPair(t)

	log := auditlog.New(&bytes.Buffer{}, 100)
	cfg := &config.Config{
		Instance: "gw1",
		SSH: sshpolicy.SSHConfig{
			Addr:    "127.0.0.1:0",
			HostKey: gwHostPrivPEM,
			CAKey:   gwCAPrivPEM,
		},
		StatusPage: config.StatusPageConfig{
			Addr:    "127.0.0.1:8444",
			Cert:    "/tmp/status.crt",
			Key:     "/tmp/status.key",
			BaseURL: "https://ui.example.internal",
		},
		IDP: config.IDPConfig{
			Issuer:   "https://idp.example.com",
			ClientID: "gateway-gw1",
		},
		Clients: map[string]config.ClientConfig{
			"test-agent": {TokenHash: config.HashClientToken("gwc_sshgw_sign_e2e_token_0123456789abcdef")},
		},
		CredentialGroups: map[string][]string{
			"sign-auto": {"sign:commit"},
		},
		Access: map[string]*config.AccessEntry{
			"sign-auto": {None: true},
		},
		Lifetimes: config.LifetimesConfig{
			Access: config.Duration(400 * time.Millisecond),
		},
		Signing: sshpolicy.SigningConfig{
			Key: ownerSignPrivPEM,
		},
		LoadedAt: time.Now().UTC(),
	}

	svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	sshSrv, err := sshgw.NewServer(sshgw.Config{
		HostKeyPEM:      gwHostPrivPEM,
		CAKeyPEM:        gwCAPrivPEM,
		RecheckInterval: 100 * time.Millisecond,
	}, svc, log)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = sshSrv.Serve(ln) }()
	defer sshSrv.Close()

	ctx := context.Background()
	identity := newEnrolledIdentity(t, svc)
	reqRes, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{Identity: identity,
		Pairs: []credservice.PairInput{{Permission: "sign:commit"}},
	})
	if err != nil || !reqRes.GrantedImmediately {
		t.Fatalf("auto-grant sign:commit failed: res=%+v err=%v", reqRes, err)
	}

	agentPrivPEM, agentPubAuth := sshtest.GenerateEd25519KeyPair(t)
	agentSigner, _ := ssh.ParsePrivateKey([]byte(agentPrivPEM))
	certRes, err := svc.IssueSSHCertificate(ctx, identity, agentPubAuth)
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(certRes.Certificate))
	if err != nil {
		t.Fatal(err)
	}
	certSigner, err := ssh.NewCertSigner(pub.(*ssh.Certificate), agentSigner)
	if err != nil {
		t.Fatal(err)
	}

	dial := func() (*ssh.Client, error) {
		return ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{
			Config:          ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
			User:            "sign",
			Auth:            []ssh.AuthMethod{ssh.PublicKeys(certSigner)},
			HostKeyCallback: ssh.FixedHostKey(sshSrv.HostPublicKey()),
			Timeout:         5 * time.Second,
		})
	}

	client, err := dial()
	if err != nil {
		t.Fatalf("initial sign@ dial failed: %v", err)
	}
	defer client.Close()

	connClosed := make(chan error, 1)
	go func() { connClosed <- client.Wait() }()

	select {
	case <-connClosed:
	case <-time.After(3 * time.Second):
		t.Fatalf("live sign@ connection was not closed after grant expired")
	}

	if c, err := dial(); err != nil {
		t.Fatalf("dial sign@ after grant expiry: %v", err)
	} else {
		s, err := c.NewSession()
		if err != nil {
			_ = c.Close()
			t.Fatalf("NewSession after grant expiry: %v", err)
		}
		var stdout, stderr bytes.Buffer
		s.Stdin = strings.NewReader("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n")
		s.Stdout = &stdout
		s.Stderr = &stderr
		err = s.Run("sign")
		_ = s.Close()
		_ = c.Close()
		if err == nil || stdout.Len() != 0 || !strings.Contains(stderr.String(), "gw request sign:commit") {
			t.Fatalf("sign after grant expiry: err=%v stdout=%q stderr=%q", err, stdout.String(), stderr.String())
		}
	}
}
