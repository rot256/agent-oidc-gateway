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
	"io"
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
	"github.com/rot256/agent-oidc-gateway/internal/secret"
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
			HostKey: secret.New(gwHostPrivPEM),
			CAKey:   secret.New(gwCAPrivPEM),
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
			"github-read": {"github:contents:read acme/*"},
		},
		Access: map[string]*config.AccessEntry{
			config.BuiltinPermSessions: {Principals: []string{"user:approver-1"}},
			config.BuiltinPermRevoke:   {Principals: []string{"user:approver-1"}},
			"signing":                  {Principals: []string{"user:approver-1"}},
			"github-read":              {Principals: []string{"user:approver-1"}},
		},
		Lifetimes: config.LifetimesConfig{
			LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(12 * time.Hour))},
		},
		Signing: sshpolicy.SigningConfig{
			Key: secret.New(ownerSignPrivPEM),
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
	//    exec admission with the exact gw add hint on stderr.
	t.Run("without_sign_grant_refused", func(t *testing.T) {
		identity := newEnrolledIdentity(t, svc)
		outNoSign, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{Identity: identity, Pairs: []credservice.PairInput{
			{Permission: "github:contents:read", Target: "acme/widgets"},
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
		if !strings.Contains(stderr.String(), "gw add 'sign:commit'") {
			t.Errorf("sign without grant stderr = %q, want gw add 'sign:commit'", stderr.String())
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

		// Start an active commit signing operation so its grant watch is live,
		// then revoke sign:commit and verify the operation aborts immediately
		// while follow-up commit signing fails on both existing and fresh conns.
		active, err := liveClient.NewSession()
		if err != nil {
			t.Fatalf("active NewSession: %v", err)
		}
		defer active.Close()
		pr, pw := io.Pipe()
		defer pw.Close()
		var activeOut bytes.Buffer
		active.Stdin = pr
		active.Stdout = &activeOut
		if err := active.Start("sign"); err != nil {
			t.Fatalf("start sign: %v", err)
		}
		activeDone := make(chan error, 1)
		go func() { activeDone <- active.Wait() }()

		if err := svc.RevokeGrant(ctx, signSessID, signGrantID, "approver-1", nil); err != nil {
			t.Fatalf("RevokeGrant: %v", err)
		}

		select {
		case err := <-activeDone:
			if err == nil || activeOut.Len() != 0 {
				t.Fatalf("active sign after grant revocation: err=%v stdout=%q", err, activeOut.String())
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("active sign channel was not aborted after grant revocation")
		}

		checkRefused := func(c *ssh.Client, label string) {
			s, err := c.NewSession()
			if err != nil {
				t.Fatalf("%s NewSession after grant revocation: %v", label, err)
			}
			var stdout, stderr bytes.Buffer
			s.Stdin = bytes.NewReader(commitPayload)
			s.Stdout = &stdout
			s.Stderr = &stderr
			err = s.Run("sign")
			_ = s.Close()
			if err == nil || stdout.Len() != 0 || !strings.Contains(stderr.String(), "gw add 'sign:commit'") {
				t.Fatalf("%s sign after grant revocation: err=%v stdout=%q stderr=%q", label, err, stdout.String(), stderr.String())
			}
		}
		checkRefused(liveClient, "existing sign@")
		if c, err := dialSign(certSigner); err != nil {
			t.Fatalf("dial sign@ after grant revocation: %v", err)
		} else {
			checkRefused(c, "fresh sign@")
			_ = c.Close()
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
	} {
		if !strings.Contains(logs, want) {
			t.Errorf("audit log missing %s", want)
		}
	}
	for _, secret := range []string{
		payloadCanary,
		`"tree"`,
		`"parents"`,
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
			HostKey: secret.New(gwHostPrivPEM),
			CAKey:   secret.New(gwCAPrivPEM),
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
			LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(time.Hour))},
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
	reqRes, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{Lifetime: "default", Identity: identity,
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

func TestSSHTagSigningEndToEnd(t *testing.T) {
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
			testSSHTagSigningEndToEnd(t, ownerKey)
		})
	}
}

func testSSHTagSigningEndToEnd(t *testing.T, ownerKey crypto.Signer) {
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
			HostKey: secret.New(gwHostPrivPEM),
			CAKey:   secret.New(gwCAPrivPEM),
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
			"test-agent": {TokenHash: config.HashClientToken("gwc_sshgw_sign_tag_e2e_token_0123456789abc")},
		},
		CredentialGroups: map[string][]string{
			"sign-commit": {"sign:commit"},
			"sign-tag":    {"sign:tag"},
		},
		Access: map[string]*config.AccessEntry{
			config.BuiltinPermSessions: {Principals: []string{"user:approver-1"}},
			config.BuiltinPermRevoke:   {Principals: []string{"user:approver-1"}},
			"sign-commit":              {Principals: []string{"user:approver-1"}},
			"sign-tag":                 {Principals: []string{"user:approver-1"}},
		},
		Lifetimes: config.LifetimesConfig{
			LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(12 * time.Hour))},
		},
		Signing: sshpolicy.SigningConfig{
			Key: secret.New(ownerSignPrivPEM),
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
	go func() { _ = sshSrv.Serve(sshLn) }()
	defer sshSrv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	httpClient := statusTS.Client()
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	uiCookie := statusui.SignIn(t, httpClient, statusTS.URL, uiAuth, idp.User{Sub: "approver-1", Username: "approver-1"})

	issueCert := func(identity credservice.Identity) ssh.Signer {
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
		return certSigner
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

	// Build a real git repository so we can verify the resulting signed tag with `git verify-tag`.
	tmpDir := t.TempDir()
	repoDir := filepath.Join(tmpDir, "repo")
	allowedSigners := filepath.Join(tmpDir, "allowed_signers")
	if err := os.WriteFile(allowedSigners, []byte("alice@example.com "+ownerSignPubAuth+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit := func(stdin []byte, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repoDir
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			"HOME=" + tmpDir,
			"GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_AUTHOR_NAME=Alice Example",
			"GIT_AUTHOR_EMAIL=alice@example.com",
			"GIT_COMMITTER_NAME=Alice Example",
			"GIT_COMMITTER_EMAIL=alice@example.com",
		}
		if stdin != nil {
			cmd.Stdin = bytes.NewReader(stdin)
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	if err := os.Mkdir(repoDir, 0o700); err != nil {
		t.Fatal(err)
	}
	runGit(nil, "init", "-q")
	runGit(nil, "commit", "--allow-empty", "--no-gpg-sign", "-q", "-m", "initial commit")
	headOID := runGit(nil, "rev-parse", "HEAD")

	const canaryTagName = "v1.0.0-canary-tag"
	const canaryMessage = "SENSITIVE_TAG_PAYLOAD_CANARY_DO_NOT_LOG_4a5b6c"
	tagPayload := []byte("object " + headOID + "\n" +
		"type commit\n" +
		"tag " + canaryTagName + "\n" +
		"tagger Alice Example <alice@example.com> 1700000000 +0000\n\n" +
		canaryMessage + "\n")
	commitPayload := []byte("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n" +
		"author Alice Example <alice@example.com> 1700000000 +0000\n" +
		"committer Alice Example <alice@example.com> 1700000000 +0000\n\n" +
		"commit msg\n")
	payloadSum := sha256.Sum256(tagPayload)
	wantPayloadSHA256 := hex.EncodeToString(payloadSum[:])

	// 1. Identity with ONLY sign:commit cannot sign a tag via sign-tag or sign.
	t.Run("commit_grant_cannot_sign_tag", func(t *testing.T) {
		id := newEnrolledIdentity(t, svc)
		reqOut, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{
			Identity: id,
			Pairs:    []credservice.PairInput{{Permission: "sign:commit"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		statusui.Approve(t, httpClient, statusTS.URL, uiCookie, reqOut.RequestID)
		c, err := dialSign(issueCert(id))
		if err != nil {
			t.Fatalf("dial sign@: %v", err)
		}
		defer c.Close()

		// sign-tag fails missing sign:tag grant.
		s1, err := c.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		var out1, err1 bytes.Buffer
		s1.Stdin = bytes.NewReader(tagPayload)
		s1.Stdout = &out1
		s1.Stderr = &err1
		err = s1.Run("sign-tag")
		_ = s1.Close()
		if err == nil || out1.Len() != 0 ||
			!strings.Contains(err1.String(), "gw add 'sign:tag'") ||
			!strings.Contains(err1.String(), "--no-sign") ||
			!strings.Contains(err1.String(), "tag.gpgSign=false") {
			t.Fatalf("sign-tag with sign:commit only: err=%v out=%q stderr=%q", err, out1.String(), err1.String())
		}

		// sign rejects tag payload.
		s2, err := c.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		var out2, err2 bytes.Buffer
		s2.Stdin = bytes.NewReader(tagPayload)
		s2.Stdout = &out2
		s2.Stderr = &err2
		err = s2.Run("sign")
		_ = s2.Close()
		if err == nil || out2.Len() != 0 || !strings.Contains(err2.String(), "invalid unsigned git commit payload") {
			t.Fatalf("sign(tagPayload) with sign:commit: err=%v out=%q stderr=%q", err, out2.String(), err2.String())
		}
	})

	// 2. Identity with ONLY sign:tag signs tags verifiable with git verify-tag,
	//    and cannot sign commits.
	tagIdentity := newEnrolledIdentity(t, svc)
	reqOut, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{
		Identity: tagIdentity,
		Pairs:    []credservice.PairInput{{Permission: "sign:tag"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	statusui.Approve(t, httpClient, statusTS.URL, uiCookie, reqOut.RequestID)
	tagCert := issueCert(tagIdentity)
	client, err := dialSign(tagCert)
	if err != nil {
		t.Fatalf("dial sign@: %v", err)
	}
	defer client.Close()

	t.Run("tag_grant_cannot_sign_commit", func(t *testing.T) {
		// sign fails missing sign:commit grant.
		s1, err := client.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		var out1, err1 bytes.Buffer
		s1.Stdin = bytes.NewReader(commitPayload)
		s1.Stdout = &out1
		s1.Stderr = &err1
		err = s1.Run("sign")
		_ = s1.Close()
		if err == nil || out1.Len() != 0 ||
			!strings.Contains(err1.String(), "gw add 'sign:commit'") ||
			!strings.Contains(err1.String(), "--no-gpg-sign") ||
			!strings.Contains(err1.String(), "commit.gpgSign=false") {
			t.Fatalf("sign with sign:tag only: err=%v out=%q stderr=%q", err, out1.String(), err1.String())
		}

		// sign-tag rejects commit payload.
		s2, err := client.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		var out2, err2 bytes.Buffer
		s2.Stdin = bytes.NewReader(commitPayload)
		s2.Stdout = &out2
		s2.Stderr = &err2
		err = s2.Run("sign-tag")
		_ = s2.Close()
		if err == nil || out2.Len() != 0 || !strings.Contains(err2.String(), "invalid unsigned git tag payload") {
			t.Fatalf("sign-tag(commitPayload) with sign:tag: err=%v out=%q stderr=%q", err, out2.String(), err2.String())
		}
	})

	t.Run("sign_tag_and_verify_with_git_verify_tag", func(t *testing.T) {
		sess, err := client.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		defer sess.Close()
		var stdout, stderr bytes.Buffer
		sess.Stdin = bytes.NewReader(tagPayload)
		sess.Stdout = &stdout
		sess.Stderr = &stderr
		if err := sess.Run("sign-tag"); err != nil {
			t.Fatalf("exec sign-tag failed: %v (stderr=%q)", err, stderr.String())
		}
		sig := stdout.String()
		if !strings.HasPrefix(sig, "-----BEGIN SSH SIGNATURE-----\n") || !strings.HasSuffix(sig, "-----END SSH SIGNATURE-----\n") {
			t.Fatalf("unexpected SSHSIG armor:\n%s", sig)
		}

		// Verify with ssh-keygen -Y verify -n git.
		sigFile := filepath.Join(tmpDir, "tag.sig")
		if err := os.WriteFile(sigFile, []byte(sig), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("ssh-keygen", "-Y", "verify",
			"-f", allowedSigners,
			"-I", "alice@example.com",
			"-n", "git",
			"-s", sigFile,
		)
		cmd.Stdin = bytes.NewReader(tagPayload)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen -Y verify failed: %v\n%s", err, string(out))
		}

		// Materialize the signed tag object in git and verify with `git verify-tag`.
		signedObj := append(bytes.Clone(tagPayload), []byte(sig)...)
		tagOID := runGit(signedObj, "mktag")
		runGit(nil, "update-ref", "refs/tags/"+canaryTagName, tagOID)
		verifyOut := runGit(nil, "-c", "gpg.format=ssh", "-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "verify-tag", canaryTagName)
		if !strings.Contains(verifyOut, `Good "git" signature for alice@example.com`) {
			t.Fatalf("git verify-tag output = %q, want Good \"git\" signature", verifyOut)
		}
	})

	t.Run("wrong_tagger_refused", func(t *testing.T) {
		sess, err := client.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		defer sess.Close()
		var stdout, stderr bytes.Buffer
		sess.Stdin = bytes.NewReader(bytes.Replace(tagPayload, []byte("tagger Alice Example"), []byte("tagger Another Person"), 1))
		sess.Stdout = &stdout
		sess.Stderr = &stderr
		err = sess.Run("sign-tag")
		if err == nil || stdout.Len() != 0 {
			t.Fatalf("wrong tagger: stdout=%d err=%v", stdout.Len(), err)
		}
		for _, want := range []string{
			"tagger does not match configured commit identity",
			"Alice Example",
			"alice@example.com",
			"user.name",
			"user.email",
			"--no-sign",
		} {
			if !strings.Contains(stderr.String(), want) {
				t.Fatalf("wrong tagger stderr = %q, missing %q", stderr.String(), want)
			}
		}
	})

	t.Run("revoked_tag_grant_aborts_operation", func(t *testing.T) {
		snap, err := svc.StatusSnapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var signSessID, signGrantID string
		for _, sv := range snap.Sessions {
			for _, g := range sv.Grants {
				for _, p := range g.Pairs {
					if p.Permission == sshpolicy.PermSignTag {
						signSessID = sv.ID
						signGrantID = g.ID
					}
				}
			}
		}
		if signSessID == "" || signGrantID == "" {
			t.Fatal("could not find sign:tag grant in status snapshot")
		}
		liveClient, err := dialSign(tagCert)
		if err != nil {
			t.Fatal(err)
		}
		defer liveClient.Close()
		active, err := liveClient.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		defer active.Close()
		pr, pw := io.Pipe()
		defer pw.Close()
		var activeOut bytes.Buffer
		active.Stdin = pr
		active.Stdout = &activeOut
		if err := active.Start("sign-tag"); err != nil {
			t.Fatalf("start sign-tag: %v", err)
		}
		activeDone := make(chan error, 1)
		go func() { activeDone <- active.Wait() }()

		if err := svc.RevokeGrant(ctx, signSessID, signGrantID, "approver-1", nil); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-activeDone:
			if err == nil || activeOut.Len() != 0 {
				t.Fatalf("active sign-tag after revoke: err=%v stdout=%q", err, activeOut.String())
			}
		case <-time.After(3 * time.Second):
			t.Fatal("active sign-tag channel was not aborted after sign:tag grant revocation")
		}

		checkRefused := func(c *ssh.Client, label string) {
			s, err := c.NewSession()
			if err != nil {
				t.Fatalf("%s NewSession: %v", label, err)
			}
			defer s.Close()
			var stdout, stderr bytes.Buffer
			s.Stdin = bytes.NewReader(tagPayload)
			s.Stdout = &stdout
			s.Stderr = &stderr
			if err := s.Run("sign-tag"); err == nil || stdout.Len() != 0 || !strings.Contains(stderr.String(), "gw add 'sign:tag'") {
				t.Fatalf("%s sign-tag after revoke: err=%v stdout=%q stderr=%q", label, err, stdout.String(), stderr.String())
			}
		}
		checkRefused(liveClient, "existing sign@")

		c, err := dialSign(tagCert)
		if err != nil {
			t.Fatalf("dial sign@ after revoke: %v", err)
		}
		defer c.Close()
		checkRefused(c, "fresh sign@")
	})

	_ = sshSrv.Close()

	logs := logBuf.String()
	for _, want := range []string{
		`"msg":"tag_signed"`,
		`"object_type":"commit"`,
		fmt.Sprintf(`"payload_bytes":%d`, len(tagPayload)),
		`"payload_sha256":"` + wantPayloadSHA256 + `"`,
		`"grant":"gr_`,
	} {
		if !strings.Contains(logs, want) {
			t.Errorf("audit log missing %s", want)
		}
	}
	for _, forbidden := range []string{
		canaryTagName,
		canaryMessage,
		headOID,
		"BEGIN OPENSSH PRIVATE KEY",
		"BEGIN SSH SIGNATURE",
		ownerSignPrivPEM,
		gwHostPrivPEM,
		gwCAPrivPEM,
	} {
		if strings.Contains(logs, forbidden) {
			t.Errorf("audit log leaked sensitive or unconfirmed caller content: %q", forbidden)
		}
	}
}

func TestSSHSigningPermissionIsolationAndStandingAudit(t *testing.T) {
	newHarness := func(t *testing.T, commitStanding, tagStanding, allowTag bool) (
		svc *credservice.Manager,
		sshSrv *sshgw.Server,
		sshAddr string,
		statusURL string,
		httpClient *http.Client,
		uiCookie *http.Cookie,
		logBuf *sshtest.SyncBuffer,
	) {
		t.Helper()
		gwHostPrivPEM, _ := sshtest.GenerateEd25519KeyPair(t)
		gwCAPrivPEM, _ := sshtest.GenerateEd25519KeyPair(t)
		ownerSignPrivPEM, _ := sshtest.GenerateEd25519KeyPair(t)

		logBuf = &sshtest.SyncBuffer{}
		log := auditlog.New(logBuf, 500)
		uiAuth := &statusui.Auth{}

		groups := map[string][]string{
			"sign-commit": {"sign:commit"},
		}
		access := map[string]*config.AccessEntry{
			config.BuiltinPermSessions: {Principals: []string{"user:approver-1"}},
			config.BuiltinPermRevoke:   {Principals: []string{"user:approver-1"}},
			"sign-commit":              {Principals: []string{"user:approver-1"}},
		}
		if commitStanding {
			access["sign-commit"] = &config.AccessEntry{None: true}
		}
		if allowTag {
			groups["sign-tag"] = []string{"sign:tag"}
			if tagStanding {
				access["sign-tag"] = &config.AccessEntry{None: true}
			} else {
				access["sign-tag"] = &config.AccessEntry{Principals: []string{"user:approver-1"}}
			}
		}

		cfg := &config.Config{
			Instance: "gw1",
			SSH: sshpolicy.SSHConfig{
				Addr:    "127.0.0.1:0",
				HostKey: secret.New(gwHostPrivPEM),
				CAKey:   secret.New(gwCAPrivPEM),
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
				"test-agent": {TokenHash: config.HashClientToken("gwc_sshgw_sign_iso_token_0123456789abcdef")},
			},
			CredentialGroups: groups,
			Access:           access,
			Lifetimes: config.LifetimesConfig{
				LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(12 * time.Hour))},
			},
			Signing: sshpolicy.SigningConfig{
				Key: secret.New(ownerSignPrivPEM),
			},
			GitHub: githubpolicy.GitHubConfig{
				Identity: githubpolicy.GitIdentity{Name: "Alice Example", Email: "alice@example.com"},
			},
			LoadedAt: time.Now().UTC(),
		}

		var err error
		svc, err = credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
		if err != nil {
			t.Fatalf("NewUnlocked: %v", err)
		}
		t.Cleanup(func() { _ = svc.Close() })

		statusTS := httptest.NewTLSServer(statuspage.NewHandler(svc, uiAuth, log, "gw1"))
		t.Cleanup(statusTS.Close)

		sshSrv, err = sshgw.NewServer(sshgw.Config{
			HostKeyPEM: gwHostPrivPEM,
			CAKeyPEM:   gwCAPrivPEM,
		}, svc, log)
		if err != nil {
			t.Fatalf("sshgw.NewServer: %v", err)
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen ssh: %v", err)
		}
		go func() { _ = sshSrv.Serve(ln) }()
		t.Cleanup(func() { _ = sshSrv.Close() })

		httpClient = statusTS.Client()
		httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		uiCookie = statusui.SignIn(t, httpClient, statusTS.URL, uiAuth, idp.User{Sub: "approver-1", Username: "approver-1"})
		return svc, sshSrv, ln.Addr().String(), statusTS.URL, httpClient, uiCookie, logBuf
	}

	dialFor := func(t *testing.T, ctx context.Context, svc *credservice.Manager, sshSrv *sshgw.Server, sshAddr string, id credservice.Identity) *ssh.Client {
		t.Helper()
		agentPrivPEM, agentPubAuth := sshtest.GenerateEd25519KeyPair(t)
		agentSigner, err := ssh.ParsePrivateKey([]byte(agentPrivPEM))
		if err != nil {
			t.Fatal(err)
		}
		certOut, err := svc.IssueSSHCertificate(ctx, id, agentPubAuth)
		if err != nil {
			t.Fatal(err)
		}
		parsedPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(certOut.Certificate))
		if err != nil {
			t.Fatal(err)
		}
		certSigner, err := ssh.NewCertSigner(parsedPub.(*ssh.Certificate), agentSigner)
		if err != nil {
			t.Fatal(err)
		}
		c, err := ssh.Dial("tcp", sshAddr, &ssh.ClientConfig{
			Config:          ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
			User:            "sign",
			Auth:            []ssh.AuthMethod{ssh.PublicKeys(certSigner)},
			HostKeyCallback: ssh.FixedHostKey(sshSrv.HostPublicKey()),
			Timeout:         5 * time.Second,
		})
		if err != nil {
			t.Fatalf("dial sign@: %v", err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}

	findGrant := func(t *testing.T, ctx context.Context, svc *credservice.Manager, perm string) (string, string) {
		t.Helper()
		snap, err := svc.StatusSnapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, sv := range snap.Sessions {
			for _, g := range sv.Grants {
				for _, p := range g.Pairs {
					if p.Permission == perm {
						return sv.ID, g.ID
					}
				}
			}
		}
		t.Fatalf("grant for %s not found in status snapshot", perm)
		return "", ""
	}

	commitPayload := []byte("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n" +
		"author Alice Example <alice@example.com> 1700000000 +0000\n" +
		"committer Alice Example <alice@example.com> 1700000000 +0000\n\n" +
		"commit msg\n")
	tagPayload := []byte("object 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n" +
		"type commit\n" +
		"tag v1.0.0\n" +
		"tagger Alice Example <alice@example.com> 1700000000 +0000\n\n" +
		"tag msg\n")

	for _, tc := range []struct {
		name       string
		cmd        string
		payload    []byte
		revokePerm string
	}{
		{"revoke_commit_does_not_interrupt_tag_signing", "sign-tag", tagPayload, sshpolicy.PermSignCommit},
		{"revoke_tag_does_not_interrupt_commit_signing", "sign", commitPayload, sshpolicy.PermSignTag},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			svc, sshSrv, sshAddr, statusURL, httpClient, uiCookie, _ := newHarness(t, false, false, true)
			id := newEnrolledIdentity(t, svc)

			for _, perm := range []string{sshpolicy.PermSignCommit, sshpolicy.PermSignTag} {
				reqOut, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{
					Identity: id,
					Pairs:    []credservice.PairInput{{Permission: perm}},
				})
				if err != nil {
					t.Fatal(err)
				}
				statusui.Approve(t, httpClient, statusURL, uiCookie, reqOut.RequestID)
			}

			client := dialFor(t, ctx, svc, sshSrv, sshAddr, id)
			sess, err := client.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			defer sess.Close()
			pr, pw := io.Pipe()
			var stdout, stderr bytes.Buffer
			sess.Stdin = pr
			sess.Stdout = &stdout
			sess.Stderr = &stderr
			if err := sess.Start(tc.cmd); err != nil {
				t.Fatalf("start %s: %v", tc.cmd, err)
			}

			// Revoke the unrelated permission while the signing command is live.
			sessID, grantID := findGrant(t, ctx, svc, tc.revokePerm)
			if err := svc.RevokeGrant(ctx, sessID, grantID, "approver-1", nil); err != nil {
				t.Fatalf("RevokeGrant(%s): %v", tc.revokePerm, err)
			}

			// Complete stdin and verify the active signing operation succeeds.
			if _, err := pw.Write(tc.payload); err != nil {
				t.Fatalf("write payload after revoking %s: %v", tc.revokePerm, err)
			}
			if err := pw.Close(); err != nil {
				t.Fatal(err)
			}
			if err := sess.Wait(); err != nil {
				t.Fatalf("unrelated revocation of %s interrupted %s: %v (stderr=%q)", tc.revokePerm, tc.cmd, err, stderr.String())
			}
			if !strings.HasPrefix(stdout.String(), "-----BEGIN SSH SIGNATURE-----\n") {
				t.Fatalf("%s stdout missing SSHSIG: %q", tc.cmd, stdout.String())
			}

			// A follow-up signing command on the same connection still works.
			sess2, err := client.NewSession()
			if err != nil {
				t.Fatalf("second NewSession after unrelated revocation: %v", err)
			}
			defer sess2.Close()
			sess2.Stdin = bytes.NewReader(tc.payload)
			out2, err := sess2.Output(tc.cmd)
			if err != nil || !strings.HasPrefix(string(out2), "-----BEGIN SSH SIGNATURE-----\n") {
				t.Fatalf("follow-up %s failed: err=%v out=%q", tc.cmd, err, string(out2))
			}
		})
	}

	// Reused connection: finish one signing operation, start the other kind on
	// the same SSH connection, and revoke the first operation's grant while the
	// second operation is live. Both directions must complete without interruption.
	for _, tc := range []struct {
		name           string
		firstCmd       string
		firstPayload   []byte
		secondCmd      string
		secondPayload  []byte
		revokePerm     string
		wantDeniedHint string
	}{
		{
			name:           "reused_conn_commit_then_tag_revoke_commit",
			firstCmd:       "sign",
			firstPayload:   commitPayload,
			secondCmd:      "sign-tag",
			secondPayload:  tagPayload,
			revokePerm:     sshpolicy.PermSignCommit,
			wantDeniedHint: "gw add 'sign:commit'",
		},
		{
			name:           "reused_conn_tag_then_commit_revoke_tag",
			firstCmd:       "sign-tag",
			firstPayload:   tagPayload,
			secondCmd:      "sign",
			secondPayload:  commitPayload,
			revokePerm:     sshpolicy.PermSignTag,
			wantDeniedHint: "gw add 'sign:tag'",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			svc, sshSrv, sshAddr, statusURL, httpClient, uiCookie, _ := newHarness(t, false, false, true)
			id := newEnrolledIdentity(t, svc)

			for _, perm := range []string{sshpolicy.PermSignCommit, sshpolicy.PermSignTag} {
				reqOut, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{
					Identity: id,
					Pairs:    []credservice.PairInput{{Permission: perm}},
				})
				if err != nil {
					t.Fatal(err)
				}
				statusui.Approve(t, httpClient, statusURL, uiCookie, reqOut.RequestID)
			}

			client := dialFor(t, ctx, svc, sshSrv, sshAddr, id)

			// 1. Complete the first signing operation on the connection.
			firstSess, err := client.NewSession()
			if err != nil {
				t.Fatalf("first NewSession: %v", err)
			}
			firstSess.Stdin = bytes.NewReader(tc.firstPayload)
			firstOut, err := firstSess.Output(tc.firstCmd)
			_ = firstSess.Close()
			if err != nil || !strings.HasPrefix(string(firstOut), "-----BEGIN SSH SIGNATURE-----\n") {
				t.Fatalf("first %s failed: err=%v out=%q", tc.firstCmd, err, string(firstOut))
			}

			// 2. Start the second kind of signing operation on the same connection.
			secondSess, err := client.NewSession()
			if err != nil {
				t.Fatalf("second NewSession: %v", err)
			}
			defer secondSess.Close()
			pr, pw := io.Pipe()
			var stdout, stderr bytes.Buffer
			secondSess.Stdin = pr
			secondSess.Stdout = &stdout
			secondSess.Stderr = &stderr
			if err := secondSess.Start(tc.secondCmd); err != nil {
				t.Fatalf("start %s: %v", tc.secondCmd, err)
			}

			// 3. Revoke the already-used grant while the second operation waits for stdin.
			sessID, grantID := findGrant(t, ctx, svc, tc.revokePerm)
			if err := svc.RevokeGrant(ctx, sessID, grantID, "approver-1", nil); err != nil {
				t.Fatalf("RevokeGrant(%s): %v", tc.revokePerm, err)
			}

			// 4. Finish the second operation and assert it succeeds with a signature.
			if _, err := pw.Write(tc.secondPayload); err != nil {
				t.Fatalf("write %s payload after revoking %s: %v", tc.secondCmd, tc.revokePerm, err)
			}
			if err := pw.Close(); err != nil {
				t.Fatal(err)
			}
			if err := secondSess.Wait(); err != nil {
				t.Fatalf("revoking used %s interrupted following %s on reused connection: %v (stderr=%q)", tc.revokePerm, tc.secondCmd, err, stderr.String())
			}
			if !strings.HasPrefix(stdout.String(), "-----BEGIN SSH SIGNATURE-----\n") {
				t.Fatalf("%s stdout missing SSHSIG: %q", tc.secondCmd, stdout.String())
			}

			// 5. The still-live permission keeps working on the same connection,
			//    while the revoked permission is refused cleanly on that connection.
			stillLive, err := client.NewSession()
			if err != nil {
				t.Fatalf("follow-up live NewSession: %v", err)
			}
			stillLive.Stdin = bytes.NewReader(tc.secondPayload)
			liveOut, err := stillLive.Output(tc.secondCmd)
			_ = stillLive.Close()
			if err != nil || !strings.HasPrefix(string(liveOut), "-----BEGIN SSH SIGNATURE-----\n") {
				t.Fatalf("follow-up %s failed: err=%v out=%q", tc.secondCmd, err, string(liveOut))
			}

			revokedSess, err := client.NewSession()
			if err != nil {
				t.Fatalf("follow-up revoked NewSession: %v", err)
			}
			var revOut, revErr bytes.Buffer
			revokedSess.Stdin = bytes.NewReader(tc.firstPayload)
			revokedSess.Stdout = &revOut
			revokedSess.Stderr = &revErr
			err = revokedSess.Run(tc.firstCmd)
			_ = revokedSess.Close()
			if err == nil || revOut.Len() != 0 || !strings.Contains(revErr.String(), tc.wantDeniedHint) {
				t.Fatalf("revoked %s on reused conn: err=%v stdout=%q stderr=%q, want %q", tc.firstCmd, err, revOut.String(), revErr.String(), tc.wantDeniedHint)
			}
		})
	}

	// Multiplexed channels on one connection: revoking one grant immediately
	// aborts only the channel using that grant while the concurrent channel
	// using the other permission completes cleanly.
	for _, tc := range []struct {
		name        string
		abortCmd    string
		keepCmd     string
		keepPayload []byte
		revokePerm  string
	}{
		{
			name:        "multiplexed_revoke_commit_only_aborts_commit",
			abortCmd:    "sign",
			keepCmd:     "sign-tag",
			keepPayload: tagPayload,
			revokePerm:  sshpolicy.PermSignCommit,
		},
		{
			name:        "multiplexed_revoke_tag_only_aborts_tag",
			abortCmd:    "sign-tag",
			keepCmd:     "sign",
			keepPayload: commitPayload,
			revokePerm:  sshpolicy.PermSignTag,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			svc, sshSrv, sshAddr, statusURL, httpClient, uiCookie, _ := newHarness(t, false, false, true)
			id := newEnrolledIdentity(t, svc)

			for _, perm := range []string{sshpolicy.PermSignCommit, sshpolicy.PermSignTag} {
				reqOut, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{
					Identity: id,
					Pairs:    []credservice.PairInput{{Permission: perm}},
				})
				if err != nil {
					t.Fatal(err)
				}
				statusui.Approve(t, httpClient, statusURL, uiCookie, reqOut.RequestID)
			}

			client := dialFor(t, ctx, svc, sshSrv, sshAddr, id)

			abortSess, err := client.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			defer abortSess.Close()
			abortPR, abortPW := io.Pipe()
			defer abortPW.Close()
			var abortOut bytes.Buffer
			abortSess.Stdin = abortPR
			abortSess.Stdout = &abortOut
			if err := abortSess.Start(tc.abortCmd); err != nil {
				t.Fatalf("start %s: %v", tc.abortCmd, err)
			}
			abortDone := make(chan error, 1)
			go func() { abortDone <- abortSess.Wait() }()

			keepSess, err := client.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			defer keepSess.Close()
			keepPR, keepPW := io.Pipe()
			var keepOut, keepErr bytes.Buffer
			keepSess.Stdin = keepPR
			keepSess.Stdout = &keepOut
			keepSess.Stderr = &keepErr
			if err := keepSess.Start(tc.keepCmd); err != nil {
				t.Fatalf("start %s: %v", tc.keepCmd, err)
			}

			sessID, grantID := findGrant(t, ctx, svc, tc.revokePerm)
			if err := svc.RevokeGrant(ctx, sessID, grantID, "approver-1", nil); err != nil {
				t.Fatalf("RevokeGrant(%s): %v", tc.revokePerm, err)
			}

			select {
			case err := <-abortDone:
				if err == nil || abortOut.Len() != 0 {
					t.Fatalf("revoked %s channel: err=%v stdout=%q", tc.abortCmd, err, abortOut.String())
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("revoked %s channel did not terminate promptly", tc.abortCmd)
			}

			if _, err := keepPW.Write(tc.keepPayload); err != nil {
				t.Fatalf("write %s payload after revoking %s: %v", tc.keepCmd, tc.revokePerm, err)
			}
			if err := keepPW.Close(); err != nil {
				t.Fatal(err)
			}
			if err := keepSess.Wait(); err != nil {
				t.Fatalf("revoking %s interrupted multiplexed %s: %v (stderr=%q)", tc.revokePerm, tc.keepCmd, err, keepErr.String())
			}
			if !strings.HasPrefix(keepOut.String(), "-----BEGIN SSH SIGNATURE-----\n") {
				t.Fatalf("multiplexed %s missing SSHSIG: %q", tc.keepCmd, keepOut.String())
			}
		})
	}

	for _, tc := range []struct {
		name           string
		commitStanding bool
		tagStanding    bool
		approvePerm    string
		cmd            string
		payload        []byte
		wantEvent      string
		forbidStanding string
	}{
		{
			name:           "tag_only_does_not_record_standing_commit_access",
			commitStanding: true,
			tagStanding:    false,
			approvePerm:    sshpolicy.PermSignTag,
			cmd:            "sign-tag",
			payload:        tagPayload,
			wantEvent:      `"msg":"tag_signed"`,
			forbidStanding: sshpolicy.PermSignCommit,
		},
		{
			name:           "commit_only_does_not_record_standing_tag_access",
			commitStanding: false,
			tagStanding:    true,
			approvePerm:    sshpolicy.PermSignCommit,
			cmd:            "sign",
			payload:        commitPayload,
			wantEvent:      `"msg":"commit_signed"`,
			forbidStanding: sshpolicy.PermSignTag,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			svc, sshSrv, sshAddr, statusURL, httpClient, uiCookie, logBuf := newHarness(t, tc.commitStanding, tc.tagStanding, true)
			id := newEnrolledIdentity(t, svc)

			reqOut, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{
				Identity: id,
				Pairs:    []credservice.PairInput{{Permission: tc.approvePerm}},
			})
			if err != nil {
				t.Fatal(err)
			}
			statusui.Approve(t, httpClient, statusURL, uiCookie, reqOut.RequestID)

			client := dialFor(t, ctx, svc, sshSrv, sshAddr, id)
			sess, err := client.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			sess.Stdin = bytes.NewReader(tc.payload)
			out, err := sess.Output(tc.cmd)
			_ = sess.Close()
			if err != nil || !strings.HasPrefix(string(out), "-----BEGIN SSH SIGNATURE-----\n") {
				t.Fatalf("%s failed: err=%v out=%q", tc.cmd, err, string(out))
			}
			_ = client.Close()
			_ = sshSrv.Close()

			logs := logBuf.String()
			if !strings.Contains(logs, tc.wantEvent) {
				t.Fatalf("audit log missing %s:\n%s", tc.wantEvent, logs)
			}
			for line := range strings.SplitSeq(logs, "\n") {
				if strings.Contains(line, `"msg":"standing_access"`) && strings.Contains(line, tc.forbidStanding) {
					t.Fatalf("unrelated standing_access event logged for %s: %s", tc.forbidStanding, line)
				}
			}
		})
	}

	t.Run("policy_refused_sign_tag_stderr_omits_gw_add_and_names_no_sign", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		svc, sshSrv, sshAddr, _, _, _, _ := newHarness(t, false, false, false)
		id := newEnrolledIdentity(t, svc)

		client := dialFor(t, ctx, svc, sshSrv, sshAddr, id)
		sess, err := client.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		defer sess.Close()
		var stdout, stderr bytes.Buffer
		sess.Stdin = bytes.NewReader(tagPayload)
		sess.Stdout = &stdout
		sess.Stderr = &stderr
		err = sess.Run("sign-tag")
		if err == nil || stdout.Len() != 0 {
			t.Fatalf("policy-refused sign-tag: err=%v stdout=%q", err, stdout.String())
		}
		got := stderr.String()
		for _, want := range []string{
			"Bastion policy does not allow it: ask the human",
			"--no-sign",
			"tag.gpgSign=false",
		} {
			if !strings.Contains(got, want) {
				t.Fatalf("policy-refused sign-tag stderr = %q, missing %q", got, want)
			}
		}
		if strings.Contains(got, "gw add") {
			t.Fatalf("policy-refused sign-tag stderr must not name gw add: %q", got)
		}
	})
}
