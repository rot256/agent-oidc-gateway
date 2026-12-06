package sshgw_test

import (
	"bufio"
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

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/docs"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/mcpserver"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/statuspage"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

func systemSSHSupportsMLKEM() bool {
	out, err := exec.Command("ssh", "-Q", "kex").Output()
	if err != nil {
		return false
	}
	for line := range strings.SplitSeq(string(out), "\n") {
		if strings.TrimSpace(line) == ssh.KeyExchangeMLKEM768X25519 {
			return true
		}
	}
	return false
}

// TestSSHHelperProcess acts as an ML-KEM-capable SSH client subprocess for
// `git commit -S` tests on hosts whose system `ssh` binary predates OpenSSH 9.9.
func TestSSHHelperProcess(t *testing.T) {
	if os.Getenv("GW_TEST_SSH_HELPER") != "1" {
		return
	}
	args := os.Args
	idx := -1
	for i, a := range args {
		if a == "--" {
			idx = i + 1
			break
		}
	}
	if idx < 0 || idx >= len(args) {
		fmt.Fprintln(os.Stderr, "ssh helper: missing arguments after --")
		os.Exit(2)
	}
	os.Exit(runSSHHelper(args[idx:]))
}

func runSSHHelper(args []string) int {
	var cfgPath string
	var pos []string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-F":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "ssh helper: -F requires argument")
				return 2
			}
			cfgPath = args[i+1]
			i++
		case "-T":
			// ignore
		default:
			if strings.HasPrefix(args[i], "-") {
				continue
			}
			pos = append(pos, args[i])
		}
	}
	if cfgPath == "" || len(pos) < 2 {
		fmt.Fprintf(os.Stderr, "ssh helper: invalid args %v\n", args)
		return 2
	}
	userHost := pos[0]
	cmdStr := strings.Join(pos[1:], " ")
	userName, _, ok := strings.Cut(userHost, "@")
	if !ok || userName == "" {
		fmt.Fprintf(os.Stderr, "ssh helper: missing user in %q\n", userHost)
		return 2
	}

	opts, err := parseSimpleSSHConfig(cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ssh helper: parse config: %v\n", err)
		return 2
	}
	addr := net.JoinHostPort(opts["hostname"], opts["port"])

	privBytes, err := os.ReadFile(opts["identityfile"])
	if err != nil {
		fmt.Fprintf(os.Stderr, "ssh helper: read identity: %v\n", err)
		return 2
	}
	keySigner, err := ssh.ParsePrivateKey(privBytes)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ssh helper: parse identity: %v\n", err)
		return 2
	}
	certBytes, err := os.ReadFile(opts["certificatefile"])
	if err != nil {
		fmt.Fprintf(os.Stderr, "ssh helper: read cert: %v\n", err)
		return 2
	}
	certPub, _, _, _, err := ssh.ParseAuthorizedKey(certBytes)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ssh helper: parse cert: %v\n", err)
		return 2
	}
	certSigner, err := ssh.NewCertSigner(certPub.(*ssh.Certificate), keySigner)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ssh helper: NewCertSigner: %v\n", err)
		return 2
	}

	khBytes, err := os.ReadFile(opts["userknownhostsfile"])
	if err != nil {
		fmt.Fprintf(os.Stderr, "ssh helper: read known_hosts: %v\n", err)
		return 2
	}
	_, _, hostPub, _, _, err := ssh.ParseKnownHosts(khBytes)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ssh helper: parse known_hosts: %v\n", err)
		return 2
	}

	client, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		Config:          ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
		User:            userName,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(certSigner)},
		HostKeyCallback: ssh.FixedHostKey(hostPub),
		Timeout:         10 * time.Second,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "ssh helper: dial: %v\n", err)
		return 255
	}
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		fmt.Fprintf(os.Stderr, "ssh helper: session: %v\n", err)
		return 255
	}
	defer sess.Close()
	sess.Stdin = os.Stdin
	sess.Stdout = os.Stdout
	sess.Stderr = os.Stderr

	if err := sess.Run(cmdStr); err != nil {
		var exitErr *ssh.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitStatus()
		}
		fmt.Fprintf(os.Stderr, "ssh helper: run: %v\n", err)
		return 1
	}
	return 0
}

func parseSimpleSSHConfig(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	out := make(map[string]string)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		key := strings.ToLower(fields[0])
		val := strings.TrimSpace(strings.TrimPrefix(line, fields[0]))
		out[key] = val
	}
	return out, sc.Err()
}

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
	gwHostPrivPEM, gwHostPubAuth := generateEd25519KeyPair(t)
	gwCAPrivPEM, _ := generateEd25519KeyPair(t)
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

	var logBuf syncBuffer
	log := auditlog.New(&logBuf, 500)
	uiAuth := &stubUIAuth{}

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
			Access:      config.Duration(12 * time.Hour),
			SessionIdle: config.Duration(30 * time.Minute),
		},
		Signing: sshpolicy.SigningConfig{
			Key: ownerSignPrivPEM,
		},
		GitHub: githubpolicy.GitHubConfig{
			Identity: githubpolicy.GitIdentity{Name: "Alice Example", Email: "alice@example.com"},
		},
		LoadedAt: time.Now().UTC(),
	}

	svc, err := credservice.NewUnlocked(cfg, log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatalf("NewUnlocked: %v", err)
	}
	defer svc.Close()

	mcpMux := http.NewServeMux()
	mcpMux.Handle("/mcp", mcpserver.NewHTTPHandler(svc, log))
	mcpTS := httptest.NewServer(mcpMux)
	defer mcpTS.Close()

	statusTS := httptest.NewServer(statuspage.NewHandler(svc, uiAuth, log, "gw1"))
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
	_, sshPort, err := net.SplitHostPort(sshAddr)
	if err != nil {
		t.Fatalf("split ssh addr: %v", err)
	}
	go func() { _ = sshSrv.Serve(sshLn) }()
	defer sshSrv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	mcpHTTP := &http.Client{
		Transport: bearerRT{base: mcpTS.Client().Transport, token: "gwc_sshgw_sign_e2e_token_0123456789abcdef"},
	}
	mcpClient := mcp.NewClient(&mcp.Implementation{Name: "test-agent", Version: "1.0.0"}, nil)
	mcpSession, err := mcpClient.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             mcpTS.URL + "/mcp",
		HTTPClient:           mcpHTTP,
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("MCP Connect: %v", err)
	}
	defer mcpSession.Close()

	// 0. capabilities() returns the owner's signing public key and never the private key.
	capRes, err := mcpSession.CallTool(ctx, &mcp.CallToolParams{
		Name:      "capabilities",
		Arguments: map[string]any{},
	})
	if err != nil || capRes.IsError {
		t.Fatalf("capabilities failed: err=%v res=%+v", err, capRes)
	}
	capOut := decodeStructured[mcpserver.CapabilitiesOutput](t, capRes)
	if capOut.SigningPublicKey != ownerSignPubAuth {
		t.Fatalf("capabilities signing_public_key = %q, want %q", capOut.SigningPublicKey, ownerSignPubAuth)
	}
	capText := capRes.Content[0].(*mcp.TextContent).Text
	if !strings.Contains(capText, ownerSignPubAuth) || strings.Contains(capText, "BEGIN OPENSSH PRIVATE KEY") {
		t.Fatalf("unexpected capabilities text:\n%s", capText)
	}

	// Sign in to statuspage UI for real approval handler flow.
	httpClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	uiCookie := signInStatusUI(t, httpClient, statusTS.URL, uiAuth)

	// Helper to issue a session cert for an agent key.
	issueCert := func(sessionKey string) (privPEM string, certStr string, signer ssh.Signer) {
		t.Helper()
		agentPrivPEM, agentPubAuth := generateEd25519KeyPair(t)
		agentSigner, err := ssh.ParsePrivateKey([]byte(agentPrivPEM))
		if err != nil {
			t.Fatal(err)
		}
		certRes, err := mcpSession.CallTool(ctx, &mcp.CallToolParams{
			Name: "ssh_certificate",
			Arguments: map[string]any{
				"session_key": sessionKey,
				"public_key":  agentPubAuth,
			},
		})
		if err != nil || certRes.IsError {
			t.Fatalf("ssh_certificate failed: err=%v res=%+v", err, certRes)
		}
		certOut := decodeStructured[sshpolicy.SSHCertificateOutput](t, certRes)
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

	// 1. Session without sign:commit grant (only github:read) must be refused at sign@.
	t.Run("without_sign_grant_refused", func(t *testing.T) {
		reqNoSign, err := mcpSession.CallTool(ctx, &mcp.CallToolParams{
			Name: "request_access",
			Arguments: map[string]any{
				"pairs": []map[string]any{
					{"permission": "github:read", "target": "acme/infra"},
				},
			},
		})
		if err != nil || reqNoSign.IsError {
			t.Fatalf("request_access github:read: err=%v res=%+v", err, reqNoSign)
		}
		outNoSign := decodeStructured[mcpserver.RequestAccessOutput](t, reqNoSign)
		approveViaStatusUI(t, httpClient, statusTS.URL, uiCookie, outNoSign.RequestID)

		_, _, noSignCert := issueCert(outNoSign.SessionKey)
		if c, err := dialSign(noSignCert); err == nil {
			_ = c.Close()
			t.Fatalf("expected sign@ without sign:commit grant to be refused")
		}
	})

	// 2. Request sign:commit -> approve via statuspage -> ssh_certificate -> sign payload -> ssh-keygen -Y verify.
	reqRes, err := mcpSession.CallTool(ctx, &mcp.CallToolParams{
		Name: "request_access",
		Arguments: map[string]any{
			"pairs": []map[string]any{
				{"permission": "sign:commit", "target": ""},
			},
		},
	})
	if err != nil || reqRes.IsError {
		t.Fatalf("request_access sign:commit failed: err=%v res=%+v", err, reqRes)
	}
	reqOut := decodeStructured[mcpserver.RequestAccessOutput](t, reqRes)
	approveViaStatusUI(t, httpClient, statusTS.URL, uiCookie, reqOut.RequestID)

	stRes, err := mcpSession.CallTool(ctx, &mcp.CallToolParams{
		Name: "access_status",
		Arguments: map[string]any{
			"session_key": reqOut.SessionKey,
			"request":     reqOut.RequestID,
		},
	})
	if err != nil || stRes.IsError {
		t.Fatalf("access_status failed: err=%v res=%+v", err, stRes)
	}
	if got := decodeStructured[mcpserver.AccessStatusOutput](t, stRes).Status; got != "approved" {
		t.Fatalf("access_status = %q, want approved", got)
	}

	agentPrivPEM, agentCertStr, certSigner := issueCert(reqOut.SessionKey)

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
		sess.Stdin = bytes.NewReader(bytes.Replace(commitPayload,
			[]byte("committer Alice Example"), []byte("committer Another Person"), 1))
		out, err := sess.Output("sign")
		if err == nil || len(out) != 0 {
			t.Fatalf("wrong committer: stdout length = %d, err = %v", len(out), err)
		}
	})

	// 3. Real `git commit -S` using scripts/gw-ssh-sign and `git verify-commit`.
	t.Run("git_commit_and_verify_with_wrapper", func(t *testing.T) {
		wrapperPath, err := filepath.Abs(filepath.Join("..", "..", "scripts", "gw-ssh-sign"))
		if err != nil {
			t.Fatal(err)
		}
		wrapperBytes, err := os.ReadFile(wrapperPath)
		if err != nil {
			t.Fatalf("read scripts/gw-ssh-sign: %v", err)
		}
		setupDoc, err := docs.Topic("setup")
		if err != nil {
			t.Fatalf("docs setup: %v", err)
		}
		if !strings.Contains(setupDoc, strings.TrimSpace(string(wrapperBytes))) {
			t.Fatalf("docs setup.md wrapper script diverged from scripts/gw-ssh-sign")
		}

		agentKeyFile := filepath.Join(tmpDir, "id_ed25519")
		agentCertFile := filepath.Join(tmpDir, "id_ed25519-cert.pub")
		knownHostsFile := filepath.Join(tmpDir, "known_hosts")
		sshConfigFile := filepath.Join(tmpDir, "ssh_config")
		if err := os.WriteFile(agentKeyFile, []byte(agentPrivPEM), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(agentCertFile, []byte(agentCertStr+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		knownHostsLine := fmt.Sprintf("[127.0.0.1]:%s %s\ngateway.internal %s\n", sshPort, gwHostPubAuth, gwHostPubAuth)
		if err := os.WriteFile(knownHostsFile, []byte(knownHostsLine), 0o600); err != nil {
			t.Fatal(err)
		}
		sshConf := fmt.Sprintf(`Host gateway.internal
  HostName 127.0.0.1
  Port %s
  KexAlgorithms mlkem768x25519-sha256
  IdentityFile %s
  CertificateFile %s
  IdentitiesOnly yes
  UserKnownHostsFile %s
  StrictHostKeyChecking yes
  BatchMode yes
`, sshPort, agentKeyFile, agentCertFile, knownHostsFile)
		if err := os.WriteFile(sshConfigFile, []byte(sshConf), 0o600); err != nil {
			t.Fatal(err)
		}

		var gitSSHCmd string
		var extraEnv []string
		testBin, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		helperSSHCmd := fmt.Sprintf("%q -test.run=^TestSSHHelperProcess$ -- -F %q", testBin, sshConfigFile)
		usedSystemSSH := systemSSHSupportsMLKEM()
		if usedSystemSSH {
			t.Logf("using real system ssh binary with mlkem768x25519-sha256")
			gitSSHCmd = fmt.Sprintf("ssh -F %q", sshConfigFile)
		} else {
			t.Logf("system ssh lacks mlkem768x25519-sha256; using in-process Go ML-KEM ssh helper")
			gitSSHCmd = helperSSHCmd
			extraEnv = append(extraEnv, "GW_TEST_SSH_HELPER=1")
		}

		repoDir := filepath.Join(tmpDir, "repo")
		runGit := func(args ...string) string {
			t.Helper()
			cmd := exec.Command("git", args...)
			cmd.Dir = repoDir
			cmd.Env = append(os.Environ(),
				"GIT_SSH_COMMAND="+gitSSHCmd,
				"GIT_CONFIG_NOSYSTEM=1",
				"GIT_AUTHOR_NAME=Alice Example", "GIT_AUTHOR_EMAIL=alice@example.com",
				"GIT_COMMITTER_NAME=Alice Example", "GIT_COMMITTER_EMAIL=alice@example.com",
				"HOME="+tmpDir,
			)
			cmd.Env = append(cmd.Env, extraEnv...)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
			}
			return string(out)
		}

		if err := os.MkdirAll(repoDir, 0o700); err != nil {
			t.Fatal(err)
		}
		runGit("init", "-q")
		runGit("config", "user.name", "Alice Example")
		runGit("config", "user.email", "alice@example.com")
		runGit("config", "gpg.format", "ssh")
		runGit("config", "gpg.ssh.program", wrapperPath)
		runGit("config", "gpg.ssh.allowedSignersFile", allowedSigners)
		runGit("config", "commit.gpgSign", "true")

		// Case A: user.signingkey set to literal public key (`key::...`, git passes -U).
		runGit("config", "user.signingkey", "key::"+ownerSignPubAuth)
		if err := os.WriteFile(filepath.Join(repoDir, "hello.txt"), []byte("hello\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit("add", "hello.txt")
		runGit("commit", "-S", "-m", "feat: signed commit via key literal")
		verifyOut := runGit("verify-commit", "HEAD")
		if !strings.Contains(verifyOut, `Good "git" signature for alice@example.com`) {
			t.Fatalf("unexpected verify-commit output:\n%s", verifyOut)
		}

		// Case B: user.signingkey set to public key file path (git omits -U).
		ownerPubFile := filepath.Join(tmpDir, "owner_signing.pub")
		if err := os.WriteFile(ownerPubFile, []byte(ownerSignPubAuth+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit("config", "user.signingkey", ownerPubFile)
		if err := os.WriteFile(filepath.Join(repoDir, "hello.txt"), []byte("hello 2\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit("add", "hello.txt")
		runGit("commit", "-S", "-m", "feat: signed commit via key file")
		verifyOut2 := runGit("verify-commit", "HEAD")
		if !strings.Contains(verifyOut2, `Good "git" signature for alice@example.com`) {
			t.Fatalf("unexpected verify-commit output (key file):\n%s", verifyOut2)
		}

		// Also exercise the Go ML-KEM helper fallback path when system ssh was used.
		if usedSystemSSH {
			gitSSHCmd = helperSSHCmd
			extraEnv = []string{"GW_TEST_SSH_HELPER=1"}
			if err := os.WriteFile(filepath.Join(repoDir, "hello.txt"), []byte("hello 3\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			runGit("add", "hello.txt")
			runGit("commit", "-S", "-m", "feat: signed commit via helper fallback")
			verifyOut3 := runGit("verify-commit", "HEAD")
			if !strings.Contains(verifyOut3, `Good "git" signature for alice@example.com`) {
				t.Fatalf("unexpected verify-commit output (helper):\n%s", verifyOut3)
			}
		}

		// Git uses a different signature header for SHA-256 commits. Its
		// signing payload still has no signature header and uses 64-hex IDs.
		repoDir = filepath.Join(tmpDir, "repo-sha256")
		if err := os.Mkdir(repoDir, 0o700); err != nil {
			t.Fatal(err)
		}
		runGit("init", "-q", "--object-format=sha256")
		runGit("config", "gpg.format", "ssh")
		runGit("config", "gpg.ssh.program", wrapperPath)
		runGit("config", "gpg.ssh.allowedSignersFile", allowedSigners)
		runGit("config", "user.signingkey", ownerPubFile)
		runGit("commit", "-S", "--allow-empty", "-m", "signed SHA-256 commit")
		sha256VerifyOut := runGit("verify-commit", "HEAD")
		if !strings.Contains(sha256VerifyOut, `Good "git" signature for alice@example.com`) {
			t.Fatalf("unexpected SHA-256 verify-commit output:\n%s", sha256VerifyOut)
		}

		// Wrapper argument validation: non-git namespace and missing payload rejected.
		dummyFile := filepath.Join(tmpDir, "dummy")
		if err := os.WriteFile(dummyFile, []byte("abc"), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(wrapperPath, "-Y", "sign", "-n", "file", "-f", ownerPubFile, dummyFile).CombinedOutput(); err == nil {
			t.Fatalf("expected wrapper to reject non-git namespace, output: %s", string(out))
		}
		if out, err := exec.Command(wrapperPath, "-Y", "sign", "-n", "git", "-f", ownerPubFile).CombinedOutput(); err == nil {
			t.Fatalf("expected wrapper to reject missing payload file, output: %s", string(out))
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

		if c, err := dialSign(certSigner); err == nil {
			_ = c.Close()
			t.Fatalf("expected new sign@ connection after grant revocation to be refused")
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
		reqOut.SessionKey,
	} {
		if strings.Contains(logs, secret) {
			t.Errorf("audit log leaked sensitive content")
		}
	}
}

func TestSSHSignRefusedWithoutSigningKeyConfigured(t *testing.T) {
	gwHostPrivPEM, _ := generateEd25519KeyPair(t)
	gwCAPrivPEM, _ := generateEd25519KeyPair(t)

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
			Access:      config.Duration(time.Hour),
			SessionIdle: config.Duration(5 * time.Minute),
		},
		// Signing.Key intentionally empty.
		LoadedAt: time.Now().UTC(),
	}

	svc, err := credservice.NewUnlocked(cfg, log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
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
	reqRes, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{
		Pairs: []credservice.PairInput{{Permission: "sign:commit"}},
	})
	if err != nil || !reqRes.GrantedImmediately {
		t.Fatalf("auto-grant sign:commit failed: res=%+v err=%v", reqRes, err)
	}

	agentPrivPEM, agentPubAuth := generateEd25519KeyPair(t)
	agentSigner, _ := ssh.ParsePrivateKey([]byte(agentPrivPEM))
	certRes, err := svc.IssueSSHCertificate(ctx, "", reqRes.SessionKey, agentPubAuth)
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
	gwHostPrivPEM, _ := generateEd25519KeyPair(t)
	gwCAPrivPEM, _ := generateEd25519KeyPair(t)
	ownerSignPrivPEM, _ := generateEd25519KeyPair(t)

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
			Access:      config.Duration(400 * time.Millisecond),
			SessionIdle: config.Duration(5 * time.Minute),
		},
		Signing: sshpolicy.SigningConfig{
			Key: ownerSignPrivPEM,
		},
		LoadedAt: time.Now().UTC(),
	}

	svc, err := credservice.NewUnlocked(cfg, log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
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
	reqRes, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{
		Pairs: []credservice.PairInput{{Permission: "sign:commit"}},
	})
	if err != nil || !reqRes.GrantedImmediately {
		t.Fatalf("auto-grant sign:commit failed: res=%+v err=%v", reqRes, err)
	}

	agentPrivPEM, agentPubAuth := generateEd25519KeyPair(t)
	agentSigner, _ := ssh.ParsePrivateKey([]byte(agentPrivPEM))
	certRes, err := svc.IssueSSHCertificate(ctx, "", reqRes.SessionKey, agentPubAuth)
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

	if c, err := dial(); err == nil {
		_ = c.Close()
		t.Fatalf("expected sign@ connection after grant expiry to be refused")
	}
}
