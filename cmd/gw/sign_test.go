package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/namestore"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/oracletools"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/sockettest"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/tcptest"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/wsguard"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

func requireSSHKeygenBinary(t *testing.T) string {
	t.Helper()
	if oracle := os.Getenv("GW_SSH_ORACLE"); oracle != "" {
		if !filepath.IsAbs(oracle) {
			t.Fatalf("GW_SSH_ORACLE must be an absolute path (got %q)", oracle)
		}
		path := filepath.Dir(oracle) + ":/usr/bin:/bin"
		tool, versionRe := oracletools.MustTool(t, "ssh")
		code, out, errOut := runSubprocess(t, t.TempDir(), []string{"PATH=" + path, "LC_ALL=C"}, nil, oracle, "-V")
		ver := strings.TrimSpace(string(out) + string(errOut))
		if code != 0 || !versionRe.MatchString(ver) {
			t.Fatalf("unexpected GW_SSH_ORACLE version: code=%d output=%q (want OpenSSH_%s)", code, ver, tool.Version)
		}
		keygen := filepath.Join(filepath.Dir(oracle), "ssh-keygen")
		if st, err := os.Stat(keygen); err != nil || !st.Mode().IsRegular() || st.Mode()&0o111 == 0 {
			t.Fatalf("oracle ssh-keygen sibling %q is missing or not executable: %v", keygen, err)
		}
		return keygen
	}
	if os.Getenv("GW_REQUIRE_SSH_ORACLE") != "" || os.Getenv("GW_REQUIRE_GIT_ORACLE") != "" {
		t.Fatal("GW_SSH_ORACLE is required when GW_REQUIRE_SSH_ORACLE or GW_REQUIRE_GIT_ORACLE is set")
	}
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen not found in PATH")
	}
	return keygen
}

func oracleToolPATH(t *testing.T, gitBin, sshKeygen string) string {
	t.Helper()
	binDir := filepath.Join(t.TempDir(), "oracle-bin")
	if err := os.Mkdir(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{
		"git":        gitBin,
		"ssh-keygen": sshKeygen,
	} {
		resolved, err := filepath.EvalSymlinks(target)
		if err != nil {
			t.Fatalf("resolve %s (%q): %v", name, target, err)
		}
		if err := os.Symlink(resolved, filepath.Join(binDir, name)); err != nil {
			t.Fatalf("link %s -> %s: %v", name, resolved, err)
		}
	}
	return binDir + ":/usr/bin:/bin"
}

type countingListener struct {
	net.Listener
	counter *atomic.Int64
}

func (l *countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil && l.counter != nil {
		l.counter.Add(1)
	}
	return c, err
}

type signTestGateway struct {
	origin       string
	pinFile      string
	token        string
	khFile       string
	signPub      string
	signName     string
	signEmail    string
	gwHostPEM    string
	gwCAPEM      string
	now          time.Time
	log          *auditlog.Logger
	mgrMu        sync.RWMutex
	mgr          *credservice.Manager
	sshSrv       *sshgw.Server
	cfg          *config.Config
	failCaps503  atomic.Bool
	failLocked   atomic.Bool
	capsOverride atomic.Value // string; non-empty overrides /gw/v1/capabilities JSON body
	capsHits     atomic.Int64
	mintHits     atomic.Int64
	sshAccepts   atomic.Int64
}

func startSignTestGateway(t *testing.T, root string) *signTestGateway {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)

	nsDir := filepath.Join(root, "sign-ns")
	if err := os.Mkdir(nsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rep, err := namestore.Init(nsDir)
	if err != nil {
		t.Fatal(err)
	}
	clientCA, err := agentpki.GenerateCA("sign-test CA", now, 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	gwHostSigner, gwHostPEM, _ := sshTestKeyPair(t)
	_, gwCAPEM, _ := sshTestKeyPair(t)
	_, signKeyPEM, signPub := sshTestKeyPair(t)

	rawSSHLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sshLn := &countingListener{Listener: rawSSHLn}
	sshPort := rawSSHLn.Addr().(*net.TCPAddr).Port

	khFile := filepath.Join(root, "sign_known_hosts")
	khLine := knownhosts.Line([]string{net.JoinHostPort("127.0.0.1", strconv.Itoa(sshPort))}, gwHostSigner.PublicKey()) + "\n"
	if err := os.WriteFile(khFile, []byte(khLine), 0o600); err != nil {
		t.Fatal(err)
	}

	srvTLSCert, pinFile := sshTestServerCert(t, root, now)
	sg := &signTestGateway{
		pinFile:   pinFile,
		khFile:    khFile,
		signPub:   signPub,
		signName:  "Gateway Signer",
		signEmail: "signer@example.com",
		gwHostPEM: gwHostPEM,
		gwCAPEM:   gwCAPEM,
		now:       now,
		log:       auditlog.New(io.Discard, 100),
	}
	httpsLn, err := tlsutil.WrapAgent(tcptest.Listen(t), srvTLSCert, tlsutil.AgentTLSOptions{
		ClientCAs: func() *x509.CertPool {
			sg.mgrMu.RLock()
			m := sg.mgr
			sg.mgrMu.RUnlock()
			if m == nil {
				return x509.NewCertPool()
			}
			return m.AgentTLSOptions().ClientCAs()
		},
		Time: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	origin := "https://" + httpsLn.Addr().String()
	token := "gwc_sign_conformance_token_0123456789abcdef___A"
	sg.origin = origin
	sg.token = token

	cfg := &config.Config{
		Instance: "sign-conformance",
		Agent: config.AgentConfig{
			HTTPSOrigin:    origin,
			SSHHost:        "127.0.0.1",
			SSHPort:        config.AgentPort(sshPort),
			KnownHostsPath: khFile,
		},
		Lifetimes: config.LifetimesConfig{LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(time.Hour))}},
		SSH: sshpolicy.SSHConfig{
			Addr:    rawSSHLn.Addr().String(),
			HostKey: secret.New(gwHostPEM),
			CAKey:   secret.New(gwCAPEM),
		},
		Signing: sshpolicy.SigningConfig{
			Key: secret.New(signKeyPEM),
		},
		GitHub: githubpolicy.GitHubConfig{
			Identity: githubpolicy.GitIdentity{
				Name:  "Gateway Signer",
				Email: "signer@example.com",
			},
		},
		CredentialGroups: map[string][]string{
			"sign": {"sign:commit"},
		},
		Access: map[string]*config.AccessEntry{
			// An approved grant, not standing access: tests cover signing
			// refusals without the grant.
			"sign": {Principals: []string{"user:approver"}},
		},
		Clients: map[string]config.ClientConfig{
			"dev": {TokenHash: config.HashClientToken(token)},
		},
		AgentIdentity: &config.AgentIdentityConfig{
			NameStateDir: nsDir,
			NamespaceID:  rep.NamespaceID,
			CACert:       string(clientCA.CertPEM),
			CAKey:        string(clientCA.KeyPEM),
		},
	}
	sg.cfg = cfg

	unlocked, err := credservice.NewUnlocked(cfg, sg.log,
		credservice.WithClock(func() time.Time { return now }),
		credservice.WithGitHubRepoResolver(githubrepo.Resolve),
	)
	if err != nil {
		t.Fatalf("NewUnlocked: %v", err)
	}
	sg.mgrMu.Lock()
	sg.mgr = unlocked
	sg.mgrMu.Unlock()

	sshSrv, err := sshgw.NewServer(sshgw.Config{
		HostKeyPEM: gwHostPEM,
		CAKeyPEM:   gwCAPEM,
		Now:        func() time.Time { return now },
	}, unlocked, sg.log)
	if err != nil {
		t.Fatalf("sshgw.NewServer: %v", err)
	}
	sg.sshSrv = sshSrv
	sshLn.counter = &sg.sshAccepts

	httpSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case gwclient.RouteCapabilities:
			sg.capsHits.Add(1)
			if sg.failLocked.Load() {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, `{"error":{"code":"locked","message":"gateway is locked"}}`)
				return
			}
			if sg.failCaps503.Load() {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, `{"error":{"code":"unavailable","message":"temporarily unavailable"}}`)
				return
			}
			if raw, _ := sg.capsOverride.Load().(string); raw != "" {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "no-store")
				_, _ = io.WriteString(w, raw)
				return
			}
		case gwclient.RouteSSHCert:
			sg.mintHits.Add(1)
		}
		sg.mgrMu.RLock()
		h := sg.mgr.AgentHandler()
		sg.mgrMu.RUnlock()
		h.ServeHTTP(w, r)
	})}

	go func() { _ = httpSrv.Serve(httpsLn) }()
	go func() { _ = sshSrv.Serve(sshLn) }()
	t.Cleanup(func() {
		sg.mgrMu.Lock()
		sSrv := sg.sshSrv
		m := sg.mgr
		sg.mgrMu.Unlock()
		if sSrv != nil {
			_ = sSrv.Close()
		}
		_ = httpSrv.Close()
		_ = httpsLn.Close()
		if m != nil {
			_ = m.Close()
		}
	})
	return sg
}

func (sg *signTestGateway) resetCounts() {
	sg.capsHits.Store(0)
	sg.mintHits.Store(0)
	sg.sshAccepts.Store(0)
}

func (sg *signTestGateway) restartWithConfig(t *testing.T, mutate func(*config.Config)) {
	t.Helper()
	rawSSHLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	newPort := rawSSHLn.Addr().(*net.TCPAddr).Port
	sshLn := &countingListener{Listener: rawSSHLn, counter: &sg.sshAccepts}

	gwHostSigner, err := ssh.ParsePrivateKey([]byte(sg.gwHostPEM))
	if err != nil {
		t.Fatal(err)
	}
	khLine := knownhosts.Line([]string{net.JoinHostPort("127.0.0.1", strconv.Itoa(newPort))}, gwHostSigner.PublicKey()) + "\n"
	if err := os.WriteFile(sg.khFile, []byte(khLine), 0o600); err != nil {
		t.Fatal(err)
	}

	sg.mgrMu.Lock()
	oldMgr := sg.mgr
	oldSSH := sg.sshSrv
	nextCfg := *sg.cfg
	nextCfg.Agent.SSHPort = config.AgentPort(newPort)
	nextCfg.SSH.Addr = rawSSHLn.Addr().String()
	mutate(&nextCfg)
	sg.mgrMu.Unlock()

	if oldSSH != nil {
		_ = oldSSH.Close()
	}
	if oldMgr != nil {
		_ = oldMgr.Close()
	}

	unlocked, err := credservice.NewUnlocked(&nextCfg, sg.log,
		credservice.WithClock(func() time.Time { return sg.now }),
		credservice.WithGitHubRepoResolver(githubrepo.Resolve),
	)
	if err != nil {
		t.Fatalf("NewUnlocked after restart: %v", err)
	}
	sshSrv, err := sshgw.NewServer(sshgw.Config{
		HostKeyPEM: sg.gwHostPEM,
		CAKeyPEM:   sg.gwCAPEM,
		Now:        func() time.Time { return sg.now },
	}, unlocked, sg.log)
	if err != nil {
		t.Fatalf("sshgw.NewServer after restart: %v", err)
	}

	sg.mgrMu.Lock()
	sg.cfg = &nextCfg
	sg.mgr = unlocked
	sg.sshSrv = sshSrv
	sg.signName = nextCfg.GitHub.Identity.Name
	sg.signEmail = nextCfg.GitHub.Identity.Email
	sg.mgrMu.Unlock()

	go func() { _ = sshSrv.Serve(sshLn) }()
}

func (sg *signTestGateway) rotateSigningKey(t *testing.T) string {
	t.Helper()
	_, newPEM, newPub := sshTestKeyPair(t)
	sg.restartWithConfig(t, func(cfg *config.Config) {
		cfg.Signing = sshpolicy.SigningConfig{Key: secret.New(newPEM)}
	})
	sg.mgrMu.Lock()
	sg.signPub = newPub
	sg.mgrMu.Unlock()
	return newPub
}

func (sg *signTestGateway) setCommitIdentity(t *testing.T, name, email string) {
	t.Helper()
	sg.restartWithConfig(t, func(cfg *config.Config) {
		cfg.GitHub.Identity = githubpolicy.GitIdentity{Name: name, Email: email}
	})
}

// signBaseEnv creates a clean Git environment without GIT_AUTHOR_*/GIT_COMMITTER_*
// so commit identity comes from gw git's transient signing config when signing is active.
func signBaseEnv(home, path, globalCfg string, extra ...string) []string {
	env := []string{
		"PATH=" + path,
		"HOME=" + home,
		"XDG_CONFIG_HOME=" + filepath.Join(home, ".config"),
		"LC_ALL=C",
		"TZ=UTC",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=" + globalCfg,
		"GIT_TERMINAL_PROMPT=0",
	}
	return append(env, extra...)
}

// TestGitCommitSigningConformance exercises §4.3 and §8 Group 4 signing
// behavior with real git, real ssh-keygen, real gw, and an in-process gateway.
func TestGitCommitSigningConformance(t *testing.T) {
	t.Parallel()
	gitBin, _ := requireGitBinary(t)
	sshKeygen := requireSSHKeygenBinary(t)
	fullPATH := oracleToolPATH(t, gitBin, sshKeygen)

	root := t.TempDir()
	gwBin := buildAWSFixtureGW(t, root)
	sg := startSignTestGateway(t, root)

	homeDir := filepath.Join(root, "home")
	if err := os.Mkdir(homeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Use a workspace path containing a space to confirm gpg.ssh.program works
	// directly without shell quoting.
	wsDir := filepath.Join(root, "ws with space")
	if err := os.Mkdir(wsDir, 0o700); err != nil {
		t.Fatal(err)
	}

	userGlobalCfg := filepath.Join(homeDir, "user.gitconfig")
	if err := os.WriteFile(userGlobalCfg, []byte(
		"[user]\n\tname = Gateway Signer\n\temail = signer@example.com\n\tsigningKey = "+gwclient.GitSigningKeySentinel+"\n"+
			"[gpg]\n\tformat = ssh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	baseEnv := signBaseEnv(homeDir, fullPATH, userGlobalCfg,
		"GW_ORIGIN="+sg.origin,
		"GW_SERVER_CERT="+sg.pinFile,
	)
	code, _, errOut := runSubprocess(t, wsDir, withGWDir(append(slices.Clone(baseEnv), "GW_CLIENT_TOKEN="+sg.token), wsDir), nil, gwBin, "init")
	if code != 0 {
		t.Fatalf("gw init failed: %s", errOut)
	}

	repo := filepath.Join(wsDir, "repo")
	mustRunGitBin(t, gitBin, wsDir, baseEnv, "init", "-b", "main", repo)

	// 1. Lazy gateway contact & missing sign:commit behavior:
	// - Read-only commands (status/diff/log) and unsigned commits (when
	//   commit.gpgSign is unset/false) never contact the gateway, even when the
	//   gateway is locked or unreachable.
	// - When git asks to sign (commit.gpgSign=true or -S) without sign:commit,
	//   signing fails with a descriptive message naming commit signing,
	//   `gw add sign:commit`, and `--no-gpg-sign` / `commit.gpgSign=false`.
	// - Not enrolled and GW_DIR unset remains plain git (personal signer untouched).
	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, repo, baseEnv, "add", "a.txt")
	plainAuthorEnv := append(slices.Clone(baseEnv),
		"GIT_AUTHOR_NAME=Local Dev", "GIT_AUTHOR_EMAIL=local@example.com",
		"GIT_COMMITTER_NAME=Local Dev", "GIT_COMMITTER_EMAIL=local@example.com",
	)
	sg.resetCounts()
	sg.failLocked.Store(true)
	for _, roArgs := range [][]string{{"status", "--short"}, {"diff", "--cached"}} {
		if code, _, errOut := runSubprocess(t, repo, baseEnv, nil, gwBin, append([]string{"git"}, roArgs...)...); code != 0 {
			t.Fatalf("gw git %v failed while gateway locked: code=%d err=%q", roArgs, code, errOut)
		}
	}
	unreachableEnv := signBaseEnv(homeDir, fullPATH, "/dev/null",
		"GW_ORIGIN=https://127.0.0.1:1",
		"GW_SERVER_CERT="+sg.pinFile,
	)
	if code, _, errOut := runSubprocess(t, repo, unreachableEnv, nil, gwBin, "git", "status", "--short"); code != 0 {
		t.Fatalf("gw git status failed with unreachable gateway: code=%d err=%q", code, errOut)
	}

	code, out, errOut := runSubprocess(t, repo, plainAuthorEnv, nil, gwBin, "git", "commit", "-m", "unsigned without grant")
	sg.failLocked.Store(false)
	if code != 0 {
		t.Fatalf("gw git commit without grant failed: code=%d out=%q err=%q", code, out, errOut)
	}
	if len(errOut) != 0 {
		t.Fatalf("gw git commit without grant printed unexpected stderr: %q", errOut)
	}
	if raw := mustRunGitBin(t, gitBin, repo, baseEnv, "cat-file", "commit", "HEAD"); strings.Contains(raw, "gpgsig ") {
		t.Fatalf("commit was unexpectedly signed without sign:commit:\n%s", raw)
	} else if !strings.Contains(raw, "author Local Dev <local@example.com>") || !strings.Contains(raw, "committer Local Dev <local@example.com>") {
		t.Fatalf("unsigned commit identity was altered by gw git:\n%s", raw)
	}
	if code, _, errOut := runSubprocess(t, repo, unreachableEnv, nil, gwBin, "git", "log", "-n", "1", "--oneline"); code != 0 {
		t.Fatalf("gw git log failed with unreachable gateway: code=%d err=%q", code, errOut)
	}
	if _, err := os.Lstat(filepath.Join(wsDir, ".gw", "bin")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf(".gw/bin should not be created without sign:commit (err=%v)", err)
	}
	if sg.capsHits.Load() != 0 || sg.mintHits.Load() != 0 || sg.sshAccepts.Load() != 0 {
		t.Fatalf("offline git commands and unsigned commit contacted gateway: caps=%d mints=%d dials=%d",
			sg.capsHits.Load(), sg.mintHits.Load(), sg.sshAccepts.Load())
	}

	// Signing requested without sign:commit (via commit.gpgSign=true or -S)
	// fails with both remedies and leaves HEAD unchanged (no silent fallback).
	headNoGrant := strings.TrimSpace(mustRunGitBin(t, gitBin, repo, baseEnv, "rev-parse", "HEAD"))
	signGlobalCfg := filepath.Join(homeDir, "sign.gitconfig")
	if err := os.WriteFile(signGlobalCfg, []byte(
		"[user]\n\tname = Gateway Signer\n\temail = signer@example.com\n\tsigningKey = "+gwclient.GitSigningKeySentinel+"\n"+
			"[gpg]\n\tformat = ssh\n[commit]\n\tgpgSign = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	signEnabledEnv := signBaseEnv(homeDir, fullPATH, signGlobalCfg,
		"GW_ORIGIN="+sg.origin,
		"GW_SERVER_CERT="+sg.pinFile,
	)
	sg.resetCounts()
	for _, tc := range []struct {
		name string
		env  []string
		args []string
	}{
		{"commit.gpgSign=true", signEnabledEnv, []string{"git", "commit", "--allow-empty", "-m", "no grant cfg"}},
		{"explicit -S", baseEnv, []string{"git", "commit", "-S", "--allow-empty", "-m", "no grant -S"}},
	} {
		code, _, errOut := runSubprocess(t, repo, tc.env, nil, gwBin, tc.args...)
		if code == 0 {
			t.Fatalf("%s without sign:commit unexpectedly succeeded", tc.name)
		}
		for _, want := range []string{"commit signing", "gw add sign:commit", "git commit --no-gpg-sign", "commit.gpgSign=false"} {
			if !strings.Contains(string(errOut), want) {
				t.Fatalf("%s without sign:commit missing %q in stderr:\n%s", tc.name, want, errOut)
			}
		}
	}
	if got := strings.TrimSpace(mustRunGitBin(t, gitBin, repo, baseEnv, "rev-parse", "HEAD")); got != headNoGrant {
		t.Fatalf("HEAD moved on missing sign:commit failure: got %s, want %s", got, headNoGrant)
	}
	if sg.mintHits.Load() != 0 || sg.sshAccepts.Load() != 0 {
		t.Fatalf("missing sign:commit minted cert or dialed SSH: mints=%d dials=%d",
			sg.mintHits.Load(), sg.sshAccepts.Load())
	}

	// Not enrolled and GW_DIR unset: plain git unchanged, including personal SSH signer.
	_, personalPEM, personalPub := sshTestKeyPair(t)
	personalKeyPath := filepath.Join(root, "personal_ed25519")
	if err := os.WriteFile(personalKeyPath, []byte(personalPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	personalAllowed := filepath.Join(root, "personal_allowed")
	if err := os.WriteFile(personalAllowed, []byte("personal@example.com "+personalPub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	personalGlobalCfg := filepath.Join(homeDir, "personal.gitconfig")
	personalCfgText := "[user]\n\tname = Personal Dev\n\temail = personal@example.com\n\tsigningKey = " + personalKeyPath + "\n" +
		"[gpg]\n\tformat = ssh\n" +
		"[commit]\n\tgpgSign = true\n"
	if err := os.WriteFile(personalGlobalCfg, []byte(personalCfgText), 0o600); err != nil {
		t.Fatal(err)
	}
	unenrolledRepo := filepath.Join(root, "unenrolled-personal-repo")
	unenrolledPersonalEnv := signBaseEnv(homeDir, fullPATH, personalGlobalCfg,
		"GW_CEILING_DIRECTORIES="+root,
	)
	mustRunGitBin(t, gitBin, root, unenrolledPersonalEnv, "init", "-b", "main", unenrolledRepo)
	sg.resetCounts()
	if code, _, errOut := runSubprocess(t, unenrolledRepo, unenrolledPersonalEnv, nil, gwBin, "git", "commit", "--allow-empty", "-m", "personal auto"); code != 0 {
		t.Fatalf("unenrolled gw git commit with personal signer failed: %s", errOut)
	}
	mustRunGitBin(t, gitBin, unenrolledRepo, unenrolledPersonalEnv, "-c", "gpg.ssh.allowedSignersFile="+personalAllowed, "verify-commit", "HEAD")
	if sg.capsHits.Load() != 0 || sg.mintHits.Load() != 0 || sg.sshAccepts.Load() != 0 {
		t.Fatalf("unenrolled personal signer contacted gateway: caps=%d mints=%d dials=%d",
			sg.capsHits.Load(), sg.mintHits.Load(), sg.sshAccepts.Load())
	}

	// 2. Request and approve a sign:commit grant -> signing follows user's git
	// config (commit.gpgSign true/false, -S, --no-gpg-sign) with zero .git/config writes.
	sg.grantSign(t, wsDir, baseEnv, gwBin)

	// With commit.gpgSign unset (default false), even with sign:commit held,
	// `gw git commit` creates an unsigned commit with 0 gateway hits.
	sg.resetCounts()
	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("two-unsigned\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, repo, baseEnv, "add", "a.txt")
	if code, _, errOut := runSubprocess(t, repo, baseEnv, nil, gwBin, "git", "commit", "-m", "unsigned when commit.gpgSign unset"); code != 0 {
		t.Fatalf("gw git commit unsigned failed: code=%d err=%s", code, errOut)
	}
	if raw := mustRunGitBin(t, gitBin, repo, baseEnv, "cat-file", "commit", "HEAD"); strings.Contains(raw, "gpgsig ") {
		t.Fatalf("commit was unexpectedly signed when commit.gpgSign was unset:\n%s", raw)
	}
	if sg.capsHits.Load() != 0 || sg.mintHits.Load() != 0 || sg.sshAccepts.Load() != 0 {
		t.Fatalf("unsigned commit with sign:commit held contacted gateway: caps=%d mints=%d dials=%d",
			sg.capsHits.Load(), sg.mintHits.Load(), sg.sshAccepts.Load())
	}

	// With commit.gpgSign=true, `gw git commit` signs via the gateway.
	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("two\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, repo, signEnabledEnv, "add", "a.txt")
	code, _, errOut = runSubprocess(t, repo, signEnabledEnv, nil, gwBin, "git", "commit", "-m", "signed commit 1")
	if code != 0 {
		t.Fatalf("gw git commit with commit.gpgSign=true failed: code=%d err=%s", code, errOut)
	}
	commit1OID := strings.TrimSpace(mustRunGitBin(t, gitBin, repo, baseEnv, "rev-parse", "HEAD"))
	commit1Raw := mustRunGitBin(t, gitBin, repo, baseEnv, "cat-file", "commit", "HEAD")
	if !strings.Contains(commit1Raw, "author Gateway Signer <signer@example.com>") ||
		!strings.Contains(commit1Raw, "committer Gateway Signer <signer@example.com>") ||
		!strings.Contains(commit1Raw, "gpgsig -----BEGIN SSH SIGNATURE-----") {
		t.Fatalf("signed commit missing expected identity or SSHSIG:\n%s", commit1Raw)
	}
	for _, key := range []string{"gpg.format", "gpg.ssh.program", "gpg.ssh.defaultKeyCommand", "user.signingKey", "user.name", "user.email", "commit.gpgSign"} {
		if c, out, _ := runSubprocess(t, repo, baseEnv, nil, gitBin, "config", "--local", "--get", key); c == 0 {
			t.Fatalf("gw git commit persisted %s=%q into .git/config", key, out)
		}
	}

	// Explicit -S also signs when commit.gpgSign=false (with user.signingKey=gw:gateway).
	if code, _, errOut := runSubprocess(t, repo, baseEnv, nil, gwBin, "git", "-c", "commit.gpgSign=false", "commit", "-S", "--allow-empty", "-m", "signed via -S"); code != 0 {
		t.Fatalf("gw git commit -S failed: code=%d err=%s", code, errOut)
	}
	if raw := mustRunGitBin(t, gitBin, repo, baseEnv, "cat-file", "commit", "HEAD"); !strings.Contains(raw, "gpgsig -----BEGIN SSH SIGNATURE-----") {
		t.Fatalf("commit -S was not signed:\n%s", raw)
	}

	// Explicit sentinel user.signingKey=gw:gateway and user.signingKey=key::gw:gateway
	// both route signing to the gateway, while plain git fails to sign with either.
	for _, sentinelVal := range []string{gwclient.GitSigningKeySentinel, "key::" + gwclient.GitSigningKeySentinel} {
		if code, _, errOut := runSubprocess(t, repo, signEnabledEnv, nil, gwBin, "git",
			"-c", "user.signingKey="+sentinelVal, "commit", "--allow-empty", "-m", "signed via "+sentinelVal); code != 0 {
			t.Fatalf("gw git commit with user.signingKey=%s failed: code=%d err=%s", sentinelVal, code, errOut)
		}
		if raw := mustRunGitBin(t, gitBin, repo, baseEnv, "cat-file", "commit", "HEAD"); !strings.Contains(raw, "gpgsig -----BEGIN SSH SIGNATURE-----") {
			t.Fatalf("commit with user.signingKey=%s was not signed:\n%s", sentinelVal, raw)
		}
		if code, _, _ := runSubprocess(t, repo, signEnabledEnv, nil, gitBin,
			"-c", "gpg.format=ssh", "-c", "user.signingKey="+sentinelVal, "commit", "--allow-empty", "-m", "plain git sentinel"); code == 0 {
			t.Fatalf("plain git unexpectedly succeeded with user.signingKey=%s", sentinelVal)
		}
	}
	mustRunGitBin(t, gitBin, repo, baseEnv, "reset", "--hard", commit1OID)

	if _, err := os.Lstat(filepath.Join(wsDir, ".gw", "bin")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf(".gw/bin unexpectedly exists after signed gw git commit (err=%v)", err)
	}

	allowedSigners := filepath.Join(root, "allowed_signers")
	key1Pub := sg.signPub
	if err := os.WriteFile(allowedSigners, []byte(sg.signEmail+" "+key1Pub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, repo, baseEnv, "-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "verify-commit", "HEAD")

	// Under `gw git`, gpg.ssh.program points to gw itself; verify-commit and
	// log --show-signature must work via `gw -Y` native ssh-keygen pass-through
	// with ZERO gateway contact (0 caps, 0 mints, 0 dials).
	sg.resetCounts()
	if code, _, errOut := runSubprocess(t, repo, baseEnv, nil, gwBin, "git",
		"-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "verify-commit", "HEAD"); code != 0 {
		t.Fatalf("gw git verify-commit failed: code=%d err=%s", code, errOut)
	}
	if code, logOut, errOut := runSubprocess(t, repo, baseEnv, nil, gwBin, "git",
		"-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "log", "-n", "1", "--show-signature"); code != 0 || !strings.Contains(string(logOut), `Good "git" signature`) {
		t.Fatalf("gw git log --show-signature failed: code=%d out=%q err=%q", code, logOut, errOut)
	}
	if sg.capsHits.Load() != 0 || sg.mintHits.Load() != 0 || sg.sshAccepts.Load() != 0 {
		t.Fatalf("gw git verify-commit / log --show-signature contacted gateway: caps=%d mints=%d dials=%d",
			sg.capsHits.Load(), sg.mintHits.Load(), sg.sshAccepts.Load())
	}

	// 3. Git alias (`[alias] ci = commit`) signs when commit.gpgSign=true without argv parsing.
	aliasCfg := filepath.Join(homeDir, "alias.gitconfig")
	if err := os.WriteFile(aliasCfg, []byte(
		"[user]\n\tname = Gateway Signer\n\temail = signer@example.com\n\tsigningKey = "+gwclient.GitSigningKeySentinel+"\n"+
			"[gpg]\n\tformat = ssh\n[alias]\n\tci = commit\n[commit]\n\tgpgSign = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	aliasEnv := signBaseEnv(homeDir, fullPATH, aliasCfg,
		"GW_ORIGIN="+sg.origin,
		"GW_SERVER_CERT="+sg.pinFile,
	)
	if err := os.WriteFile(filepath.Join(repo, "alias.txt"), []byte("via alias\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, repo, aliasEnv, "add", "alias.txt")
	if code, _, errOut := runSubprocess(t, repo, aliasEnv, nil, gwBin, "git", "ci", "-m", "signed via alias"); code != 0 {
		t.Fatalf("gw git ci failed: code=%d err=%s", code, errOut)
	}
	mustRunGitBin(t, gitBin, repo, baseEnv, "-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "verify-commit", "HEAD")

	// 4. `stash`, `notes`, `tag -a` (with tag.gpgSign unset), and `tag -a --no-sign`
	// (with tag.gpgSign=true) succeed locally with ZERO gateway contact.
	// `tag.gpgSign=true` is never silently disabled; without a `sign:tag` grant it
	// fails with a clear error naming `gw add sign:tag` and `--no-sign` / `tag.gpgSign=false`
	// without minting a signing ticket or dialing SSH.
	sg.resetCounts()
	if err := os.WriteFile(filepath.Join(repo, "alias.txt"), []byte("dirty for stash\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runSubprocess(t, repo, baseEnv, nil, gwBin, "git", "stash", "push", "-m", "wip"); code != 0 {
		t.Fatalf("gw git stash push failed: code=%d err=%s", code, errOut)
	}
	if code, _, errOut := runSubprocess(t, repo, baseEnv, nil, gwBin, "git", "stash", "pop"); code != 0 {
		t.Fatalf("gw git stash pop failed: code=%d err=%s", code, errOut)
	}
	mustRunGitBin(t, gitBin, repo, baseEnv, "checkout", "--", "alias.txt")
	if code, _, errOut := runSubprocess(t, repo, baseEnv, nil, gwBin, "git", "notes", "add", "-m", "note text", "HEAD"); code != 0 {
		t.Fatalf("gw git notes add failed: code=%d err=%s", code, errOut)
	}
	if code, _, errOut := runSubprocess(t, repo, baseEnv, nil, gwBin, "git", "tag", "-a", "v1.0", "-m", "annotated release"); code != 0 {
		t.Fatalf("gw git tag -a failed: code=%d err=%s", code, errOut)
	}
	// tag.gpgSign=true with --no-sign stays completely offline.
	tagSignCfg := filepath.Join(homeDir, "tagsign.gitconfig")
	if err := os.WriteFile(tagSignCfg, []byte(
		"[user]\n\tname = Gateway Signer\n\temail = signer@example.com\n\tsigningKey = "+gwclient.GitSigningKeySentinel+"\n"+
			"[gpg]\n\tformat = ssh\n[tag]\n\tgpgSign = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tagSignEnv := signBaseEnv(homeDir, fullPATH, tagSignCfg,
		"GW_ORIGIN="+sg.origin,
		"GW_SERVER_CERT="+sg.pinFile,
	)
	if code, _, errOut := runSubprocess(t, repo, tagSignEnv, nil, gwBin, "git", "tag", "-a", "--no-sign", "v1.1", "-m", "unsigned tag opt-out"); code != 0 {
		t.Fatalf("gw git tag -a --no-sign with tag.gpgSign=true failed: code=%d err=%s", code, errOut)
	}
	if sg.capsHits.Load() != 0 || sg.mintHits.Load() != 0 || sg.sshAccepts.Load() != 0 {
		t.Fatalf("local ops contacted gateway: caps=%d mints=%d dials=%d",
			sg.capsHits.Load(), sg.mintHits.Load(), sg.sshAccepts.Load())
	}
	// tag.gpgSign=true without sign:tag (even while sign:commit is held) fails with missing sign:tag grant
	// (policy refuses sign:tag here, so it must not suggest `gw add sign:tag`), without minting a ticket or dialing SSH.
	if code, _, errOut := runSubprocess(t, repo, tagSignEnv, nil, gwBin, "git", "tag", "-a", "v1.2", "-m", "signed tag"); code == 0 {
		t.Fatal("gw git tag -a with tag.gpgSign=true unexpectedly succeeded without sign:tag")
	} else if !strings.Contains(string(errOut), "missing sign:tag grant") || !strings.Contains(string(errOut), "gateway policy does not allow it: ask the human") || !strings.Contains(string(errOut), "--no-sign") || !strings.Contains(string(errOut), "tag.gpgSign=false") || strings.Contains(string(errOut), "gw add sign:tag") {
		t.Fatalf("tag.gpgSign=true failure missing clear diagnostic:\n%s", errOut)
	}
	if sg.mintHits.Load() != 0 || sg.sshAccepts.Load() != 0 {
		t.Fatalf("missing sign:tag grant minted ticket or dialed SSH: caps=%d mints=%d dials=%d",
			sg.capsHits.Load(), sg.mintHits.Load(), sg.sshAccepts.Load())
	}

	// 5. Fail closed on locked gateway, capabilities 503, and missing GW_ORIGIN /
	// GW_SERVER_CERT when signing is requested; non-signing commands stay offline.
	headBefore503 := strings.TrimSpace(mustRunGitBin(t, gitBin, repo, baseEnv, "rev-parse", "HEAD"))
	if err := os.WriteFile(filepath.Join(repo, "fail503.txt"), []byte("must not commit\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, repo, baseEnv, "add", "fail503.txt")

	// Locked gateway fails closed on signed commit while status still works offline.
	sg.failLocked.Store(true)
	code, _, errOut = runSubprocess(t, repo, signEnabledEnv, nil, gwBin, "git", "commit", "-m", "locked sign")
	sg.failLocked.Store(false)
	if code == 0 || !strings.Contains(string(errOut), "locked") {
		t.Fatalf("locked signed commit: code=%d err=%q", code, errOut)
	}
	if got := strings.TrimSpace(mustRunGitBin(t, gitBin, repo, baseEnv, "rev-parse", "HEAD")); got != headBefore503 {
		t.Fatalf("HEAD moved on locked failure: got %s, want %s", got, headBefore503)
	}

	sg.failCaps503.Store(true)
	code, _, errOut = runSubprocess(t, repo, signEnabledEnv, nil, gwBin, "git", "commit", "-m", "should fail closed")
	sg.failCaps503.Store(false)
	if code == 0 {
		t.Fatal("gw git commit unexpectedly succeeded when capabilities returned 503")
	}
	if !strings.Contains(string(errOut), "capabilities") || !strings.Contains(string(errOut), "gw status") {
		t.Fatalf("503 failure missing clear error and remedy on stderr:\n%s", errOut)
	}
	if headAfter503 := strings.TrimSpace(mustRunGitBin(t, gitBin, repo, baseEnv, "rev-parse", "HEAD")); headAfter503 != headBefore503 {
		t.Fatalf("HEAD moved on 503 failure: got %s, want %s", headAfter503, headBefore503)
	}

	// Missing GW_ORIGIN on an active enrollment allows status offline and fails closed on signing.
	noOriginEnv := signBaseEnv(homeDir, fullPATH, signGlobalCfg,
		"GW_SERVER_CERT="+sg.pinFile,
	)
	if code, _, errOut := runSubprocess(t, repo, noOriginEnv, nil, gwBin, "git", "status", "--short"); code != 0 {
		t.Fatalf("gw git status failed with GW_ORIGIN unset: code=%d err=%s", code, errOut)
	}
	if code, _, errOut := runSubprocess(t, repo, noOriginEnv, nil, gwBin, "git", "commit", "-m", "missing origin"); code == 0 {
		t.Fatal("gw git commit unexpectedly succeeded with GW_ORIGIN unset on an active enrollment")
	} else if !strings.Contains(string(errOut), gwclient.EnvOrigin) || !strings.Contains(string(errOut), "set "+gwclient.EnvOrigin) {
		t.Fatalf("missing GW_ORIGIN error missing var/remedy:\n%s", errOut)
	}
	if got := strings.TrimSpace(mustRunGitBin(t, gitBin, repo, baseEnv, "rev-parse", "HEAD")); got != headBefore503 {
		t.Fatalf("HEAD moved when GW_ORIGIN was unset: got %s, want %s", got, headBefore503)
	}

	// Missing GW_SERVER_CERT on an active enrollment allows status offline and fails closed on signing.
	noCertEnv := signBaseEnv(homeDir, fullPATH, signGlobalCfg,
		"GW_ORIGIN="+sg.origin,
	)
	if code, _, errOut := runSubprocess(t, repo, noCertEnv, nil, gwBin, "git", "status", "--short"); code != 0 {
		t.Fatalf("gw git status failed with GW_SERVER_CERT unset: code=%d err=%s", code, errOut)
	}
	if code, _, errOut := runSubprocess(t, repo, noCertEnv, nil, gwBin, "git", "commit", "-m", "missing server cert"); code == 0 {
		t.Fatal("gw git commit unexpectedly succeeded with GW_SERVER_CERT unset on an active enrollment")
	} else if !strings.Contains(string(errOut), gwclient.EnvServerCert) || !strings.Contains(string(errOut), "set "+gwclient.EnvServerCert) {
		t.Fatalf("missing GW_SERVER_CERT error missing var/remedy:\n%s", errOut)
	}
	if got := strings.TrimSpace(mustRunGitBin(t, gitBin, repo, baseEnv, "rev-parse", "HEAD")); got != headBefore503 {
		t.Fatalf("HEAD moved when GW_SERVER_CERT was unset: got %s, want %s", got, headBefore503)
	}

	// Omitted/null/malformed live_grants and missing signing_public_key or
	// commit_identity on signing attempts must fail closed with both reason and
	// remedy and leave HEAD unchanged.
	for _, tc := range []struct {
		name      string
		body      string
		wantErr   string
		wantRemed string
	}{
		{
			name:      "omitted-live-grants",
			body:      `{"principal_id":"p","name":"n","client":"dev","signing_public_key":"` + key1Pub + `","commit_identity":{"name":"Gateway Signer","email":"signer@example.com"}}`,
			wantErr:   "omitted live_grants",
			wantRemed: "gateway operator",
		},
		{
			name:      "malformed-null-member",
			body:      `{"principal_id":"p","name":"n","client":"dev","signing_public_key":"` + key1Pub + `","commit_identity":{"name":"Gateway Signer","email":"signer@example.com"},"live_grants":[null]}`,
			wantErr:   "malformed live_grants",
			wantRemed: "gateway operator",
		},
		{
			name:      "malformed-empty-object-member",
			body:      `{"principal_id":"p","name":"n","client":"dev","signing_public_key":"` + key1Pub + `","commit_identity":{"name":"Gateway Signer","email":"signer@example.com"},"live_grants":[{}]}`,
			wantErr:   "malformed live_grants",
			wantRemed: "gateway operator",
		},
		{
			name:      "malformed-targeted-sign-commit",
			body:      `{"principal_id":"p","name":"n","client":"dev","signing_public_key":"` + key1Pub + `","commit_identity":{"name":"Gateway Signer","email":"signer@example.com"},"live_grants":[{"permission":"sign:commit","target":"octo/widgets"}]}`,
			wantErr:   "malformed sign:commit",
			wantRemed: "gateway operator",
		},
		{
			name:      "malformed-targeted-sign-commit-with-valid",
			body:      `{"principal_id":"p","name":"n","client":"dev","signing_public_key":"` + key1Pub + `","commit_identity":{"name":"Gateway Signer","email":"signer@example.com"},"live_grants":[{"permission":"sign:commit"},{"permission":"sign:commit","target":"octo/widgets"}]}`,
			wantErr:   "malformed sign:commit",
			wantRemed: "gateway operator",
		},
		{
			name:      "missing-signing-key",
			body:      `{"principal_id":"p","name":"n","client":"dev","live_grants":[{"permission":"sign:commit"}],"commit_identity":{"name":"Gateway Signer","email":"signer@example.com"}}`,
			wantErr:   "not configured",
			wantRemed: "signing.key",
		},
		{
			name:      "missing-commit-identity",
			body:      `{"principal_id":"p","name":"n","client":"dev","live_grants":[{"permission":"sign:commit"}],"signing_public_key":"` + key1Pub + `"}`,
			wantErr:   "commit identity",
			wantRemed: "github.identity",
		},
	} {
		sg.capsOverride.Store(tc.body)
		code, _, errOut = runSubprocess(t, repo, signEnabledEnv, nil, gwBin, "git", "commit", "--allow-empty", "-m", tc.name)
		sg.capsOverride.Store("")
		if code == 0 || !strings.Contains(string(errOut), tc.wantErr) || !strings.Contains(string(errOut), tc.wantRemed) {
			t.Fatalf("%s: code=%d err=%q (want %q and %q)", tc.name, code, errOut, tc.wantErr, tc.wantRemed)
		}
		if got := strings.TrimSpace(mustRunGitBin(t, gitBin, repo, baseEnv, "rev-parse", "HEAD")); got != headBefore503 {
			t.Fatalf("HEAD moved on %s: got %s, want %s", tc.name, got, headBefore503)
		}
	}
	mustRunGitBin(t, gitBin, repo, baseEnv, "reset", "--hard", headBefore503)

	// Invalid or overflowing GIT_CONFIG_COUNT in an enrolled workspace leaves
	// the caller's value untouched (adding nothing) so native git runs or
	// reports its own error identically to plain git.
	for _, badCount := range []string{"bogus", "-1", "2147483647"} {
		badCountEnv := append(slices.Clone(plainAuthorEnv), "GIT_CONFIG_COUNT="+badCount)
		for _, gitArgs := range [][]string{
			{"--version"},
			{"commit", "--allow-empty", "-m", "bad count " + badCount},
		} {
			nCode, nOut, nErr := runSubprocess(t, repo, badCountEnv, nil, gitBin, gitArgs...)
			gCode, gOut, gErr := runSubprocess(t, repo, badCountEnv, nil, gwBin, append([]string{"git"}, gitArgs...)...)
			if gCode != nCode || !bytes.Equal(gOut, nOut) || !bytes.Equal(gErr, nErr) {
				t.Fatalf("bad GIT_CONFIG_COUNT=%q %v mismatch:\nnative: code=%d out=%q err=%q\ngw git: code=%d out=%q err=%q",
					badCount, gitArgs, nCode, nOut, nErr, gCode, gOut, gErr)
			}
		}
		if got := strings.TrimSpace(mustRunGitBin(t, gitBin, repo, baseEnv, "rev-parse", "HEAD")); got != headBefore503 {
			t.Fatalf("HEAD moved with invalid GIT_CONFIG_COUNT=%q: got %s, want %s", badCount, got, headBefore503)
		}
	}

	// Explicitly empty GW_DIR= must fail closed even in a directory with no .gw
	// (distinct from GW_DIR being unset, which is case a).
	emptyGWDirNoWS := filepath.Join(root, "empty-gwdir-no-ws")
	if err := os.Mkdir(emptyGWDirNoWS, 0o700); err != nil {
		t.Fatal(err)
	}
	emptyGWDirEnv := signBaseEnv(homeDir, fullPATH, "/dev/null",
		"GW_CEILING_DIRECTORIES="+root,
		"GW_DIR=",
	)
	if code, _, errOut := runSubprocess(t, emptyGWDirNoWS, emptyGWDirEnv, nil, gwBin, "git", "--version"); code == 0 {
		t.Fatal("gw git --version unexpectedly succeeded with explicit empty GW_DIR=")
	} else if !strings.Contains(string(errOut), "GW_DIR is set but empty") || !strings.Contains(string(errOut), "unset it") {
		t.Fatalf("empty GW_DIR= error missing diagnostic/remedy:\n%s", errOut)
	}
	emptyGWDirEnrolledEnv := append(slices.Clone(plainAuthorEnv), "GW_DIR=")
	if code, _, errOut := runSubprocess(t, repo, emptyGWDirEnrolledEnv, nil, gwBin, "git", "commit", "--allow-empty", "-m", "empty GW_DIR"); code == 0 {
		t.Fatal("gw git commit unexpectedly succeeded with explicit empty GW_DIR= in enrolled workspace")
	} else if !strings.Contains(string(errOut), "GW_DIR is set but empty") || !strings.Contains(string(errOut), "unset it") {
		t.Fatalf("empty GW_DIR= in enrolled workspace missing diagnostic/remedy:\n%s", errOut)
	}
	if got := strings.TrimSpace(mustRunGitBin(t, gitBin, repo, baseEnv, "rev-parse", "HEAD")); got != headBefore503 {
		t.Fatalf("HEAD moved with empty GW_DIR=: got %s, want %s", got, headBefore503)
	}

	// Nonexistent explicit GW_DIR does not block local commands (status/diff/log
	// or unsigned commits), and fails closed at sentinel sign time naming
	// GW_DIR, path, and remedy with HEAD unchanged.
	missingGWDir := filepath.Join(root, "does-not-exist-gw")
	badDirROEnv := append(slices.Clone(plainAuthorEnv), "GW_DIR="+missingGWDir)
	for _, roArgs := range [][]string{{"status", "--short"}, {"diff"}, {"log", "-n", "1", "--oneline"}} {
		if code, _, errOut := runSubprocess(t, repo, badDirROEnv, nil, gwBin, append([]string{"git"}, roArgs...)...); code != 0 {
			t.Fatalf("gw git %v with nonexistent GW_DIR failed: code=%d err=%q", roArgs, code, errOut)
		}
	}
	badDirSignEnv := append(slices.Clone(signEnabledEnv), "GW_DIR="+missingGWDir)
	if code, _, errOut := runSubprocess(t, repo, badDirSignEnv, nil, gwBin, "git", "commit", "--allow-empty", "-m", "nonexistent GW_DIR"); code == 0 {
		t.Fatal("gw git signed commit unexpectedly succeeded with nonexistent explicit GW_DIR")
	} else if !strings.Contains(string(errOut), gwclient.EnvDir) || !strings.Contains(string(errOut), missingGWDir) || !strings.Contains(string(errOut), "gw init") {
		t.Fatalf("nonexistent GW_DIR error missing var/path/remedy:\n%s", errOut)
	}
	if got := strings.TrimSpace(mustRunGitBin(t, gitBin, repo, baseEnv, "rev-parse", "HEAD")); got != headBefore503 {
		t.Fatalf("HEAD moved with nonexistent explicit GW_DIR: got %s, want %s", got, headBefore503)
	}

	// Missing .gw/current does not block local commands (status/diff/log), and
	// fails closed at sentinel sign time with gw init remedy and unchanged HEAD.
	curPtr := filepath.Join(wsDir, ".gw", "current")
	savedCurPtr := filepath.Join(root, "saved-current")
	if err := os.Rename(curPtr, savedCurPtr); err != nil {
		t.Fatal(err)
	}
	for _, roArgs := range [][]string{{"status", "--short"}, {"diff"}, {"log", "-n", "1", "--oneline"}} {
		if code, _, errOut := runSubprocess(t, repo, plainAuthorEnv, nil, gwBin, append([]string{"git"}, roArgs...)...); code != 0 {
			_ = os.Rename(savedCurPtr, curPtr)
			t.Fatalf("gw git %v with missing .gw/current failed: code=%d err=%q", roArgs, code, errOut)
		}
	}
	code, _, errOut = runSubprocess(t, repo, signEnabledEnv, nil, gwBin, "git", "commit", "--allow-empty", "-m", "missing current pointer")
	if err := os.Rename(savedCurPtr, curPtr); err != nil {
		t.Fatal(err)
	}
	if code == 0 {
		t.Fatal("gw git signed commit unexpectedly succeeded when .gw/current was missing")
	}
	if !strings.Contains(string(errOut), "enrollment") || !strings.Contains(string(errOut), "gw init") {
		t.Fatalf("missing .gw/current error missing diagnostic/remedy:\n%s", errOut)
	}
	if got := strings.TrimSpace(mustRunGitBin(t, gitBin, repo, baseEnv, "rev-parse", "HEAD")); got != headBefore503 {
		t.Fatalf("HEAD moved when .gw/current was missing: got %s, want %s", got, headBefore503)
	}

	// Expired client certificate must fail closed with a re-enrollment error and unchanged HEAD.
	expiredNow := time.Now().UTC().Truncate(time.Second).Add(-10 * 24 * time.Hour)
	caKey, _, _ := sshTestKeyPair(t)
	expiredGW := startMiniSSHGateway(t, expiredNow, "127.0.0.1", 22, caKey, caKey, 2*24*time.Hour)
	expiredWSDir := filepath.Join(root, "ws-expired-sign")
	if err := os.Mkdir(expiredWSDir, 0o700); err != nil {
		t.Fatal(err)
	}
	expiredInitEnv := func(k string) string {
		switch k {
		case gwclient.EnvOrigin:
			return expiredGW.origin
		case gwclient.EnvServerCert:
			return expiredGW.pinFile
		case gwclient.EnvClientToken:
			return expiredGW.token
		case gwclient.EnvDir:
			return filepath.Join(expiredWSDir, ".gw")
		default:
			return ""
		}
	}
	if _, err := gwclient.Init(context.Background(), gwclient.InitOptions{
		Cwd:    expiredWSDir,
		Getenv: stateDirGetenv(expiredWSDir, expiredInitEnv),
		Now:    func() time.Time { return expiredNow },
	}); err != nil {
		t.Fatalf("expired workspace Init: %v", err)
	}
	expiredRepo := filepath.Join(expiredWSDir, "repo")
	expiredPlainEnv := signBaseEnv(homeDir, fullPATH, "/dev/null",
		"GIT_AUTHOR_NAME=Local Dev", "GIT_AUTHOR_EMAIL=local@example.com",
		"GIT_COMMITTER_NAME=Local Dev", "GIT_COMMITTER_EMAIL=local@example.com",
	)
	mustRunGitBin(t, gitBin, expiredWSDir, expiredPlainEnv, "init", "-b", "main", expiredRepo)
	mustRunGitBin(t, gitBin, expiredRepo, expiredPlainEnv, "commit", "--allow-empty", "-m", "seed expired repo")
	expiredHeadBefore := strings.TrimSpace(mustRunGitBin(t, gitBin, expiredRepo, expiredPlainEnv, "rev-parse", "HEAD"))
	expiredGWEnv := append(slices.Clone(expiredPlainEnv),
		"GW_DIR="+filepath.Join(expiredWSDir, ".gw"),
		"GW_ORIGIN="+expiredGW.origin,
		"GW_SERVER_CERT="+expiredGW.pinFile,
	)
	if code, _, errOut := runSubprocess(t, expiredRepo, expiredGWEnv, nil, gwBin, "git", "status", "--short"); code != 0 {
		t.Fatalf("gw git status with expired cert unexpectedly failed: code=%d err=%s", code, errOut)
	}
	if code, _, errOut := runSubprocess(t, expiredRepo, expiredGWEnv, nil, gwBin, "git",
		"-c", "gpg.format=ssh", "-c", "user.signingKey="+gwclient.GitSigningKeySentinel,
		"commit", "-S", "--allow-empty", "-m", "expired commit"); code == 0 {
		t.Fatal("gw git commit -S unexpectedly succeeded with an expired client certificate")
	} else if !strings.Contains(string(errOut), "expired") || !strings.Contains(string(errOut), "gw init") {
		t.Fatalf("expired cert error missing re-enroll diagnostic:\n%s", errOut)
	}
	if got := strings.TrimSpace(mustRunGitBin(t, gitBin, expiredRepo, expiredPlainEnv, "rev-parse", "HEAD")); got != expiredHeadBefore {
		t.Fatalf("HEAD moved with expired certificate: got %s, want %s", got, expiredHeadBefore)
	}

	// Without an active enrollment (no .gw, or an unenrolled .gw via implicit
	// discovery or explicit GW_DIR), unsigned commits and local commands stay
	// plain git with empty stderr, while sentinel-signed commits fail closed at
	// sign time with a "gw init" remedy and unchanged HEAD.
	for _, tc := range []struct {
		name        string
		createGW    bool
		explicitDir bool
		wantErr     string
	}{
		{"no-workspace", false, false, "workspace not found"},
		{"not-enrolled-implicit", true, false, "enrollment"},
		{"not-enrolled-explicit", true, true, "enrollment"},
	} {
		dir := filepath.Join(root, "plain-"+tc.name)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if tc.createGW {
			ws, err := gwclient.ResolveForInit(context.Background(), dir, func(k string) string {
				if k == gwclient.EnvDir {
					return filepath.Join(dir, ".gw")
				}
				return ""
			})
			if err != nil {
				t.Fatalf("ResolveForInit(%s): %v", tc.name, err)
			}
			_ = ws.Close()
		}
		plainRepo := filepath.Join(dir, "repo")
		plainEnv := signBaseEnv(homeDir, fullPATH, "/dev/null",
			"GW_CEILING_DIRECTORIES="+wsguard.Ceiling(t, dir),
			"GW_ORIGIN="+sg.origin,
			"GW_SERVER_CERT="+sg.pinFile,
			"GIT_AUTHOR_NAME=Local Dev", "GIT_AUTHOR_EMAIL=local@example.com",
			"GIT_COMMITTER_NAME=Local Dev", "GIT_COMMITTER_EMAIL=local@example.com",
		)
		if tc.explicitDir {
			plainEnv = append(plainEnv, "GW_DIR="+filepath.Join(dir, ".gw"))
		}
		mustRunGitBin(t, gitBin, dir, plainEnv, "init", "-b", "main", plainRepo)
		mustRunGitBin(t, gitBin, plainRepo, plainEnv, "commit", "--allow-empty", "-m", "seed "+tc.name)
		if err := os.WriteFile(filepath.Join(plainRepo, "p.txt"), []byte("plain\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		mustRunGitBin(t, gitBin, plainRepo, plainEnv, "add", "p.txt")
		code, _, errOut := runSubprocess(t, plainRepo, plainEnv, nil, gwBin, "git", "commit", "-m", "plain "+tc.name)
		if code != 0 || len(errOut) != 0 {
			t.Fatalf("%s unsigned gw git commit failed: code=%d err=%q", tc.name, code, errOut)
		}
		if raw := mustRunGitBin(t, gitBin, plainRepo, plainEnv, "cat-file", "commit", "HEAD"); strings.Contains(raw, "gpgsig ") {
			t.Fatalf("%s unsigned commit was unexpectedly signed:\n%s", tc.name, raw)
		}

		headBeforeSign := strings.TrimSpace(mustRunGitBin(t, gitBin, plainRepo, plainEnv, "rev-parse", "HEAD"))
		code, _, errOut = runSubprocess(t, plainRepo, plainEnv, nil, gwBin, "git",
			"-c", "gpg.format=ssh", "-c", "user.signingKey="+gwclient.GitSigningKeySentinel,
			"commit", "-S", "--allow-empty", "-m", "signed "+tc.name)
		if code == 0 {
			t.Fatalf("%s sentinel-signed commit unexpectedly succeeded without active enrollment", tc.name)
		}
		if !strings.Contains(string(errOut), tc.wantErr) || !strings.Contains(string(errOut), "gw init") {
			t.Fatalf("%s error missing %q / gw init remedy:\n%s", tc.name, tc.wantErr, errOut)
		}
		if got := strings.TrimSpace(mustRunGitBin(t, gitBin, plainRepo, plainEnv, "rev-parse", "HEAD")); got != headBeforeSign {
			t.Fatalf("%s moved HEAD on unenrolled sentinel sign: got %s, want %s", tc.name, got, headBeforeSign)
		}
	}

	mustRunGitBin(t, gitBin, repo, baseEnv, "reset", "--hard", commit1OID)

	// 6. Native ssh-keygen pass-through offline (0 gateway hits):
	// `gw -Y ...` for verify, find-principals, check-novalidate, match-principals,
	// and non-git sign invocations execs native ssh-keygen unchanged before any
	// workspace or gateway discovery, while non-`-Y` flags like `-h` remain gw CLI.
	sg.resetCounts()
	noWSVerifyEnv := signBaseEnv(homeDir, fullPATH, "/dev/null", "GW_CEILING_DIRECTORIES="+root)
	mustRunGitBin(t, gitBin, repo, noWSVerifyEnv,
		"-c", "gpg.format=ssh",
		"-c", "gpg.ssh.program="+gwBin,
		"-c", "gpg.ssh.allowedSignersFile="+allowedSigners,
		"verify-commit", "HEAD")
	if out := mustRunGitBin(t, gitBin, repo, noWSVerifyEnv,
		"-c", "gpg.format=ssh",
		"-c", "gpg.ssh.program="+gwBin,
		"-c", "gpg.ssh.allowedSignersFile="+allowedSigners,
		"log", "-n", "1", "--show-signature"); !strings.Contains(out, `Good "git" signature`) {
		t.Fatalf("git log --show-signature with gpg.ssh.program=gw missing good signature:\n%s", out)
	}

	code, out, errOut = runSubprocess(t, root, noWSVerifyEnv, nil, gwBin,
		"-Y", "match-principals", "-f", allowedSigners, "-I", sg.signEmail)
	if code != 0 || !strings.Contains(string(out), sg.signEmail) {
		t.Fatalf("gw -Y match-principals failed: code=%d out=%q err=%q", code, out, errOut)
	}
	sigPayload, sigArmor := extractCommitSigParts(t, commit1Raw)
	sigTmp := filepath.Join(root, "check.sig")
	if err := os.WriteFile(sigTmp, []byte(sigArmor), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runSubprocess(t, root, noWSVerifyEnv, []byte(sigPayload), gwBin,
		"-Y", "check-novalidate", "-n", "git", "-s", sigTmp); code != 0 {
		t.Fatalf("gw -Y check-novalidate failed: code=%d err=%q", code, errOut)
	}
	// Non-`-Y` flags like `-h` still dispatch to gw's own CLI help.
	if code, out, errOut := runSubprocess(t, root, noWSVerifyEnv, nil, gwBin, "-h"); code != 0 || !strings.Contains(string(out), "Usage: gw") {
		t.Fatalf("gw -h failed: code=%d out=%q err=%q", code, out, errOut)
	}
	// Tampered payload fails verify.
	if code, _, _ := runSubprocess(t, root, noWSVerifyEnv, []byte(sigPayload+"tamper"), gwBin,
		"-Y", "verify", "-f", allowedSigners, "-I", sg.signEmail, "-n", "git", "-s", sigTmp); code == 0 {
		t.Fatal("verify unexpectedly succeeded on tampered payload")
	}
	// Non-git namespace and non-matching -Y signing shapes pass through to native ssh-keygen
	// (never touch the gateway signing key).
	nonGitBuf := filepath.Join(root, "non-git-buf")
	if err := os.WriteFile(nonGitBuf, []byte("hello file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runSubprocess(t, wsDir, baseEnv, nil, gwBin, "-Y", "sign", "-n", "file", "-f", personalKeyPath, nonGitBuf); code != 0 {
		t.Fatalf("non-git native pass-through failed: code=%d err=%q", code, errOut)
	}
	// Sentinel in an unexpected argv shape fails with gw's typed error (never falls through to ssh-keygen).
	if code, _, errOut := runSubprocess(t, wsDir, baseEnv, nil, gwBin, "-Y", "sign", "-n", "file", "-f", gwclient.GitSigningKeySentinel, nonGitBuf); code == 0 ||
		!strings.Contains(string(errOut), "unexpected arguments") || !strings.Contains(string(errOut), "-Y sign -n file") {
		t.Fatalf("sentinel with unexpected args: code=%d err=%q", code, errOut)
	}
	if sg.capsHits.Load() != 0 || sg.mintHits.Load() != 0 || sg.sshAccepts.Load() != 0 {
		t.Fatalf("offline native ssh-keygen pass-through contacted gateway: caps=%d mints=%d dials=%d",
			sg.capsHits.Load(), sg.mintHits.Load(), sg.sshAccepts.Load())
	}

	// 7. Opt-out flags (`--no-gpg-sign` and `-c commit.gpgSign=false`) with
	// commit.gpgSign=true create unsigned commits with 0 gateway hits.
	sg.resetCounts()
	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("three\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, repo, signEnabledEnv, "add", "a.txt")
	if code, _, errOut := runSubprocess(t, repo, signEnabledEnv, nil, gwBin, "git", "commit", "--no-gpg-sign", "-m", "unsigned opt-out"); code != 0 {
		t.Fatalf("gw git commit --no-gpg-sign failed: %s", errOut)
	}
	if raw := mustRunGitBin(t, gitBin, repo, baseEnv, "cat-file", "commit", "HEAD"); strings.Contains(raw, "gpgsig ") {
		t.Fatalf("--no-gpg-sign commit was unexpectedly signed:\n%s", raw)
	}
	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("four\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, repo, signEnabledEnv, "add", "a.txt")
	if code, _, errOut := runSubprocess(t, repo, signEnabledEnv, nil, gwBin, "git", "-c", "commit.gpgSign=false", "commit", "-m", "config opt-out"); code != 0 {
		t.Fatalf("gw git -c commit.gpgSign=false commit failed: %s", errOut)
	}
	if raw := mustRunGitBin(t, gitBin, repo, baseEnv, "cat-file", "commit", "HEAD"); strings.Contains(raw, "gpgsig ") {
		t.Fatalf("-c commit.gpgSign=false commit was unexpectedly signed:\n%s", raw)
	}
	if sg.capsHits.Load() != 0 || sg.mintHits.Load() != 0 || sg.sshAccepts.Load() != 0 {
		t.Fatalf("opt-out commits contacted gateway: caps=%d mints=%d dials=%d",
			sg.capsHits.Load(), sg.mintHits.Load(), sg.sshAccepts.Load())
	}

	// 8. Structurally invalid payloads and preexisting .sig must fail locally with
	// ZERO HTTPS caps requests, ZERO cert mints, and ZERO SSH dials.
	keyFile := filepath.Join(root, "gw-sentinel.key")
	if err := os.WriteFile(keyFile, []byte(gwclient.GitSigningKeySentinel+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sg.resetCounts()
	directInvalidPayloads := []struct {
		name    string
		payload []byte
		wantErr string
	}{
		{"presigned-tag", []byte("object 4b825dc642cb6eb9a060e54bf8d69288fbee4904\ntype commit\ntag v1\ntagger Gateway Signer <signer@example.com> 1700000000 +0000\n\ntag msg\n-----BEGIN SSH SIGNATURE-----\nfake\n-----END SSH SIGNATURE-----\n"), "not an unsigned git tag"},
		{"mergetag", []byte("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor Gateway Signer <signer@example.com> 1700000000 +0000\ncommitter Gateway Signer <signer@example.com> 1700000000 +0000\nmergetag object 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\nmsg\n"), "not an unsigned git commit"},
		{"existing-gpgsig", []byte("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor Gateway Signer <signer@example.com> 1700000000 +0000\ncommitter Gateway Signer <signer@example.com> 1700000000 +0000\ngpgsig -----BEGIN SSH SIGNATURE-----\n\nmsg\n"), "not an unsigned git commit"},
		{"oversized", bytes.Repeat([]byte("x"), sshpolicy.MaxSignPayloadBytes+1), "maximum size"},
	}
	for _, tc := range directInvalidPayloads {
		p := filepath.Join(root, "bad-"+tc.name)
		if err := os.WriteFile(p, tc.payload, 0o600); err != nil {
			t.Fatal(err)
		}
		code, _, errOut := runSubprocess(t, wsDir, baseEnv, nil, gwBin, "-Y", "sign", "-n", "git", "-f", keyFile, "-U", p)
		if code == 0 || !strings.Contains(string(errOut), tc.wantErr) {
			t.Fatalf("direct invalid %s: code=%d err=%q (want %q)", tc.name, code, errOut, tc.wantErr)
		}
		if _, err := os.Lstat(p + ".sig"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("invalid %s unexpectedly wrote .sig file", tc.name)
		}
	}
	// Preexisting <file>.sig refused without overwriting.
	validBuf := filepath.Join(root, "valid-commit-buf")
	if err := os.WriteFile(validBuf, []byte(sigPayload), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(validBuf+".sig", []byte("EXISTING-SIG\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errOut = runSubprocess(t, wsDir, baseEnv, nil, gwBin, "-Y", "sign", "-n", "git", "-f", keyFile, "-U", validBuf)
	if code == 0 || !strings.Contains(string(errOut), "already exists") {
		t.Fatalf("preexisting sig: code=%d err=%q", code, errOut)
	}
	if got, _ := os.ReadFile(validBuf + ".sig"); string(got) != "EXISTING-SIG\n" {
		t.Fatalf("preexisting sig was overwritten: %q", got)
	}
	if sg.capsHits.Load() != 0 || sg.mintHits.Load() != 0 || sg.sshAccepts.Load() != 0 {
		t.Fatalf("structurally invalid signing inputs contacted gateway: caps=%d mints=%d dials=%d",
			sg.capsHits.Load(), sg.mintHits.Load(), sg.sshAccepts.Load())
	}

	// 9. Personal keys (key file and ssh-agent) pass through unchanged to real
	// ssh-keygen with ZERO gateway calls (even while the gateway is locked);
	// foreign author/committer under gateway signing still fails with named
	// errors and ZERO SSH cert mints or SSH dials.
	sg.resetCounts()
	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("five\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, repo, baseEnv, "add", "a.txt")

	// Personal key file in an enrolled workspace while gateway is locked: signs
	// with the personal key exactly as plain git does and makes 0 gateway calls.
	personalInEnrolledCfg := filepath.Join(homeDir, "personal-enrolled.gitconfig")
	personalInEnrolledText := "[user]\n\tname = Personal Dev\n\temail = personal@example.com\n\tsigningKey = " + personalKeyPath + "\n" +
		"[gpg]\n\tformat = ssh\n" +
		"[commit]\n\tgpgSign = true\n"
	if err := os.WriteFile(personalInEnrolledCfg, []byte(personalInEnrolledText), 0o600); err != nil {
		t.Fatal(err)
	}
	personalInEnrolledEnv := signBaseEnv(homeDir, fullPATH, personalInEnrolledCfg,
		"GW_ORIGIN="+sg.origin,
		"GW_SERVER_CERT="+sg.pinFile,
	)
	sg.failLocked.Store(true)
	code, _, errOut = runSubprocess(t, repo, personalInEnrolledEnv, nil, gwBin, "git", "commit", "--allow-empty", "-m", "personal key file")
	sg.failLocked.Store(false)
	if code != 0 {
		t.Fatalf("gw git commit with personal key file failed: code=%d err=%s", code, errOut)
	}
	personalRaw := mustRunGitBin(t, gitBin, repo, baseEnv, "cat-file", "commit", "HEAD")
	pPayload, pArmor := extractCommitSigParts(t, personalRaw)
	pSigTmp := filepath.Join(root, "personal.sig")
	if err := os.WriteFile(pSigTmp, []byte(pArmor), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runSubprocess(t, root, baseEnv, []byte(pPayload), sshKeygen,
		"-Y", "verify", "-f", personalAllowed, "-I", "personal@example.com", "-n", "git", "-s", pSigTmp); code != 0 {
		t.Fatalf("ssh-keygen -Y verify failed on personal key commit: code=%d err=%q", code, errOut)
	}
	if sg.capsHits.Load() != 0 || sg.mintHits.Load() != 0 || sg.sshAccepts.Load() != 0 {
		t.Fatalf("personal key file commit contacted gateway: caps=%d mints=%d dials=%d",
			sg.capsHits.Load(), sg.mintHits.Load(), sg.sshAccepts.Load())
	}

	// Personal key held ONLY in an ssh-agent (`user.signingKey = key::ssh-ed25519 ...`):
	// git passes `-U` and a temp key file; gw preserves `-U` and `SSH_AUTH_SOCK`
	// so the agent signs with ZERO gateway calls.
	t.Run("personal-ssh-agent-passthrough", func(t *testing.T) {
		_, agentPEM, agentPub := sshTestKeyPair(t)
		sock := startTestSSHAgentWithKey(t, agentPEM)
		agentAllowed := filepath.Join(t.TempDir(), "agent_allowed")
		if err := os.WriteFile(agentAllowed, []byte("agent@example.com "+agentPub+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		agentCfg := filepath.Join(homeDir, "personal-agent.gitconfig")
		agentCfgText := "[user]\n\tname = Agent Dev\n\temail = agent@example.com\n\tsigningKey = key::" + agentPub + "\n" +
			"[gpg]\n\tformat = ssh\n" +
			"[commit]\n\tgpgSign = true\n"
		if err := os.WriteFile(agentCfg, []byte(agentCfgText), 0o600); err != nil {
			t.Fatal(err)
		}
		agentEnv := signBaseEnv(homeDir, fullPATH, agentCfg,
			"SSH_AUTH_SOCK="+sock,
			"GW_ORIGIN="+sg.origin,
			"GW_SERVER_CERT="+sg.pinFile,
		)
		sg.resetCounts()
		sg.failLocked.Store(true)
		defer sg.failLocked.Store(false)
		code, _, errOut := runSubprocess(t, repo, agentEnv, nil, gwBin, "git", "commit", "--allow-empty", "-m", "personal ssh-agent key")
		if code != 0 {
			t.Fatalf("gw git commit with personal ssh-agent key failed: code=%d err=%s", code, errOut)
		}
		raw := mustRunGitBin(t, gitBin, repo, baseEnv, "cat-file", "commit", "HEAD")
		aPayload, aArmor := extractCommitSigParts(t, raw)
		aSigTmp := filepath.Join(t.TempDir(), "agent.sig")
		if err := os.WriteFile(aSigTmp, []byte(aArmor), 0o600); err != nil {
			t.Fatal(err)
		}
		if code, _, errOut := runSubprocess(t, root, baseEnv, []byte(aPayload), sshKeygen,
			"-Y", "verify", "-f", agentAllowed, "-I", "agent@example.com", "-n", "git", "-s", aSigTmp); code != 0 {
			t.Fatalf("ssh-keygen -Y verify failed on ssh-agent commit: code=%d err=%q", code, errOut)
		}
		if sg.capsHits.Load() != 0 || sg.mintHits.Load() != 0 || sg.sshAccepts.Load() != 0 {
			t.Fatalf("personal ssh-agent commit contacted gateway: caps=%d mints=%d dials=%d",
				sg.capsHits.Load(), sg.mintHits.Load(), sg.sshAccepts.Load())
		}
	})

	sg.resetCounts()
	code, _, errOut = runSubprocess(t, repo, signEnabledEnv, nil, gwBin, "git", "commit", "--allow-empty", "--author=Wrong Author <wrong@example.com>", "-m", "wrong author flag")
	if code == 0 || !strings.Contains(string(errOut), "does not match gateway commit identity") ||
		!strings.Contains(string(errOut), `git config user.name "Gateway Signer"`) ||
		!strings.Contains(string(errOut), "--reset-author") ||
		!strings.Contains(string(errOut), "--no-gpg-sign") {
		t.Fatalf("wrong --author: code=%d err=%q", code, errOut)
	}

	inheritedBadEnv := append(slices.Clone(signEnabledEnv),
		"GIT_AUTHOR_NAME=Inherited Wrong",
		"GIT_AUTHOR_EMAIL=wrong@example.com",
	)
	code, _, errOut = runSubprocess(t, repo, inheritedBadEnv, nil, gwBin, "git", "commit", "--allow-empty", "-m", "inherited wrong author")
	if code == 0 || !strings.Contains(string(errOut), "does not match gateway commit identity") || !strings.Contains(string(errOut), `git config user.email "signer@example.com"`) {
		t.Fatalf("inherited GIT_AUTHOR_*: code=%d err=%q", code, errOut)
	}
	if sg.mintHits.Load() != 0 || sg.sshAccepts.Load() != 0 {
		t.Fatalf("wrong identity minted SSH certs or dialed SSH: mints=%d dials=%d",
			sg.mintHits.Load(), sg.sshAccepts.Load())
	}

	// 10. Merge and revert under `gw git` with commit.gpgSign=true also create signed commits.
	mustRunGitBin(t, gitBin, repo, baseEnv, "reset", "--hard", commit1OID)
	mustRunGitBin(t, gitBin, repo, baseEnv, "checkout", "-b", "side")
	if err := os.WriteFile(filepath.Join(repo, "side.txt"), []byte("side\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, repo, baseEnv, "add", "side.txt")
	if code, _, errOut := runSubprocess(t, repo, signEnabledEnv, nil, gwBin, "git", "commit", "-m", "side commit"); code != 0 {
		t.Fatalf("side commit failed: %s", errOut)
	}
	sideOID := strings.TrimSpace(mustRunGitBin(t, gitBin, repo, baseEnv, "rev-parse", "HEAD"))
	mustRunGitBin(t, gitBin, repo, baseEnv, "checkout", "main")
	if err := os.WriteFile(filepath.Join(repo, "main.txt"), []byte("main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, repo, baseEnv, "add", "main.txt")
	if code, _, errOut := runSubprocess(t, repo, signEnabledEnv, nil, gwBin, "git", "commit", "-m", "main commit"); code != 0 {
		t.Fatalf("main commit failed: %s", errOut)
	}
	if code, _, errOut := runSubprocess(t, repo, signEnabledEnv, nil, gwBin, "git", "merge", "--no-ff", "side", "-m", "merge side"); code != 0 {
		t.Fatalf("gw git merge failed: %s", errOut)
	}
	mustRunGitBin(t, gitBin, repo, baseEnv, "-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "verify-commit", "HEAD")

	if code, _, errOut := runSubprocess(t, repo, signEnabledEnv, nil, gwBin, "git", "revert", "--no-edit", sideOID); code != 0 {
		t.Fatalf("gw git revert failed: %s", errOut)
	}
	mustRunGitBin(t, gitBin, repo, baseEnv, "-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "verify-commit", "HEAD")

	// 11. No `.gw/bin` directory is ever created, and if gateway signing config
	// disappears between preflight and `gw -Y sign ...`, the helper reports the
	// operator remedy without minting an SSH cert or dialing sign@.
	if _, err := os.Lstat(filepath.Join(wsDir, ".gw", "bin")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf(".gw/bin unexpectedly exists: err=%v", err)
	}
	helperBuf := filepath.Join(root, "helper-diag-buf")
	if err := os.WriteFile(helperBuf, []byte(sigPayload), 0o600); err != nil {
		t.Fatal(err)
	}
	sg.resetCounts()
	for _, tc := range []struct {
		name      string
		body      string
		wantErr   string
		wantRemed string
	}{
		{
			name:      "helper-missing-signing-key",
			body:      `{"principal_id":"p","name":"n","client":"dev","live_grants":[{"permission":"sign:commit"}],"commit_identity":{"name":"Gateway Signer","email":"signer@example.com"}}`,
			wantErr:   "not configured",
			wantRemed: "signing.key",
		},
		{
			name:      "helper-missing-commit-identity",
			body:      `{"principal_id":"p","name":"n","client":"dev","live_grants":[{"permission":"sign:commit"}],"signing_public_key":"` + key1Pub + `"}`,
			wantErr:   "commit identity",
			wantRemed: "github.identity",
		},
	} {
		sg.capsOverride.Store(tc.body)
		code, _, errOut := runSubprocess(t, wsDir, baseEnv, nil, gwBin, "-Y", "sign", "-n", "git", "-f", keyFile, "-U", helperBuf)
		sg.capsOverride.Store("")
		if code == 0 || !strings.Contains(string(errOut), tc.wantErr) || !strings.Contains(string(errOut), tc.wantRemed) {
			t.Fatalf("%s: code=%d err=%q (want %q and %q)", tc.name, code, errOut, tc.wantErr, tc.wantRemed)
		}
	}
	if sg.mintHits.Load() != 0 || sg.sshAccepts.Load() != 0 {
		t.Fatalf("helper config-error paths minted cert or dialed SSH: mints=%d dials=%d",
			sg.mintHits.Load(), sg.sshAccepts.Load())
	}

	// 12. Key rotation succeeds on the first commit (no cache/retry error),
	// gateway commit_identity change (refuses until user sets the new identity),
	// verification history, revocation file, and gw caps output:
	key2Pub := sg.rotateSigningKey(t)
	sg.grantSign(t, wsDir, baseEnv, gwBin)
	if err := os.WriteFile(filepath.Join(repo, "rotated.txt"), []byte("after rotation\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, repo, baseEnv, "add", "rotated.txt")
	if code, _, errOut := runSubprocess(t, repo, signEnabledEnv, nil, gwBin, "git", "commit", "-m", "signed with key2"); code != 0 {
		t.Fatalf("first commit after key rotation failed: %s", errOut)
	}
	commit2OID := strings.TrimSpace(mustRunGitBin(t, gitBin, repo, baseEnv, "rev-parse", "HEAD"))

	// Gateway changes commit_identity: gw never injects user.name/user.email, so
	// signing with the old user config fails with CommitIdentityMismatchError
	// naming the new identity to configure; passing -c user.name/email succeeds.
	sg.setCommitIdentity(t, "Rotated Identity", "rotated@example.com")
	sg.grantSign(t, wsDir, baseEnv, gwBin)
	if code, _, errOut := runSubprocess(t, repo, signEnabledEnv, nil, gwBin, "git", "commit", "--allow-empty", "-m", "mismatched after identity change"); code == 0 {
		t.Fatal("commit with mismatched identity after gateway identity change unexpectedly succeeded")
	} else if !strings.Contains(string(errOut), "Rotated Identity <rotated@example.com>") ||
		!strings.Contains(string(errOut), `git config user.name "Rotated Identity"`) ||
		!strings.Contains(string(errOut), `git config user.email "rotated@example.com"`) {
		t.Fatalf("identity mismatch after change missing expected guidance:\n%s", errOut)
	}
	if code, _, errOut := runSubprocess(t, repo, signEnabledEnv, nil, gwBin, "git",
		"-c", "user.name=Rotated Identity", "-c", "user.email=rotated@example.com",
		"commit", "--allow-empty", "-m", "signed with explicit updated identity"); code != 0 {
		t.Fatalf("commit with updated -c identity failed: %s", errOut)
	}
	if raw := mustRunGitBin(t, gitBin, repo, baseEnv, "cat-file", "commit", "HEAD"); !strings.Contains(raw, "author Rotated Identity <rotated@example.com>") {
		t.Fatalf("signed commit missing updated identity:\n%s", raw)
	}
	// Restore original identity for allowed_signers verification below.
	sg.setCommitIdentity(t, "Gateway Signer", "signer@example.com")
	sg.grantSign(t, wsDir, baseEnv, gwBin)
	mustRunGitBin(t, gitBin, repo, baseEnv, "reset", "--hard", commit2OID)

	bothSigners := filepath.Join(root, "allowed_signers_both")
	if err := os.WriteFile(bothSigners, []byte(sg.signEmail+" "+key1Pub+"\n"+sg.signEmail+" "+key2Pub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, repo, baseEnv, "-c", "gpg.ssh.allowedSignersFile="+bothSigners, "verify-commit", commit1OID)
	mustRunGitBin(t, gitBin, repo, baseEnv, "-c", "gpg.ssh.allowedSignersFile="+bothSigners, "verify-commit", commit2OID)

	revokedFile := filepath.Join(root, "revoked_keys")
	if err := os.WriteFile(revokedFile, []byte(key1Pub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runSubprocess(t, repo, noWSVerifyEnv, nil, gitBin,
		"-c", "gpg.format=ssh",
		"-c", "gpg.ssh.program="+gwBin,
		"-c", "gpg.ssh.allowedSignersFile="+bothSigners,
		"-c", "gpg.ssh.revocationFile="+revokedFile,
		"verify-commit", commit1OID); code == 0 {
		t.Fatal("revoked key1 commit unexpectedly verified")
	}
	mustRunGitBin(t, gitBin, repo, noWSVerifyEnv,
		"-c", "gpg.format=ssh",
		"-c", "gpg.ssh.program="+gwBin,
		"-c", "gpg.ssh.allowedSignersFile="+bothSigners,
		"-c", "gpg.ssh.revocationFile="+revokedFile,
		"verify-commit", commit2OID)

	code, capsTextOut, errOut := runSubprocess(t, wsDir, baseEnv, nil, gwBin, "caps", "--full")
	if code != 0 {
		t.Fatalf("gw caps failed: %s", errOut)
	}
	for _, want := range []string{
		"signing_public_key: " + key2Pub,
		"git_signing_config: git config --global gpg.format ssh && git config --global user.signingKey " + gwclient.GitSigningKeySentinel,
	} {
		if !strings.Contains(string(capsTextOut), want) {
			t.Fatalf("gw caps text missing %q:\n%s", want, capsTextOut)
		}
	}

	code, capsOut, errOut := runSubprocess(t, wsDir, baseEnv, nil, gwBin, "caps", "--full", "--json")
	if code != 0 {
		t.Fatalf("gw caps --json failed: %s", errOut)
	}
	var caps gwclient.CapabilitiesResponse
	if err := json.Unmarshal(capsOut, &caps); err != nil {
		t.Fatal(err)
	}
	if caps.SigningPublicKey != key2Pub {
		t.Fatalf("caps signing_public_key = %q, want %q", caps.SigningPublicKey, key2Pub)
	}

	// 13. Offline no-cache routing and unconfigured-gateway behavior:
	// - With no capabilities cache, `gw git status` and `gw git diff` succeed
	//   even when the gateway is locked or unreachable and make ZERO gateway calls.
	// - When gateway has no signing key configured, signing via gw:gateway
	//   fails with a typed error suggesting --no-gpg-sign; once re-enabled, the
	//   next commit signs immediately.
	curGenBytes, err := os.ReadFile(filepath.Join(wsDir, ".gw", "current"))
	if err != nil {
		t.Fatal(err)
	}
	cacheFile := filepath.Join(wsDir, ".gw", "gens", strings.TrimSpace(string(curGenBytes)), "capabilities.json")
	if _, statErr := os.Stat(cacheFile); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("gw init unexpectedly wrote capabilities.json (statErr=%v)", statErr)
	}
	sg.resetCounts()
	sg.failLocked.Store(true)
	for _, gitArgs := range [][]string{{"status", "--short"}, {"diff"}} {
		code, _, errOut = runSubprocess(t, repo, baseEnv, nil, gwBin, append([]string{"git"}, gitArgs...)...)
		if code != 0 {
			sg.failLocked.Store(false)
			t.Fatalf("missing cache while locked `gw git %v` failed: code=%d err=%q", gitArgs, code, errOut)
		}
	}
	sg.failLocked.Store(false)
	if sg.capsHits.Load() != 0 || sg.mintHits.Load() != 0 || sg.sshAccepts.Load() != 0 {
		t.Fatalf("missing cache while locked contacted gateway: caps=%d mints=%d dials=%d",
			sg.capsHits.Load(), sg.mintHits.Load(), sg.sshAccepts.Load())
	}
	for _, gitArgs := range [][]string{{"status", "--short"}, {"diff"}} {
		code, _, errOut = runSubprocess(t, repo, unreachableEnv, nil, gwBin, append([]string{"git"}, gitArgs...)...)
		if code != 0 {
			t.Fatalf("missing cache unreachable `gw git %v` failed: code=%d err=%q", gitArgs, code, errOut)
		}
	}
	if _, statErr := os.Stat(cacheFile); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("offline gw git unexpectedly wrote capabilities.json (statErr=%v)", statErr)
	}

	headBeforeUnconfigured := strings.TrimSpace(mustRunGitBin(t, gitBin, repo, baseEnv, "rev-parse", "HEAD"))
	sg.capsOverride.Store(`{"principal_id":"p","name":"n","client":"dev","live_grants":[]}`)
	code, _, errOut = runSubprocess(t, repo, signEnabledEnv, nil, gwBin, "git", "commit", "--allow-empty", "-m", "unconfigured gateway signing")
	sg.capsOverride.Store("")
	if code == 0 {
		t.Fatal("gw git commit unexpectedly succeeded when gateway had no signing key")
	}
	for _, want := range []string{"no signing key", "--no-gpg-sign"} {
		if !strings.Contains(string(errOut), want) {
			t.Fatalf("unconfigured gateway signing stderr missing %q:\n%s", want, errOut)
		}
	}
	if got := strings.TrimSpace(mustRunGitBin(t, gitBin, repo, baseEnv, "rev-parse", "HEAD")); got != headBeforeUnconfigured {
		t.Fatalf("HEAD moved when gateway signing was unconfigured: got %s, want %s", got, headBeforeUnconfigured)
	}

	// Operator enables signing on the gateway -> next commit signs with key2 immediately.
	if code, _, errOut := runSubprocess(t, repo, signEnabledEnv, nil, gwBin, "git", "commit", "--allow-empty", "-m", "operator enabled signing"); code != 0 {
		t.Fatalf("gw git commit after operator enabled signing failed: code=%d err=%s", code, errOut)
	}
	mustRunGitBin(t, gitBin, repo, baseEnv, "-c", "gpg.ssh.allowedSignersFile="+bothSigners, "verify-commit", "HEAD")
}

// TestGitCommitSigningPreservesUserSigningConfig verifies that gw git injects
// only gpg.ssh.program=<gw> (never gpg.format or gpg.ssh.defaultKeyCommand),
// resolves the user's own gpg.ssh.program at sign time across global config,
// repo-local config, `git -C <repo>` from another cwd, and `git -c` without
// recursion when pointing at gw, and leaves gpg.format=openpgp/x509 intact so
// OpenPGP and X.509 signing work identically to plain git.
func TestGitCommitSigningPreservesUserSigningConfig(t *testing.T) {
	gitBin, _ := requireGitBinary(t)
	sshKeygen := requireSSHKeygenBinary(t)
	fullPATH := oracleToolPATH(t, gitBin, sshKeygen)

	root := t.TempDir()
	gwBin := buildAWSFixtureGW(t, root)
	sg := startSignTestGateway(t, root)

	homeDir := filepath.Join(root, "home")
	wsDir := filepath.Join(root, "ws")
	for _, d := range []string{homeDir, wsDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	gwGlobalCfg := filepath.Join(homeDir, "gw.gitconfig")
	if err := os.WriteFile(gwGlobalCfg, []byte("[user]\n\tname = Gateway Signer\n\temail = signer@example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	baseEnv := signBaseEnv(homeDir, fullPATH, gwGlobalCfg,
		"GW_ORIGIN="+sg.origin,
		"GW_SERVER_CERT="+sg.pinFile,
	)
	if code, _, errOut := runSubprocess(t, wsDir, withGWDir(append(slices.Clone(baseEnv), "GW_CLIENT_TOKEN="+sg.token), wsDir), nil, gwBin, "init"); code != 0 {
		t.Fatalf("gw init failed: %s", errOut)
	}
	sg.grantSign(t, wsDir, baseEnv, gwBin)

	repo := filepath.Join(wsDir, "repo")
	mustRunGitBin(t, gitBin, wsDir, baseEnv, "init", "-b", "main", repo)

	gwAllowed := filepath.Join(root, "gw_allowed")
	if err := os.WriteFile(gwAllowed, []byte(sg.signEmail+" "+sg.signPub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, personalPEM, personalPub := sshTestKeyPair(t)
	personalKeyPath := filepath.Join(root, "personal_ed25519")
	if err := os.WriteFile(personalKeyPath, []byte(personalPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	personalAllowed := filepath.Join(root, "personal_allowed")
	if err := os.WriteFile(personalAllowed, []byte("personal@example.com "+personalPub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Without user opt-in, gw git does not inject gpg.format or
	//    gpg.ssh.defaultKeyCommand — only gpg.ssh.program=<gw>.
	t.Run("no-opt-in-leaves-format-and-defaultKeyCommand-unset", func(t *testing.T) {
		for _, key := range []string{"gpg.format", "gpg.ssh.defaultKeyCommand", "user.signingKey"} {
			if code, out, _ := runSubprocess(t, repo, baseEnv, nil, gwBin, "git", "config", "--get", key); code == 0 {
				t.Fatalf("gw git unexpectedly injected %s=%q", key, out)
			}
		}
		code, out, errOut := runSubprocess(t, repo, baseEnv, nil, gwBin, "git", "config", "--get", "gpg.ssh.program")
		if code != 0 || strings.TrimSpace(string(out)) != gwBin {
			t.Fatalf("gpg.ssh.program = (%d, %q, %q), want %q", code, out, errOut, gwBin)
		}
		// Opting in via gpg.format=ssh and user.signingKey=gw:gateway signs via gateway.
		if code, _, errOut := runSubprocess(t, repo, baseEnv, nil, gwBin, "git",
			"-c", "gpg.format=ssh", "-c", "user.signingKey="+gwclient.GitSigningKeySentinel,
			"commit", "-S", "--allow-empty", "-m", "opt-in gw sign"); code != 0 {
			t.Fatalf("opt-in gw git commit -S failed: code=%d err=%s", code, errOut)
		}
		mustRunGitBin(t, gitBin, repo, baseEnv, "-c", "gpg.format=ssh", "-c", "gpg.ssh.allowedSignersFile="+gwAllowed, "verify-commit", "HEAD")
	})

	// 2. User's own gpg.ssh.defaultKeyCommand works unchanged (0 gateway calls even while locked).
	t.Run("user-defaultKeyCommand-preserved", func(t *testing.T) {
		_, agentPEM, agentPub := sshTestKeyPair(t)
		sock := startTestSSHAgentWithKey(t, agentPEM)
		agentAllowed := filepath.Join(t.TempDir(), "agent_allowed")
		if err := os.WriteFile(agentAllowed, []byte("dkc@example.com "+agentPub+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		dkcScript := filepath.Join(t.TempDir(), "my-default-key.sh")
		if err := os.WriteFile(dkcScript, []byte("#!/bin/sh\nprintf 'key::%s\\n' '"+agentPub+"'\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		dkcCfg := filepath.Join(homeDir, "dkc.gitconfig")
		if err := os.WriteFile(dkcCfg, []byte(
			"[user]\n\tname = DKC Dev\n\temail = dkc@example.com\n"+
				"[gpg]\n\tformat = ssh\n"+
				"[gpg \"ssh\"]\n\tdefaultKeyCommand = "+dkcScript+"\n"+
				"[commit]\n\tgpgSign = true\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		dkcEnv := signBaseEnv(homeDir, fullPATH, dkcCfg,
			"SSH_AUTH_SOCK="+sock,
			"GW_ORIGIN="+sg.origin,
			"GW_SERVER_CERT="+sg.pinFile,
		)
		sg.resetCounts()
		sg.failLocked.Store(true)
		defer sg.failLocked.Store(false)
		if code, _, errOut := runSubprocess(t, repo, dkcEnv, nil, gwBin, "git", "commit", "--allow-empty", "-m", "signed via user defaultKeyCommand"); code != 0 {
			t.Fatalf("gw git commit with user defaultKeyCommand failed: code=%d err=%s", code, errOut)
		}
		if sg.capsHits.Load() != 0 || sg.mintHits.Load() != 0 || sg.sshAccepts.Load() != 0 {
			t.Fatalf("user defaultKeyCommand contacted gateway: caps=%d mints=%d dials=%d",
				sg.capsHits.Load(), sg.mintHits.Load(), sg.sshAccepts.Load())
		}
		mustRunGitBin(t, gitBin, repo, baseEnv, "-c", "gpg.format=ssh", "-c", "gpg.ssh.allowedSignersFile="+agentAllowed, "verify-commit", "HEAD")
	})

	// 3. User's own gpg.ssh.program (global config, repo-local config, git -C
	//    from another cwd, and git -c) is used for all non-sentinel requests
	//    while gw:gateway still routes to the gateway; pointing gpg.ssh.program
	//    at gw avoids recursion.
	t.Run("user-gpg-ssh-program-preserved-and-no-recursion", func(t *testing.T) {
		customDir := filepath.Join(root, "1password bin")
		if err := os.Mkdir(customDir, 0o700); err != nil {
			t.Fatal(err)
		}
		makeRecorder := func(name, logPath string) string {
			p := filepath.Join(customDir, name)
			script := "#!/bin/sh\n" +
				"seen_prog=\"$(git config --get gpg.ssh.program 2>/dev/null || echo UNSET)\"\n" +
				"printf 'CALLED:%s|SEEN=%s\\n' \"$*\" \"$seen_prog\" >> '" + logPath + "'\n" +
				"exec '" + sshKeygen + "' \"$@\"\n"
			if err := os.WriteFile(p, []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}
			return p
		}

		customLog := filepath.Join(root, "custom-ssh-sign.log")
		customProg := makeRecorder("op-ssh-sign", customLog)

		progCfg := filepath.Join(homeDir, "custom-prog.gitconfig")
		if err := os.WriteFile(progCfg, []byte(
			"[user]\n\tname = Personal Dev\n\temail = personal@example.com\n\tsigningKey = "+personalKeyPath+"\n"+
				"[gpg]\n\tformat = ssh\n"+
				"[gpg \"ssh\"]\n\tprogram = "+customProg+"\n"+
				"[commit]\n\tgpgSign = true\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		progEnv := signBaseEnv(homeDir, fullPATH, progCfg,
			"GW_ORIGIN="+sg.origin,
			"GW_SERVER_CERT="+sg.pinFile,
		)

		// Personal key signing calls customProg (not PATH ssh-keygen directly) with 0 gateway calls.
		sg.resetCounts()
		sg.failLocked.Store(true)
		if code, _, errOut := runSubprocess(t, repo, progEnv, nil, gwBin, "git", "commit", "--allow-empty", "-m", "signed via custom gpg.ssh.program"); code != 0 {
			sg.failLocked.Store(false)
			t.Fatalf("commit with custom gpg.ssh.program failed: code=%d err=%s", code, errOut)
		}
		// verify-commit also passes through to customProg with 0 gateway calls.
		if code, _, errOut := runSubprocess(t, repo, progEnv, nil, gwBin, "git", "-c", "gpg.ssh.allowedSignersFile="+personalAllowed, "verify-commit", "HEAD"); code != 0 {
			sg.failLocked.Store(false)
			t.Fatalf("verify-commit with custom gpg.ssh.program failed: code=%d err=%s", code, errOut)
		}
		sg.failLocked.Store(false)
		if sg.capsHits.Load() != 0 || sg.mintHits.Load() != 0 || sg.sshAccepts.Load() != 0 {
			t.Fatalf("custom gpg.ssh.program contacted gateway: caps=%d mints=%d dials=%d",
				sg.capsHits.Load(), sg.mintHits.Load(), sg.sshAccepts.Load())
		}
		logBytes, err := os.ReadFile(customLog)
		if err != nil {
			t.Fatalf("read custom program log: %v", err)
		}
		logText := string(logBytes)
		if !strings.Contains(logText, "CALLED:-Y sign -n git -f "+personalKeyPath) {
			t.Fatalf("custom gpg.ssh.program was not invoked for personal sign:\n%s", logText)
		}
		if !strings.Contains(logText, "CALLED:-Y verify") {
			t.Fatalf("custom gpg.ssh.program was not invoked for verify:\n%s", logText)
		}
		if !strings.Contains(logText, "|SEEN="+customProg) {
			t.Fatalf("custom gpg.ssh.program saw gw's injected config:\n%s", logText)
		}

		// Repo-local gpg.ssh.program overrides global config, both from inside the
		// repo and via `gw git -C <repo>` from a completely different cwd.
		localRepo := filepath.Join(root, "local-prog-repo")
		mustRunGitBin(t, gitBin, root, baseEnv, "init", "-b", "main", localRepo)
		localProgLog := filepath.Join(root, "repo-local-sign.log")
		localProg := makeRecorder("repo-local-sign", localProgLog)
		mustRunGitBin(t, gitBin, localRepo, baseEnv, "config", "--local", "user.name", "Personal Dev")
		mustRunGitBin(t, gitBin, localRepo, baseEnv, "config", "--local", "user.email", "personal@example.com")
		mustRunGitBin(t, gitBin, localRepo, baseEnv, "config", "--local", "user.signingKey", personalKeyPath)
		mustRunGitBin(t, gitBin, localRepo, baseEnv, "config", "--local", "gpg.format", "ssh")
		mustRunGitBin(t, gitBin, localRepo, baseEnv, "config", "--local", "gpg.ssh.program", localProg)
		mustRunGitBin(t, gitBin, localRepo, baseEnv, "config", "--local", "commit.gpgSign", "true")

		gwDirEnv := signBaseEnv(homeDir, fullPATH, progCfg,
			"GW_DIR="+filepath.Join(wsDir, ".gw"),
			"GW_ORIGIN="+sg.origin,
			"GW_SERVER_CERT="+sg.pinFile,
		)
		sg.resetCounts()
		sg.failLocked.Store(true)
		if code, _, errOut := runSubprocess(t, localRepo, gwDirEnv, nil, gwBin, "git", "commit", "--allow-empty", "-m", "repo-local prog"); code != 0 {
			sg.failLocked.Store(false)
			t.Fatalf("commit with repo-local gpg.ssh.program failed: code=%d err=%s", code, errOut)
		}
		// Run from wsDir (different cwd) via `git -C localRepo`.
		if code, _, errOut := runSubprocess(t, wsDir, gwDirEnv, nil, gwBin, "git", "-C", localRepo, "commit", "--allow-empty", "-m", "repo-local prog via -C"); code != 0 {
			sg.failLocked.Store(false)
			t.Fatalf("git -C commit with repo-local gpg.ssh.program failed: code=%d err=%s", code, errOut)
		}
		// Override via `git -c gpg.ssh.program=...`.
		dashCLog := filepath.Join(root, "dash-c-sign.log")
		dashCProg := makeRecorder("dash-c-sign", dashCLog)
		if code, _, errOut := runSubprocess(t, wsDir, gwDirEnv, nil, gwBin, "git", "-C", localRepo,
			"-c", "gpg.ssh.program="+dashCProg,
			"commit", "--allow-empty", "-m", "dash-c prog"); code != 0 {
			sg.failLocked.Store(false)
			t.Fatalf("git -c gpg.ssh.program commit failed: code=%d err=%s", code, errOut)
		}
		sg.failLocked.Store(false)
		if sg.capsHits.Load() != 0 || sg.mintHits.Load() != 0 || sg.sshAccepts.Load() != 0 {
			t.Fatalf("repo-local/-C/-c gpg.ssh.program contacted gateway: caps=%d mints=%d dials=%d",
				sg.capsHits.Load(), sg.mintHits.Load(), sg.sshAccepts.Load())
		}
		if localData, err := os.ReadFile(localProgLog); err != nil || strings.Count(string(localData), "CALLED:-Y sign -n git -f "+personalKeyPath) != 2 {
			t.Fatalf("repo-local gpg.ssh.program expected 2 sign calls (cwd + -C), err=%v log:\n%s", err, localData)
		}
		if dashCData, err := os.ReadFile(dashCLog); err != nil || !strings.Contains(string(dashCData), "CALLED:-Y sign -n git -f "+personalKeyPath) {
			t.Fatalf("-c gpg.ssh.program was not invoked, err=%v log:\n%s", err, dashCData)
		}
		mustRunGitBin(t, gitBin, localRepo, baseEnv, "-c", "gpg.format=ssh", "-c", "gpg.ssh.allowedSignersFile="+personalAllowed, "verify-commit", "HEAD")

		// With user.signingKey=gw:gateway, gateway signing still works even when
		// user's gitconfig sets gpg.ssh.program=customProg.
		beforeGWLogLen := len(logBytes)
		if code, _, errOut := runSubprocess(t, repo, progEnv, nil, gwBin, "git",
			"-c", "user.name=Gateway Signer", "-c", "user.email=signer@example.com",
			"-c", "user.signingKey="+gwclient.GitSigningKeySentinel,
			"commit", "--allow-empty", "-m", "gateway commit despite custom gpg.ssh.program"); code != 0 {
			t.Fatalf("gateway commit with custom gpg.ssh.program failed: code=%d err=%s", code, errOut)
		}
		mustRunGitBin(t, gitBin, repo, baseEnv, "-c", "gpg.format=ssh", "-c", "gpg.ssh.allowedSignersFile="+gwAllowed, "verify-commit", "HEAD")
		afterGWLogBytes, _ := os.ReadFile(customLog)
		if len(afterGWLogBytes) != beforeGWLogLen {
			t.Fatalf("custom gpg.ssh.program was unexpectedly invoked for gw:gateway commit:\n%s", afterGWLogBytes[beforeGWLogLen:])
		}

		// Recursion avoidance: gpg.ssh.program set to gwBin (or symlink to gwBin)
		// falls back to ssh-keygen instead of recursing into gw.
		gwSymlink := filepath.Join(root, "gw-prog-link")
		if err := os.Symlink(gwBin, gwSymlink); err != nil {
			t.Fatal(err)
		}
		for _, selfProg := range []string{gwBin, gwSymlink} {
			selfCfg := filepath.Join(homeDir, "self-"+filepath.Base(selfProg)+".gitconfig")
			if err := os.WriteFile(selfCfg, []byte(
				"[user]\n\tname = Personal Dev\n\temail = personal@example.com\n\tsigningKey = "+personalKeyPath+"\n"+
					"[gpg]\n\tformat = ssh\n"+
					"[gpg \"ssh\"]\n\tprogram = "+selfProg+"\n"+
					"[commit]\n\tgpgSign = true\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			selfEnv := signBaseEnv(homeDir, fullPATH, selfCfg,
				"GW_ORIGIN="+sg.origin,
				"GW_SERVER_CERT="+sg.pinFile,
			)
			sg.resetCounts()
			sg.failLocked.Store(true)
			code, _, errOut := runSubprocess(t, repo, selfEnv, nil, gwBin, "git", "commit", "--allow-empty", "-m", "no recursion "+filepath.Base(selfProg))
			sg.failLocked.Store(false)
			if code != 0 {
				t.Fatalf("gpg.ssh.program=%s failed (possible recursion): code=%d err=%s", selfProg, code, errOut)
			}
			mustRunGitBin(t, gitBin, repo, baseEnv, "-c", "gpg.format=ssh", "-c", "gpg.ssh.allowedSignersFile="+personalAllowed, "verify-commit", "HEAD")
		}
	})

	// 4. User's gpg.format=openpgp and gpg.format=x509 stay untouched and sign
	//    identically to plain git with 0 gateway calls (even while locked).
	for _, tc := range []struct {
		format     string
		programKey string
		sigHeader  string
		sigFooter  string
		sigBody    string
	}{
		{
			format:     "openpgp",
			programKey: "gpg.openpgp.program",
			sigHeader:  "-----BEGIN PGP SIGNATURE-----",
			sigFooter:  "-----END PGP SIGNATURE-----",
			sigBody:    "FAKEPGPSIG",
		},
		{
			format:     "x509",
			programKey: "gpg.x509.program",
			sigHeader:  "-----BEGIN SIGNED MESSAGE-----",
			sigFooter:  "-----END SIGNED MESSAGE-----",
			sigBody:    "FAKEX509SIG",
		},
	} {
		t.Run("user-gpg-format-"+tc.format, func(t *testing.T) {
			fakeLog := filepath.Join(root, "fake-"+tc.format+".log")
			fakeProg := filepath.Join(root, "fake-"+tc.format+".sh")
			script := "#!/bin/sh\n" +
				"status_fd=\"\"\n" +
				"prev=\"\"\n" +
				"for a in \"$@\"; do\n" +
				"  case \"$prev\" in\n" +
				"    --status-fd) status_fd=\"$a\" ;;\n" +
				"  esac\n" +
				"  case \"$a\" in\n" +
				"    --status-fd=*) status_fd=\"${a#--status-fd=}\" ;;\n" +
				"  esac\n" +
				"  prev=\"$a\"\n" +
				"done\n" +
				"cat >/dev/null\n" +
				"printf '%s\\n' \"$*\" >> '" + fakeLog + "'\n" +
				"if [ -n \"$status_fd\" ]; then\n" +
				"  printf '[GNUPG:] SIG_CREATED D 1 8 00 1700000000 0123456789ABCDEF\\n' >&\"$status_fd\"\n" +
				"fi\n" +
				"printf -- '" + tc.sigHeader + "\\n\\n" + tc.sigBody + "\\n" + tc.sigFooter + "\\n'\n"
			if err := os.WriteFile(fakeProg, []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}

			fmtCfg := filepath.Join(homeDir, tc.format+".gitconfig")
			if err := os.WriteFile(fmtCfg, []byte(
				"[user]\n\tname = Format Dev\n\temail = fmt@example.com\n"+
					"[gpg]\n\tformat = "+tc.format+"\n"+
					"[gpg \""+tc.format+"\"]\n\tprogram = "+fakeProg+"\n"+
					"[commit]\n\tgpgSign = true\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			fmtEnv := signBaseEnv(homeDir, fullPATH, fmtCfg,
				"GW_ORIGIN="+sg.origin,
				"GW_SERVER_CERT="+sg.pinFile,
			)

			// Verify effective gpg.format under gw git stays openpgp/x509.
			code, out, errOut := runSubprocess(t, repo, fmtEnv, nil, gwBin, "git", "config", "--get", "gpg.format")
			if code != 0 || strings.TrimSpace(string(out)) != tc.format {
				t.Fatalf("gw git config --get gpg.format = (%d, %q, %q), want %q", code, out, errOut, tc.format)
			}

			sg.resetCounts()
			sg.failLocked.Store(true)
			defer sg.failLocked.Store(false)
			if code, _, errOut := runSubprocess(t, repo, fmtEnv, nil, gwBin, "git", "commit", "--allow-empty", "-m", "signed via "+tc.format); code != 0 {
				t.Fatalf("gw git commit with gpg.format=%s failed: code=%d err=%s", tc.format, code, errOut)
			}
			if sg.capsHits.Load() != 0 || sg.mintHits.Load() != 0 || sg.sshAccepts.Load() != 0 {
				t.Fatalf("gpg.format=%s contacted gateway: caps=%d mints=%d dials=%d",
					tc.format, sg.capsHits.Load(), sg.mintHits.Load(), sg.sshAccepts.Load())
			}
			raw := mustRunGitBin(t, gitBin, repo, baseEnv, "cat-file", "commit", "HEAD")
			if !strings.Contains(raw, "gpgsig "+tc.sigHeader) || !strings.Contains(raw, tc.sigBody) {
				t.Fatalf("gpg.format=%s commit missing expected signature:\n%s", tc.format, raw)
			}
			if _, err := os.Stat(fakeLog); err != nil {
				t.Fatalf("expected %s to be invoked: %v", tc.programKey, err)
			}

			// Also verify via -c gpg.format=<format> from a repo-less global config.
			if code, _, errOut := runSubprocess(t, repo, baseEnv, nil, gwBin, "git",
				"-c", "gpg.format="+tc.format,
				"-c", tc.programKey+"="+fakeProg,
				"commit", "-S", "--allow-empty", "-m", "signed via -c "+tc.format); code != 0 {
				t.Fatalf("gw git -c gpg.format=%s commit -S failed: code=%d err=%s", tc.format, code, errOut)
			}
			rawDashC := mustRunGitBin(t, gitBin, repo, baseEnv, "cat-file", "commit", "HEAD")
			if !strings.Contains(rawDashC, "gpgsig "+tc.sigHeader) || !strings.Contains(rawDashC, tc.sigBody) {
				t.Fatalf("-c gpg.format=%s commit missing expected signature:\n%s", tc.format, rawDashC)
			}
		})
	}
}

// TestGitSigningWorktreeSubmoduleAndIncludeIf verifies sentinel signing and
// user gpg.ssh.program passthrough inside linked worktrees (per-worktree
// config), submodules, and repositories matched by includeIf gitdir rules.
func TestGitSigningWorktreeSubmoduleAndIncludeIf(t *testing.T) {
	gitBin, _ := requireGitBinary(t)
	sshKeygen := requireSSHKeygenBinary(t)
	fullPATH := oracleToolPATH(t, gitBin, sshKeygen)

	root := t.TempDir()
	gwBin := buildAWSFixtureGW(t, root)
	sg := startSignTestGateway(t, root)

	homeDir := filepath.Join(root, "home")
	wsDir := filepath.Join(root, "ws")
	progDir := filepath.Join(root, "progs")
	for _, d := range []string{homeDir, wsDir, progDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	gwGlobalCfg := filepath.Join(homeDir, "gw.gitconfig")
	if err := os.WriteFile(gwGlobalCfg, []byte("[user]\n\tname = Gateway Signer\n\temail = signer@example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	baseEnv := signBaseEnv(homeDir, fullPATH, gwGlobalCfg,
		"GW_ORIGIN="+sg.origin,
		"GW_SERVER_CERT="+sg.pinFile,
	)
	if code, _, errOut := runSubprocess(t, wsDir, withGWDir(append(slices.Clone(baseEnv), "GW_CLIENT_TOKEN="+sg.token), wsDir), nil, gwBin, "init"); code != 0 {
		t.Fatalf("gw init failed: %s", errOut)
	}
	sg.grantSign(t, wsDir, baseEnv, gwBin)

	gwAllowed := filepath.Join(root, "gw_allowed")
	if err := os.WriteFile(gwAllowed, []byte(sg.signEmail+" "+sg.signPub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, personalPEM, personalPub := sshTestKeyPair(t)
	personalKeyPath := filepath.Join(root, "personal_ed25519")
	if err := os.WriteFile(personalKeyPath, []byte(personalPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	personalAllowed := filepath.Join(root, "personal_allowed")
	if err := os.WriteFile(personalAllowed, []byte("personal@example.com "+personalPub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	makeRecorder := func(name, logPath string) string {
		p := filepath.Join(progDir, name)
		script := "#!/bin/sh\n" +
			"seen_prog=\"$(git config --get gpg.ssh.program 2>/dev/null || echo UNSET)\"\n" +
			"printf 'CALLED:%s|SEEN=%s\\n' \"$*\" \"$seen_prog\" >> '" + logPath + "'\n" +
			"exec '" + sshKeygen + "' \"$@\"\n"
		if err := os.WriteFile(p, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}

	t.Run("worktree-and-submodule-per-worktree-config", func(t *testing.T) {
		subBare := seedBareGitRepo(t, gitBin, root, "sub-repo", map[string]string{"sub.txt": "sub\n"})

		mainRepo := filepath.Join(wsDir, "main-repo")
		mustRunGitBin(t, gitBin, wsDir, baseEnv, "init", "-b", "main", mainRepo)
		if err := os.WriteFile(filepath.Join(mainRepo, "README.md"), []byte("main\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		mustRunGitBin(t, gitBin, mainRepo, baseEnv, "add", "README.md")
		mustRunGitBin(t, gitBin, mainRepo, baseEnv, "commit", "-m", "initial")
		mustRunGitBin(t, gitBin, mainRepo, baseEnv, "-c", "protocol.file.allow=always", "submodule", "add", subBare, "deps/sub")
		mustRunGitBin(t, gitBin, mainRepo, baseEnv, "commit", "-m", "add submodule")

		// Enable per-worktree config and add a linked worktree with its submodule initialized.
		mustRunGitBin(t, gitBin, mainRepo, baseEnv, "config", "extensions.worktreeConfig", "true")
		wtDir := filepath.Join(wsDir, "linked-wt")
		mustRunGitBin(t, gitBin, mainRepo, baseEnv, "worktree", "add", "-b", "wt-branch", wtDir)
		mustRunGitBin(t, gitBin, wtDir, baseEnv, "-c", "protocol.file.allow=always", "submodule", "update", "--init")

		// Configure a custom gpg.ssh.program in per-worktree config of the linked worktree.
		wtLog := filepath.Join(root, "wt-prog.log")
		wtProg := makeRecorder("wt-ssh-sign", wtLog)
		mustRunGitBin(t, gitBin, wtDir, baseEnv, "config", "--worktree", "gpg.format", "ssh")
		mustRunGitBin(t, gitBin, wtDir, baseEnv, "config", "--worktree", "gpg.ssh.program", wtProg)
		mustRunGitBin(t, gitBin, wtDir, baseEnv, "config", "--worktree", "commit.gpgSign", "true")

		// 1a. Sentinel commit in the linked worktree (both from wtDir and via -C from wsDir).
		if code, _, errOut := runSubprocess(t, wtDir, baseEnv, nil, gwBin, "git",
			"-c", "user.signingKey="+gwclient.GitSigningKeySentinel,
			"commit", "--allow-empty", "-m", "worktree sentinel cwd"); code != 0 {
			t.Fatalf("worktree sentinel commit (cwd) failed: code=%d err=%s", code, errOut)
		}
		mustRunGitBin(t, gitBin, wtDir, baseEnv, "-c", "gpg.format=ssh", "-c", "gpg.ssh.program="+sshKeygen, "-c", "gpg.ssh.allowedSignersFile="+gwAllowed, "verify-commit", "HEAD")

		if code, _, errOut := runSubprocess(t, wsDir, baseEnv, nil, gwBin, "git",
			"-C", wtDir, "-c", "user.signingKey="+gwclient.GitSigningKeySentinel,
			"commit", "--allow-empty", "-m", "worktree sentinel -C"); code != 0 {
			t.Fatalf("worktree sentinel commit (-C) failed: code=%d err=%s", code, errOut)
		}
		mustRunGitBin(t, gitBin, wtDir, baseEnv, "-c", "gpg.format=ssh", "-c", "gpg.ssh.program="+sshKeygen, "-c", "gpg.ssh.allowedSignersFile="+gwAllowed, "verify-commit", "HEAD")
		if _, err := os.Stat(wtLog); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("per-worktree gpg.ssh.program unexpectedly invoked for sentinel commits (stat err=%v)", err)
		}

		// 1b. Personal-key commit in the linked worktree uses per-worktree gpg.ssh.program with 0 gateway calls.
		sg.resetCounts()
		sg.failLocked.Store(true)
		if code, _, errOut := runSubprocess(t, wtDir, baseEnv, nil, gwBin, "git",
			"-c", "user.name=Personal Dev", "-c", "user.email=personal@example.com",
			"-c", "user.signingKey="+personalKeyPath,
			"commit", "--allow-empty", "-m", "worktree personal cwd"); code != 0 {
			sg.failLocked.Store(false)
			t.Fatalf("worktree personal commit (cwd) failed: code=%d err=%s", code, errOut)
		}
		if code, _, errOut := runSubprocess(t, wsDir, baseEnv, nil, gwBin, "git",
			"-C", wtDir,
			"-c", "user.name=Personal Dev", "-c", "user.email=personal@example.com",
			"-c", "user.signingKey="+personalKeyPath,
			"commit", "--allow-empty", "-m", "worktree personal -C"); code != 0 {
			sg.failLocked.Store(false)
			t.Fatalf("worktree personal commit (-C) failed: code=%d err=%s", code, errOut)
		}
		sg.failLocked.Store(false)
		if sg.capsHits.Load() != 0 || sg.mintHits.Load() != 0 || sg.sshAccepts.Load() != 0 {
			t.Fatalf("worktree personal commits contacted gateway: caps=%d mints=%d dials=%d",
				sg.capsHits.Load(), sg.mintHits.Load(), sg.sshAccepts.Load())
		}
		mustRunGitBin(t, gitBin, wtDir, baseEnv, "-c", "gpg.format=ssh", "-c", "gpg.ssh.program="+sshKeygen, "-c", "gpg.ssh.allowedSignersFile="+personalAllowed, "verify-commit", "HEAD")
		if data, err := os.ReadFile(wtLog); err != nil ||
			strings.Count(string(data), "CALLED:-Y sign -n git -f "+personalKeyPath) != 2 ||
			strings.Count(string(data), "|SEEN="+wtProg) != 2 {
			t.Fatalf("per-worktree gpg.ssh.program log mismatch: err=%v\n%s", err, data)
		}

		// 2. Submodule inside the linked worktree with its own per-worktree gpg.ssh.program.
		subDir := filepath.Join(wtDir, "deps", "sub")
		subLog := filepath.Join(root, "sub-prog.log")
		subProg := makeRecorder("sub-ssh-sign", subLog)
		mustRunGitBin(t, gitBin, subDir, baseEnv, "config", "extensions.worktreeConfig", "true")
		mustRunGitBin(t, gitBin, subDir, baseEnv, "config", "--worktree", "gpg.format", "ssh")
		mustRunGitBin(t, gitBin, subDir, baseEnv, "config", "--worktree", "gpg.ssh.program", subProg)
		mustRunGitBin(t, gitBin, subDir, baseEnv, "config", "--worktree", "commit.gpgSign", "true")

		// 2a. Sentinel commit in submodule (cwd and -C).
		if code, _, errOut := runSubprocess(t, subDir, baseEnv, nil, gwBin, "git",
			"-c", "user.signingKey="+gwclient.GitSigningKeySentinel,
			"commit", "--allow-empty", "-m", "submodule sentinel cwd"); code != 0 {
			t.Fatalf("submodule sentinel commit (cwd) failed: code=%d err=%s", code, errOut)
		}
		mustRunGitBin(t, gitBin, subDir, baseEnv, "-c", "gpg.format=ssh", "-c", "gpg.ssh.program="+sshKeygen, "-c", "gpg.ssh.allowedSignersFile="+gwAllowed, "verify-commit", "HEAD")

		if code, _, errOut := runSubprocess(t, wsDir, baseEnv, nil, gwBin, "git",
			"-C", subDir, "-c", "user.signingKey="+gwclient.GitSigningKeySentinel,
			"commit", "--allow-empty", "-m", "submodule sentinel -C"); code != 0 {
			t.Fatalf("submodule sentinel commit (-C) failed: code=%d err=%s", code, errOut)
		}
		mustRunGitBin(t, gitBin, subDir, baseEnv, "-c", "gpg.format=ssh", "-c", "gpg.ssh.program="+sshKeygen, "-c", "gpg.ssh.allowedSignersFile="+gwAllowed, "verify-commit", "HEAD")
		if _, err := os.Stat(subLog); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("submodule gpg.ssh.program unexpectedly invoked for sentinel commits (stat err=%v)", err)
		}

		// 2b. Personal-key commit in submodule uses submodule per-worktree gpg.ssh.program with 0 gateway calls.
		sg.resetCounts()
		sg.failLocked.Store(true)
		if code, _, errOut := runSubprocess(t, subDir, baseEnv, nil, gwBin, "git",
			"-c", "user.name=Personal Dev", "-c", "user.email=personal@example.com",
			"-c", "user.signingKey="+personalKeyPath,
			"commit", "--allow-empty", "-m", "submodule personal cwd"); code != 0 {
			sg.failLocked.Store(false)
			t.Fatalf("submodule personal commit (cwd) failed: code=%d err=%s", code, errOut)
		}
		if code, _, errOut := runSubprocess(t, wsDir, baseEnv, nil, gwBin, "git",
			"-C", subDir,
			"-c", "user.name=Personal Dev", "-c", "user.email=personal@example.com",
			"-c", "user.signingKey="+personalKeyPath,
			"commit", "--allow-empty", "-m", "submodule personal -C"); code != 0 {
			sg.failLocked.Store(false)
			t.Fatalf("submodule personal commit (-C) failed: code=%d err=%s", code, errOut)
		}
		sg.failLocked.Store(false)
		if sg.capsHits.Load() != 0 || sg.mintHits.Load() != 0 || sg.sshAccepts.Load() != 0 {
			t.Fatalf("submodule personal commits contacted gateway: caps=%d mints=%d dials=%d",
				sg.capsHits.Load(), sg.mintHits.Load(), sg.sshAccepts.Load())
		}
		mustRunGitBin(t, gitBin, subDir, baseEnv, "-c", "gpg.format=ssh", "-c", "gpg.ssh.program="+sshKeygen, "-c", "gpg.ssh.allowedSignersFile="+personalAllowed, "verify-commit", "HEAD")
		if data, err := os.ReadFile(subLog); err != nil ||
			strings.Count(string(data), "CALLED:-Y sign -n git -f "+personalKeyPath) != 2 ||
			strings.Count(string(data), "|SEEN="+subProg) != 2 {
			t.Fatalf("submodule gpg.ssh.program log mismatch: err=%v\n%s", err, data)
		}
	})

	t.Run("includeIf-gpg-ssh-program", func(t *testing.T) {
		incRoot := filepath.Join(wsDir, "org-repos")
		incRepo := filepath.Join(incRoot, "app")
		outsideRepo := filepath.Join(wsDir, "outside-repo")
		if err := os.MkdirAll(incRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		mustRunGitBin(t, gitBin, wsDir, baseEnv, "init", "-b", "main", incRepo)
		mustRunGitBin(t, gitBin, wsDir, baseEnv, "init", "-b", "main", outsideRepo)

		incLog := filepath.Join(root, "includeif-prog.log")
		incProg := makeRecorder("includeif-ssh-sign", incLog)

		incTargetCfg := filepath.Join(homeDir, "org-include.gitconfig")
		if err := os.WriteFile(incTargetCfg, []byte(
			"[user]\n\tname = Personal Dev\n\temail = personal@example.com\n\tsigningKey = "+personalKeyPath+"\n"+
				"[gpg]\n\tformat = ssh\n"+
				"[gpg \"ssh\"]\n\tprogram = "+incProg+"\n"+
				"[commit]\n\tgpgSign = true\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		globalIncCfg := filepath.Join(homeDir, "includeif-global.gitconfig")
		if err := os.WriteFile(globalIncCfg, []byte(
			"[user]\n\tname = Gateway Signer\n\temail = signer@example.com\n"+
				"[includeIf \"gitdir:"+filepath.ToSlash(incRoot)+"/\"]\n\tpath = "+incTargetCfg+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		incEnv := signBaseEnv(homeDir, fullPATH, globalIncCfg,
			"GW_ORIGIN="+sg.origin,
			"GW_SERVER_CERT="+sg.pinFile,
		)

		// Personal-key commits inside incRoot/ invoke includeIf-provided gpg.ssh.program
		// both from inside incRepo and via `gw git -C incRepo` from wsDir, with 0 gateway calls.
		sg.resetCounts()
		sg.failLocked.Store(true)
		if code, _, errOut := runSubprocess(t, incRepo, incEnv, nil, gwBin, "git", "commit", "--allow-empty", "-m", "includeIf personal cwd"); code != 0 {
			sg.failLocked.Store(false)
			t.Fatalf("includeIf personal commit (cwd) failed: code=%d err=%s", code, errOut)
		}
		if code, _, errOut := runSubprocess(t, wsDir, incEnv, nil, gwBin, "git", "-C", incRepo, "commit", "--allow-empty", "-m", "includeIf personal -C"); code != 0 {
			sg.failLocked.Store(false)
			t.Fatalf("includeIf personal commit (-C) failed: code=%d err=%s", code, errOut)
		}
		sg.failLocked.Store(false)
		if sg.capsHits.Load() != 0 || sg.mintHits.Load() != 0 || sg.sshAccepts.Load() != 0 {
			t.Fatalf("includeIf personal commits contacted gateway: caps=%d mints=%d dials=%d",
				sg.capsHits.Load(), sg.mintHits.Load(), sg.sshAccepts.Load())
		}
		mustRunGitBin(t, gitBin, incRepo, baseEnv, "-c", "gpg.format=ssh", "-c", "gpg.ssh.allowedSignersFile="+personalAllowed, "verify-commit", "HEAD")
		incLogData, err := os.ReadFile(incLog)
		if err != nil ||
			strings.Count(string(incLogData), "CALLED:-Y sign -n git -f "+personalKeyPath) != 2 ||
			strings.Count(string(incLogData), "|SEEN="+incProg) != 2 {
			t.Fatalf("includeIf gpg.ssh.program log mismatch: err=%v\n%s", err, incLogData)
		}

		// Sentinel commit inside incRepo routes to the gateway without calling incProg.
		beforeSentinelLen := len(incLogData)
		if code, _, errOut := runSubprocess(t, incRepo, incEnv, nil, gwBin, "git",
			"-c", "user.name=Gateway Signer", "-c", "user.email=signer@example.com",
			"-c", "user.signingKey="+gwclient.GitSigningKeySentinel,
			"commit", "--allow-empty", "-m", "includeIf sentinel"); code != 0 {
			t.Fatalf("includeIf sentinel commit failed: code=%d err=%s", code, errOut)
		}
		mustRunGitBin(t, gitBin, incRepo, baseEnv, "-c", "gpg.format=ssh", "-c", "gpg.ssh.allowedSignersFile="+gwAllowed, "verify-commit", "HEAD")
		if afterSentinelData, _ := os.ReadFile(incLog); len(afterSentinelData) != beforeSentinelLen {
			t.Fatalf("includeIf gpg.ssh.program unexpectedly invoked for sentinel commit:\n%s", afterSentinelData[beforeSentinelLen:])
		}

		// Repo outside incRoot/ does not match includeIf and uses default ssh-keygen with 0 gateway calls.
		sg.resetCounts()
		sg.failLocked.Store(true)
		if code, _, errOut := runSubprocess(t, outsideRepo, incEnv, nil, gwBin, "git",
			"-c", "user.name=Personal Dev", "-c", "user.email=personal@example.com",
			"-c", "gpg.format=ssh", "-c", "user.signingKey="+personalKeyPath,
			"commit", "-S", "--allow-empty", "-m", "outside includeIf"); code != 0 {
			sg.failLocked.Store(false)
			t.Fatalf("outside includeIf personal commit failed: code=%d err=%s", code, errOut)
		}
		sg.failLocked.Store(false)
		mustRunGitBin(t, gitBin, outsideRepo, baseEnv, "-c", "gpg.format=ssh", "-c", "gpg.ssh.allowedSignersFile="+personalAllowed, "verify-commit", "HEAD")
		if afterOutsideData, _ := os.ReadFile(incLog); len(afterOutsideData) != beforeSentinelLen {
			t.Fatalf("includeIf gpg.ssh.program unexpectedly invoked outside incRoot:\n%s", afterOutsideData[beforeSentinelLen:])
		}
	})
}

// startTestSSHAgentWithKey launches an isolated ssh-agent, loads keyPEM into it,
// deletes the temporary private key file so the key lives only in the agent, and
// returns the SSH_AUTH_SOCK path. Skips the test if ssh-agent or ssh-add is
// unavailable or cannot bind its socket.
func startTestSSHAgentWithKey(t *testing.T, keyPEM string) string {
	t.Helper()
	sockettest.Use(t)
	agentBin, err := exec.LookPath("ssh-agent")
	if err != nil {
		t.Skipf("ssh-agent unavailable: %v", err)
	}
	addBin, err := exec.LookPath("ssh-add")
	if err != nil {
		t.Skipf("ssh-add unavailable: %v", err)
	}
	return startTestSSHAgent(t, agentBin, addBin, keyPEM)
}

func startTestSSHAgent(t *testing.T, agentBin, addBin, keyPEM string) string {
	t.Helper()
	// Keep the Unix domain socket path well below the ~104-byte sun_path limit
	// even when TMPDIR points inside a long workspace path.
	baseDir := ""
	if len(os.TempDir()) > 60 {
		if info, err := os.Stat("/tmp"); err == nil && info.IsDir() {
			baseDir = "/tmp"
		}
	}
	sockDir, err := os.MkdirTemp(baseDir, "gwa-*")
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
	var waitErr error
	agentDone := make(chan struct{})
	go func() {
		waitErr = agentCmd.Wait()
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
			t.Skipf("ssh-agent exited early (%v): %s", waitErr, agentErr.String())
		default:
			time.Sleep(20 * time.Millisecond)
		}
	}
	if _, err := os.Stat(sock); err != nil {
		if agentCmd.Process != nil {
			_ = agentCmd.Process.Kill()
		}
		<-agentDone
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

func TestStartTestSSHAgentEarlyExitDoesNotHang(t *testing.T) {
	dir := t.TempDir()
	fakeAgent := filepath.Join(dir, "exit-immediately")
	if err := os.WriteFile(fakeAgent, []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		t.Run("early_exit", func(t *testing.T) {
			startTestSSHAgent(t, fakeAgent, "/bin/true", "")
			t.Fatal("startTestSSHAgent should have skipped when the agent exited early")
		})
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("startTestSSHAgent hung during cleanup after early agent exit")
	}
}

func TestStartTestSSHAgentTimeoutNoRace(t *testing.T) {
	dir := t.TempDir()
	fakeAgent := filepath.Join(dir, "slow-noisy-agent")
	script := "#!/bin/sh\necho 'agent still starting' >&2\nexec sleep 10\n"
	if err := os.WriteFile(fakeAgent, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		t.Run("timeout_without_socket", func(t *testing.T) {
			startTestSSHAgent(t, fakeAgent, "/bin/true", "")
			t.Fatal("startTestSSHAgent should have skipped when the socket was never created")
		})
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("startTestSSHAgent hung after socket creation timeout")
	}
}

// TestGitOracleToolPATHIgnoresConflictingSSHKeygen verifies that oracleToolPATH
// isolates the selected git and ssh-keygen binaries in a private bin directory
// so a conflicting ssh-keygen living alongside git cannot hijack verification.
func TestGitOracleToolPATHIgnoresConflictingSSHKeygen(t *testing.T) {
	gitBin, _ := requireGitBinary(t)
	sshKeygen := requireSSHKeygenBinary(t)

	// Place a symlink to git alongside a failing decoy ssh-keygen in one dir.
	conflictDir := filepath.Join(t.TempDir(), "conflict-git-dir")
	if err := os.Mkdir(conflictDir, 0o700); err != nil {
		t.Fatal(err)
	}
	conflictGit := filepath.Join(conflictDir, "git")
	if err := os.Symlink(gitBin, conflictGit); err != nil {
		t.Fatal(err)
	}
	decoy := filepath.Join(conflictDir, "ssh-keygen")
	if err := os.WriteFile(decoy, []byte("#!/bin/sh\necho CONFLICTING_SSH_KEYGEN_CALLED >&2\nexit 99\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	isolatedPATH := oracleToolPATH(t, conflictGit, sshKeygen)
	if strings.Contains(isolatedPATH, conflictDir) {
		t.Fatalf("oracleToolPATH unexpectedly included conflicting dir %q: %q", conflictDir, isolatedPATH)
	}
	env := []string{"PATH=" + isolatedPATH, "LC_ALL=C"}

	root := t.TempDir()
	_, privPEM, pubAuth := sshTestKeyPair(t)
	keyPath := filepath.Join(root, "k")
	if err := os.WriteFile(keyPath, []byte(privPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	allowed := filepath.Join(root, "allowed")
	if err := os.WriteFile(allowed, []byte("a@example.com "+pubAuth+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Invoke via /bin/sh so PATH resolution uses env's PATH (not the parent test process's PATH).
	code, out, errOut := runSubprocess(t, root, env, nil, "/bin/sh", "-c",
		`exec ssh-keygen -Y match-principals -f "$1" -I "$2"`, "_", allowed, "a@example.com")
	if code != 0 || !strings.Contains(string(out), "a@example.com") {
		t.Fatalf("ssh-keygen via oracleToolPATH failed (may have invoked conflicting binary): code=%d out=%q err=%q", code, out, errOut)
	}
	if strings.Contains(string(errOut), "CONFLICTING_SSH_KEYGEN_CALLED") {
		t.Fatalf("conflicting ssh-keygen in git dir was invoked:\n%s", errOut)
	}
	if code, _, errOut := runSubprocess(t, root, env, nil, "/bin/sh", "-c", `exec git --version`); code != 0 {
		t.Fatalf("git via oracleToolPATH failed: code=%d err=%q", code, errOut)
	}
}

// TestGitDashCWithFakeRepoGitAndDotPATH verifies that `gw git -C <repo>`
// passes the absolute git path selected at entry to the sign helper so a
// repository-supplied `./git` is never executed when PATH starts with `.`.
func TestGitDashCWithFakeRepoGitAndDotPATH(t *testing.T) {
	gitBin, _ := requireGitBinary(t)
	sshKeygen := requireSSHKeygenBinary(t)
	fullPATH := oracleToolPATH(t, gitBin, sshKeygen)

	root := t.TempDir()
	gwBin := buildAWSFixtureGW(t, root)
	homeDir := filepath.Join(root, "home")
	if err := os.Mkdir(homeDir, 0o700); err != nil {
		t.Fatal(err)
	}

	_, personalPEM, personalPub := sshTestKeyPair(t)
	personalKey := filepath.Join(root, "personal_ed25519")
	if err := os.WriteFile(personalKey, []byte(personalPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	allowedSigners := filepath.Join(root, "allowed_signers")
	if err := os.WriteFile(allowedSigners, []byte("personal@example.com "+personalPub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Custom gpg.ssh.program wrapper to also verify GW_INTERNAL_GIT_BIN is not
	// leaked to the user's signing program.
	leakMarker := filepath.Join(root, "git-bin-leaked")
	customSigner := filepath.Join(root, "custom-sign.sh")
	customSignerBody := "#!/bin/sh\n" +
		"if [ -n \"${GW_INTERNAL_GIT_BIN:-}\" ]; then echo \"$GW_INTERNAL_GIT_BIN\" > " + strconv.Quote(leakMarker) + "; fi\n" +
		"exec " + strconv.Quote(sshKeygen) + " \"$@\"\n"
	if err := os.WriteFile(customSigner, []byte(customSignerBody), 0o700); err != nil {
		t.Fatal(err)
	}

	globalCfg := filepath.Join(homeDir, "personal.gitconfig")
	if err := os.WriteFile(globalCfg, []byte(
		"[user]\n\tname = Personal Dev\n\temail = personal@example.com\n\tsigningKey = "+personalKey+"\n"+
			"[gpg]\n\tformat = ssh\n"+
			"[gpg \"ssh\"]\n\tprogram = "+customSigner+"\n"+
			"[commit]\n\tgpgSign = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	repo := filepath.Join(root, "repo")
	initEnv := signBaseEnv(homeDir, fullPATH, globalCfg, "GW_CEILING_DIRECTORIES="+root)
	mustRunGitBin(t, gitBin, root, initEnv, "init", "-b", "main", repo)

	// Drop a fake `git` binary inside the repository worktree.
	fakeMarker := filepath.Join(root, "fake-repo-git-ran")
	fakeRepoGit := filepath.Join(repo, "git")
	if err := os.WriteFile(fakeRepoGit, []byte("#!/bin/sh\necho PWNED > "+strconv.Quote(fakeMarker)+"\nexit 99\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	// Case 1: Entry cwd has no ./git; gw git picks git from later PATH entry
	// while PATH starts with `.`.
	entryNoGit := filepath.Join(root, "entry-no-git")
	if err := os.Mkdir(entryNoGit, 0o700); err != nil {
		t.Fatal(err)
	}
	dotPATHEnv := signBaseEnv(homeDir, ".:"+fullPATH, globalCfg, "GW_CEILING_DIRECTORIES="+root)
	if code, _, errOut := runSubprocess(t, entryNoGit, dotPATHEnv, nil, gwBin, "git", "-C", repo, "commit", "--allow-empty", "-m", "signed with dot path"); code != 0 {
		t.Fatalf("gw git -C repo commit (no entry ./git) failed: code=%d err=%s", code, errOut)
	}
	if _, err := os.Stat(fakeMarker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("repo-supplied fake git was executed (case 1, stat err=%v)", err)
	}
	if _, err := os.Stat(leakMarker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("GW_INTERNAL_GIT_BIN leaked to custom gpg.ssh.program (case 1, stat err=%v)", err)
	}
	mustRunGitBin(t, gitBin, repo, initEnv, "-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "verify-commit", "HEAD")

	// Case 2: Entry cwd has a relative ./git symlink to real git; gw git
	// converts that selected relative path to an absolute path before execing.
	entryWithGit := filepath.Join(root, "entry-with-git")
	if err := os.Mkdir(entryWithGit, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(gitBin, filepath.Join(entryWithGit, "git")); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runSubprocess(t, entryWithGit, dotPATHEnv, nil, gwBin, "git", "-C", repo, "commit", "--allow-empty", "-m", "signed with entry ./git"); code != 0 {
		t.Fatalf("gw git -C repo commit (entry ./git) failed: code=%d err=%s", code, errOut)
	}
	if _, err := os.Stat(fakeMarker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("repo-supplied fake git was executed (case 2, stat err=%v)", err)
	}
	if _, err := os.Stat(leakMarker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("GW_INTERNAL_GIT_BIN leaked to custom gpg.ssh.program (case 2, stat err=%v)", err)
	}
	mustRunGitBin(t, gitBin, repo, initEnv, "-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "verify-commit", "HEAD")
}

// TestGitSymlinkDotDotPATHPreservesTarget verifies that gw git does not
// lexically collapse ".." across symlinks (filepath.Abs/Clean) when resolving
// or forwarding GW_INTERNAL_GIT_BIN, so both the main git exec and the sign
// helper execute the same target /bin/sh would run.
func TestGitSymlinkDotDotPATHPreservesTarget(t *testing.T) {
	gitBin, _ := requireGitBinary(t)
	sshKeygen := requireSSHKeygenBinary(t)
	fullPATH := oracleToolPATH(t, gitBin, sshKeygen)

	root := t.TempDir()
	gwBin := buildAWSFixtureGW(t, root)
	homeDir := filepath.Join(root, "home")
	realDir := filepath.Join(root, "real")
	realSub := filepath.Join(realDir, "sub")
	otherDir := filepath.Join(root, "other")
	for _, d := range []string{homeDir, realSub, otherDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// other/link -> real/sub so other/link/../git resolves to real/git, whereas
	// filepath.Clean("other/link/../git") would lexically collapse to other/git.
	if err := os.Symlink(realSub, filepath.Join(otherDir, "link")); err != nil {
		t.Fatal(err)
	}

	_, personalPEM, personalPub := sshTestKeyPair(t)
	personalKey := filepath.Join(root, "personal_ed25519")
	if err := os.WriteFile(personalKey, []byte(personalPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	allowedSigners := filepath.Join(root, "allowed_signers")
	if err := os.WriteFile(allowedSigners, []byte("personal@example.com "+personalPub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	globalCfg := filepath.Join(homeDir, "personal.gitconfig")
	if err := os.WriteFile(globalCfg, []byte(
		"[user]\n\tname = Personal Dev\n\temail = personal@example.com\n\tsigningKey = "+personalKey+"\n"+
			"[gpg]\n\tformat = ssh\n"+
			"[commit]\n\tgpgSign = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	repo := filepath.Join(root, "repo")
	initEnv := signBaseEnv(homeDir, fullPATH, globalCfg, "GW_CEILING_DIRECTORIES="+root)
	mustRunGitBin(t, gitBin, root, initEnv, "init", "-b", "main", repo)

	realLog := filepath.Join(root, "real-git.log")
	realWrapper := "#!/bin/sh\n" +
		"printf '%s\\n' \"${GW_INTERNAL_GIT_BIN:-<unset>}\" >> " + strconv.Quote(realLog) + "\n" +
		"exec " + strconv.Quote(gitBin) + " \"$@\"\n"
	if err := os.WriteFile(filepath.Join(realDir, "git"), []byte(realWrapper), 0o700); err != nil {
		t.Fatal(err)
	}

	decoyMarker := filepath.Join(root, "decoy-git-ran")
	decoyScript := "#!/bin/sh\necho DECOY > " + strconv.Quote(decoyMarker) + "\nexit 99\n"
	if err := os.WriteFile(filepath.Join(otherDir, "git"), []byte(decoyScript), 0o700); err != nil {
		t.Fatal(err)
	}

	wantGitBin := otherDir + "/link/../git"
	for _, tc := range []struct {
		name    string
		pathEnv string
	}{
		{name: "relative-symlink-dotdot", pathEnv: "link/..:" + fullPATH},
		{name: "absolute-symlink-dotdot", pathEnv: otherDir + "/link/..:" + fullPATH},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_ = os.Remove(realLog)
			env := signBaseEnv(homeDir, tc.pathEnv, globalCfg, "GW_CEILING_DIRECTORIES="+root)
			if code, _, errOut := runSubprocess(t, otherDir, env, nil, gwBin, "git", "-C", repo, "commit", "--allow-empty", "-m", tc.name); code != 0 {
				t.Fatalf("gw git -C repo commit (%s) failed: code=%d err=%s", tc.name, code, errOut)
			}
			if _, err := os.Stat(decoyMarker); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("decoy other/git ran after lexical path collapse (stat err=%v)", err)
			}
			logBytes, err := os.ReadFile(realLog)
			if err != nil {
				t.Fatalf("read real-git log: %v", err)
			}
			lines := strings.Split(strings.TrimSpace(string(logBytes)), "\n")
			if len(lines) != 2 {
				t.Fatalf("real-git invocations = %q (len %d), want 2 (main git + sign helper git config)", lines, len(lines))
			}
			if lines[0] != wantGitBin {
				t.Fatalf("main git GW_INTERNAL_GIT_BIN = %q, want %q", lines[0], wantGitBin)
			}
			if lines[1] != "<unset>" {
				t.Fatalf("sign helper git config saw GW_INTERNAL_GIT_BIN=%q, want unset", lines[1])
			}
			mustRunGitBin(t, gitBin, repo, initEnv, "-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "verify-commit", "HEAD")
		})
	}
}

// TestNestedGwGitUpdatesGitBinEnv verifies that a nested `gw git` invocation
// updates GW_INTERNAL_GIT_BIN to the git binary selected by the nested
// invocation instead of keeping the outer invocation's GW_INTERNAL_GIT_BIN.
func TestNestedGwGitUpdatesGitBinEnv(t *testing.T) {
	gitBin, _ := requireGitBinary(t)
	sshKeygen := requireSSHKeygenBinary(t)
	fullPATH := oracleToolPATH(t, gitBin, sshKeygen)

	root := t.TempDir()
	gwBin := buildAWSFixtureGW(t, root)
	homeDir := filepath.Join(root, "home")
	outerBinDir := filepath.Join(root, "outer-bin")
	innerBinDir := filepath.Join(root, "inner-bin")
	for _, d := range []string{homeDir, outerBinDir, innerBinDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	_, personalPEM, personalPub := sshTestKeyPair(t)
	personalKey := filepath.Join(root, "personal_ed25519")
	if err := os.WriteFile(personalKey, []byte(personalPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	allowedSigners := filepath.Join(root, "allowed_signers")
	if err := os.WriteFile(allowedSigners, []byte("personal@example.com "+personalPub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	globalCfg := filepath.Join(homeDir, "personal.gitconfig")
	if err := os.WriteFile(globalCfg, []byte(
		"[user]\n\tname = Personal Dev\n\temail = personal@example.com\n\tsigningKey = "+personalKey+"\n"+
			"[gpg]\n\tformat = ssh\n"+
			"[commit]\n\tgpgSign = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	repo := filepath.Join(root, "repo")
	initEnv := signBaseEnv(homeDir, fullPATH, globalCfg, "GW_CEILING_DIRECTORIES="+root)
	mustRunGitBin(t, gitBin, root, initEnv, "init", "-b", "main", repo)

	outerLog := filepath.Join(root, "outer-git.log")
	innerLog := filepath.Join(root, "inner-git.log")
	writeWrapper := func(dir, logPath string) string {
		p := filepath.Join(dir, "git")
		body := "#!/bin/sh\n" +
			"printf '%s\\n' \"${GW_INTERNAL_GIT_BIN:-<unset>}\" >> " + strconv.Quote(logPath) + "\n" +
			"exec " + strconv.Quote(gitBin) + " \"$@\"\n"
		if err := os.WriteFile(p, []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	outerGit := writeWrapper(outerBinDir, outerLog)
	innerGit := writeWrapper(innerBinDir, innerLog)

	// Git alias invoked under outer gw git runs a nested gw git with innerBinDir
	// ahead of outerBinDir on PATH.
	nestedCmd := "!PATH=" + strconv.Quote(innerBinDir+":"+fullPATH) + " " +
		strconv.Quote(gwBin) + " git -C " + strconv.Quote(repo) + " commit --allow-empty -m nested-commit"
	mustRunGitBin(t, gitBin, repo, initEnv, "config", "alias.nested-commit", nestedCmd)

	outerEnv := signBaseEnv(homeDir, outerBinDir+":"+fullPATH, globalCfg, "GW_CEILING_DIRECTORIES="+root)
	if code, _, errOut := runSubprocess(t, root, outerEnv, nil, gwBin, "git", "-C", repo, "nested-commit"); code != 0 {
		t.Fatalf("outer gw git nested-commit failed: code=%d err=%s", code, errOut)
	}

	outerBytes, err := os.ReadFile(outerLog)
	if err != nil {
		t.Fatalf("read outer-git log: %v", err)
	}
	outerLines := strings.Split(strings.TrimSpace(string(outerBytes)), "\n")
	if len(outerLines) != 1 || outerLines[0] != outerGit {
		t.Fatalf("outer-git invocations = %q, want single outer launch [%q] (sign helper must not use stale outer git)", outerLines, outerGit)
	}

	innerBytes, err := os.ReadFile(innerLog)
	if err != nil {
		t.Fatalf("read inner-git log: %v", err)
	}
	innerLines := strings.Split(strings.TrimSpace(string(innerBytes)), "\n")
	if len(innerLines) != 2 || innerLines[0] != innerGit || innerLines[1] != "<unset>" {
		t.Fatalf("inner-git invocations = %q, want [%q, \"<unset>\"]", innerLines, innerGit)
	}
	mustRunGitBin(t, gitBin, repo, initEnv, "-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "verify-commit", "HEAD")
}

// extractCommitSigParts separates a raw Git commit object with a gpgsig header
// into the unsigned commit payload bytes and the unindented armored SSHSIG.
func extractCommitSigParts(t *testing.T, raw string) (payload, sig string) {
	t.Helper()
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
	return payBuf.String(), sigBuf.String()
}

// grantSign requests sign:commit with gw add and approves the request.
func (sg *signTestGateway) grantSign(t *testing.T, wsDir string, env []string, gwBin string) {
	t.Helper()
	sg.grantPermission(t, wsDir, env, gwBin, sshpolicy.PermSignCommit)
}

func (sg *signTestGateway) grantPermission(t *testing.T, wsDir string, env []string, gwBin, perm string) {
	t.Helper()
	code, out, errOut := runSubprocess(t, wsDir, env, nil, gwBin, "add", perm)
	_, rest, _ := strings.Cut(string(out), "request_id: ")
	id, _, _ := strings.Cut(rest, "\n")
	if code != exitPending || id == "" {
		t.Fatalf("gw add %s: code=%d out=%q err=%q", perm, code, out, errOut)
	}
	approvePending(t, sg.mgr, id, "approver")
}

func TestGitTagSigningConformance(t *testing.T) {
	gitBin, _ := requireGitBinary(t)
	sshKeygen := requireSSHKeygenBinary(t)
	toolPATH := oracleToolPATH(t, gitBin, sshKeygen)
	root := t.TempDir()
	gwBin := buildAWSFixtureGW(t, root)
	home := filepath.Join(root, "home")
	wsDir := filepath.Join(root, "ws")
	repo := filepath.Join(wsDir, "repo")
	globalCfg := filepath.Join(root, "gitconfig")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(repo, 0o700); err != nil {
		t.Fatal(err)
	}

	sg := startSignTestGateway(t, root)
	baseEnv := signBaseEnv(home, toolPATH, globalCfg,
		gwclient.EnvOrigin+"="+sg.origin,
		gwclient.EnvServerCert+"="+sg.pinFile,
		gwclient.EnvKnownHostsFile+"="+sg.khFile,
	)
	initEnv := append(append([]string(nil), baseEnv...), gwclient.EnvClientToken+"="+sg.token)

	// Enroll workspace.
	code, out, errOut := runSubprocess(t, wsDir, withGWDir(initEnv, wsDir), nil, gwBin, "init")
	if code != 0 {
		t.Fatalf("gw init: code=%d out=%q err=%q", code, out, errOut)
	}

	// Initialize repository and configure gateway signing opt-in.
	mustRunGitBin(t, gitBin, repo, baseEnv, "init", "-q", "-b", "main")
	mustRunGitBin(t, gitBin, repo, baseEnv, "config", "user.name", sg.signName)
	mustRunGitBin(t, gitBin, repo, baseEnv, "config", "user.email", sg.signEmail)
	mustRunGitBin(t, gitBin, repo, baseEnv, "config", "gpg.format", "ssh")
	mustRunGitBin(t, gitBin, repo, baseEnv, "config", "user.signingKey", gwclient.GitSigningKeySentinel)
	if err := os.WriteFile(filepath.Join(repo, "file.txt"), []byte("v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, repo, baseEnv, "add", "file.txt")
	mustRunGitBin(t, gitBin, repo, baseEnv, "commit", "--no-gpg-sign", "-q", "-m", "initial")

	allowedSigners := filepath.Join(root, "allowed_signers")
	if err := os.WriteFile(allowedSigners, []byte(sg.signEmail+" "+sg.signPub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Policy refuses sign:tag initially -> gw caps --full reports sign_tag_refused,
	//    and git tag -s says to ask the human without naming gw add.
	code, out, errOut = runSubprocess(t, wsDir, baseEnv, nil, gwBin, "caps", "--full")
	if code != 0 || !strings.Contains(string(out), "\nsign_tag_refused: true\n") {
		t.Fatalf("gw caps without sign:tag policy: code=%d out=%q err=%q", code, out, errOut)
	}
	sg.resetCounts()
	code, _, errOut = runSubprocess(t, repo, baseEnv, nil, gwBin, "git", "tag", "-s", "v0.0.1", "-m", "refused")
	if code == 0 {
		t.Fatal("git tag -s unexpectedly succeeded when policy refuses sign:tag")
	}
	if strings.Contains(string(errOut), "gw add") || !strings.Contains(string(errOut), "gateway policy does not allow it: ask the human") ||
		!strings.Contains(string(errOut), "git tag --no-sign") || !strings.Contains(string(errOut), "tag.gpgSign=false") {
		t.Fatalf("refused sign:tag stderr = %q", errOut)
	}
	if sg.mintHits.Load() != 0 || sg.sshAccepts.Load() != 0 {
		t.Fatalf("refused sign:tag should not mint cert or dial SSH: mint=%d ssh=%d", sg.mintHits.Load(), sg.sshAccepts.Load())
	}

	// 2. Enable manual sign:tag rule in policy.
	sg.restartWithConfig(t, func(cfg *config.Config) {
		groups := make(map[string][]string, len(cfg.CredentialGroups)+1)
		for k, v := range cfg.CredentialGroups {
			groups[k] = v
		}
		groups["sign-tag"] = []string{sshpolicy.PermSignTag}
		cfg.CredentialGroups = groups
		access := make(map[string]*config.AccessEntry, len(cfg.Access)+1)
		for k, v := range cfg.Access {
			access[k] = v
		}
		access["sign-tag"] = &config.AccessEntry{Principals: []string{"user:approver"}}
		cfg.Access = access
	})

	// 3. Lightweight and unsigned annotated tags make ZERO gateway calls.
	sg.resetCounts()
	if code, _, errOut := runSubprocess(t, repo, baseEnv, nil, gwBin, "git", "tag", "v-light"); code != 0 {
		t.Fatalf("lightweight tag failed: code=%d err=%s", code, errOut)
	}
	if code, _, errOut := runSubprocess(t, repo, baseEnv, nil, gwBin, "git", "tag", "-a", "v-annot-unsigned", "-m", "unsigned"); code != 0 {
		t.Fatalf("unsigned annotated tag failed: code=%d err=%s", code, errOut)
	}
	if code, _, errOut := runSubprocess(t, repo, baseEnv, nil, gwBin, "git", "-c", "tag.gpgSign=true", "tag", "--no-sign", "-a", "v-nosign", "-m", "no-sign"); code != 0 {
		t.Fatalf("tag --no-sign failed: code=%d err=%s", code, errOut)
	}
	if sg.capsHits.Load() != 0 || sg.mintHits.Load() != 0 || sg.sshAccepts.Load() != 0 {
		t.Fatalf("unsigned tags contacted gateway: caps=%d mint=%d ssh=%d", sg.capsHits.Load(), sg.mintHits.Load(), sg.sshAccepts.Load())
	}

	// 4. Missing sign:tag grant (even when holding sign:commit!) names gw add sign:tag and --no-sign.
	sg.grantPermission(t, wsDir, baseEnv, gwBin, sshpolicy.PermSignCommit)
	sg.resetCounts()
	code, _, errOut = runSubprocess(t, repo, baseEnv, nil, gwBin, "git", "tag", "-s", "v0.1.0", "-m", "missing grant")
	if code == 0 {
		t.Fatal("git tag -s unexpectedly succeeded with only sign:commit grant")
	}
	for _, want := range []string{"tag signing", `gw add sign:tag`, `git tag --no-sign`, `tag.gpgSign=false`} {
		if !strings.Contains(string(errOut), want) {
			t.Errorf("missing sign:tag stderr = %q, want %q", errOut, want)
		}
	}
	if sg.mintHits.Load() != 0 || sg.sshAccepts.Load() != 0 {
		t.Fatalf("missing sign:tag should fail before cert mint / SSH: mint=%d ssh=%d", sg.mintHits.Load(), sg.sshAccepts.Load())
	}

	// Release sign:commit and grant ONLY sign:tag.
	if code, _, errOut := runSubprocess(t, wsDir, baseEnv, nil, gwBin, "rm", "--all"); code != 0 {
		t.Fatalf("gw rm --all: code=%d err=%s", code, errOut)
	}
	sg.grantPermission(t, wsDir, baseEnv, gwBin, sshpolicy.PermSignTag)

	// 5. Holding ONLY sign:tag cannot sign commits.
	sg.resetCounts()
	code, _, errOut = runSubprocess(t, repo, baseEnv, nil, gwBin, "git", "commit", "--allow-empty", "-S", "-m", "should fail")
	if code == 0 {
		t.Fatal("git commit -S unexpectedly succeeded with only sign:tag grant")
	}
	if !strings.Contains(string(errOut), "gw add sign:commit") {
		t.Fatalf("commit -S with only sign:tag stderr = %q, want gw add sign:commit", errOut)
	}
	if sg.mintHits.Load() != 0 || sg.sshAccepts.Load() != 0 {
		t.Fatalf("commit -S with only sign:tag should not mint cert / dial SSH: mint=%d ssh=%d", sg.mintHits.Load(), sg.sshAccepts.Load())
	}

	// 6. Mismatched tagger fails naming required user.name / user.email and --no-sign.
	sg.resetCounts()
	code, _, errOut = runSubprocess(t, repo, baseEnv, nil, gwBin, "git", "-c", "user.name=Wrong Tagger", "tag", "-s", "v-bad-name", "-m", "bad name")
	if code == 0 {
		t.Fatal("git tag -s with wrong user.name unexpectedly succeeded")
	}
	for _, want := range []string{"tagger does not match gateway commit identity", sg.signName, sg.signEmail, "user.name", "user.email", "--no-sign"} {
		if !strings.Contains(string(errOut), want) {
			t.Errorf("wrong tagger stderr = %q, want %q", errOut, want)
		}
	}
	if sg.mintHits.Load() != 0 || sg.sshAccepts.Load() != 0 {
		t.Fatalf("mismatched tagger should fail before cert mint / SSH: mint=%d ssh=%d", sg.mintHits.Load(), sg.sshAccepts.Load())
	}

	// 7. gw git tag -s signs through the gateway and verifies with plain git verify-tag and gw git verify-tag.
	if code, _, errOut := runSubprocess(t, repo, baseEnv, nil, gwBin, "git", "tag", "-s", "v1.0.0", "-m", "release v1.0.0"); code != 0 {
		t.Fatalf("gw git tag -s failed: code=%d err=%s", code, errOut)
	}
	mustRunGitBin(t, gitBin, repo, baseEnv, "-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "verify-tag", "v1.0.0")
	sg.resetCounts()
	if code, _, errOut := runSubprocess(t, repo, baseEnv, nil, gwBin, "git", "config", "gpg.ssh.allowedSignersFile", allowedSigners); code != 0 {
		t.Fatalf("gw git config gpg.ssh.allowedSignersFile failed: code=%d err=%s", code, errOut)
	}
	if code, _, errOut := runSubprocess(t, repo, baseEnv, nil, gwBin, "git", "verify-tag", "v1.0.0"); code != 0 {
		t.Fatalf("gw git verify-tag failed: code=%d err=%s", code, errOut)
	}
	if sg.capsHits.Load() != 0 || sg.mintHits.Load() != 0 || sg.sshAccepts.Load() != 0 {
		t.Fatalf("gw git verify-tag must run offline: caps=%d mint=%d ssh=%d", sg.capsHits.Load(), sg.mintHits.Load(), sg.sshAccepts.Load())
	}

	// 7b. Real git CRLF (--cleanup=verbatim) and Latin-1 (non-UTF-8) release notes
	// sign, verify, and preserve exact message bytes.
	for _, tc := range []struct {
		tag     string
		notes   []byte
		gitArgs []string
	}{
		{
			tag:     "v1.0.1-crlf",
			notes:   []byte("Release notes\r\n\r\nFirst release\r\n"),
			gitArgs: []string{"tag", "-s", "v1.0.1-crlf", "--cleanup=verbatim"},
		},
		{
			tag:     "v1.0.2-latin1",
			notes:   []byte("Release: caf\xe9\n"),
			gitArgs: []string{"-c", "i18n.commitEncoding=ISO-8859-1", "tag", "-s", "v1.0.2-latin1", "--cleanup=verbatim"},
		},
		{
			tag:     "release-caf\xe9",
			notes:   []byte("Release notes\n"),
			gitArgs: []string{"tag", "-s", "release-caf\xe9"},
		},
	} {
		notesFile := filepath.Join(root, tc.tag+".notes")
		if err := os.WriteFile(notesFile, tc.notes, 0o600); err != nil {
			t.Fatal(err)
		}
		args := append([]string{"git"}, tc.gitArgs...)
		args = append(args, "-F", notesFile)
		if code, _, errOut := runSubprocess(t, repo, baseEnv, nil, gwBin, args...); code != 0 {
			t.Fatalf("%s signing failed: code=%d err=%s", tc.tag, code, errOut)
		}
		mustRunGitBin(t, gitBin, repo, baseEnv, "verify-tag", tc.tag)
		rawTag := mustRunGitBin(t, gitBin, repo, baseEnv, "cat-file", "tag", tc.tag)
		if !strings.Contains(rawTag, string(tc.notes)) {
			t.Fatalf("%s message bytes were not preserved in git tag object", tc.tag)
		}
	}

	// 8. tag.gpgSign=true signs annotated tags automatically.
	mustRunGitBin(t, gitBin, repo, baseEnv, "config", "tag.gpgSign", "true")
	if code, _, errOut := runSubprocess(t, repo, baseEnv, nil, gwBin, "git", "tag", "-a", "v1.1.0", "-m", "auto signed tag"); code != 0 {
		t.Fatalf("tag.gpgSign=true failed: code=%d err=%s", code, errOut)
	}
	mustRunGitBin(t, gitBin, repo, baseEnv, "-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "verify-tag", "v1.1.0")
	mustRunGitBin(t, gitBin, repo, baseEnv, "config", "--unset", "tag.gpgSign")

	// 9. -u gw:gateway routes to gateway; -u <personal key> signs locally with zero gateway calls.
	if code, _, errOut := runSubprocess(t, repo, baseEnv, nil, gwBin, "git", "tag", "-u", gwclient.GitSigningKeySentinel, "v1.2.0", "-m", "explicit sentinel"); code != 0 {
		t.Fatalf("git tag -u gw:gateway failed: code=%d err=%s", code, errOut)
	}
	mustRunGitBin(t, gitBin, repo, baseEnv, "-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "verify-tag", "v1.2.0")

	_, personalPEM, personalPub := sshTestKeyPair(t)
	personalKey := filepath.Join(root, "personal.key")
	if err := os.WriteFile(personalKey, []byte(personalPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	personalAllowed := filepath.Join(root, "personal_allowed")
	if err := os.WriteFile(personalAllowed, []byte(sg.signEmail+" "+personalPub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sg.resetCounts()
	if code, _, errOut := runSubprocess(t, repo, baseEnv, nil, gwBin, "git", "tag", "-u", personalKey, "v1.3.0", "-m", "personal signed"); code != 0 {
		t.Fatalf("git tag -u personal key failed: code=%d err=%s", code, errOut)
	}
	if sg.capsHits.Load() != 0 || sg.mintHits.Load() != 0 || sg.sshAccepts.Load() != 0 {
		t.Fatalf("git tag -u personal key contacted gateway: caps=%d mint=%d ssh=%d", sg.capsHits.Load(), sg.mintHits.Load(), sg.sshAccepts.Load())
	}
	mustRunGitBin(t, gitBin, repo, baseEnv, "-c", "gpg.ssh.allowedSignersFile="+personalAllowed, "verify-tag", "v1.3.0")

	// 10. Standing sign:tag rule allows tag signing without gw add.
	sg.restartWithConfig(t, func(cfg *config.Config) {
		access := make(map[string]*config.AccessEntry, len(cfg.Access))
		for k, v := range cfg.Access {
			access[k] = v
		}
		access["sign-tag"] = &config.AccessEntry{None: true}
		cfg.Access = access
	})
	if code, _, errOut := runSubprocess(t, repo, baseEnv, nil, gwBin, "git", "tag", "-s", "v2.0.0", "-m", "standing tag"); code != 0 {
		t.Fatalf("standing sign:tag failed: code=%d err=%s", code, errOut)
	}
	mustRunGitBin(t, gitBin, repo, baseEnv, "-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "verify-tag", "v2.0.0")

	// 11. Signed pushes remain unsupported (bare local remote does not advertise push cert).
	bare := filepath.Join(root, "bare.git")
	mustRunGitBin(t, gitBin, "", baseEnv, "init", "--bare", "-q", bare)
	mustRunGitBin(t, gitBin, repo, baseEnv, "remote", "add", "local", bare)
	if code, _, _ := runSubprocess(t, repo, baseEnv, nil, gwBin, "git", "push", "--signed", "local", "main"); code == 0 {
		t.Fatal("git push --signed unexpectedly succeeded")
	}
}

// extractSkillShBlock returns the contents of the first fenced ```sh block in
// markdown whose body contains needle.
func extractSkillShBlock(t *testing.T, markdown, needle string) string {
	t.Helper()
	var inBlock bool
	var buf strings.Builder
	for line := range strings.SplitSeq(markdown, "\n") {
		trimmed := strings.TrimSpace(line)
		if !inBlock {
			if trimmed == "```sh" {
				inBlock = true
				buf.Reset()
			}
			continue
		}
		if trimmed == "```" {
			inBlock = false
			block := buf.String()
			if strings.Contains(block, needle) {
				return block
			}
			continue
		}
		buf.WriteString(line)
		buf.WriteByte('\n')
	}
	t.Fatalf("no ```sh block containing %q found in signing skill", needle)
	return ""
}

// TestAgentSkillVerifyTagExample executes the verify-tag shell recipe from
// skill/references/signing.md verbatim against both a clean HOME
// (no ~/.config/git) and a populated HOME with an existing allowed_signers file.
func TestAgentSkillVerifyTagExample(t *testing.T) {
	gitBin, _ := requireGitBinary(t)
	sshKeygen := requireSSHKeygenBinary(t)
	toolPATH := oracleToolPATH(t, gitBin, sshKeygen)

	rawSkill, err := os.ReadFile(filepath.Join(skillDir, "references", "signing.md"))
	if err != nil {
		t.Fatal(err)
	}
	recipe := extractSkillShBlock(t, string(rawSkill), "gw git verify-tag v1.0.0")
	for _, placeholder := range []string{"<email from commit_identity>", "<signing_public_key>"} {
		if !strings.Contains(recipe, placeholder) {
			t.Fatalf("verify-tag skill recipe missing placeholder %q:\n%s", placeholder, recipe)
		}
	}

	root := t.TempDir()
	gwBin := buildAWSFixtureGW(t, root)
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(gwBin, filepath.Join(binDir, "gw")); err != nil {
		t.Fatal(err)
	}
	scriptPATH := binDir + ":" + toolPATH + ":/usr/bin:/bin"

	gwDir := filepath.Join(root, "gw-state")
	repo := filepath.Join(root, "repo")
	globalCfg := filepath.Join(root, "gitconfig")
	if err := os.MkdirAll(repo, 0o700); err != nil {
		t.Fatal(err)
	}

	sg := startSignTestGateway(t, root)
	sg.restartWithConfig(t, func(cfg *config.Config) {
		groups := make(map[string][]string, len(cfg.CredentialGroups)+1)
		for k, v := range cfg.CredentialGroups {
			groups[k] = v
		}
		groups["sign-tag"] = []string{sshpolicy.PermSignTag}
		cfg.CredentialGroups = groups
		access := make(map[string]*config.AccessEntry, len(cfg.Access)+1)
		for k, v := range cfg.Access {
			access[k] = v
		}
		access["sign-tag"] = &config.AccessEntry{None: true}
		cfg.Access = access
	})

	setupHome := filepath.Join(root, "setup-home")
	if err := os.MkdirAll(setupHome, 0o700); err != nil {
		t.Fatal(err)
	}
	setupEnv := signBaseEnv(setupHome, scriptPATH, globalCfg,
		gwclient.EnvDir+"="+gwDir,
		gwclient.EnvOrigin+"="+sg.origin,
		gwclient.EnvServerCert+"="+sg.pinFile,
		gwclient.EnvKnownHostsFile+"="+sg.khFile,
	)
	initEnv := append(append([]string(nil), setupEnv...), gwclient.EnvClientToken+"="+sg.token)
	if code, out, errOut := runSubprocess(t, root, initEnv, nil, gwBin, "init"); code != 0 {
		t.Fatalf("gw init: code=%d out=%q err=%q", code, out, errOut)
	}

	mustRunGitBin(t, gitBin, repo, setupEnv, "init", "-q", "-b", "main")
	mustRunGitBin(t, gitBin, repo, setupEnv, "config", "user.name", sg.signName)
	mustRunGitBin(t, gitBin, repo, setupEnv, "config", "user.email", sg.signEmail)
	mustRunGitBin(t, gitBin, repo, setupEnv, "config", "gpg.format", "ssh")
	mustRunGitBin(t, gitBin, repo, setupEnv, "config", "user.signingKey", gwclient.GitSigningKeySentinel)
	if err := os.WriteFile(filepath.Join(repo, "file.txt"), []byte("v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, repo, setupEnv, "add", "file.txt")
	mustRunGitBin(t, gitBin, repo, setupEnv, "commit", "--no-gpg-sign", "-q", "-m", "initial")
	if code, _, errOut := runSubprocess(t, repo, setupEnv, nil, gwBin, "git", "tag", "-s", "v1.0.0", "-m", "Release v1.0.0"); code != 0 {
		t.Fatalf("gw git tag -s v1.0.0: code=%d err=%s", code, errOut)
	}

	// Sign a second tag with a separate personal key so the populated-HOME test
	// can prove the existing allowed_signers entry stays valid after running the recipe.
	_, otherPEM, otherPub := sshTestKeyPair(t)
	otherKeyPath := filepath.Join(root, "other.key")
	if err := os.WriteFile(otherKeyPath, []byte(otherPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	const otherEmail = "existing@example.com"
	mustRunGitBin(t, gitBin, repo, setupEnv, "-c", "user.email="+otherEmail, "tag", "-s", "-u", otherKeyPath, "v-existing", "-m", "existing signer tag")
	existingLine := otherEmail + " " + strings.TrimSpace(otherPub) + "\n"

	// Substitute only the documented placeholders with values reported by gw caps.
	script := strings.ReplaceAll(recipe, "<email from commit_identity>", sg.signEmail)
	script = strings.ReplaceAll(script, "<signing_public_key>", strings.TrimSpace(sg.signPub))
	wantGatewayLine := sg.signEmail + " " + strings.TrimSpace(sg.signPub)

	for _, tc := range []struct {
		name           string
		initialContent string
		populated      bool
	}{
		{"clean_home", "", false},
		{"populated_home", existingLine, true},
		{"populated_home_no_final_newline", strings.TrimSuffix(existingLine, "\n"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := filepath.Join(root, "home-"+tc.name)
			if err := os.MkdirAll(home, 0o700); err != nil {
				t.Fatal(err)
			}
			signersPath := filepath.Join(home, ".config", "git", "allowed_signers")
			if tc.populated {
				if err := os.MkdirAll(filepath.Dir(signersPath), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(signersPath, []byte(tc.initialContent), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			env := signBaseEnv(home, scriptPATH, globalCfg,
				gwclient.EnvDir+"="+gwDir,
				gwclient.EnvOrigin+"="+sg.origin,
				gwclient.EnvServerCert+"="+sg.pinFile,
				gwclient.EnvKnownHostsFile+"="+sg.khFile,
			)
			if tc.populated {
				if code, _, errOut := runSubprocess(t, repo, env, nil, gwBin, "git", "-c", "gpg.ssh.allowedSignersFile="+signersPath, "verify-tag", "v-existing"); code != 0 {
					t.Fatalf("existing signer failed to verify before running skill recipe: code=%d err=%s", code, errOut)
				}
			}
			code, out, errOut := runSubprocess(t, repo, env, nil, "/bin/sh", "-eu", "-c", script)
			if code != 0 {
				t.Fatalf("skill recipe failed on %s: code=%d out=%q err=%q\nscript:\n%s", tc.name, code, out, errOut, script)
			}
			data, err := os.ReadFile(signersPath)
			if err != nil {
				t.Fatalf("read %s: %v", signersPath, err)
			}
			if !strings.Contains(string(data), wantGatewayLine) {
				t.Fatalf("allowed_signers missing gateway entry:\n%s", string(data))
			}
			if tc.populated {
				if !strings.Contains(string(data), strings.TrimSpace(existingLine)) {
					t.Fatalf("allowed_signers overwrote existing entry:\n%s", string(data))
				}
				if code, _, errOut := runSubprocess(t, repo, env, nil, gwBin, "git", "verify-tag", "v-existing"); code != 0 {
					t.Fatalf("existing signer no longer verifies after running skill recipe: code=%d err=%s", code, errOut)
				}
			}
		})
	}
}

func TestSSHAgentFixtureEarlyExitCleansUp(t *testing.T) {
	const probe = "GW_TEST_EARLY_SSH_AGENT_EXIT"
	if os.Getenv(probe) == "1" {
		startTestSSHAgentWithKey(t, "unused fixture key")
		t.Fatal("an exited ssh-agent was reported ready")
	}
	bin := t.TempDir()
	for _, tool := range []string{"ssh-agent", "ssh-add"} {
		if err := os.WriteFile(filepath.Join(bin, tool), []byte("#!/bin/sh\nexit 23\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestSSHAgentFixtureEarlyExitCleansUp$", "-test.v")
	cmd.Env = append(os.Environ(), probe+"=1", "PATH="+bin)
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "ssh-agent exited early (exit status 23)") {
		t.Fatalf("early-exit fixture did not finish cleanup: %v\n%s", err, out)
	}
}
