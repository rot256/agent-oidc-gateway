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
	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

func requireSSHKeygenBinary(t *testing.T) string {
	t.Helper()
	if oracle := os.Getenv("GW_SSH_ORACLE"); oracle != "" {
		if !filepath.IsAbs(oracle) {
			t.Fatalf("GW_SSH_ORACLE must be an absolute path (got %q)", oracle)
		}
		path := filepath.Dir(oracle) + ":/usr/bin:/bin"
		code, out, errOut := runSubprocess(t, t.TempDir(), []string{"PATH=" + path, "LC_ALL=C"}, nil, oracle, "-V")
		ver := strings.TrimSpace(string(out) + string(errOut))
		if code != 0 || !sshOracleVersionRe.MatchString(ver) {
			t.Fatalf("unexpected GW_SSH_ORACLE version: code=%d output=%q (want OpenSSH_10.0p2)", code, ver)
		}
		keygen := filepath.Join(filepath.Dir(oracle), "ssh-keygen")
		if st, err := os.Stat(keygen); err != nil || !st.Mode().IsRegular() || st.Mode()&0o111 == 0 {
			t.Fatalf("pinned ssh-keygen sibling %q is missing or not executable: %v", keygen, err)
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
	httpsLn, err := tlsutil.ListenAgent("127.0.0.1:0", srvTLSCert, tlsutil.AgentTLSOptions{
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
		Lifetimes: config.LifetimesConfig{Access: config.Duration(time.Hour)},
		SSH: sshpolicy.SSHConfig{
			Addr:    rawSSHLn.Addr().String(),
			HostKey: gwHostPEM,
			CAKey:   gwCAPEM,
		},
		Signing: sshpolicy.SigningConfig{
			Key: signKeyPEM,
		},
		GitHub: githubpolicy.GitHubConfig{
			Identity: githubpolicy.GitIdentity{
				Name:  "Gateway Signer",
				Email: "signer@example.com",
			},
		},
		CredentialGroups: map[string][]string{
			"sign-auto": {"sign:commit"},
		},
		Access: map[string]*config.AccessEntry{
			"sign-auto": {None: true},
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

func (sg *signTestGateway) rotateSigningKey(t *testing.T) string {
	t.Helper()
	_, newPEM, newPub := sshTestKeyPair(t)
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
	nextCfg.Signing = sshpolicy.SigningConfig{Key: newPEM}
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
		t.Fatalf("NewUnlocked after key rotation: %v", err)
	}
	sshSrv, err := sshgw.NewServer(sshgw.Config{
		HostKeyPEM: sg.gwHostPEM,
		CAKeyPEM:   sg.gwCAPEM,
		Now:        func() time.Time { return sg.now },
	}, unlocked, sg.log)
	if err != nil {
		t.Fatalf("sshgw.NewServer after key rotation: %v", err)
	}

	sg.mgrMu.Lock()
	sg.cfg = &nextCfg
	sg.mgr = unlocked
	sg.sshSrv = sshSrv
	sg.signPub = newPub
	sg.mgrMu.Unlock()

	go func() { _ = sshSrv.Serve(sshLn) }()
	return newPub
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

	baseEnv := signBaseEnv(homeDir, fullPATH, "/dev/null",
		"GW_ORIGIN="+sg.origin,
		"GW_SERVER_CERT="+sg.pinFile,
	)
	code, _, errOut := runSubprocess(t, wsDir, append(slices.Clone(baseEnv), "GW_CLIENT_TOKEN="+sg.token), nil, gwBin, "init", "--name", "sign-ws")
	if code != 0 {
		t.Fatalf("gw init failed: %s", errOut)
	}

	repo := filepath.Join(wsDir, "repo")
	mustRunGitBin(t, gitBin, wsDir, baseEnv, "init", "-b", "main", repo)

	// 1. Without sign:commit grant: `gw git` adds NOTHING signing-related at all,
	// behaving identically to plain git — including when the caller has their own
	// personal SSH signer configured.
	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, repo, baseEnv, "add", "a.txt")
	plainAuthorEnv := append(slices.Clone(baseEnv),
		"GIT_AUTHOR_NAME=Local Dev", "GIT_AUTHOR_EMAIL=local@example.com",
		"GIT_COMMITTER_NAME=Local Dev", "GIT_COMMITTER_EMAIL=local@example.com",
	)
	sg.resetCounts()
	code, out, errOut := runSubprocess(t, repo, plainAuthorEnv, nil, gwBin, "git", "commit", "-m", "unsigned without grant")
	if code != 0 {
		t.Fatalf("gw git commit without grant failed: code=%d out=%q err=%q", code, out, errOut)
	}
	if len(errOut) != 0 {
		t.Fatalf("gw git commit without grant printed unexpected stderr: %q", errOut)
	}
	if raw := mustRunGitBin(t, gitBin, repo, baseEnv, "cat-file", "commit", "HEAD"); strings.Contains(raw, "gpgsig ") {
		t.Fatalf("commit was unexpectedly signed without sign:commit:\n%s", raw)
	}
	if _, err := os.Lstat(filepath.Join(wsDir, ".gw", "bin")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf(".gw/bin should not be created without sign:commit (err=%v)", err)
	}
	if sg.mintHits.Load() != 0 || sg.sshAccepts.Load() != 0 {
		t.Fatalf("unsigned commit without grant minted cert or dialed SSH: mints=%d dials=%d",
			sg.mintHits.Load(), sg.sshAccepts.Load())
	}

	// Configure a personal SSH signing key in global config while sign:commit is
	// NOT held: both `gw git commit` and `gw git commit -S` must use the personal
	// signer unchanged (never hijacked by gw).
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
	personalEnv := signBaseEnv(homeDir, fullPATH, personalGlobalCfg,
		"GW_ORIGIN="+sg.origin,
		"GW_SERVER_CERT="+sg.pinFile,
	)
	sg.resetCounts()
	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("personal-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, repo, personalEnv, "add", "a.txt")
	if code, _, errOut := runSubprocess(t, repo, personalEnv, nil, gwBin, "git", "commit", "-m", "personal auto"); code != 0 {
		t.Fatalf("gw git commit with personal signer failed: %s", errOut)
	}
	mustRunGitBin(t, gitBin, repo, personalEnv, "-c", "gpg.ssh.allowedSignersFile="+personalAllowed, "verify-commit", "HEAD")

	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("personal-2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, repo, personalEnv, "add", "a.txt")
	if code, _, errOut := runSubprocess(t, repo, personalEnv, nil, gwBin, "git", "commit", "-S", "-m", "personal explicit -S"); code != 0 {
		t.Fatalf("gw git commit -S with personal signer failed: %s", errOut)
	}
	mustRunGitBin(t, gitBin, repo, personalEnv, "-c", "gpg.ssh.allowedSignersFile="+personalAllowed, "verify-commit", "HEAD")
	if sg.mintHits.Load() != 0 || sg.sshAccepts.Load() != 0 {
		t.Fatalf("personal signer commits without sign:commit dialed gateway: mints=%d dials=%d",
			sg.mintHits.Load(), sg.sshAccepts.Load())
	}

	// 2. Request sign:commit grant (auto-approved) -> `gw git` always adds
	// transient signing config with zero repo-local config writes.
	code, _, errOut = runSubprocess(t, wsDir, baseEnv, nil, gwBin, "request", "sign:commit")
	if code != 0 {
		t.Fatalf("gw request sign:commit failed: %s", errOut)
	}

	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("two\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, repo, baseEnv, "add", "a.txt")
	code, _, errOut = runSubprocess(t, repo, baseEnv, nil, gwBin, "git", "commit", "-m", "signed commit 1")
	if code != 0 {
		t.Fatalf("gw git commit with sign:commit failed: code=%d err=%s", code, errOut)
	}
	commit1OID := strings.TrimSpace(mustRunGitBin(t, gitBin, repo, baseEnv, "rev-parse", "HEAD"))
	commit1Raw := mustRunGitBin(t, gitBin, repo, baseEnv, "cat-file", "commit", "HEAD")
	if !strings.Contains(commit1Raw, "author Gateway Signer <signer@example.com>") ||
		!strings.Contains(commit1Raw, "committer Gateway Signer <signer@example.com>") ||
		!strings.Contains(commit1Raw, "gpgsig -----BEGIN SSH SIGNATURE-----") {
		t.Fatalf("signed commit missing expected identity or SSHSIG:\n%s", commit1Raw)
	}
	for _, key := range []string{"gpg.format", "gpg.ssh.program", "user.signingKey", "user.name", "user.email", "commit.gpgSign"} {
		if c, out, _ := runSubprocess(t, repo, baseEnv, nil, gitBin, "config", "--local", "--get", key); c == 0 {
			t.Fatalf("gw git commit persisted %s=%q into .git/config", key, out)
		}
	}

	if _, err := os.Lstat(filepath.Join(wsDir, ".gw", "bin")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf(".gw/bin unexpectedly exists after signed gw git commit (err=%v)", err)
	}

	allowedSigners := filepath.Join(root, "allowed_signers")
	key1Pub := sg.signPub
	if err := os.WriteFile(allowedSigners, []byte(sg.signEmail+" "+key1Pub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, repo, baseEnv, "-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "verify-commit", "HEAD")

	// Under `gw git` with sign:commit held, gpg.ssh.program points to gw itself;
	// verify-commit and log --show-signature must still work via `gw -Y` native
	// ssh-keygen pass-through without minting an SSH cert or dialing sign@.
	sg.resetCounts()
	if code, _, errOut := runSubprocess(t, repo, baseEnv, nil, gwBin, "git",
		"-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "verify-commit", "HEAD"); code != 0 {
		t.Fatalf("gw git verify-commit failed: code=%d err=%s", code, errOut)
	}
	if code, logOut, errOut := runSubprocess(t, repo, baseEnv, nil, gwBin, "git",
		"-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "log", "-n", "1", "--show-signature"); code != 0 || !strings.Contains(string(logOut), `Good "git" signature`) {
		t.Fatalf("gw git log --show-signature failed: code=%d out=%q err=%q", code, logOut, errOut)
	}
	if sg.mintHits.Load() != 0 || sg.sshAccepts.Load() != 0 {
		t.Fatalf("gw git verify-commit / log --show-signature minted cert or dialed SSH: mints=%d dials=%d",
			sg.mintHits.Load(), sg.sshAccepts.Load())
	}

	// 3. Git alias (`[alias] ci = commit`) signs and uses commit_identity without argv parsing.
	aliasCfg := filepath.Join(homeDir, "alias.gitconfig")
	if err := os.WriteFile(aliasCfg, []byte("[alias]\n\tci = commit\n"), 0o600); err != nil {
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

	// 4. `stash`, `notes`, and `tag -a` under `gw git` with sign:commit held
	// succeed in a clean workspace using commit_identity and never call sign@.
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
	if sg.mintHits.Load() != 0 || sg.sshAccepts.Load() != 0 {
		t.Fatalf("stash/notes/tag -a unexpectedly called sign@: mints=%d dials=%d",
			sg.mintHits.Load(), sg.sshAccepts.Load())
	}

	// 5. Fail closed on capabilities 503 and on missing GW_ORIGIN / GW_SERVER_CERT:
	// with an active enrollment and a configured local Git identity, any inability
	// to verify signing state MUST stop before exec rather than writing an unsigned
	// commit under the local identity.
	headBefore503 := strings.TrimSpace(mustRunGitBin(t, gitBin, repo, baseEnv, "rev-parse", "HEAD"))
	if err := os.WriteFile(filepath.Join(repo, "fail503.txt"), []byte("must not commit\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, repo, baseEnv, "add", "fail503.txt")
	sg.failCaps503.Store(true)
	code, _, errOut = runSubprocess(t, repo, plainAuthorEnv, nil, gwBin, "git", "commit", "-m", "should fail closed")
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

	// Missing GW_ORIGIN on an active enrollment must fail closed naming GW_ORIGIN and remedy.
	noOriginEnv := signBaseEnv(homeDir, fullPATH, "/dev/null",
		"GW_SERVER_CERT="+sg.pinFile,
		"GIT_AUTHOR_NAME=Local Dev", "GIT_AUTHOR_EMAIL=local@example.com",
		"GIT_COMMITTER_NAME=Local Dev", "GIT_COMMITTER_EMAIL=local@example.com",
	)
	if code, _, errOut := runSubprocess(t, repo, noOriginEnv, nil, gwBin, "git", "commit", "-m", "missing origin"); code == 0 {
		t.Fatal("gw git commit unexpectedly succeeded with GW_ORIGIN unset on an active enrollment")
	} else if !strings.Contains(string(errOut), gwclient.EnvOrigin) || !strings.Contains(string(errOut), "set "+gwclient.EnvOrigin) {
		t.Fatalf("missing GW_ORIGIN error missing var/remedy:\n%s", errOut)
	}
	if got := strings.TrimSpace(mustRunGitBin(t, gitBin, repo, baseEnv, "rev-parse", "HEAD")); got != headBefore503 {
		t.Fatalf("HEAD moved when GW_ORIGIN was unset: got %s, want %s", got, headBefore503)
	}

	// Missing GW_SERVER_CERT on an active enrollment must fail closed naming GW_SERVER_CERT and remedy.
	noCertEnv := signBaseEnv(homeDir, fullPATH, "/dev/null",
		"GW_ORIGIN="+sg.origin,
		"GIT_AUTHOR_NAME=Local Dev", "GIT_AUTHOR_EMAIL=local@example.com",
		"GIT_COMMITTER_NAME=Local Dev", "GIT_COMMITTER_EMAIL=local@example.com",
	)
	if code, _, errOut := runSubprocess(t, repo, noCertEnv, nil, gwBin, "git", "commit", "-m", "missing server cert"); code == 0 {
		t.Fatal("gw git commit unexpectedly succeeded with GW_SERVER_CERT unset on an active enrollment")
	} else if !strings.Contains(string(errOut), gwclient.EnvServerCert) || !strings.Contains(string(errOut), "set "+gwclient.EnvServerCert) {
		t.Fatalf("missing GW_SERVER_CERT error missing var/remedy:\n%s", errOut)
	}
	if got := strings.TrimSpace(mustRunGitBin(t, gitBin, repo, baseEnv, "rev-parse", "HEAD")); got != headBefore503 {
		t.Fatalf("HEAD moved when GW_SERVER_CERT was unset: got %s, want %s", got, headBefore503)
	}

	// Omitted/null/malformed live_grants and missing signing_public_key or
	// commit_identity when sign:commit is held must fail closed with both
	// reason and remedy and leave HEAD unchanged.
	for _, tc := range []struct {
		name      string
		body      string
		wantErr   string
		wantRemed string
	}{
		{
			name:      "omitted-live-grants",
			body:      `{"principal_id":"p","name":"n","client":"dev"}`,
			wantErr:   "omitted live_grants",
			wantRemed: "gateway operator",
		},
		{
			name:      "malformed-null-member",
			body:      `{"principal_id":"p","name":"n","client":"dev","live_grants":[null]}`,
			wantErr:   "malformed live_grants",
			wantRemed: "gateway operator",
		},
		{
			name:      "malformed-empty-object-member",
			body:      `{"principal_id":"p","name":"n","client":"dev","live_grants":[{}]}`,
			wantErr:   "malformed live_grants",
			wantRemed: "gateway operator",
		},
		{
			name:      "malformed-targeted-sign-commit",
			body:      `{"principal_id":"p","name":"n","client":"dev","live_grants":[{"permission":"sign:commit","target":"octo/widgets"}]}`,
			wantErr:   "malformed sign:commit",
			wantRemed: "gateway operator",
		},
		{
			name:      "malformed-targeted-sign-commit-with-valid",
			body:      `{"principal_id":"p","name":"n","client":"dev","live_grants":[{"permission":"sign:commit"},{"permission":"sign:commit","target":"octo/widgets"}]}`,
			wantErr:   "malformed sign:commit",
			wantRemed: "gateway operator",
		},
		{
			name:      "missing-signing-key",
			body:      `{"principal_id":"p","name":"n","client":"dev","live_grants":[{"permission":"sign:commit"}],"commit_identity":{"name":"Gateway Signer","email":"signer@example.com"}}`,
			wantErr:   "no signing public key",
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
		code, _, errOut = runSubprocess(t, repo, plainAuthorEnv, nil, gwBin, "git", "commit", "--allow-empty", "-m", tc.name)
		sg.capsOverride.Store("")
		if code == 0 || !strings.Contains(string(errOut), tc.wantErr) || !strings.Contains(string(errOut), tc.wantRemed) {
			t.Fatalf("%s: code=%d err=%q (want %q and %q)", tc.name, code, errOut, tc.wantErr, tc.wantRemed)
		}
		if got := strings.TrimSpace(mustRunGitBin(t, gitBin, repo, baseEnv, "rev-parse", "HEAD")); got != headBefore503 {
			t.Fatalf("HEAD moved on %s: got %s, want %s", tc.name, got, headBefore503)
		}
	}

	// Genuine empty live_grants ([]) and well-formed unfamiliar permissions
	// confirm sign:commit is absent (case c) and run as plain git with empty stderr.
	for _, tc := range []struct {
		name string
		body string
	}{
		{"empty-live-grants", `{"principal_id":"p","name":"n","client":"dev","live_grants":[]}`},
		{"unknown-well-formed-perm", `{"principal_id":"p","name":"n","client":"dev","live_grants":[{"permission":"future:perm","target":"x"}]}`},
	} {
		sg.capsOverride.Store(tc.body)
		code, _, errOut = runSubprocess(t, repo, plainAuthorEnv, nil, gwBin, "git", "commit", "--allow-empty", "-m", tc.name)
		sg.capsOverride.Store("")
		if code != 0 || len(errOut) != 0 {
			t.Fatalf("%s plain git failed: code=%d err=%q", tc.name, code, errOut)
		}
		if raw := mustRunGitBin(t, gitBin, repo, baseEnv, "cat-file", "commit", "HEAD"); strings.Contains(raw, "gpgsig ") {
			t.Fatalf("%s commit was unexpectedly signed:\n%s", tc.name, raw)
		}
	}
	mustRunGitBin(t, gitBin, repo, baseEnv, "reset", "--hard", headBefore503)

	// Invalid or overflowing GIT_CONFIG_COUNT while sign:commit is held must
	// stop before git starts (even for --version) and give a clear remedy.
	for _, badCount := range []string{"bogus", "-1", "2147483647"} {
		badCountEnv := append(slices.Clone(plainAuthorEnv), "GIT_CONFIG_COUNT="+badCount)
		for _, gitArgs := range [][]string{
			{"--version"},
			{"commit", "--allow-empty", "-m", "bad count " + badCount},
		} {
			code, _, errOut := runSubprocess(t, repo, badCountEnv, nil, gwBin, append([]string{"git"}, gitArgs...)...)
			if code == 0 || !strings.Contains(string(errOut), "GIT_CONFIG_COUNT") || !strings.Contains(string(errOut), "fix or unset GIT_CONFIG_COUNT") {
				t.Fatalf("bad GIT_CONFIG_COUNT=%q %v: code=%d err=%q", badCount, gitArgs, code, errOut)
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

	// Nonexistent explicit GW_DIR must fail closed naming GW_DIR, path, and remedy.
	missingGWDir := filepath.Join(root, "does-not-exist-gw")
	badDirEnv := append(slices.Clone(plainAuthorEnv), "GW_DIR="+missingGWDir)
	if code, _, errOut := runSubprocess(t, repo, badDirEnv, nil, gwBin, "git", "commit", "--allow-empty", "-m", "nonexistent GW_DIR"); code == 0 {
		t.Fatal("gw git commit unexpectedly succeeded with nonexistent explicit GW_DIR")
	} else if !strings.Contains(string(errOut), gwclient.EnvDir) || !strings.Contains(string(errOut), missingGWDir) || !strings.Contains(string(errOut), "gw init") {
		t.Fatalf("nonexistent GW_DIR error missing var/path/remedy:\n%s", errOut)
	}
	if got := strings.TrimSpace(mustRunGitBin(t, gitBin, repo, baseEnv, "rev-parse", "HEAD")); got != headBefore503 {
		t.Fatalf("HEAD moved with nonexistent explicit GW_DIR: got %s, want %s", got, headBefore503)
	}

	// Missing .gw/current in an enrolled workspace must fail closed with gw init remedy and unchanged HEAD.
	curPtr := filepath.Join(wsDir, ".gw", "current")
	savedCurPtr := filepath.Join(root, "saved-current")
	if err := os.Rename(curPtr, savedCurPtr); err != nil {
		t.Fatal(err)
	}
	code, _, errOut = runSubprocess(t, repo, plainAuthorEnv, nil, gwBin, "git", "commit", "--allow-empty", "-m", "missing current pointer")
	if err := os.Rename(savedCurPtr, curPtr); err != nil {
		t.Fatal(err)
	}
	if code == 0 {
		t.Fatal("gw git commit unexpectedly succeeded when .gw/current was missing in an enrolled workspace")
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
	if _, err := gwclient.Init(context.Background(), gwclient.InitOptions{
		Cwd: expiredWSDir,
		Getenv: func(k string) string {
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
		},
		Now: func() time.Time { return expiredNow },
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
	if code, _, errOut := runSubprocess(t, expiredRepo, expiredGWEnv, nil, gwBin, "git", "commit", "--allow-empty", "-m", "expired commit"); code == 0 {
		t.Fatal("gw git commit unexpectedly succeeded with an expired client certificate")
	} else if !strings.Contains(string(errOut), "expired") || !strings.Contains(string(errOut), "gw init") {
		t.Fatalf("expired cert error missing re-enroll diagnostic:\n%s", errOut)
	}
	if got := strings.TrimSpace(mustRunGitBin(t, gitBin, expiredRepo, expiredPlainEnv, "rev-parse", "HEAD")); got != expiredHeadBefore {
		t.Fatalf("HEAD moved with expired certificate: got %s, want %s", got, expiredHeadBefore)
	}

	// Case (a) GW_DIR unset + no .gw stays plain git with empty stderr.
	// Any existing .gw without an active enrollment (both implicit discovery and
	// explicit GW_DIR) fails closed with a "gw init" remedy and unchanged HEAD.
	for _, tc := range []struct {
		name        string
		createGW    bool
		explicitDir bool
		wantPlain   bool
	}{
		{"no-workspace", false, false, true},
		{"not-enrolled-implicit", true, false, false},
		{"not-enrolled-explicit", true, true, false},
	} {
		dir := filepath.Join(root, "plain-"+tc.name)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if tc.createGW {
			ws, err := gwclient.ResolveForInit(context.Background(), dir, func(string) string { return "" })
			if err != nil {
				t.Fatalf("ResolveForInit(%s): %v", tc.name, err)
			}
			_ = ws.Close()
		}
		plainRepo := filepath.Join(dir, "repo")
		plainEnv := signBaseEnv(homeDir, fullPATH, "/dev/null",
			"GW_CEILING_DIRECTORIES="+root,
			"GIT_AUTHOR_NAME=Local Dev", "GIT_AUTHOR_EMAIL=local@example.com",
			"GIT_COMMITTER_NAME=Local Dev", "GIT_COMMITTER_EMAIL=local@example.com",
		)
		if tc.explicitDir {
			plainEnv = append(plainEnv, "GW_DIR="+filepath.Join(dir, ".gw"))
		}
		mustRunGitBin(t, gitBin, dir, plainEnv, "init", "-b", "main", plainRepo)
		mustRunGitBin(t, gitBin, plainRepo, plainEnv, "commit", "--allow-empty", "-m", "seed "+tc.name)
		seedHead := strings.TrimSpace(mustRunGitBin(t, gitBin, plainRepo, plainEnv, "rev-parse", "HEAD"))
		if err := os.WriteFile(filepath.Join(plainRepo, "p.txt"), []byte("plain\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		mustRunGitBin(t, gitBin, plainRepo, plainEnv, "add", "p.txt")
		code, _, errOut := runSubprocess(t, plainRepo, plainEnv, nil, gwBin, "git", "commit", "-m", "plain "+tc.name)
		if tc.wantPlain {
			if code != 0 || len(errOut) != 0 {
				t.Fatalf("%s plain gw git commit failed: code=%d err=%q", tc.name, code, errOut)
			}
			if raw := mustRunGitBin(t, gitBin, plainRepo, plainEnv, "cat-file", "commit", "HEAD"); strings.Contains(raw, "gpgsig ") {
				t.Fatalf("%s commit was unexpectedly signed:\n%s", tc.name, raw)
			}
			continue
		}
		if code == 0 {
			t.Fatalf("%s unexpectedly succeeded without active enrollment", tc.name)
		}
		if !strings.Contains(string(errOut), "enrollment") || !strings.Contains(string(errOut), "gw init") {
			t.Fatalf("%s error missing enrollment diagnostic/remedy:\n%s", tc.name, errOut)
		}
		if got := strings.TrimSpace(mustRunGitBin(t, gitBin, plainRepo, plainEnv, "rev-parse", "HEAD")); got != seedHead {
			t.Fatalf("%s moved HEAD on unenrolled .gw: got %s, want %s", tc.name, got, seedHead)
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
	if sg.capsHits.Load() != 0 || sg.mintHits.Load() != 0 || sg.sshAccepts.Load() != 0 {
		t.Fatalf("offline native ssh-keygen pass-through contacted gateway: caps=%d mints=%d dials=%d",
			sg.capsHits.Load(), sg.mintHits.Load(), sg.sshAccepts.Load())
	}

	// 7. Opt-out flags (`--no-gpg-sign` and `-c commit.gpgSign=false`) create unsigned commits with 0 sign dials.
	sg.resetCounts()
	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("three\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, repo, baseEnv, "add", "a.txt")
	if code, _, errOut := runSubprocess(t, repo, baseEnv, nil, gwBin, "git", "commit", "--no-gpg-sign", "-m", "unsigned opt-out"); code != 0 {
		t.Fatalf("gw git commit --no-gpg-sign failed: %s", errOut)
	}
	if raw := mustRunGitBin(t, gitBin, repo, baseEnv, "cat-file", "commit", "HEAD"); strings.Contains(raw, "gpgsig ") {
		t.Fatalf("--no-gpg-sign commit was unexpectedly signed:\n%s", raw)
	}
	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("four\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, repo, baseEnv, "add", "a.txt")
	if code, _, errOut := runSubprocess(t, repo, baseEnv, nil, gwBin, "git", "-c", "commit.gpgSign=false", "commit", "-m", "config opt-out"); code != 0 {
		t.Fatalf("gw git -c commit.gpgSign=false commit failed: %s", errOut)
	}
	if raw := mustRunGitBin(t, gitBin, repo, baseEnv, "cat-file", "commit", "HEAD"); strings.Contains(raw, "gpgsig ") {
		t.Fatalf("-c commit.gpgSign=false commit was unexpectedly signed:\n%s", raw)
	}
	if sg.mintHits.Load() != 0 || sg.sshAccepts.Load() != 0 {
		t.Fatalf("opt-out commits minted cert or dialed SSH: mints=%d dials=%d",
			sg.mintHits.Load(), sg.sshAccepts.Load())
	}

	// 8. Structurally invalid payloads and preexisting .sig must fail locally with
	// ZERO HTTPS caps requests, ZERO cert mints, and ZERO SSH dials.
	keyFile := filepath.Join(root, "gw.pub")
	if err := os.WriteFile(keyFile, []byte(key1Pub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sg.resetCounts()
	directInvalidPayloads := []struct {
		name    string
		payload []byte
		wantErr string
	}{
		{"tag", []byte("object 4b825dc642cb6eb9a060e54bf8d69288fbee4904\ntype commit\ntag v1\ntagger Gateway Signer <signer@example.com> 1700000000 +0000\n\ntag msg\n"), "not an unsigned git commit"},
		{"signed-push", []byte("certificate version 0.1\npusher Gateway Signer <signer@example.com> 1700000000 +0000\npushee ssh://git@github.com/octo/widgets.git\nnonce 123\n\n"), "not an unsigned git commit"},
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

	// 9. Alternate key and foreign author/committer fail with named errors and
	// ZERO SSH cert mints or SSH dials.
	sg.resetCounts()
	_, _, altPub := sshTestKeyPair(t)
	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("five\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, repo, baseEnv, "add", "a.txt")

	code, _, errOut = runSubprocess(t, repo, baseEnv, nil, gwBin, "git", "-c", "user.signingKey=key::"+altPub, "commit", "-m", "alt key")
	if code == 0 || !strings.Contains(string(errOut), "does not match gateway signing key") {
		t.Fatalf("alternate key: code=%d err=%q", code, errOut)
	}

	code, _, errOut = runSubprocess(t, repo, baseEnv, nil, gwBin, "git", "commit", "--author=Wrong Author <wrong@example.com>", "-m", "wrong author flag")
	if code == 0 || !strings.Contains(string(errOut), "does not match gateway commit identity") {
		t.Fatalf("wrong --author: code=%d err=%q", code, errOut)
	}

	inheritedBadEnv := append(slices.Clone(baseEnv),
		"GIT_AUTHOR_NAME=Inherited Wrong",
		"GIT_AUTHOR_EMAIL=wrong@example.com",
	)
	code, _, errOut = runSubprocess(t, repo, inheritedBadEnv, nil, gwBin, "git", "commit", "-m", "inherited wrong author")
	if code == 0 || !strings.Contains(string(errOut), "does not match gateway commit identity") {
		t.Fatalf("inherited GIT_AUTHOR_*: code=%d err=%q", code, errOut)
	}
	if sg.mintHits.Load() != 0 || sg.sshAccepts.Load() != 0 {
		t.Fatalf("alternate key / wrong identity minted SSH certs or dialed SSH: mints=%d dials=%d",
			sg.mintHits.Load(), sg.sshAccepts.Load())
	}

	// 10. Merge and revert under `gw git` also create signed commits.
	mustRunGitBin(t, gitBin, repo, baseEnv, "reset", "--hard", commit1OID)
	mustRunGitBin(t, gitBin, repo, baseEnv, "checkout", "-b", "side")
	if err := os.WriteFile(filepath.Join(repo, "side.txt"), []byte("side\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, repo, baseEnv, "add", "side.txt")
	if code, _, errOut := runSubprocess(t, repo, baseEnv, nil, gwBin, "git", "commit", "-m", "side commit"); code != 0 {
		t.Fatalf("side commit failed: %s", errOut)
	}
	sideOID := strings.TrimSpace(mustRunGitBin(t, gitBin, repo, baseEnv, "rev-parse", "HEAD"))
	mustRunGitBin(t, gitBin, repo, baseEnv, "checkout", "main")
	if err := os.WriteFile(filepath.Join(repo, "main.txt"), []byte("main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, repo, baseEnv, "add", "main.txt")
	if code, _, errOut := runSubprocess(t, repo, baseEnv, nil, gwBin, "git", "commit", "-m", "main commit"); code != 0 {
		t.Fatalf("main commit failed: %s", errOut)
	}
	if code, _, errOut := runSubprocess(t, repo, baseEnv, nil, gwBin, "git", "merge", "--no-ff", "side", "-m", "merge side"); code != 0 {
		t.Fatalf("gw git merge failed: %s", errOut)
	}
	mustRunGitBin(t, gitBin, repo, baseEnv, "-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "verify-commit", "HEAD")

	if code, _, errOut := runSubprocess(t, repo, baseEnv, nil, gwBin, "git", "revert", "--no-edit", sideOID); code != 0 {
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

	// 12. Key rotation + verification history + revocation file:
	key2Pub := sg.rotateSigningKey(t)
	if code, _, errOut := runSubprocess(t, wsDir, baseEnv, nil, gwBin, "request", "sign:commit"); code != 0 {
		t.Fatalf("gw request sign:commit after key rotation failed: %s", errOut)
	}
	if err := os.WriteFile(filepath.Join(repo, "rotated.txt"), []byte("after rotation\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, repo, baseEnv, "add", "rotated.txt")
	if code, _, errOut := runSubprocess(t, repo, baseEnv, nil, gwBin, "git", "commit", "-m", "signed with key2"); code != 0 {
		t.Fatalf("commit after key rotation failed: %s", errOut)
	}
	commit2OID := strings.TrimSpace(mustRunGitBin(t, gitBin, repo, baseEnv, "rev-parse", "HEAD"))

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

	code, capsOut, errOut := runSubprocess(t, wsDir, baseEnv, nil, gwBin, "caps", "--json")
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
