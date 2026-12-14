package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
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
	"github.com/rot256/agent-oidc-gateway/internal/gitgw"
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
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

func requireGitBinary(t *testing.T) (gitBin, gitPATH string) {
	t.Helper()
	if oracle := os.Getenv("GW_GIT_ORACLE"); oracle != "" {
		if !filepath.IsAbs(oracle) {
			t.Fatalf("GW_GIT_ORACLE must be an absolute path (got %q)", oracle)
		}
		path := filepath.Dir(oracle) + ":/usr/bin:/bin"
		tool, versionRe := oracletools.MustTool(t, "git")
		code, out, errOut := runSubprocess(t, t.TempDir(), []string{"PATH=" + path, "LC_ALL=C"}, nil, oracle, "--version")
		ver := strings.TrimSpace(string(out) + string(errOut))
		if code != 0 || !versionRe.MatchString(ver) {
			t.Fatalf("unexpected GW_GIT_ORACLE version: code=%d output=%q (want git version %s)", code, ver, tool.Version)
		}
		return oracle, path
	}
	if os.Getenv("GW_REQUIRE_GIT_ORACLE") != "" {
		t.Fatal("GW_GIT_ORACLE is required when GW_REQUIRE_GIT_ORACLE is set")
	}
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git binary not found in PATH")
	}
	return gitBin, filepath.Dir(gitBin) + ":/usr/bin:/bin"
}

func gitTestBaseEnv(home, path, globalCfg string, extra ...string) []string {
	env := []string{
		"PATH=" + path,
		"HOME=" + home,
		"XDG_CONFIG_HOME=" + filepath.Join(home, ".config"),
		"LC_ALL=C",
		"TZ=UTC",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=" + globalCfg,
		"GIT_TERMINAL_PROMPT=0",
		"GIT_AUTHOR_NAME=Fixture Author",
		"GIT_AUTHOR_EMAIL=author@example.com",
		"GIT_COMMITTER_NAME=Fixture Author",
		"GIT_COMMITTER_EMAIL=author@example.com",
	}
	return append(env, extra...)
}

func mustRunGitBin(t *testing.T, gitBin, dir string, env []string, args ...string) string {
	t.Helper()
	code, out, errOut := runSubprocess(t, dir, env, nil, gitBin, args...)
	if code != 0 {
		t.Fatalf("git %v failed (code=%d):\nstdout=%s\nstderr=%s", args, code, out, errOut)
	}
	return string(out)
}

func seedBareGitRepo(t *testing.T, gitBin, root, name string, files map[string]string) string {
	t.Helper()
	bare := filepath.Join(root, name+".git")
	work := filepath.Join(root, name+"-seed")
	env := gitTestBaseEnv(root, filepath.Dir(gitBin)+":/usr/bin:/bin", "/dev/null")
	mustRunGitBin(t, gitBin, root, env, "init", "--bare", "-b", "main", bare)
	mustRunGitBin(t, gitBin, root, env, "init", "-b", "main", work)
	for rel, body := range files {
		full := filepath.Join(work, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mustRunGitBin(t, gitBin, work, env, "add", ".")
	mustRunGitBin(t, gitBin, work, env, "commit", "-m", "Seed "+name)
	mustRunGitBin(t, gitBin, work, env, "push", bare, "HEAD:refs/heads/main")
	return bare
}

type recordingGitSSHServer struct {
	host    string
	port    int
	hostKey ssh.Signer
	hostPub string
	dials   atomic.Int64
	gitBin  string
	repos   map[string]string // canonical "owner/repo" -> bare repo path

	mu       sync.Mutex
	denied   map[string]string
	recorded []recordedSSHExec
}

func (s *recordingGitSSHServer) records() []recordedSSHExec {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.recorded)
}

func (s *recordingGitSSHServer) reset() {
	s.mu.Lock()
	s.recorded = nil
	s.mu.Unlock()
	s.dials.Store(0)
}

func (s *recordingGitSSHServer) setDenied(slug, msg string) {
	s.mu.Lock()
	if msg == "" {
		delete(s.denied, slug)
	} else {
		s.denied[slug] = msg
	}
	s.mu.Unlock()
}

func (s *recordingGitSSHServer) getDenied(slug string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	msg, ok := s.denied[slug]
	return msg, ok
}

func startRecordingGitSSHServer(t *testing.T, gitBin string, caKey ssh.Signer, repos map[string]string) *recordingGitSSHServer {
	t.Helper()
	hostKey, _, hostPub := sshTestKeyPair(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h, pStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(pStr)
	if err != nil {
		t.Fatal(err)
	}

	srv := &recordingGitSSHServer{
		host:    h,
		port:    port,
		hostKey: hostKey,
		hostPub: hostPub,
		gitBin:  gitBin,
		repos:   repos,
		denied:  make(map[string]string),
	}

	cfg := &ssh.ServerConfig{
		Config: ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
		PublicKeyCallback: func(meta ssh.ConnMetadata, pub ssh.PublicKey) (*ssh.Permissions, error) {
			if meta.User() != "git" {
				return nil, errors.New("expected git user")
			}
			if cert, ok := pub.(*ssh.Certificate); ok && cert.CertType == ssh.UserCert &&
				cert.SignatureKey != nil && bytes.Equal(cert.SignatureKey.Marshal(), caKey.PublicKey().Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("unauthorized ssh cert")
		},
	}
	cfg.AddHostKey(hostKey)

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			srv.dials.Add(1)
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
				defer stop()
				sc, chans, reqs, err := ssh.NewServerConn(conn, cfg)
				if err != nil {
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					if nc.ChannelType() != "session" {
						_ = nc.Reject(ssh.Prohibited, "session required")
						continue
					}
					ch, chReqs, err := nc.Accept()
					if err != nil {
						continue
					}
					wg.Add(1)
					go func(c ssh.Channel, rs <-chan *ssh.Request) {
						defer wg.Done()
						defer c.Close()
						srv.handleChannel(ctx, c, rs)
					}(ch, chReqs)
				}
			}(c)
		}
	}()
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
		wg.Wait()
	})
	return srv
}

func (s *recordingGitSSHServer) handleChannel(ctx context.Context, ch ssh.Channel, reqs <-chan *ssh.Request) {
	env := make(map[string]string)
	for req := range reqs {
		switch req.Type {
		case "env":
			var p struct{ Name, Value string }
			if ssh.Unmarshal(req.Payload, &p) == nil {
				env[p.Name] = p.Value
				if req.WantReply {
					_ = req.Reply(true, nil)
				}
			} else if req.WantReply {
				_ = req.Reply(false, nil)
			}
		case "exec":
			var p struct{ Command string }
			if err := ssh.Unmarshal(req.Payload, &p); err != nil {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				return
			}
			s.mu.Lock()
			s.recorded = append(s.recorded, recordedSSHExec{
				User:    "git",
				Command: p.Command,
				Env:     env,
			})
			s.mu.Unlock()

			parsed, err := gitgw.ParseExecCommand(p.Command)
			if err != nil {
				_, _ = io.WriteString(ch.Stderr(), "gateway: invalid git command\n")
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				return
			}
			slug := parsed.RepoSlug()
			if denyMsg, blocked := s.getDenied(slug); blocked {
				if req.WantReply {
					_ = req.Reply(true, nil)
				}
				_, _ = io.WriteString(ch.Stderr(), denyMsg+"\n")
				_ = ch.CloseWrite()
				writeExitStatus(ch, 1)
				return
			}
			barePath, ok := s.repos[slug]
			if !ok {
				if req.WantReply {
					_ = req.Reply(true, nil)
				}
				_, _ = io.WriteString(ch.Stderr(), "gateway: access denied: missing github:contents:read "+slug+"; run: gw add github:contents:read="+slug+"\n")
				_ = ch.CloseWrite()
				writeExitStatus(ch, 1)
				return
			}

			gitArgs := []string{
				"-c", "uploadpack.allowFilter=true",
				"-c", "uploadpackfilter.allow=true",
				strings.TrimPrefix(parsed.GitCmd, "git-"),
				barePath,
			}
			cmd := exec.CommandContext(ctx, s.gitBin, gitArgs...)
			cmd.Env = []string{
				"PATH=" + filepath.Dir(s.gitBin) + ":/usr/bin:/bin",
				"HOME=/nonexistent",
				"GIT_CONFIG_GLOBAL=/dev/null",
				"GIT_CONFIG_NOSYSTEM=1",
				"LC_ALL=C",
			}
			if proto := env["GIT_PROTOCOL"]; proto != "" {
				cmd.Env = append(cmd.Env, "GIT_PROTOCOL="+proto)
			}
			cmd.Stdout = ch
			cmd.Stderr = ch.Stderr()
			stdin, err := cmd.StdinPipe()
			if err != nil {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				return
			}
			if err := cmd.Start(); err != nil {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				return
			}
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
			var inWG sync.WaitGroup
			inWG.Add(1)
			go func() {
				defer inWG.Done()
				_, _ = io.Copy(stdin, ch)
				_ = stdin.Close()
			}()
			var exitCode uint32
			if err := cmd.Wait(); err != nil {
				exitCode = 1
			}
			_ = ch.CloseWrite()
			writeExitStatus(ch, exitCode)
			_ = ch.Close()
			inWG.Wait()
			return
		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

// TestGitDispatchAndOfflineFidelity verifies paired gw git vs native git
// behavior across workspace states, offline queries (including ls-remote --get-url
// with no enrollment), zero secret leakage into argv for --config-env, zero
// disk writes during gw git, bootstrap env stripping, and PATH 126/127 codes.
func TestGitDispatchAndOfflineFidelity(t *testing.T) {
	gitBin, gitPATH := requireGitBinary(t)
	root := t.TempDir()
	gwBin := buildAWSFixtureGW(t, root)

	extBin := filepath.Join(root, "extbin")
	if err := os.Mkdir(extBin, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(extBin, "git-sign"), []byte("#!/bin/sh\nprintf 'ext-git-sign:%s\\n' \"$*\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	fullPATH := extBin + ":" + gitPATH

	twinDir := filepath.Join(root, "twin")
	homeDir := filepath.Join(root, "home")
	if err := os.MkdirAll(homeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	globalCfg := filepath.Join(homeDir, "gitconfig")
	if err := os.WriteFile(globalCfg, []byte("[alias]\n\twire = !printf 'alias-wire:%s\\n'\n\tsh = !printf 'shell-alias-ok'\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	resetTwin := func() {
		if err := os.RemoveAll(twinDir); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(twinDir, 0o700); err != nil {
			t.Fatal(err)
		}
		env := gitTestBaseEnv(homeDir, fullPATH, globalCfg)
		mustRunGitBin(t, gitBin, twinDir, env, "init", "-b", "main", twinDir)
		if err := os.WriteFile(filepath.Join(twinDir, "file.txt"), []byte("hello\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		mustRunGitBin(t, gitBin, twinDir, env, "add", "file.txt")
		mustRunGitBin(t, gitBin, twinDir, env, "commit", "-m", "init")
		for _, name := range []string{"doctor", "sign", "release"} {
			if err := os.WriteFile(filepath.Join(twinDir, name), []byte(name+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}

	now := time.Now().UTC().Truncate(time.Second)
	caKey, _, _ := sshTestKeyPair(t)
	gitSrv := startRecordingGitSSHServer(t, gitBin, caKey, nil)
	miniGW := startMiniSSHGateway(t, now, gitSrv.host, gitSrv.port, gitSrv.hostKey, caKey, 7*24*time.Hour)

	healthyWS := filepath.Join(root, "ws-healthy")
	if err := os.Mkdir(healthyWS, 0o700); err != nil {
		t.Fatal(err)
	}
	initEnv := append(gitTestBaseEnv(homeDir, fullPATH, globalCfg),
		"GW_ORIGIN="+miniGW.origin,
		"GW_SERVER_CERT="+miniGW.pinFile,
		"GW_CLIENT_TOKEN="+miniGW.token,
		"GW_DIR="+filepath.Join(healthyWS, ".gw"),
	)
	if code, _, errOut := runSubprocess(t, healthyWS, withGWDir(initEnv, healthyWS), nil, gwBin, "init"); code != 0 {
		t.Fatalf("gw init failed: %s", errOut)
	}

	expiredNow := now.Add(-10 * 24 * time.Hour)
	expiredGW := startMiniSSHGateway(t, expiredNow, gitSrv.host, gitSrv.port, gitSrv.hostKey, caKey, 2*24*time.Hour)
	expiredWS := filepath.Join(root, "ws-expired")
	if err := os.Mkdir(expiredWS, 0o700); err != nil {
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
			return filepath.Join(expiredWS, ".gw")
		default:
			return ""
		}
	}
	_, err := gwclient.Init(context.Background(), gwclient.InitOptions{
		Cwd:    expiredWS,
		Getenv: stateDirGetenv(expiredWS, expiredInitEnv),
		Now:    func() time.Time { return expiredNow },
	})
	if err != nil {
		t.Fatalf("expired Init: %v", err)
	}
	expiredGW.capsHits.Store(0)

	states := []struct {
		name  string
		extra []string
	}{
		{"no-state", []string{"GW_CEILING_DIRECTORIES=" + root}},
		{"healthy", []string{"GW_DIR=" + filepath.Join(healthyWS, ".gw"), "GW_ORIGIN=" + miniGW.origin, "GW_SERVER_CERT=" + miniGW.pinFile}},
	}

	cases := []struct {
		name     string
		args     []string
		modify   func()
		wantCode int
	}{
		{"version", []string{"--version"}, nil, 0},
		{"exec-path-query", []string{"--exec-path", "clone", "a"}, nil, 0},
		{"double-dash-before-subcmd", []string{"--", "version"}, nil, 129},
		{"clone-version-error", []string{"clone", "--version"}, nil, 129},
		{"status", []string{"status", "--short"}, nil, 0},
		{"diff-exit-code-clean", []string{"diff", "--exit-code"}, nil, 0},
		{"diff-exit-code-dirty", []string{"diff", "--exit-code"}, func() {
			_ = os.WriteFile(filepath.Join(twinDir, "file.txt"), []byte("changed\n"), 0o600)
		}, 1},
		{"external-git-sign", []string{"sign", "--", "--help", "--reason", "--wait"}, nil, 0},
		{"external-git-sign-help", []string{"sign", "--help", "--reason", "--wait"}, nil, 129},
		{"alias-wire", []string{"wire", "arg1"}, nil, 0},
		{"shell-alias", []string{"sh"}, nil, 0},
		{"literal-operands", []string{"status", "--porcelain", "--", "doctor", "sign", "release"}, nil, 0},
	}

	miniGW.capsHits.Store(0)
	miniGW.mintHits.Store(0)
	expiredGW.capsHits.Store(0)
	expiredGW.mintHits.Store(0)

	for _, st := range states {
		for _, tc := range cases {
			t.Run(st.name+"/"+tc.name, func(t *testing.T) {
				resetTwin()
				if tc.modify != nil {
					tc.modify()
				}
				baseEnv := gitTestBaseEnv(homeDir, fullPATH, globalCfg, st.extra...)
				nCode, nOut, nErr := runSubprocess(t, twinDir, baseEnv, nil, gitBin, tc.args...)

				resetTwin()
				if tc.modify != nil {
					tc.modify()
				}
				gwEnv := append(slices.Clone(baseEnv),
					"GW_CLIENT_TOKEN=gwc_secret_should_be_stripped_0123456789_____A",
					"GW_CLIENT_TOKEN_FILE=/tmp/nonexistent-token-file",
					"GATEWAY_MCP_TOKEN=gwc_secret_should_be_stripped_0123456789_____B",
				)
				gCode, gOut, gErr := runSubprocess(t, twinDir, gwEnv, nil, gwBin, append([]string{"git"}, tc.args...)...)

				if nCode != tc.wantCode {
					t.Fatalf("native git %v exit=%d, want %d (stderr=%q)", tc.args, nCode, tc.wantCode, nErr)
				}
				if gCode != nCode {
					t.Fatalf("exit mismatch for %v: gw=%d native=%d\ngw stderr=%q\nnative stderr=%q", tc.args, gCode, nCode, gErr, nErr)
				}
				if !bytes.Equal(gOut, nOut) {
					t.Fatalf("stdout mismatch for %v:\ngw    =%q\nnative=%q", tc.args, gOut, nOut)
				}
				if !bytes.Equal(gErr, nErr) {
					t.Fatalf("stderr mismatch for %v:\ngw    =%q\nnative=%q", tc.args, gErr, nErr)
				}
			})
		}
		if st.name == "no-state" {
			if miniGW.capsHits.Load() != 0 {
				t.Fatalf("state %s contacted gateway capabilities: healthy=%d", st.name, miniGW.capsHits.Load())
			}
		}
	}

	// An expired enrollment still allows local non-signing commands (status)
	// with zero network requests, and fails closed on signing commands with a
	// clear re-enrollment error and zero network requests.
	t.Run("expired/lazy-fail-closed", func(t *testing.T) {
		resetTwin()
		expiredEnv := gitTestBaseEnv(homeDir, fullPATH, globalCfg,
			"GW_DIR="+filepath.Join(expiredWS, ".gw"),
			"GW_ORIGIN="+expiredGW.origin,
			"GW_SERVER_CERT="+expiredGW.pinFile,
		)
		if code, _, errOut := runSubprocess(t, twinDir, expiredEnv, nil, gwBin, "git", "status", "--short"); code != 0 {
			t.Fatalf("expired gw git status failed: code=%d err=%q", code, errOut)
		}
		code, _, errOut := runSubprocess(t, twinDir, expiredEnv, nil, gwBin, "git",
			"-c", "gpg.format=ssh", "-c", "user.signingKey="+gwclient.GitSigningKeySentinel,
			"commit", "-S", "--allow-empty", "-m", "expired")
		if code == 0 {
			t.Fatal("expired gw git commit -S unexpectedly succeeded")
		}
		if !strings.Contains(string(errOut), "expired") || !strings.Contains(string(errOut), "gw init") {
			t.Fatalf("expired gw git commit -S missing re-enrollment diagnostic: %q", errOut)
		}
		if expiredGW.capsHits.Load() != 0 || expiredGW.mintHits.Load() != 0 {
			t.Fatalf("expired enrollment contacted gateway: caps=%d mints=%d", expiredGW.capsHits.Load(), expiredGW.mintHits.Load())
		}
	})

	// Offline `gw git ls-remote --get-url <github-url>` works with NO .gw state!
	capsBeforeNoState := miniGW.capsHits.Load()
	noStateEnv := gitTestBaseEnv(homeDir, fullPATH, globalCfg, "GW_CEILING_DIRECTORIES="+root)
	code, out, errOut := runSubprocess(t, twinDir, noStateEnv, nil, gwBin, "git", "ls-remote", "--get-url", "https://github.com/octo/widgets.git")
	if code != 0 || strings.TrimSpace(string(out)) != "ssh://git@gw.invalid/octo/widgets.git" {
		t.Fatalf("ls-remote --get-url offline: code=%d out=%q err=%q", code, out, errOut)
	}

	// Documented difference: `gw git config --list --show-origin` shows command-line routing entries.
	code, out, errOut = runSubprocess(t, twinDir, noStateEnv, nil, gwBin, "git", "config", "--list", "--show-origin")
	if code != 0 || !strings.Contains(string(out), "url.ssh://git@gw.invalid/.insteadof=https://github.com/") {
		t.Fatalf("config --list --show-origin missing routing entry: code=%d out=%q err=%q", code, out, errOut)
	}

	if miniGW.capsHits.Load() != capsBeforeNoState || miniGW.mintHits.Load() != 0 || expiredGW.mintHits.Load() != 0 || gitSrv.dials.Load() != 0 {
		t.Fatalf("offline/local git commands minted certs, dialed SSH, or queried caps without state: capsDelta=%d certs=%d expCerts=%d dials=%d",
			miniGW.capsHits.Load()-capsBeforeNoState, miniGW.mintHits.Load(), expiredGW.mintHits.Load(), gitSrv.dials.Load())
	}

	// Secret values referenced by `--config-env` must never be copied into
	// child process argv; gw git forwards the original argv verbatim to git.
	recBin := filepath.Join(root, "recbin")
	if err := os.Mkdir(recBin, 0o700); err != nil {
		t.Fatal(err)
	}
	argvLog := filepath.Join(root, "git-argv.log")
	recGit := filepath.Join(recBin, "git")
	if err := os.WriteFile(recGit, []byte(fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$@\" > %q\nexit 0\n", argvLog)), 0o700); err != nil {
		t.Fatal(err)
	}
	secretMarker := "SECRET_HTTP_AUTH_VALUE_DO_NOT_COPY_TO_ARGV"
	recEnv := gitTestBaseEnv(homeDir, recBin+":"+gitPATH, globalCfg,
		"MY_SECRET_HEADER=Authorization: Bearer "+secretMarker,
		"GW_CLIENT_TOKEN=gwc_secret_should_be_stripped_0123456789_____A",
	)
	code, _, errOut = runSubprocess(t, twinDir, recEnv, nil, gwBin, "git", "--config-env=http.extraheader=MY_SECRET_HEADER", "ls-remote", "https://github.com/octo/widgets.git")
	if code != 0 {
		t.Fatalf("recording git failed: code=%d err=%q", code, errOut)
	}
	recordedArgv, err := os.ReadFile(argvLog)
	if err != nil {
		t.Fatalf("read recorded argv: %v", err)
	}
	if strings.Contains(string(recordedArgv), secretMarker) {
		t.Fatalf("secret from --config-env leaked into child argv:\n%s", recordedArgv)
	}
	if !strings.Contains(string(recordedArgv), "--config-env=http.extraheader=MY_SECRET_HEADER") {
		t.Fatalf("original --config-env arg was not preserved verbatim:\n%s", recordedArgv)
	}

	// Transient `gw git` with unique GIT_SSH_COMMAND values must write zero
	// files into .gw (keeps displaced launcher in process-only env).
	cfgCountBefore := countFilesUnder(t, filepath.Join(healthyWS, ".gw"))
	for i := range 5 {
		e := gitTestBaseEnv(homeDir, fullPATH, globalCfg,
			"GW_DIR="+filepath.Join(healthyWS, ".gw"),
			"GW_ORIGIN="+miniGW.origin,
			"GW_SERVER_CERT="+miniGW.pinFile,
			fmt.Sprintf("GIT_SSH_COMMAND=ssh -o SetEnv=UNIQUE_TOKEN_%d", i),
		)
		if code, _, errOut := runSubprocess(t, twinDir, e, nil, gwBin, "git", "status"); code != 0 {
			t.Fatalf("gw git status failed: %s", errOut)
		}
	}
	cfgCountAfter := countFilesUnder(t, filepath.Join(healthyWS, ".gw"))
	if cfgCountAfter != cfgCountBefore {
		t.Fatalf("transient gw git wrote files to .gw: before=%d after=%d", cfgCountBefore, cfgCountAfter)
	}

	// Bootstrap env is stripped from child git process even on local commands.
	resetTwin()
	envCheckEnv := gitTestBaseEnv(homeDir, fullPATH, globalCfg,
		"GW_CLIENT_TOKEN=gwc_secret_should_be_stripped_0123456789_____A",
		"GW_CLIENT_TOKEN_FILE=/tmp/secret-token-file",
		"GATEWAY_MCP_TOKEN=gwc_secret_should_be_stripped_0123456789_____B",
	)
	code, out, errOut = runSubprocess(t, twinDir, envCheckEnv, nil, gwBin, "git", "-c", "alias.envdump=!env", "envdump")
	if code != 0 {
		t.Fatalf("envdump failed: code=%d stderr=%q", code, errOut)
	}
	for _, forbidden := range []string{"GW_CLIENT_TOKEN", "GW_CLIENT_TOKEN_FILE", "GATEWAY_MCP_TOKEN"} {
		if strings.Contains(string(out), forbidden) {
			t.Fatalf("bootstrap env var %s leaked into child git process", forbidden)
		}
	}

	// Missing git -> 127; non-executable git -> 126.
	emptyBin := filepath.Join(root, "emptybin")
	if err := os.Mkdir(emptyBin, 0o700); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runSubprocess(t, twinDir, []string{"PATH=" + emptyBin}, nil, gwBin, "git", "--version"); code != 127 {
		t.Fatalf("missing git exit=%d, want 127", code)
	}
	if err := os.WriteFile(filepath.Join(emptyBin, "git"), []byte("#!/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runSubprocess(t, twinDir, []string{"PATH=" + emptyBin}, nil, gwBin, "git", "--version"); code != 126 {
		t.Fatalf("non-executable git exit=%d, want 126", code)
	}
}

func countFilesUnder(t *testing.T, dir string) int {
	t.Helper()
	n := 0
	if err := filepath.WalkDir(dir, func(_ string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			n++
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestGitForeignShellExecHidesCommandFromArgv verifies that shell-syntax
// foreign SSH commands (e.g. containing proxy credentials) are passed via
// environment rather than /bin/sh argv, unset before child execution, and
// forward SSH arguments verbatim without shell expansion.
func TestGitForeignShellExecHidesCommandFromArgv(t *testing.T) {
	secret := "PROXY_CRED_SECRET_DO_NOT_EXPOSE_IN_ARGV"
	dir := t.TempDir()
	probe := filepath.Join(dir, "probe.sh")
	if err := os.WriteFile(probe, []byte("#!/bin/sh\nprintf 'LEAK=%s|1=%s|2=%s|3=%s\\n' \"${GW_INTERNAL_FOREIGN_SSH_CMD:-UNSET}\" \"$1\" \"$2\" \"$3\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	cmdStr := fmt.Sprintf("PROXY_AUTH=%s %s", secret, probe)
	sshArgs := []string{"arg with spaces", "$(echo PWNED)", "`echo PWNED2`"}
	shArgs, shEnv := buildForeignShellExec(cmdStr, sshArgs, []string{"PATH=/usr/bin:/bin"})
	for _, a := range shArgs {
		if strings.Contains(a, secret) {
			t.Fatalf("foreign SSH command secret appeared in /bin/sh argv: %q", shArgs)
		}
	}
	code, out, errOut := runSubprocess(t, dir, shEnv, nil, "/bin/sh", shArgs[1:]...)
	if code != 0 {
		t.Fatalf("/bin/sh failed (code=%d): %s", code, errOut)
	}
	want := "LEAK=UNSET|1=arg with spaces|2=$(echo PWNED)|3=`echo PWNED2`\n"
	if string(out) != want {
		t.Fatalf("foreign shell output = %q, want %q", out, want)
	}
}

// TestGitRoutingConformance verifies transient `gw git` routing via
// `'<abs path to gw>' --gw-ssh` (including spaces+apostrophes in the gw binary
// path), Git flag/subcommand edge cases, mixed multi-URL remotes, caller
// insteadOf precedence, protocol v0/1/2, partial-clone lazy fetch, recursive
// submodules, explicit HTTPS pushurl, foreign launchers, inherited
// GIT_SSH_COMMAND, and safe failure of plain git.
func TestGitRoutingConformance(t *testing.T) {
	t.Parallel()
	gitBin, gitPATH := requireGitBinary(t)
	root := t.TempDir()
	builtGW := buildAWSFixtureGW(t, root)
	// Place gw binary in a path containing BOTH spaces AND apostrophes to prove
	// `'<abs path to gw>' --gw-ssh` survives Git's /bin/sh invocation.
	gwBinDir := filepath.Join(root, "bin 'gw' dir")
	if err := os.MkdirAll(gwBinDir, 0o700); err != nil {
		t.Fatal(err)
	}
	gwBytes, err := os.ReadFile(builtGW)
	if err != nil {
		t.Fatal(err)
	}
	gwBin := filepath.Join(gwBinDir, "gw")
	if err := os.WriteFile(gwBin, gwBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	homeDir := filepath.Join(root, "home")
	if err := os.Mkdir(homeDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Workspace path also contains spaces and apostrophes.
	wsDir := filepath.Join(root, "work 'space' dir")
	if err := os.MkdirAll(wsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	gwDir := filepath.Join(wsDir, ".gw")

	// Seed repos: main (with relative ../rel-sub.git, absolute GitHub abs-sub.git,
	// and foreign SSH submodule) and push target.
	bareRelSub := seedBareGitRepo(t, gitBin, root, "rel-sub", map[string]string{"rel.txt": "rel sub\n"})
	bareAbsSub := seedBareGitRepo(t, gitBin, root, "abs-sub", map[string]string{"abs.txt": "abs sub\n"})
	bareForeign := seedBareGitRepo(t, gitBin, root, "foreign-sub", map[string]string{"for.txt": "foreign sub\n"})
	barePushTarget := seedBareGitRepo(t, gitBin, root, "widgets-push", map[string]string{"README.md": "push target\n"})

	bareMain := filepath.Join(root, "widgets.git")
	seedEnv := gitTestBaseEnv(homeDir, gitPATH, "/dev/null")
	mustRunGitBin(t, gitBin, root, seedEnv, "init", "--bare", "-b", "main", bareMain)
	mw := filepath.Join(root, "widgets-seed")
	mustRunGitBin(t, gitBin, root, seedEnv, "init", "-b", "main", mw)
	if err := os.WriteFile(filepath.Join(mw, "README.md"), []byte("widgets-v2-blob\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, mw, seedEnv, "add", "README.md")
	mustRunGitBin(t, gitBin, mw, seedEnv, "commit", "-m", "seed main")
	mustRunGitBin(t, gitBin, mw, seedEnv, "-c", "protocol.file.allow=always", "submodule", "add", bareRelSub, "deps/rel")
	mustRunGitBin(t, gitBin, mw, seedEnv, "-c", "protocol.file.allow=always", "submodule", "add", bareAbsSub, "deps/abs")
	mustRunGitBin(t, gitBin, mw, seedEnv, "-c", "protocol.file.allow=always", "submodule", "add", bareForeign, "deps/foreign")
	mustRunGitBin(t, gitBin, mw, seedEnv, "config", "-f", ".gitmodules", "submodule.deps/rel.url", "../rel-sub.git")
	mustRunGitBin(t, gitBin, mw, seedEnv, "config", "-f", ".gitmodules", "submodule.deps/abs.url", "https://github.com/octo/abs-sub.git")
	mustRunGitBin(t, gitBin, mw, seedEnv, "config", "-f", ".gitmodules", "submodule.deps/foreign.url", "ssh://git@foreign.test/org/foreign.git")
	mustRunGitBin(t, gitBin, mw, seedEnv, "add", ".gitmodules")
	mustRunGitBin(t, gitBin, mw, seedEnv, "commit", "-m", "add submodules")
	mustRunGitBin(t, gitBin, mw, seedEnv, "push", bareMain, "HEAD:refs/heads/main")

	now := time.Now().UTC().Truncate(time.Second)
	caKey, _, _ := sshTestKeyPair(t)
	gitSrv := startRecordingGitSSHServer(t, gitBin, caKey, map[string]string{
		"octo/widgets":      bareMain,
		"octo/rel-sub":      bareRelSub,
		"octo/abs-sub":      bareAbsSub,
		"octo/widgets-push": barePushTarget,
	})
	miniGW := startMiniSSHGateway(t, now, gitSrv.host, gitSrv.port, gitSrv.hostKey, caKey, 7*24*time.Hour)

	globalCfg := filepath.Join(homeDir, "global.gitconfig")
	if err := os.WriteFile(globalCfg, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	gwEnv := gitTestBaseEnv(homeDir, gitPATH, globalCfg,
		"GW_ORIGIN="+miniGW.origin,
		"GW_SERVER_CERT="+miniGW.pinFile,
		"GW_KNOWN_HOSTS_FILE="+miniGW.khFile,
		"GW_DIR="+gwDir,
	)
	if code, _, errOut := runSubprocess(t, wsDir, withGWDir(append(slices.Clone(gwEnv), "GW_CLIENT_TOKEN="+miniGW.token), wsDir), nil, gwBin, "init"); code != 0 {
		t.Fatalf("gw init failed: %s", errOut)
	}

	// Recording foreign SSH launcher serving bareForeign (both upload-pack and
	// receive-pack) and logging GIT_SSH_VARIANT, parent cmdline, env, and argv.
	foreignLog := filepath.Join(root, "foreign-ssh.log")
	foreignSSH := filepath.Join(root, "foreign-ssh.sh")
	foreignScript := fmt.Sprintf(`#!/bin/sh
ppid_cmd=""
if [ -r "/proc/$PPID/cmdline" ]; then
	ppid_cmd="$(tr '\0' ' ' < "/proc/$PPID/cmdline")"
fi
printf 'FOREIGN_CALL:VAR=%%s|LEAK=%%s|PPID=%%s|ARGS=%%s\n' "${GIT_SSH_VARIANT:-UNSET}" "${GW_INTERNAL_FOREIGN_SSH_CMD:-UNSET}" "$ppid_cmd" "$*" >> %q
case "$*" in
	*git-receive-pack*) exec %q receive-pack %q ;;
	*) exec %q upload-pack %q ;;
esac
`, foreignLog, gitBin, bareForeign, gitBin, bareForeign)
	if err := os.WriteFile(foreignSSH, []byte(foreignScript), 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. (a) `gw git clone` is TRANSIENT ONLY across all 3 GitHub URL forms ± .git!
	for i, urlStr := range []string{
		"https://github.com/octo/widgets",
		"https://github.com/octo/widgets.git",
		"git@github.com:octo/widgets",
		"git@github.com:octo/widgets.git",
		"ssh://git@github.com/octo/widgets",
		"ssh://git@github.com/octo/widgets.git",
	} {
		dst := filepath.Join(root, fmt.Sprintf("transient-clone-%d", i))
		gitSrv.reset()
		code, _, errOut := runSubprocess(t, wsDir, gwEnv, nil, gwBin, "git", "clone", urlStr, dst)
		if code != 0 {
			t.Fatalf("gw git clone %s failed: %s", urlStr, errOut)
		}
		if gitSrv.dials.Load() == 0 {
			t.Fatalf("gw git clone %s did not dial gateway", urlStr)
		}
		if got := strings.TrimSpace(mustRunGitBin(t, gitBin, dst, gwEnv, "config", "--local", "--get", "remote.origin.url")); got != urlStr {
			t.Fatalf("remote.origin.url = %q, want %q", got, urlStr)
		}
		// Must NOT persist core.sshCommand or url rewrites on `gw git clone`!
		if code, out, _ := runSubprocess(t, dst, gwEnv, nil, gitBin, "config", "--local", "--get", "core.sshCommand"); code == 0 {
			t.Fatalf("gw git clone unexpectedly persisted core.sshCommand=%q", out)
		}
		if code, out, _ := runSubprocess(t, dst, gwEnv, nil, gitBin, "config", "--local", "--get-regexp", `^url\.`); code == 0 {
			t.Fatalf("gw git clone unexpectedly persisted url config=%q", out)
		}
	}
	// Never create a .gw/bin/gw-ssh symlink.
	if _, err := os.Lstat(filepath.Join(gwDir, "bin", "gw-ssh")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf(".gw/bin/gw-ssh unexpectedly exists: err=%v", err)
	}

	// 2. Git flag/subcommand edge cases under `gw git`.
	outsideDir := filepath.Join(root, "outside")
	if err := os.Mkdir(outsideDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// (i) `gw git ls-remote -h <url>` (-h is --heads, NOT help!)
	gitSrv.reset()
	code, out, errOut := runSubprocess(t, outsideDir, gwEnv, nil, gwBin, "git", "ls-remote", "-h", "https://github.com/octo/widgets.git")
	if code != 0 || !strings.Contains(string(out), "refs/heads/main") || gitSrv.dials.Load() == 0 {
		t.Fatalf("ls-remote -h failed: code=%d dials=%d out=%q err=%q", code, gitSrv.dials.Load(), out, errOut)
	}

	// (ii) `gw git fetch` when sole remote is named `upstream` (not `origin`).
	soleUpstream := filepath.Join(root, "sole-upstream")
	mustRunGitBin(t, gitBin, root, gwEnv, "init", "-b", "main", soleUpstream)
	mustRunGitBin(t, gitBin, soleUpstream, gwEnv, "remote", "add", "upstream", "https://github.com/octo/widgets.git")
	gitSrv.reset()
	if code, _, errOut := runSubprocess(t, soleUpstream, gwEnv, nil, gwBin, "git", "fetch"); code != 0 || gitSrv.dials.Load() == 0 {
		t.Fatalf("fetch on sole remote 'upstream' failed: code=%d dials=%d err=%q", code, gitSrv.dials.Load(), errOut)
	}

	// (iii) `gw git clone --sing <url> dst` (unambiguous abbreviation of --single-branch).
	gitSrv.reset()
	singDst := filepath.Join(root, "sing-dst")
	if code, _, errOut := runSubprocess(t, wsDir, gwEnv, nil, gwBin, "git", "clone", "--sing", "https://github.com/octo/widgets.git", singDst); code != 0 || gitSrv.dials.Load() == 0 {
		t.Fatalf("clone --sing failed: code=%d dials=%d err=%q", code, gitSrv.dials.Load(), errOut)
	}

	// (iv) `gw git fetch --dep 1 origin` (unambiguous abbreviation of --depth).
	gitSrv.reset()
	if code, _, errOut := runSubprocess(t, singDst, gwEnv, nil, gwBin, "git", "fetch", "--dep", "1", "origin"); code != 0 || gitSrv.dials.Load() == 0 {
		t.Fatalf("fetch --dep 1 failed: code=%d dials=%d err=%q", code, gitSrv.dials.Load(), errOut)
	}

	// (v) `gw git push --repo=origin` (no positional remote; uses --repo=).
	mustRunGitBin(t, gitBin, singDst, gwEnv, "checkout", "-b", "repo-flag-push")
	gitSrv.reset()
	if code, _, errOut := runSubprocess(t, singDst, gwEnv, nil, gwBin, "git", "-c", "push.default=current", "push", "--repo=origin"); code != 0 || gitSrv.dials.Load() == 0 {
		t.Fatalf("push --repo=origin failed: code=%d dials=%d err=%q", code, gitSrv.dials.Load(), errOut)
	}

	// (vi) `gw git remote add --track main -f gh <url>` and `remote add --mirror -f gh2 <url>`.
	remRepo := filepath.Join(root, "remote-add-f")
	mustRunGitBin(t, gitBin, root, gwEnv, "init", "--bare", "-b", "main", remRepo)
	gitSrv.reset()
	if code, _, errOut := runSubprocess(t, remRepo, gwEnv, nil, gwBin, "git", "remote", "add", "--track", "main", "-f", "gh", "https://github.com/octo/widgets.git"); code != 0 || gitSrv.dials.Load() == 0 {
		t.Fatalf("remote add --track main -f failed: code=%d dials=%d err=%q", code, gitSrv.dials.Load(), errOut)
	}
	gitSrv.reset()
	if code, _, errOut := runSubprocess(t, remRepo, gwEnv, nil, gwBin, "git", "remote", "add", "--mirror", "-f", "gh2", "https://github.com/octo/widgets.git"); code != 0 || gitSrv.dials.Load() == 0 {
		t.Fatalf("remote add --mirror -f failed: code=%d dials=%d err=%q", code, gitSrv.dials.Load(), errOut)
	}

	// (vii) `gw git push --recurse-submodules on-demand origin ...`
	subPushRepo := filepath.Join(root, "sub-push")
	gitSrv.reset()
	if code, _, errOut := runSubprocess(t, wsDir, append(slices.Clone(gwEnv), "GIT_SSH_COMMAND="+foreignSSH), nil, gwBin, "git", "clone", "--recurse-submodules", "https://github.com/octo/widgets.git", subPushRepo); code != 0 {
		t.Fatalf("clone for submodule push failed: %s", errOut)
	}
	relSubWork := filepath.Join(subPushRepo, "deps", "rel")
	if err := os.WriteFile(filepath.Join(relSubWork, "sub-change.txt"), []byte("sub change\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, relSubWork, gwEnv, "checkout", "-b", "sub-on-demand")
	mustRunGitBin(t, gitBin, relSubWork, gwEnv, "add", "sub-change.txt")
	mustRunGitBin(t, gitBin, relSubWork, gwEnv, "commit", "-m", "sub change")
	mustRunGitBin(t, gitBin, subPushRepo, gwEnv, "checkout", "-b", "sub-on-demand")
	mustRunGitBin(t, gitBin, subPushRepo, gwEnv, "add", "deps/rel")
	mustRunGitBin(t, gitBin, subPushRepo, gwEnv, "commit", "-m", "bump submodule")
	gitSrv.reset()
	if code, _, errOut := runSubprocess(t, subPushRepo, gwEnv, nil, gwBin, "git", "push", "--recurse-submodules", "on-demand", "origin", "sub-on-demand"); code != 0 {
		t.Fatalf("push --recurse-submodules on-demand failed (code=%d): %s", code, errOut)
	}
	recs := gitSrv.records()
	sawParentPush := false
	sawSubPush := false
	for _, r := range recs {
		if strings.Contains(r.Command, "git-receive-pack") && strings.Contains(r.Command, "octo/widgets") {
			sawParentPush = true
		}
		if strings.Contains(r.Command, "git-receive-pack") && strings.Contains(r.Command, "octo/rel-sub") {
			sawSubPush = true
		}
	}
	if !sawParentPush || !sawSubPush {
		t.Fatalf("push --recurse-submodules on-demand did not route both parent & submodule pushes: %+v", recs)
	}

	// (viii) Unwired partial clone: `gw git checkout`, `gw git blame`, `gw git show` lazy-fetch via gw --gw-ssh.
	unwiredPartial := filepath.Join(root, "unwired-partial")
	if code, _, errOut := runSubprocess(t, wsDir, gwEnv, nil, gwBin, "git", "-c", "protocol.version=2",
		"clone", "--filter=blob:none", "--no-checkout", "https://github.com/octo/widgets.git", unwiredPartial); code != 0 {
		t.Fatalf("unwired partial clone failed: %s", errOut)
	}
	gitSrv.reset()
	if code, out, errOut := runSubprocess(t, unwiredPartial, gwEnv, nil, gwBin, "git", "-c", "protocol.version=2", "checkout", "main"); code != 0 || gitSrv.dials.Load() == 0 {
		t.Fatalf("gw git checkout lazy fetch failed: code=%d dials=%d out=%q err=%q", code, gitSrv.dials.Load(), out, errOut)
	}
	if code, out, errOut := runSubprocess(t, unwiredPartial, gwEnv, nil, gwBin, "git", "-c", "protocol.version=2", "blame", "README.md"); code != 0 || !strings.Contains(string(out), "widgets-v2-blob") {
		t.Fatalf("gw git blame failed: code=%d out=%q err=%q", code, out, errOut)
	}

	// (ix) Clone via alias and with URL-shaped `--reference` and repeated `-C`.
	cParent := filepath.Join(root, "c1", "c2")
	if err := os.MkdirAll(cParent, 0o700); err != nil {
		t.Fatal(err)
	}
	gitSrv.reset()
	if code, _, errOut := runSubprocess(t, root, gwEnv, nil, gwBin,
		"git", "-C", "c1", "-C", "c2", "-c", "alias.copy=clone",
		"copy", "--", "https://github.com/octo/widgets.git", "aliased"); code != 0 || gitSrv.dials.Load() == 0 {
		t.Fatalf("aliased gw git clone failed: code=%d err=%q", code, errOut)
	}

	// 3. `gw git clone` with --bare, --separate-git-dir, -o upstream,
	// --recurse-submodules, and --filter=blob:none (all transient; nothing persisted).
	partialDst := filepath.Join(wsDir, "cloned 'partial'")
	gitSrv.reset()
	if code, _, errOut := runSubprocess(t, wsDir, gwEnv, nil, gwBin,
		"git", "-c", "protocol.version=2", "clone", "--filter=blob:none", "--no-checkout", "https://github.com/octo/widgets.git", partialDst); code != 0 {
		t.Fatalf("gw git clone partial failed: %s", errOut)
	}
	if code, out, _ := runSubprocess(t, partialDst, gwEnv, nil, gitBin, "config", "--local", "--get", "core.sshCommand"); code == 0 {
		t.Fatalf("gw git clone persisted core.sshCommand=%q", out)
	}
	if got := strings.TrimSpace(mustRunGitBin(t, gitBin, partialDst, gwEnv, "config", "--local", "--get", "remote.origin.url")); got != "https://github.com/octo/widgets.git" {
		t.Fatalf("gw git clone origin = %q", got)
	}
	// `gw git show` triggers lazy blob fetch through the gateway; plain `git`
	// fails safely without credentials and never dials the gateway.
	gitSrv.reset()
	if code, out, errOut := runSubprocess(t, partialDst, gwEnv, nil, gwBin, "git", "-c", "protocol.version=2", "show", "HEAD:README.md"); code != 0 || string(out) != "widgets-v2-blob\n" || gitSrv.dials.Load() == 0 {
		t.Fatalf("gw git lazy fetch: code=%d out=%q dials=%d err=%q", code, out, gitSrv.dials.Load(), errOut)
	}

	bareDst := filepath.Join(root, "gw-clone-bare.git")
	if code, _, errOut := runSubprocess(t, wsDir, gwEnv, nil, gwBin, "git", "clone", "--bare", "-o", "upstream", "https://github.com/octo/widgets.git", bareDst); code != 0 {
		t.Fatalf("gw git clone --bare failed: %s", errOut)
	}
	if got := strings.TrimSpace(mustRunGitBin(t, gitBin, bareDst, gwEnv, "config", "--local", "--get", "remote.upstream.url")); got != "https://github.com/octo/widgets.git" {
		t.Fatalf("bare upstream url = %q", got)
	}
	sepGitDir := filepath.Join(root, "gw-clone-sep.git")
	sepWork := filepath.Join(root, "gw-clone-sep-work")
	if code, _, errOut := runSubprocess(t, wsDir, gwEnv, nil, gwBin, "git", "clone", "--separate-git-dir", sepGitDir, "https://github.com/octo/widgets.git", sepWork); code != 0 {
		t.Fatalf("gw git clone --separate-git-dir failed: %s", errOut)
	}

	subDst := filepath.Join(root, "gw-clone-subs")
	_ = os.Remove(foreignLog)
	if code, _, errOut := runSubprocess(t, wsDir, append(slices.Clone(gwEnv), "GIT_SSH_COMMAND="+foreignSSH), nil, gwBin,
		"git", "clone", "--recurse-submodules", "https://github.com/octo/widgets.git", subDst); code != 0 {
		t.Fatalf("gw git clone --recurse-submodules failed: %s", errOut)
	}
	for _, check := range []struct{ path, want string }{
		{filepath.Join(subDst, "deps", "rel", "rel.txt"), "rel sub\n"},
		{filepath.Join(subDst, "deps", "abs", "abs.txt"), "abs sub\n"},
		{filepath.Join(subDst, "deps", "foreign", "for.txt"), "foreign sub\n"},
	} {
		b, err := os.ReadFile(check.path)
		if err != nil || string(b) != check.want {
			t.Fatalf("submodule file %s = (%q, %v), want %q", check.path, b, err, check.want)
		}
	}

	// Plain `git` on a transiently cloned repository has no gateway routing or
	// gateway credentials: it keeps the raw GitHub URL and uses Git's normal
	// transport without contacting the gateway.
	if got := strings.TrimSpace(mustRunGitBin(t, gitBin, partialDst, gwEnv, "remote", "get-url", "--push", "origin")); got != "https://github.com/octo/widgets.git" {
		t.Fatalf("plain git remote get-url = %q, want raw GitHub URL", got)
	}
	gitSrv.reset()
	if code, _, _ := runSubprocess(t, partialDst, gwEnv, nil, gitBin, "-c", "http.proxy=http://127.0.0.1:1", "fetch", "origin"); code == 0 || gitSrv.dials.Load() != 0 {
		t.Fatalf("plain git fetch with offline proxy unexpectedly succeeded or dialed gateway: code=%d dials=%d", code, gitSrv.dials.Load())
	}

	// 4. Protocol v0/1/2 SendEnv=GIT_PROTOCOL traces + caller GIT_CONFIG_COUNT
	// exact Git parsing parity (padded/signed counts preserve caller entries
	// without disabling routing; invalid counts fail identically to native git).
	for _, tc := range []struct{ ver, want string }{
		{"0", ""},
		{"1", "version=1"},
		{"2", "version=2"},
	} {
		gitSrv.reset()
		if code, _, errOut := runSubprocess(t, outsideDir, gwEnv, nil, gwBin, "git", "-c", "protocol.version="+tc.ver, "ls-remote", "https://github.com/octo/widgets.git", "HEAD"); code != 0 {
			t.Fatalf("protocol.version=%s failed: %s", tc.ver, errOut)
		}
		if recs := gitSrv.records(); len(recs) == 0 || recs[len(recs)-1].Env["GIT_PROTOCOL"] != tc.want {
			t.Fatalf("protocol.version=%s got GIT_PROTOCOL=%q, want %q", tc.ver, recs[len(recs)-1].Env["GIT_PROTOCOL"], tc.want)
		}
	}
	for _, countVal := range []string{"0", " 0", "\t0", " -0", "+0"} {
		e := append(slices.Clone(gwEnv), "GIT_CONFIG_COUNT="+countVal)
		code, out, errOut := runSubprocess(t, partialDst, e, nil, gwBin, "git", "remote", "get-url", "--push", "origin")
		if code != 0 || strings.TrimSpace(string(out)) != "ssh://git@gw.invalid/octo/widgets.git" {
			t.Fatalf("GIT_CONFIG_COUNT=%q disabled routing: code=%d out=%q err=%q", countVal, code, out, errOut)
		}
	}
	for _, countVal := range []string{"1", " 1", "\t1", " +1", "01"} {
		callerCfgEnv := append(slices.Clone(gwEnv),
			"GIT_CONFIG_COUNT="+countVal,
			"GIT_CONFIG_KEY_0=protocol.version",
			"GIT_CONFIG_VALUE_0=1",
		)
		code, out, errOut := runSubprocess(t, partialDst, callerCfgEnv, nil, gwBin, "git", "remote", "get-url", "--push", "origin")
		if code != 0 || strings.TrimSpace(string(out)) != "ssh://git@gw.invalid/octo/widgets.git" {
			t.Fatalf("GIT_CONFIG_COUNT=%q with caller entry disabled routing: code=%d out=%q err=%q", countVal, code, out, errOut)
		}
		gitSrv.reset()
		if code, _, errOut := runSubprocess(t, outsideDir, callerCfgEnv, nil, gwBin, "git", "ls-remote", "https://github.com/octo/widgets.git", "HEAD"); code != 0 {
			t.Fatalf("GIT_CONFIG_COUNT=%q ls-remote failed: %s", countVal, errOut)
		}
		if recs := gitSrv.records(); len(recs) == 0 || recs[len(recs)-1].Env["GIT_PROTOCOL"] != "version=1" {
			t.Fatalf("GIT_CONFIG_COUNT=%q lost caller protocol.version=1: %+v", countVal, recs)
		}
	}
	for _, badCount := range []string{"0 ", " 1 ", "   ", "-1", "0x1", "1k", "abc", "2147483648"} {
		badEnv := append(slices.Clone(gwEnv), "GIT_CONFIG_COUNT="+badCount)
		nCode, nOut, nErr := runSubprocess(t, partialDst, badEnv, nil, gitBin, "remote", "get-url", "--push", "origin")
		gCode, gOut, gErr := runSubprocess(t, partialDst, badEnv, nil, gwBin, "git", "remote", "get-url", "--push", "origin")
		if nCode != 128 || gCode != nCode || !bytes.Equal(gOut, nOut) || !bytes.Equal(gErr, nErr) {
			t.Fatalf("invalid GIT_CONFIG_COUNT=%q mismatch:\nnative: code=%d out=%q err=%q\ngw git: code=%d out=%q err=%q",
				badCount, nCode, nOut, nErr, gCode, gOut, gErr)
		}
	}

	// 5. Global pushInsteadOf -> git@github.com: is intercepted by gw --gw-ssh;
	// earlier caller rewrite to foreign URL goes direct (documented behavior).
	if err := os.WriteFile(globalCfg, []byte("[url \"git@github.com:\"]\n\tpushInsteadOf = https://github.com/\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	globalDst := filepath.Join(root, "global-push-dst")
	if code, _, errOut := runSubprocess(t, wsDir, gwEnv, nil, gwBin, "git", "clone", "https://github.com/octo/widgets.git", globalDst); code != 0 {
		t.Fatalf("gw git clone with global pushInsteadOf failed: %s", errOut)
	}
	gitSrv.reset()
	if code, _, errOut := runSubprocess(t, globalDst, gwEnv, nil, gwBin, "git", "push", "origin", "HEAD:refs/heads/global-push-test"); code != 0 || gitSrv.dials.Load() == 0 {
		t.Fatalf("gw git push under global pushInsteadOf -> git@github.com: code=%d dials=%d err=%q", code, gitSrv.dials.Load(), errOut)
	}

	// Earlier caller rewrite of equal length wins tie (documented behavior):
	// verify both HTTPS destination resolution via --get-url and direct helper
	// invocation without dialing the gateway.
	if err := os.WriteFile(globalCfg, []byte("[url \"https://direct.example/\"]\n\tinsteadOf = https://github.com/\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, errOut := runSubprocess(t, outsideDir, gwEnv, nil, gwBin, "git", "ls-remote", "--get-url", "https://github.com/octo/widgets.git"); code != 0 || strings.TrimSpace(string(out)) != "https://direct.example/octo/widgets.git" {
		t.Fatalf("earlier caller HTTPS rewrite --get-url: code=%d out=%q err=%q", code, out, errOut)
	}
	directLog := filepath.Join(root, "direct-helper.log")
	helperBin := filepath.Join(root, "helper-bin")
	if err := os.Mkdir(helperBin, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(helperBin, "git-remote-directtest"), []byte(fmt.Sprintf("#!/bin/sh\necho \"DIRECT_HELPER:$*\" > %q\nexit 1\n", directLog)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(globalCfg, []byte("[url \"directtest://direct.example/\"]\n\tinsteadOf = https://github.com/\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitSrv.reset()
	directEnv := gitTestBaseEnv(homeDir, helperBin+":"+gitPATH, globalCfg,
		"GW_ORIGIN="+miniGW.origin, "GW_SERVER_CERT="+miniGW.pinFile, "GW_KNOWN_HOSTS_FILE="+miniGW.khFile, "GW_DIR="+gwDir)
	_, _, _ = runSubprocess(t, outsideDir, directEnv, nil, gwBin, "git", "ls-remote", "https://github.com/octo/widgets.git")
	if gitSrv.dials.Load() != 0 {
		t.Fatal("earlier caller rewrite unexpectedly dialed gateway")
	}
	if b, err := os.ReadFile(directLog); err != nil || !strings.Contains(string(b), "directtest://direct.example/octo/widgets.git") {
		t.Fatalf("earlier caller rewrite did not invoke foreign helper directly: %q (%v)", b, err)
	}
	if err := os.WriteFile(globalCfg, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	// 6. Explicit HTTPS pushurl, mixed GitHub + foreign multi-URL remote push,
	// longer caller insteadOf mirror rule on push, and linked worktree under `gw git`.
	pushURLRepo := filepath.Join(root, "pushurl-repo")
	mustRunGitBin(t, gitBin, root, gwEnv, "init", "-b", "main", pushURLRepo)
	mustRunGitBin(t, gitBin, pushURLRepo, gwEnv, "remote", "add", "origin", "git@github.com:octo/widgets.git")
	mustRunGitBin(t, gitBin, pushURLRepo, gwEnv, "remote", "set-url", "--push", "origin", "https://github.com/octo/widgets-push.git")
	if err := os.WriteFile(filepath.Join(pushURLRepo, "p.txt"), []byte("push\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, pushURLRepo, gwEnv, "add", "p.txt")
	mustRunGitBin(t, gitBin, pushURLRepo, gwEnv, "commit", "-m", "push via https pushurl")
	gitSrv.reset()
	if code, _, errOut := runSubprocess(t, pushURLRepo, gwEnv, nil, gwBin, "git", "push", "origin", "HEAD:refs/heads/pushurl-branch"); code != 0 {
		t.Fatalf("gw git push with explicit HTTPS pushurl failed: %s", errOut)
	}
	if recs := gitSrv.records(); len(recs) == 0 || !strings.Contains(recs[len(recs)-1].Command, "octo/widgets-push") {
		t.Fatalf("explicit HTTPS pushurl did not push via gateway: %+v", recs)
	}

	// Mixed multi-URL remote: one GitHub URL and one foreign SSH URL.
	// `remote get-url --push --all` must preserve BOTH URLs and `gw git push`
	// must push to BOTH the gateway and the foreign SSH remote.
	mixedRepo := filepath.Join(root, "mixed-push-repo")
	mustRunGitBin(t, gitBin, root, gwEnv, "init", "-b", "main", mixedRepo)
	mustRunGitBin(t, gitBin, mixedRepo, gwEnv, "remote", "add", "origin", "https://github.com/octo/widgets.git")
	mustRunGitBin(t, gitBin, mixedRepo, gwEnv, "remote", "set-url", "--add", "origin", "ssh://git@foreign.test/org/foreign.git")
	mustRunGitBin(t, gitBin, mixedRepo, gwEnv, "config", "--local", "core.sshCommand", foreignSSH)
	if err := os.WriteFile(filepath.Join(mixedRepo, "mixed.txt"), []byte("mixed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, mixedRepo, gwEnv, "add", "mixed.txt")
	mustRunGitBin(t, gitBin, mixedRepo, gwEnv, "commit", "-m", "mixed push commit")
	mixedOID := strings.TrimSpace(mustRunGitBin(t, gitBin, mixedRepo, gwEnv, "rev-parse", "HEAD"))

	code, pushURLsOut, errOut := runSubprocess(t, mixedRepo, gwEnv, nil, gwBin, "git", "remote", "get-url", "--push", "--all", "origin")
	if code != 0 {
		t.Fatalf("mixed remote get-url --push --all failed: %s", errOut)
	}
	gotPushURLs := strings.Fields(strings.TrimSpace(string(pushURLsOut)))
	if len(gotPushURLs) != 2 || gotPushURLs[0] != "ssh://git@gw.invalid/octo/widgets.git" || gotPushURLs[1] != "ssh://git@foreign.test/org/foreign.git" {
		t.Fatalf("mixed remote push URLs = %q, want both gateway and foreign URLs", gotPushURLs)
	}
	_ = os.Remove(foreignLog)
	gitSrv.reset()
	if code, _, errOut := runSubprocess(t, mixedRepo, gwEnv, nil, gwBin, "git", "push", "origin", "HEAD:refs/heads/mixed-push"); code != 0 {
		t.Fatalf("mixed multi-URL gw git push failed: %s", errOut)
	}
	if got := strings.TrimSpace(mustRunGitBin(t, gitBin, bareMain, gwEnv, "rev-parse", "refs/heads/mixed-push")); got != mixedOID {
		t.Fatalf("mixed push gateway target refs/heads/mixed-push = %q, want %q", got, mixedOID)
	}
	if got := strings.TrimSpace(mustRunGitBin(t, gitBin, bareForeign, gwEnv, "rev-parse", "refs/heads/mixed-push")); got != mixedOID {
		t.Fatalf("mixed push foreign target refs/heads/mixed-push = %q, want %q", got, mixedOID)
	}

	// Longer ordinary caller `insteadOf` mirror rule must be respected on BOTH
	// fetch and push (must not send pushes to the gateway).
	mirrorRoot := filepath.Join(root, "local-mirror")
	if err := os.MkdirAll(mirrorRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	bareMirror := seedBareGitRepo(t, gitBin, mirrorRoot, "widgets", map[string]string{"mirror.txt": "mirror\n"})
	if err := os.WriteFile(globalCfg, []byte(fmt.Sprintf("[url %q]\n\tinsteadOf = https://github.com/octo/\n", mirrorRoot+"/")), 0o600); err != nil {
		t.Fatal(err)
	}
	mirrorWork := filepath.Join(root, "mirror-work")
	mustRunGitBin(t, gitBin, root, gwEnv, "init", "-b", "main", mirrorWork)
	mustRunGitBin(t, gitBin, mirrorWork, gwEnv, "remote", "add", "origin", "https://github.com/octo/widgets.git")
	if err := os.WriteFile(filepath.Join(mirrorWork, "m.txt"), []byte("mirror push\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, mirrorWork, gwEnv, "add", "m.txt")
	mustRunGitBin(t, gitBin, mirrorWork, gwEnv, "commit", "-m", "mirror push")
	mirrorOID := strings.TrimSpace(mustRunGitBin(t, gitBin, mirrorWork, gwEnv, "rev-parse", "HEAD"))
	gitSrv.reset()
	if code, _, errOut := runSubprocess(t, mirrorWork, gwEnv, nil, gwBin, "git", "push", "origin", "HEAD:refs/heads/mirror-push"); code != 0 {
		t.Fatalf("gw git push with longer insteadOf mirror failed: %s", errOut)
	}
	if gitSrv.dials.Load() != 0 {
		t.Fatalf("longer caller insteadOf mirror rule unexpectedly dialed gateway on push: dials=%d", gitSrv.dials.Load())
	}
	if got := strings.TrimSpace(mustRunGitBin(t, gitBin, bareMirror, gwEnv, "rev-parse", "refs/heads/mirror-push")); got != mirrorOID {
		t.Fatalf("mirror bare repo refs/heads/mirror-push = %q, want %q", got, mirrorOID)
	}
	if err := os.WriteFile(globalCfg, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	// Command-line `-c` tie rule: Git reads gw's environment entries before `-c`,
	// so gw wins an equal-length `-c` tie while a longer `-c` prefix overrides gw.
	if code, out, errOut := runSubprocess(t, mirrorWork, gwEnv, nil, gwBin, "git",
		"-c", "url."+mirrorRoot+"/.insteadOf=https://github.com/",
		"remote", "get-url", "--push", "origin"); code != 0 || strings.TrimSpace(string(out)) != "ssh://git@gw.invalid/octo/widgets.git" {
		t.Fatalf("equal-length -c tie: code=%d out=%q err=%q, want gw.invalid", code, out, errOut)
	}
	gitSrv.reset()
	if code, _, errOut := runSubprocess(t, mirrorWork, gwEnv, nil, gwBin, "git",
		"-c", "url."+mirrorRoot+"/.insteadOf=https://github.com/octo/",
		"push", "origin", "HEAD:refs/heads/cli-mirror-push"); code != 0 {
		t.Fatalf("longer -c insteadOf mirror push failed: %s", errOut)
	}
	if gitSrv.dials.Load() != 0 {
		t.Fatalf("longer -c insteadOf mirror rule unexpectedly dialed gateway: dials=%d", gitSrv.dials.Load())
	}
	if got := strings.TrimSpace(mustRunGitBin(t, gitBin, bareMirror, gwEnv, "rev-parse", "refs/heads/cli-mirror-push")); got != mirrorOID {
		t.Fatalf("mirror bare repo refs/heads/cli-mirror-push = %q, want %q", got, mirrorOID)
	}

	wtDir := filepath.Join(root, "linked-wt")
	mustRunGitBin(t, gitBin, pushURLRepo, gwEnv, "worktree", "add", "-b", "wt-branch", wtDir)
	gitSrv.reset()
	if code, _, errOut := runSubprocess(t, wtDir, gwEnv, nil, gwBin, "git", "fetch", "origin"); code != 0 || gitSrv.dials.Load() == 0 {
		t.Fatalf("linked worktree gw git fetch failed: code=%d dials=%d err=%q", code, gitSrv.dials.Load(), errOut)
	}

	// 7. Foreign launcher precedence, shell-command credential isolation from
	// argv, GIT_SSH_VARIANT restoration, non-OpenSSH variant error on foreign
	// host, and reserved alias -G probe guard.
	dualRepo := filepath.Join(root, "dual")
	mustRunGitBin(t, gitBin, root, gwEnv, "init", "-b", "main", dualRepo)
	mustRunGitBin(t, gitBin, dualRepo, gwEnv, "remote", "add", "origin", "https://github.com/octo/widgets.git")
	mustRunGitBin(t, gitBin, dualRepo, gwEnv, "remote", "add", "foreign", "ssh://git@foreign.test/org/foreign.git")
	mustRunGitBin(t, gitBin, dualRepo, gwEnv, "config", "--local", "core.sshCommand", foreignSSH)

	// File-scope core.sshCommand used for foreign remote under `gw git fetch --all`.
	_ = os.Remove(foreignLog)
	gitSrv.reset()
	if code, _, errOut := runSubprocess(t, dualRepo, gwEnv, nil, gwBin, "git", "fetch", "--all"); code != 0 {
		t.Fatalf("gw git fetch --all failed: %s", errOut)
	}
	if gitSrv.dials.Load() == 0 {
		t.Fatal("gw git fetch --all did not reach gateway for origin")
	}
	if fLog, err := os.ReadFile(foreignLog); err != nil || !strings.Contains(string(fLog), "foreign.test") || !strings.Contains(string(fLog), "VAR=UNSET") {
		t.Fatalf("foreign remote did not use file-scope core.sshCommand with clean GIT_SSH_VARIANT: %q (%v)", fLog, err)
	}

	// Shell-metacharacter GIT_SSH_COMMAND with embedded proxy credential must
	// NEVER appear in /bin/sh argv, must unset GW_INTERNAL_FOREIGN_SSH_CMD,
	// and must restore GIT_SSH_VARIANT=auto.
	_ = os.Remove(foreignLog)
	proxySecret := "PROXY_CRED_SECRET_DO_NOT_APPEAR_IN_ARGV"
	shellCmd := fmt.Sprintf("PROXY_TOKEN=%s %s", proxySecret, foreignSSH)
	shellEnv := append(slices.Clone(gwEnv), "GIT_SSH_COMMAND="+shellCmd, "GIT_SSH_VARIANT=auto")
	if code, _, errOut := runSubprocess(t, dualRepo, shellEnv, nil, gwBin, "git", "fetch", "foreign"); code != 0 {
		t.Fatalf("foreign fetch with shell GIT_SSH_COMMAND failed: %s", errOut)
	}
	if fLog, err := os.ReadFile(foreignLog); err != nil {
		t.Fatalf("read foreign log: %v", err)
	} else {
		logText := string(fLog)
		if !strings.Contains(logText, "VAR=auto") {
			t.Fatalf("foreign launcher did not restore GIT_SSH_VARIANT=auto: %q", logText)
		}
		if !strings.Contains(logText, "LEAK=UNSET") {
			t.Fatalf("GW_INTERNAL_FOREIGN_SSH_CMD leaked to foreign child env: %q", logText)
		}
		if strings.Contains(logText, proxySecret) {
			t.Fatalf("caller GIT_SSH_COMMAND secret appeared in parent /bin/sh argv: %q", logText)
		}
	}

	// Non-OpenSSH GIT_SSH_VARIANT=simple fails clearly on foreign host under gw git.
	if code, _, errOut := runSubprocess(t, dualRepo, append(slices.Clone(gwEnv), "GIT_SSH_VARIANT=simple"), nil, gwBin, "git", "fetch", "foreign"); code == 0 || !strings.Contains(string(errOut), "non-OpenSSH") {
		t.Fatalf("expected non-OpenSSH variant error on foreign host, got code=%d err=%q", code, errOut)
	}

	// Bare `git@gw.invalid` on `-G` probe must be rejected (255) and never forwarded.
	_ = os.Remove(foreignLog)
	if code, _, _ := runSubprocess(t, dualRepo, append(slices.Clone(gwEnv), "GIT_SSH_COMMAND="+foreignSSH), nil, gwBin, "--gw-ssh", "-G", "-o", "SendEnv=GIT_PROTOCOL", "git@gw.invalid"); code != 255 {
		t.Fatalf("gw --gw-ssh -G git@gw.invalid exit=%d, want 255", code)
	}
	if _, err := os.Stat(foreignLog); err == nil {
		t.Fatal("gw --gw-ssh -G git@gw.invalid leaked to foreign launcher")
	}

	// Inherited GIT_SSH_COMMAND is bypassed for gateway remotes under `gw git`
	// while still used for foreign hosts.
	hijackLog := filepath.Join(root, "hijack.log")
	hijackSSH := filepath.Join(root, "hijack-ssh.sh")
	if err := os.WriteFile(hijackSSH, []byte(fmt.Sprintf("#!/bin/sh\necho \"HIJACK:$*\" >> %q\nexit 1\n", hijackLog)), 0o700); err != nil {
		t.Fatal(err)
	}
	inheritedEnv := append(slices.Clone(gwEnv), "GIT_SSH_COMMAND="+hijackSSH)
	gitSrv.reset()
	if code, _, errOut := runSubprocess(t, dualRepo, inheritedEnv, nil, gwBin, "git", "fetch", "origin"); code != 0 || gitSrv.dials.Load() == 0 {
		t.Fatalf("gw git fetch origin with inherited GIT_SSH_COMMAND failed: code=%d dials=%d err=%q", code, gitSrv.dials.Load(), errOut)
	}
	if _, err := os.Stat(hijackLog); err == nil {
		t.Fatal("inherited GIT_SSH_COMMAND wrongly invoked for gateway remote under gw git")
	}

	// Denied grant hint on stderr + exit 128.
	gitSrv.setDenied("octo/widgets", "gateway: access denied: missing github:contents:read octo/widgets; run: gw add github:contents:read=octo/widgets")
	if code, _, errOut := runSubprocess(t, dualRepo, gwEnv, nil, gwBin, "git", "fetch", "origin"); code != 128 || !strings.Contains(string(errOut), "gw add github:contents:read=octo/widgets") {
		t.Fatalf("denied fetch: code=%d err=%q", code, errOut)
	}
	gitSrv.setDenied("octo/widgets", "")
}

// TestGitEndToEndGatewayMirror runs the compiled gw CLI end-to-end against the
// real merged gateway stack in-process: enroll + credservice.Manager +
// sshgw.Server + gitgw.Handler (real bare mirror, pre-receive hook, upstream
// SSH server). Exercises transient gw git clone (--filter=blob:none + lazy
// fetch), plain git retaining the raw origin without gateway routing, gw git
// fetch, push under agent/<name>/, refused push outside the prefix with a clear
// message, and explicit HTTPS pushurl.
func TestGitEndToEndGatewayMirror(t *testing.T) {
	gitBin, gitPATH := requireGitBinary(t)
	root := t.TempDir()
	gwBin := buildAWSFixtureGW(t, root)
	homeDir := filepath.Join(root, "home")
	if err := os.Mkdir(homeDir, 0o700); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	var clockMu sync.Mutex
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	nsDir := filepath.Join(root, "ns")
	if err := os.Mkdir(nsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rep, err := namestore.Init(nsDir)
	if err != nil {
		t.Fatal(err)
	}
	clientCA, err := agentpki.GenerateCA("git-e2e CA", now, 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	upBare := seedBareGitRepo(t, gitBin, root, "upstream-widgets", map[string]string{
		"README.md": "hello gateway mirror\n",
	})
	upOwnerKey, upOwnerPEM, _ := sshTestKeyPair(t)
	upHostKey, _, upHostPub := sshTestKeyPair(t)
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upSSHCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if meta.User() != "git" || !bytes.Equal(key.Marshal(), upOwnerKey.PublicKey().Marshal()) {
				return nil, errors.New("unauthorized upstream key")
			}
			return &ssh.Permissions{}, nil
		},
	}
	upSSHCfg.AddHostKey(upHostKey)

	upCtx, cancelUp := context.WithCancel(context.Background())
	var upWG sync.WaitGroup
	go func() {
		for {
			raw, err := upLn.Accept()
			if err != nil {
				return
			}
			upWG.Add(1)
			go func(c net.Conn) {
				defer upWG.Done()
				defer c.Close()
				stop := context.AfterFunc(upCtx, func() { _ = c.Close() })
				defer stop()
				sc, chans, reqs, err := ssh.NewServerConn(c, upSSHCfg)
				if err != nil {
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					if nc.ChannelType() != "session" {
						_ = nc.Reject(ssh.Prohibited, "session required")
						continue
					}
					ch, chReqs, err := nc.Accept()
					if err != nil {
						continue
					}
					serveUpstreamBareGit(upCtx, gitBin, upBare, "'octo/widgets.git'", ch, chReqs)
				}
			}(raw)
		}
	}()
	t.Cleanup(func() {
		cancelUp()
		_ = upLn.Close()
		upWG.Wait()
	})

	gwHostSigner, gwHostPEM, _ := sshTestKeyPair(t)
	_, gwCAPEM, _ := sshTestKeyPair(t)

	sshLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sshPort := sshLn.Addr().(*net.TCPAddr).Port
	khFile := filepath.Join(root, "known_hosts")
	khLine := knownhosts.Line([]string{net.JoinHostPort("127.0.0.1", strconv.Itoa(sshPort))}, gwHostSigner.PublicKey()) + "\n"
	if err := os.WriteFile(khFile, []byte(khLine), 0o600); err != nil {
		t.Fatal(err)
	}

	srvTLSCert, pinFile := sshTestServerCert(t, root, now)
	var mgrMu sync.RWMutex
	var mgr *credservice.Manager
	httpsLn, err := tlsutil.WrapAgent(tcptest.Listen(t), srvTLSCert, tlsutil.AgentTLSOptions{
		ClientCAs: func() *x509.CertPool {
			mgrMu.RLock()
			m := mgr
			mgrMu.RUnlock()
			if m == nil {
				return x509.NewCertPool()
			}
			return m.AgentTLSOptions().ClientCAs()
		},
		Time: clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	origin := "https://" + httpsLn.Addr().String()
	token := "gwc_git_e2e_mirror_token_0123456789abcdef_____A"

	cfg := &config.Config{
		Instance: "git-e2e",
		Agent: config.AgentConfig{
			HTTPSOrigin:    origin,
			SSHHost:        "127.0.0.1",
			SSHPort:        config.AgentPort(sshPort),
			KnownHostsPath: khFile,
		},
		Lifetimes: config.LifetimesConfig{LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(time.Hour))}},
		SSH: sshpolicy.SSHConfig{
			Addr:    sshLn.Addr().String(),
			HostKey: secret.New(gwHostPEM),
			CAKey:   secret.New(gwCAPEM),
		},
		GitHub: githubpolicy.GitHubConfig{
			Token:           secret.New("ghp_fixture_token_0123456789"),
			SSHKey:          secret.New(upOwnerPEM),
			SSHUpstreamAddr: upLn.Addr().String(),
			HostKeys:        []string{upHostPub},
			Identity: githubpolicy.GitIdentity{
				Name:  "Fixture Owner",
				Email: "owner@example.com",
			},
			Repos: map[string]githubpolicy.RepoPolicy{
				"octo/widgets": {},
			},
		},
		CredentialGroups: map[string][]string{
			"widgets-auto": {"github:contents:read octo/widgets", "github:contents:write octo/widgets@agent/{agent}/*"},
		},
		Access: map[string]*config.AccessEntry{
			"widgets-auto": {None: true},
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

	log := auditlog.New(io.Discard, 100)
	unlocked, err := credservice.NewUnlocked(cfg, log,
		credservice.WithClock(clock),
		credservice.WithGitHubRepoResolver(githubrepo.Resolve),
	)
	if err != nil {
		t.Fatalf("NewUnlocked: %v", err)
	}
	mgrMu.Lock()
	mgr = unlocked
	mgrMu.Unlock()

	sockettest.Use(t)
	gitHandler, err := gitgw.New(gitgw.Config{
		SSHKeyPEM:    upOwnerPEM,
		UpstreamAddr: upLn.Addr().String(),
		HostKeys:     []string{upHostPub},
		Now:          clock,
	}, unlocked, log)
	if err != nil {
		t.Fatalf("gitgw.New: %v", err)
	}

	sshSrv, err := sshgw.NewServer(sshgw.Config{
		HostKeyPEM: gwHostPEM,
		CAKeyPEM:   gwCAPEM,
		Now:        clock,
		GitHandler: gitHandler,
	}, unlocked, log)
	if err != nil {
		t.Fatalf("sshgw.NewServer: %v", err)
	}
	httpSrv := &http.Server{Handler: unlocked.AgentHandler()}
	go func() { _ = httpSrv.Serve(httpsLn) }()
	go func() { _ = sshSrv.Serve(sshLn) }()
	t.Cleanup(func() {
		_ = sshSrv.Close()
		_ = sshLn.Close()
		_ = gitHandler.Close()
		_ = httpSrv.Close()
		_ = httpsLn.Close()
		_ = unlocked.Close()
	})

	wsDir := filepath.Join(root, "agent-ws")
	if err := os.Mkdir(wsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	env := gitTestBaseEnv(homeDir, gitPATH, "/dev/null",
		"GW_ORIGIN="+origin,
		"GW_SERVER_CERT="+pinFile,
	)
	code, initOut, errOut := runSubprocess(t, wsDir, withGWDir(append(slices.Clone(env), "GW_CLIENT_TOKEN="+token), wsDir), nil, gwBin, "init")
	if code != 0 {
		t.Fatalf("gw init failed: %s", errOut)
	}
	agentName := initOutputName(t, string(initOut))

	code, _, errOut = runSubprocess(t, wsDir, env, nil, gwBin, "add", "github:contents:read=octo/widgets", "github:contents:write=octo/widgets@agent/"+agentName+"/*")
	if code != 0 {
		t.Fatalf("gw add failed (code=%d): %s", code, errOut)
	}

	// Transient `gw git clone` with --filter=blob:none persists nothing in repo config.
	cloneDir := filepath.Join(wsDir, "widgets")
	code, _, errOut = runSubprocess(t, wsDir, env, nil, gwBin, "git",
		"-c", "protocol.version=2", "clone", "--filter=blob:none", "--no-checkout",
		"https://github.com/octo/widgets.git", cloneDir)
	if code != 0 {
		t.Fatalf("gw git clone failed (code=%d): %s", code, errOut)
	}
	if got := strings.TrimSpace(mustRunGitBin(t, gitBin, cloneDir, env, "config", "--local", "--get", "remote.origin.url")); got != "https://github.com/octo/widgets.git" {
		t.Fatalf("origin URL = %q, want https://github.com/octo/widgets.git", got)
	}
	if code, out, _ := runSubprocess(t, cloneDir, env, nil, gitBin, "config", "--local", "--get", "core.sshCommand"); code == 0 {
		t.Fatalf("gw git clone unexpectedly persisted core.sshCommand=%q", out)
	}
	if prom := strings.TrimSpace(mustRunGitBin(t, gitBin, cloneDir, env, "config", "--get", "remote.origin.promisor")); prom != "true" {
		t.Fatalf("promisor = %q, want true", prom)
	}

	// `gw git show` and `gw git checkout` trigger lazy blob fetch through the real gateway mirror.
	if code, got, errOut := runSubprocess(t, cloneDir, env, nil, gwBin, "git", "-c", "protocol.version=2", "show", "HEAD:README.md"); code != 0 || string(got) != "hello gateway mirror\n" {
		t.Fatalf("lazy fetch README.md: code=%d out=%q err=%q", code, got, errOut)
	}
	if code, _, errOut := runSubprocess(t, cloneDir, env, nil, gwBin, "git", "-c", "protocol.version=2", "checkout", "main"); code != 0 {
		t.Fatalf("gw git checkout main failed: %s", errOut)
	}

	// Push an upstream update, then `gw git fetch` picks it up via the mirror.
	upWork := filepath.Join(root, "up-work")
	mustRunGitBin(t, gitBin, root, env, "clone", upBare, upWork)
	if err := os.WriteFile(filepath.Join(upWork, "update.txt"), []byte("from upstream\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, upWork, env, "add", "update.txt")
	mustRunGitBin(t, gitBin, upWork, env, "commit", "-m", "upstream update")
	mustRunGitBin(t, gitBin, upWork, env, "push", "origin", "HEAD:refs/heads/main")
	upMainOID := strings.TrimSpace(mustRunGitBin(t, gitBin, upBare, env, "rev-parse", "refs/heads/main"))

	if code, _, errOut := runSubprocess(t, cloneDir, env, nil, gwBin, "git", "fetch", "origin"); code != 0 {
		t.Fatalf("gw git fetch failed: %s", errOut)
	}
	if got := strings.TrimSpace(mustRunGitBin(t, gitBin, cloneDir, env, "rev-parse", "refs/remotes/origin/main")); got != upMainOID {
		t.Fatalf("after gw git fetch, origin/main = %q, want %q", got, upMainOID)
	}

	// Plain `git checkout` on the partial clone uses Git's normal HTTPS transport
	// (forced offline via a loopback proxy so it does not touch the network),
	// while `gw git checkout` lazy-fetches update.txt via the mirror and succeeds.
	ownBranch := "agent/" + agentName + "/feature"
	if code, _, _ := runSubprocess(t, cloneDir, env, nil, gitBin, "-c", "http.proxy=http://127.0.0.1:1", "checkout", "-b", ownBranch, "origin/main"); code == 0 {
		t.Fatal("plain git checkout on unwired partial clone unexpectedly succeeded")
	}
	if code, _, errOut := runGitMirrorSubprocess(t, cloneDir, env, gwBin, "git", "checkout", "-b", ownBranch, "origin/main"); code != 0 {
		t.Fatalf("gw git checkout %s failed: %s", ownBranch, errOut)
	}
	if _, err := os.Lstat(filepath.Join(wsDir, ".gw", "bin", "gw-ssh")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf(".gw/bin/gw-ssh unexpectedly exists: err=%v", err)
	}
	if err := os.WriteFile(filepath.Join(cloneDir, "feature.txt"), []byte("agent feature\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, cloneDir, env, "add", "feature.txt")
	mustRunGitBin(t, gitBin, cloneDir, env, "commit", "-m", "Add agent feature")
	featOID := strings.TrimSpace(mustRunGitBin(t, gitBin, cloneDir, env, "rev-parse", "HEAD"))

	if code, _, errOut := runGitMirrorSubprocess(t, cloneDir, env, gwBin, "git", "push", "origin", "HEAD:refs/heads/"+ownBranch); code != 0 {
		t.Fatalf("gw git push failed: %s", errOut)
	}
	if got := strings.TrimSpace(mustRunGitBin(t, gitBin, upBare, env, "rev-parse", "refs/heads/"+ownBranch)); got != featOID {
		t.Fatalf("upstream %s = %q, want %q", ownBranch, got, featOID)
	}

	// Push to a non-agent branch with only own-prefix grant MUST be refused.
	// Policy allows only the agent's own branches, so the refusal says to
	// ask the human and names them as the alternative, which is standing
	// access: no gw add.
	if code, _, errOut := runGitMirrorSubprocess(t, cloneDir, env, gwBin, "git", "push", "origin", "HEAD:refs/heads/main"); code == 0 {
		t.Fatalf("disallowed push to refs/heads/main unexpectedly succeeded")
	} else if wantHint := "gateway policy does not allow it: ask the human, or use github:contents:write octo/widgets@agent/" + agentName + "/* instead (standing access: no gw add needed)"; !strings.Contains(string(errOut), wantHint) {
		t.Fatalf("refused push to refs/heads/main missing alternative %q:\n%s", wantHint, errOut)
	}

	// Push to another agent's prefix without a matching grant MUST be refused.
	if code, _, errOut := runGitMirrorSubprocess(t, cloneDir, env, gwBin, "git", "push", "origin", "HEAD:refs/heads/agent/other/feature"); code == 0 {
		t.Fatalf("disallowed push to foreign agent prefix unexpectedly succeeded")
	} else if wantHint := "missing github:contents:write octo/widgets@agent/other/feature; gateway policy does not allow it: ask the human, or use github:contents:write octo/widgets@agent/" + agentName + "/* instead"; !strings.Contains(string(errOut), wantHint) {
		t.Fatalf("refused push to foreign agent prefix missing alternative %q:\n%s", wantHint, errOut)
	}

	// Existing repo with explicit HTTPS pushurl works under `gw git` without writing config.
	existingRepo := filepath.Join(wsDir, "existing")
	mustRunGitBin(t, gitBin, wsDir, env, "init", "-b", "main", existingRepo)
	mustRunGitBin(t, gitBin, existingRepo, env, "remote", "add", "origin", "git@github.com:octo/widgets.git")
	mustRunGitBin(t, gitBin, existingRepo, env, "remote", "set-url", "--push", "origin", "https://github.com/octo/widgets.git")
	if code, _, errOut := runGitMirrorSubprocess(t, existingRepo, env, gwBin, "git", "fetch", "origin", "main"); code != 0 {
		t.Fatalf("gw git fetch existing repo failed: %s", errOut)
	}
	mustRunGitBin(t, gitBin, existingRepo, env, "checkout", "-B", "agent/"+agentName+"/existing", "FETCH_HEAD")
	if err := os.WriteFile(filepath.Join(existingRepo, "existing.txt"), []byte("existing push\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, existingRepo, env, "add", "existing.txt")
	mustRunGitBin(t, gitBin, existingRepo, env, "commit", "-m", "existing commit")
	existingOID := strings.TrimSpace(mustRunGitBin(t, gitBin, existingRepo, env, "rev-parse", "HEAD"))
	if code, _, errOut := runGitMirrorSubprocess(t, existingRepo, env, gwBin, "git", "push", "origin", "HEAD:refs/heads/agent/"+agentName+"/existing"); code != 0 {
		t.Fatalf("gw git push existing repo failed: %s", errOut)
	}
	if got := strings.TrimSpace(mustRunGitBin(t, gitBin, upBare, env, "rev-parse", "refs/heads/agent/"+agentName+"/existing")); got != existingOID {
		t.Fatalf("upstream existing branch = %q, want %q", got, existingOID)
	}

	code, capsOut, errOut := runSubprocess(t, wsDir, env, nil, gwBin, "caps", "--json")
	if code != 0 {
		t.Fatalf("gw caps --json failed: %s", errOut)
	}
	var capsObj map[string]any
	if err := json.Unmarshal(capsOut, &capsObj); err != nil {
		t.Fatalf("invalid caps JSON: %v", err)
	}

	// A fresh workspace with only the bootstrap token: gw git enrolls before
	// git starts (git's gw helpers never see the token), says so once, and
	// the gateway-routed git command then runs as the new identity.
	autoWS := filepath.Join(root, "auto-ws")
	if err := os.Mkdir(autoWS, 0o700); err != nil {
		t.Fatal(err)
	}
	tokenEnv := append(slices.Clone(env), "GW_CLIENT_TOKEN="+token)
	clockMu.Lock()
	now = now.Add(time.Second) // a new enrollment needs the gateway clock to advance
	clockMu.Unlock()
	code, out, errOut := runGitMirrorSubprocess(t, autoWS, tokenEnv, gwBin, "git", "ls-remote", "https://github.com/octo/widgets.git")
	autoName, ok := strings.CutPrefix(strings.SplitN(string(errOut), "\n", 2)[0], "gw: enrolled with the gateway as ")
	if code != 0 || !ok || autoName == "" || autoName == agentName || !strings.Contains(string(out), "refs/heads/main") {
		t.Fatalf("gw git in an unenrolled workspace did not enroll and run: code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if strings.Count(string(errOut), "gw: enrolled") != 1 {
		t.Fatalf("enrollment notice printed more than once: %q", errOut)
	}
	if code, out, errOut := runSubprocess(t, autoWS, env, nil, gwBin, "caps"); code != 0 || !strings.Contains(string(out), "name: "+autoName+"\n") {
		t.Fatalf("gw caps after gw git enrolled: code=%d out=%q err=%q", code, out, errOut)
	}
	if code, out, errOut := runGitMirrorSubprocess(t, autoWS, tokenEnv, gwBin, "git", "ls-remote", "https://github.com/octo/widgets.git"); code != 0 || strings.Contains(string(errOut), "gw: enrolled") || !strings.Contains(string(out), "refs/heads/main") {
		t.Fatalf("second gw git ls-remote: code=%d out=%q err=%q", code, out, errOut)
	}
}

func runGitMirrorSubprocess(t *testing.T, dir string, env []string, bin string, args ...string) (code int, stdout, stderr []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = dir
	cmd.Env = env
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode(), outBuf.Bytes(), errBuf.Bytes()
		}
		t.Fatalf("%s %v failed: %v", bin, args, err)
	}
	return 0, outBuf.Bytes(), errBuf.Bytes()
}

func serveUpstreamBareGit(ctx context.Context, gitBin, barePath, wantRepoArg string, ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	var gitProtocol string
	for req := range reqs {
		switch req.Type {
		case "env":
			var p struct{ Name, Value string }
			if ssh.Unmarshal(req.Payload, &p) == nil && p.Name == "GIT_PROTOCOL" {
				gitProtocol = p.Value
				if req.WantReply {
					_ = req.Reply(true, nil)
				}
				continue
			}
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		case "exec":
			var p struct{ Command string }
			if err := ssh.Unmarshal(req.Payload, &p); err != nil {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				return
			}
			gitCmd, repoArg, ok := strings.Cut(p.Command, " ")
			if !ok || (gitCmd != "git-upload-pack" && gitCmd != "git-receive-pack") || !strings.EqualFold(repoArg, wantRepoArg) {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				return
			}
			args := []string{strings.TrimPrefix(gitCmd, "git-"), barePath}
			if gitCmd == "git-upload-pack" {
				args = append([]string{"-c", "uploadpack.allowFilter=true"}, args...)
			}
			cmd := exec.CommandContext(ctx, gitBin, args...)
			cmd.Env = []string{
				"PATH=" + filepath.Dir(gitBin) + ":/usr/bin:/bin",
				"HOME=/nonexistent",
				"GIT_CONFIG_GLOBAL=/dev/null",
				"GIT_CONFIG_NOSYSTEM=1",
				"LC_ALL=C",
			}
			if gitProtocol != "" {
				cmd.Env = append(cmd.Env, "GIT_PROTOCOL="+gitProtocol)
			}
			cmd.Stdout = ch
			cmd.Stderr = ch.Stderr()
			stdin, err := cmd.StdinPipe()
			if err != nil {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				return
			}
			if err := cmd.Start(); err != nil {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				return
			}
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
			var inWG sync.WaitGroup
			inWG.Add(1)
			go func() {
				defer inWG.Done()
				_, _ = io.Copy(stdin, ch)
				_ = stdin.Close()
			}()
			var exitCode uint32
			if err := cmd.Wait(); err != nil {
				exitCode = 1
			}
			_ = ch.CloseWrite()
			var buf [4]byte
			binary.BigEndian.PutUint32(buf[:], exitCode)
			_, _ = ch.SendRequest("exit-status", false, buf[:])
			_ = ch.Close()
			inWG.Wait()
			return
		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

func TestGitHelpDocumentsDashCDiscoveryAndGWInvalidRemotes(t *testing.T) {
	var out, errOut bytes.Buffer
	code := run(t.Context(), []string{"help", "git"}, "", func(string) string { return "" }, &out, &errOut, time.Now)
	if code != exitOK || errOut.Len() != 0 {
		t.Fatalf("gw help git: code=%d err=%q", code, errOut.String())
	}
	helpText := out.String()
	for _, want := range []string{
		"git -C <dir>",
		"current\ndirectory",
		"ssh://git@gw.invalid/",
		"git remote -v",
		"git remote get-url",
		"git config --global gpg.format ssh",
		"git config --global user.signingKey gw:gateway",
		"gw docs git",
		"./gw:gateway",
	} {
		if !strings.Contains(helpText, want) {
			t.Errorf("gw help git missing %q:\n%s", want, helpText)
		}
	}
}

// TestGitSSHHelperPrintsRefusalReason runs the gw --gw-ssh helper git starts
// for gw git with SSH invocations it refuses and expects the specific reason
// on stderr, not "gateway operation failed".
func TestGitSSHHelperPrintsRefusalReason(t *testing.T) {
	const accepts = "it accepts only the SSH options git itself passes (-4, -6, -T, -p 22, -o SendEnv=GIT_PROTOCOL)"
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"-o", "ControlMaster=auto", "git@gw.invalid", "git-upload-pack 'octo/widgets.git'"},
			"SSH option -o ControlMaster is not supported for GitHub remotes under gw git: " + accepts},
		{[]string{"-A", "git@gw.invalid", "git-receive-pack 'octo/widgets.git'"},
			"SSH flag -A is not supported for GitHub remotes under gw git: " + accepts},
		{[]string{"-G", "git@gw.invalid"},
			"SSH queries such as ssh -G are not supported for GitHub remotes under gw git; run git fetch, pull or push instead"},
		{[]string{"bob@gw.invalid", "git-upload-pack 'octo/widgets.git'"},
			"GitHub remotes under gw git use the SSH user git; use a remote such as git@github.com:OWNER/REPO.git"},
		{[]string{"-p", "2222", "git@gw.invalid", "git-upload-pack 'octo/widgets.git'"},
			"GitHub remotes under gw git use port 22; remove the port from the remote URL"},
		{[]string{"git@gw.invalid", "git-upload-archive 'octo/widgets.git'"},
			"only git fetch and push (git-upload-pack, git-receive-pack) go through the gateway; other SSH commands are not supported"},
		{[]string{"git@gw.invalid", "git-upload-pack 'octo/widgets/extra.git'"},
			"the remote path must be a GitHub repository OWNER/REPO.git"},
	} {
		env := map[string]string{"PATH": "/usr/bin:/bin", "GW_INTERNAL_GIT_ROUTED": "1"}
		var stdout, stderr bytes.Buffer
		code := runGitSSHHelper(context.Background(), tc.args, cliOptions{
			cwd:    t.TempDir(),
			getenv: func(k string) string { return env[k] },
			stdin:  strings.NewReader(""),
			stdout: &stdout,
			stderr: &stderr,
			nowFn:  time.Now,
		})
		if want := "gw git: " + tc.want + "\n"; code != exitSSHError || stdout.Len() != 0 || stderr.String() != want {
			t.Errorf("gw --gw-ssh %q: exit %d, stdout %q, stderr %q; want exit %d and stderr %q", tc.args, code, stdout.String(), stderr.String(), exitSSHError, want)
		}
	}
}

// TestGitSSHHelperReportsDroppedConnection checks what gw git's SSH helper
// shows when the gateway drops the connection mid-operation (after GitHub
// accepted the command or while it still is), as it does when the grant or
// the session ends: OpenSSH's own line for GitHub and exit
// status 255, as git over ssh to GitHub shows a dropped connection.
func TestGitSSHHelperReportsDroppedConnection(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	caKey, _, _ := sshTestKeyPair(t)
	recSrv := startRecordingSSHServer(t, "tcp4", "127.0.0.1:0", caKey, nil)
	mg := startMiniSSHGateway(t, now, recSrv.host, recSrv.port, recSrv.hostKey, caKey, 7*24*time.Hour)
	work := t.TempDir()
	env := map[string]string{
		gwclient.EnvOrigin:     mg.origin,
		gwclient.EnvServerCert: mg.pinFile,
		gwclient.EnvDir:        filepath.Join(work, ".gw"),
	}
	if _, err := gwclient.Init(t.Context(), gwclient.InitOptions{
		Cwd: work,
		Getenv: func(k string) string {
			if k == gwclient.EnvClientToken {
				return mg.token
			}
			return env[k]
		},
		Now: func() time.Time { return now },
	}); err != nil {
		t.Fatalf("gwclient.Init: %v", err)
	}
	env["PATH"] = "/usr/bin:/bin"
	env["GW_INTERNAL_GIT_ROUTED"] = "1"

	// The gateway drops the connection after GitHub accepted the command,
	// or while it is still accepting it (the exec request unanswered).
	for _, tc := range []struct{ repo, stdout string }{
		{"drop-conn", "before-drop\n"},
		{"drop-pending", ""},
	} {
		var stdout, stderr bytes.Buffer
		code := runGitSSHHelper(t.Context(), []string{"git@gw.invalid", "git-upload-pack 'octo/" + tc.repo + ".git'"}, cliOptions{
			cwd:    work,
			getenv: func(k string) string { return env[k] },
			stdin:  strings.NewReader(""),
			stdout: &stdout,
			stderr: &stderr,
			nowFn:  func() time.Time { return now },
		})
		if want := "Connection to github.com closed by remote host.\r\n"; code != exitSSHError || stdout.String() != tc.stdout || stderr.String() != want {
			t.Errorf("%s: exit %d, stdout %q, stderr %q; want exit %d, stdout %q, stderr %q",
				tc.repo, code, stdout.String(), stderr.String(), exitSSHError, tc.stdout, want)
		}
	}
}
