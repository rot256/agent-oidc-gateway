//go:build e2e

package e2e_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

type integrationUpstreamGit struct {
	addr            string
	owner, host     sshKeyPair
	bare            string
	mainOID         string
	ephemeralCommit string
	ephemeralBlob   string

	// hold, when set, makes each git exec start and then send nothing, as
	// a slow server would; held receives a value once per held exec.
	hold atomic.Bool
	held chan struct{}
	// holdExec, when set, leaves each git exec request unanswered, as a
	// server still starting the command would; held receives a value too.
	holdExec atomic.Bool
	// closeAtOnce, when set, closes the connection as soon as the session
	// ends, unlike OpenSSH and GitHub (serve).
	closeAtOnce atomic.Bool
}

func startIntegrationUpstreamGit(t *testing.T, owner, repo string) *integrationUpstreamGit {
	t.Helper()
	tmp := t.TempDir()
	g := &integrationUpstreamGit{
		owner: makeSSHKeyPair(t),
		host:  makeSSHKeyPair(t),
		bare:  filepath.Join(tmp, "upstream.git"),
		held:  make(chan struct{}, 16),
	}
	mustIntegrationGit(t, "", nil, "init", "--bare", "-b", "main", g.bare)
	mustIntegrationGit(t, g.bare, nil, "config", "uploadpack.allowFilter", "true")
	seed := filepath.Join(tmp, "seed")
	mustIntegrationGit(t, "", nil, "init", "-b", "main", seed)
	mustIntegrationGit(t, seed, nil, "config", "user.name", "Fixture Owner")
	mustIntegrationGit(t, seed, nil, "config", "user.email", "owner@example.com")
	if err := os.WriteFile(filepath.Join(seed, "README.md"), []byte("hello widgets\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustIntegrationGit(t, seed, nil, "add", "README.md")
	mustIntegrationGit(t, seed, nil, "commit", "-m", "Seed repository")
	mustIntegrationGit(t, seed, nil, "push", g.bare, "HEAD:refs/heads/main")
	g.mainOID = strings.TrimSpace(mustIntegrationGit(t, g.bare, nil, "rev-parse", "refs/heads/main"))

	// Seed an ephemeral branch whose ref will later be deleted to verify
	// Appendix B object reachability enforcement over protocol v2.
	mustIntegrationGit(t, seed, nil, "checkout", "-b", "ephemeral")
	if err := os.WriteFile(filepath.Join(seed, "ephemeral.txt"), []byte("ephemeral-secret-payload\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustIntegrationGit(t, seed, nil, "add", "ephemeral.txt")
	mustIntegrationGit(t, seed, nil, "commit", "-m", "Ephemeral branch commit")
	g.ephemeralCommit = strings.TrimSpace(mustIntegrationGit(t, seed, nil, "rev-parse", "HEAD"))
	g.ephemeralBlob = strings.TrimSpace(mustIntegrationGit(t, seed, nil, "rev-parse", "HEAD:ephemeral.txt"))
	mustIntegrationGit(t, seed, nil, "push", g.bare, "HEAD:refs/heads/ephemeral")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	g.addr = ln.Addr().String()
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if meta.User() != "git" || !bytes.Equal(key.Marshal(), g.owner.signer.PublicKey().Marshal()) {
				return nil, fmt.Errorf("unrecognized upstream key")
			}
			return &ssh.Permissions{}, nil
		},
	}
	cfg.AddHostKey(g.host.signer)

	wantRepoArg := "'" + owner + "/" + repo + ".git'"
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				g.serve(ctx, c, cfg, wantRepoArg)
			}(raw)
		}
	}()
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
		wg.Wait()
	})
	return g
}

func (g *integrationUpstreamGit) serve(ctx context.Context, raw net.Conn, cfg *ssh.ServerConfig, wantRepoArg string) {
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	conn, chans, reqs, err := ssh.NewServerConn(raw, cfg)
	if err != nil {
		return
	}
	defer conn.Close()
	closeAtOnce := g.closeAtOnce.Load()
	go func() {
		for r := range reqs {
			// A server that closes at once never answers the gateway's
			// keepalive: it is gone before the request arrives. Here the
			// connection lingers until serve returns, so drain the
			// requests without replying, as the relay grid's upstream
			// does, rather than race the close.
			if r.WantReply && !closeAtOnce {
				_ = r.Reply(false, nil)
			}
		}
	}()
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "session required")
			continue
		}
		ch, chReqs, err := nc.Accept()
		if err != nil {
			return
		}
		g.serveChannel(ctx, ch, chReqs, wantRepoArg)
		if !closeAtOnce {
			// Keep the connection until the client disconnects, as
			// OpenSSH does (serverloop.c, server_loop2 runs until the
			// client closes the connection) and GitHub does: its trace
			// shows the exit status, EOF and close, then the client's
			// close and disconnect (git-lfs#5893). The gateway confirms
			// the exit status with a keepalive on this connection.
			_ = conn.Wait()
		}
		return
	}
}

func (g *integrationUpstreamGit) serveChannel(ctx context.Context, ch ssh.Channel, reqs <-chan *ssh.Request, wantRepoArg string) {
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
			var payload struct{ Command string }
			if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				return
			}
			gitCmd, repoArg, ok := strings.Cut(payload.Command, " ")
			if !ok || (gitCmd != "git-upload-pack" && gitCmd != "git-receive-pack") || !strings.EqualFold(repoArg, wantRepoArg) {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				return
			}
			if g.holdExec.Load() {
				select {
				case g.held <- struct{}{}:
				default:
				}
				// Until the gateway closes the upstream session.
				_, _ = io.Copy(io.Discard, ch)
				return
			}
			if g.hold.Load() {
				if req.WantReply {
					_ = req.Reply(true, nil)
				}
				select {
				case g.held <- struct{}{}:
				default:
				}
				// Until the gateway closes the upstream session.
				_, _ = io.Copy(io.Discard, ch)
				return
			}
			cmd := exec.CommandContext(ctx, gitCmd, g.bare)
			cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
			if gitProtocol != "" {
				cmd.Env = append(cmd.Env, "GIT_PROTOCOL="+gitProtocol)
			}
			cmd.Stdout, cmd.Stderr = ch, ch.Stderr()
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

func integrationGitSSHEnv(t *testing.T, sshAddr, hostPub string, cred *agentSSHCred) []string {
	t.Helper()
	host, port, err := net.SplitHostPort(sshAddr)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "id_ed25519")
	certPath := keyPath + "-cert.pub"
	knownHosts := filepath.Join(dir, "known_hosts")
	cfgPath := filepath.Join(dir, "ssh_config")
	enrolled.WritePrivateFile(t, keyPath, []byte(cred.key.privPEM))
	enrolled.WritePrivateFile(t, certPath, []byte(cred.certAuth+"\n"))
	enrolled.WritePrivateFile(t, knownHosts, []byte(fmt.Sprintf("[%s]:%s %s\n", host, port, hostPub)))
	enrolled.WritePrivateFile(t, cfgPath, fmt.Appendf(nil, `Host gateway.internal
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
`, host, port, keyPath, certPath, knownHosts))
	return []string{"GIT_SSH_COMMAND=ssh -F " + cfgPath}
}

func runIntegrationGit(dir string, extraEnv []string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0")
	cmd.Env = append(cmd.Env, extraEnv...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func mustIntegrationGit(t *testing.T, dir string, extraEnv []string, args ...string) string {
	t.Helper()
	out, err := runIntegrationGit(dir, extraEnv, args...)
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, out)
	}
	return out
}

func verifyIntegrationGit(t *testing.T, up *integrationUpstreamGit, gitEnv []string, repoSlug, branchPrefix, certKeyID string) string {
	t.Helper()
	remote := "git@gateway.internal:" + repoSlug + ".git"

	// 1. Protocol v2 partial clone (--filter=blob:none) + lazy blob fetch.
	cloneDir := filepath.Join(t.TempDir(), "partial")
	mustIntegrationGit(t, "", gitEnv, "-c", "protocol.version=2", "clone", "--filter=blob:none", "--no-checkout", remote, cloneDir)
	if promisor := strings.TrimSpace(mustIntegrationGit(t, cloneDir, nil, "config", "--get", "remote.origin.promisor")); promisor != "true" {
		t.Fatalf("partial clone did not set remote.origin.promisor=true (got %q)", promisor)
	}
	readme := mustIntegrationGit(t, cloneDir, gitEnv, "-c", "protocol.version=2", "show", "HEAD:README.md")
	if readme != "hello widgets\n" {
		t.Fatalf("lazy blob fetch HEAD:README.md = %q, want %q", readme, "hello widgets\n")
	}
	mustIntegrationGit(t, cloneDir, gitEnv, "-c", "protocol.version=2", "checkout", "main")
	mustIntegrationGit(t, cloneDir, nil, "config", "user.name", "Fixture Owner")
	mustIntegrationGit(t, cloneDir, nil, "config", "user.email", "owner@example.com")

	// 2. Push to typed agent/<name>/ branch succeeds; main, foreign prefix, and generation-ID prefix fail.
	ownBranch := branchPrefix + "feature"
	mustIntegrationGit(t, cloneDir, nil, "checkout", "-b", ownBranch)
	if err := os.WriteFile(filepath.Join(cloneDir, "feature.txt"), []byte("feature\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustIntegrationGit(t, cloneDir, nil, "add", "feature.txt")
	mustIntegrationGit(t, cloneDir, nil, "commit", "-m", "Add feature")
	featOID := strings.TrimSpace(mustIntegrationGit(t, cloneDir, nil, "rev-parse", "HEAD"))
	mustIntegrationGit(t, cloneDir, gitEnv, "push", "origin", "HEAD:refs/heads/"+ownBranch)
	if got := strings.TrimSpace(mustIntegrationGit(t, up.bare, nil, "rev-parse", "refs/heads/"+ownBranch)); got != featOID {
		t.Fatalf("upstream %s = %q, want %s", ownBranch, got, featOID)
	}
	for _, disallowed := range []string{
		"refs/heads/main",
		"refs/heads/agent/other/feature",
		"refs/heads/agent/" + certKeyID + "/feature",
	} {
		out, err := runIntegrationGit(cloneDir, gitEnv, "push", "origin", "HEAD:"+disallowed)
		if err == nil {
			t.Fatalf("disallowed push to %s succeeded:\n%s", disallowed, out)
		}
		if !strings.Contains(out, "[remote rejected]") || !strings.Contains(out, "(gateway:") {
			t.Fatalf("disallowed push to %s missing native remote rejected output:\n%s", disallowed, out)
		}
	}

	// 3. Stateless relay reflects upstream ref deletion immediately without local mirror caching.
	if ls := mustIntegrationGit(t, "", gitEnv, "-c", "protocol.version=2", "ls-remote", remote, "refs/heads/ephemeral"); !strings.Contains(ls, up.ephemeralCommit) {
		t.Fatalf("expected upstream to advertise ephemeral ref %s before deletion, got %q", up.ephemeralCommit, ls)
	}
	mustIntegrationGit(t, up.bare, nil, "update-ref", "-d", "refs/heads/ephemeral")
	if ls := mustIntegrationGit(t, "", gitEnv, "-c", "protocol.version=2", "ls-remote", remote, "refs/heads/ephemeral"); ls != "" {
		t.Fatalf("deleted upstream ref still advertised: %q", ls)
	}
	probeDir := filepath.Join(t.TempDir(), "probe")
	mustIntegrationGit(t, "", nil, "init", "-b", "main", probeDir)
	mustIntegrationGit(t, probeDir, nil, "remote", "add", "origin", remote)
	mustIntegrationGit(t, probeDir, gitEnv, "-c", "protocol.version=2", "fetch", "origin", "refs/heads/main")
	return cloneDir
}

func verifyIntegrationGitPolicyGrants(
	t *testing.T,
	up *integrationUpstreamGit,
	gitEnv []string,
	cloneDir, repoSlug string,
	grantPairs func(pairs ...map[string]string),
) {
	t.Helper()

	// 1. Foreign agent branch takeover succeeds once granted by a policy rule.
	grantPairs(map[string]string{"permission": "github:contents:write", "target": repoSlug + "@agent/other/*"})
	mustIntegrationGit(t, cloneDir, gitEnv, "push", "origin", "HEAD:refs/heads/agent/other/takeover")

	// 2. Branch push + delete with explicit delete option.
	grantPairs(map[string]string{"permission": "github:contents:write", "target": repoSlug + "@release/* delete"})
	mustIntegrationGit(t, cloneDir, gitEnv, "push", "origin", "HEAD:refs/heads/release/v1")
	mustIntegrationGit(t, cloneDir, gitEnv, "push", "origin", "--delete", "release/v1")

	// 3. Immutable tag create succeeds; tag update and tag delete fail without options.
	if out, err := runIntegrationGit(cloneDir, gitEnv, "push", "origin", "HEAD:refs/tags/v1.0.0"); err == nil {
		t.Fatalf("tag push without tag grant unexpectedly succeeded:\n%s", out)
	}
	grantPairs(map[string]string{"permission": "github:contents:write", "target": repoSlug + "@tag:v*"})
	mustIntegrationGit(t, cloneDir, gitEnv, "push", "origin", "HEAD:refs/tags/v1.0.0")
	// Add a second commit so updating v1.0.0 moves the tag to a different OID.
	if err := os.WriteFile(filepath.Join(cloneDir, "feature2.txt"), []byte("feature2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustIntegrationGit(t, cloneDir, nil, "add", "feature2.txt")
	mustIntegrationGit(t, cloneDir, nil, "commit", "-m", "Add feature 2")
	if out, err := runIntegrationGit(cloneDir, gitEnv, "push", "--force", "origin", "HEAD:refs/tags/v1.0.0"); err == nil {
		t.Fatalf("immutable tag update unexpectedly succeeded:\n%s", out)
	}
	if out, err := runIntegrationGit(cloneDir, gitEnv, "push", "origin", ":refs/tags/v1.0.0"); err == nil {
		t.Fatalf("tag delete without delete option unexpectedly succeeded:\n%s", out)
	}

	// 4. Tag create + update succeeds when update option is granted; delete still fails.
	grantPairs(map[string]string{"permission": "github:contents:write", "target": repoSlug + "@tag:mutable-* update"})
	mustIntegrationGit(t, cloneDir, gitEnv, "push", "origin", "HEAD~1:refs/tags/mutable-1")
	mustIntegrationGit(t, cloneDir, gitEnv, "push", "--force", "origin", "HEAD:refs/tags/mutable-1")
	if out, err := runIntegrationGit(cloneDir, gitEnv, "push", "origin", ":refs/tags/mutable-1"); err == nil {
		t.Fatalf("tag delete without delete option unexpectedly succeeded:\n%s", out)
	}
	_ = up
}
