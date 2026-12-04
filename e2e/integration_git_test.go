//go:build e2e

package e2e_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

type integrationGit struct {
	owner, host integrationKey
	bare, head  string
}

func startIntegrationGit(t *testing.T, f *integration) *integrationGit {
	t.Helper()
	tmp := t.TempDir()
	g := &integrationGit{
		owner: makeIntegrationKey(t), host: makeIntegrationKey(t),
		bare: filepath.Join(tmp, "upstream.git"),
	}
	f.private = append(f.private, g.owner.private, g.host.private)
	g.must(t, f, "", nil, "init", "--bare", "-b", "main", g.bare)
	seed := filepath.Join(tmp, "seed")
	g.must(t, f, "", nil, "init", "-b", "main", seed)
	g.must(t, f, seed, nil, "-c", "user.name=Fixture Owner", "-c", "user.email="+signingIdentity,
		"commit", "--allow-empty", "-m", "Seed repository")
	g.must(t, f, seed, nil, "push", g.bare, "HEAD:refs/heads/main")
	g.head = strings.TrimSpace(g.must(t, f, g.bare, nil, "rev-parse", "HEAD"))

	addr := integrationEnv(t, "INTEGRATION_GIT_LISTEN")
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if meta.User() != "git" || !bytes.Equal(key.Marshal(), g.owner.signer.PublicKey().Marshal()) {
			return nil, fmt.Errorf("unrecognized fixture key")
		}
		return nil, nil
	}}
	cfg.AddHostKey(g.host.signer)
	ctx, cancel := context.WithCancel(f.ctx)
	var workers sync.WaitGroup
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			workers.Go(func() { g.serve(ctx, raw, cfg) })
		}
	}()
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
		<-stopped
		workers.Wait()
	})
	return g
}

func (g *integrationGit) serve(ctx context.Context, raw net.Conn, cfg *ssh.ServerConfig) {
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	conn, channels, requests, err := ssh.NewServerConn(raw, cfg)
	if err != nil {
		return
	}
	defer conn.Close()
	go ssh.DiscardRequests(requests)
	for next := range channels {
		if next.ChannelType() != "session" {
			_ = next.Reject(ssh.UnknownChannelType, "session required")
			continue
		}
		ch, requests, err := next.Accept()
		if err != nil {
			return
		}
		g.serveGitCommand(ctx, ch, requests)
		return
	}
}

func (g *integrationGit) serveGitCommand(ctx context.Context, ch ssh.Channel, requests <-chan *ssh.Request) {
	defer ch.Close()
	for req := range requests {
		var payload struct{ Command string }
		if req.Type != "exec" || ssh.Unmarshal(req.Payload, &payload) != nil {
			_ = req.Reply(false, nil)
			continue
		}
		command, repo, _ := strings.Cut(payload.Command, " ")
		if (command != "git-upload-pack" && command != "git-receive-pack") || repo != "'"+integrationRepo+".git'" {
			_ = req.Reply(false, nil)
			return
		}
		cmd := exec.CommandContext(ctx, command, g.bare)
		cmd.Stdout, cmd.Stderr = ch, ch.Stderr()
		stdin, err := cmd.StdinPipe()
		if err != nil {
			_ = req.Reply(false, nil)
			return
		}
		if err := cmd.Start(); err != nil {
			_ = req.Reply(false, nil)
			return
		}
		_ = req.Reply(true, nil)
		go func() {
			_, _ = io.Copy(stdin, ch)
			_ = stdin.Close()
		}()
		exit := uint32(0)
		if err := cmd.Wait(); err != nil {
			exit = 1
		}
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{exit}))
		return
	}
}

func (g *integrationGit) command(f *integration, dir string, env []string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(f.ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0")
	cmd.Env = append(cmd.Env, env...)
	out, err := cmd.CombinedOutput()
	f.record(string(out))
	return string(out), err
}

func (g *integrationGit) must(t *testing.T, f *integration, dir string, env []string, args ...string) string {
	t.Helper()
	out, err := g.command(f, dir, env, args...)
	if err != nil {
		t.Fatalf("git %s: %v: %s", args[0], err, scrubSecrets(out, f.private...))
	}
	return out
}

const integrationGitRemote = "git@gateway.internal:" + integrationRepo + ".git"

func (g *integrationGit) check(t *testing.T, f *integration, s *integrationSession, allowed bool) {
	t.Helper()
	env := f.ssh.gitEnv(t, s.ssh)
	out, err := g.command(f, "", env, "ls-remote", integrationGitRemote, "refs/heads/main")
	if allowed {
		if err != nil || strings.TrimSpace(out) != g.head+"\trefs/heads/main" {
			t.Errorf("git fetch did not report upstream HEAD: %v: %s", err, scrubSecrets(out, f.private...))
		}
	} else if err == nil || strings.Contains(out, g.head) {
		t.Error("git exposed repository refs without a live grant")
	}
}

func (g *integrationGit) pushSignedCommit(t *testing.T, f *integration, s *integrationSession) {
	t.Helper()
	env := f.ssh.gitEnv(t, s.ssh)
	dir := filepath.Join(t.TempDir(), "clone")
	g.must(t, f, "", env, "clone", integrationGitRemote, dir)
	branch := "agent/" + s.id + "/integration"
	g.must(t, f, dir, env, "checkout", "-b", branch)
	script, err := filepath.Abs("../scripts/gw-ssh-sign")
	if err != nil {
		t.Fatal(err)
	}
	if pub := f.capabilities(t, s).SigningPublicKey; strings.TrimSpace(pub) != f.ssh.signing.public {
		t.Fatal("capabilities reported a different signing key")
	}
	for key, value := range map[string]string{
		"user.name": "Fixture Owner", "user.email": signingIdentity,
		"gpg.format": "ssh", "gpg.ssh.program": script,
		"user.signingkey":            "key::" + f.ssh.signing.public,
		"gpg.ssh.allowedSignersFile": f.ssh.allowedSigners(t),
	} {
		g.must(t, f, dir, env, "config", key, value)
	}
	g.must(t, f, dir, env, "commit", "-S", "--allow-empty", "-m", "Signed integration commit")
	g.must(t, f, dir, env, "verify-commit", "HEAD")
	g.must(t, f, dir, env, "push", "origin", branch)
	want := g.must(t, f, dir, env, "rev-parse", "HEAD")
	if got := g.must(t, f, g.bare, nil, "rev-parse", "refs/heads/"+branch); got != want {
		t.Error("signed commit did not land in the upstream repository")
	}
}
