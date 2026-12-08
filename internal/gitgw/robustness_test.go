package gitgw

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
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

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
	"github.com/rot256/agent-oidc-gateway/internal/gitgw/gitpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

func testHelperBinary(t testing.TB) string {
	t.Helper()
	testBin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	wrapper := filepath.Join(t.TempDir(), "gitgw-helper")
	coverLine := ""
	if coverDir := os.Getenv("GOCOVERDIR"); coverDir != "" {
		coverLine = fmt.Sprintf("export GOCOVERDIR='%s'\n", strings.ReplaceAll(coverDir, "'", `'\''`))
	}
	script := fmt.Sprintf("#!/bin/sh\n%sGORACE=atexit_sleep_ms=0 exec '%s' \"$@\"\n",
		coverLine, strings.ReplaceAll(testBin, "'", `'\''`))
	if err := os.WriteFile(wrapper, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return wrapper
}

type customUpstreamSessionFunc func(rawConn net.Conn, sc *ssh.ServerConn, ch ssh.Channel, command string)

type customSSHUpstream struct {
	addr     string
	hostKey  string
	ownerPEM string
	ln       net.Listener
	wg       sync.WaitGroup
}

func startCustomSSHUpstream(t *testing.T, onExec customUpstreamSessionFunc) *customSSHUpstream {
	t.Helper()
	hostSigner, _ := genEd25519(t)
	ownerSigner, ownerPEM := genEd25519(t)
	ownerPub := ownerSigner.PublicKey().Marshal()

	cfg := &ssh.ServerConfig{
		Config: ssh.Config{KeyExchanges: []string{"curve25519-sha256"}},
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(key.Marshal(), ownerPub) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("unknown key")
		},
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	u := &customSSHUpstream{
		addr:     ln.Addr().String(),
		hostKey:  strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hostSigner.PublicKey()))),
		ownerPEM: ownerPEM,
		ln:       ln,
	}
	u.wg.Add(1)
	go func() {
		defer u.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			u.wg.Add(1)
			go func(rawConn net.Conn) {
				defer u.wg.Done()
				defer rawConn.Close()
				sc, chans, reqs, err := ssh.NewServerConn(rawConn, cfg)
				if err != nil {
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					if nc.ChannelType() != "session" {
						_ = nc.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, chReqs, err := nc.Accept()
					if err != nil {
						continue
					}
					u.wg.Add(1)
					go func() {
						defer u.wg.Done()
						defer ch.Close()
						for req := range chReqs {
							switch req.Type {
							case "env":
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
							case "exec":
								var p struct{ Command string }
								if ssh.Unmarshal(req.Payload, &p) != nil {
									if req.WantReply {
										_ = req.Reply(false, nil)
									}
									continue
								}
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
								onExec(rawConn, sc, ch, p.Command)
								return
							default:
								if req.WantReply {
									_ = req.Reply(false, nil)
								}
							}
						}
					}()
				}
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		u.wg.Wait()
	})
	return u
}

func exitSignalPayload(sig string) []byte {
	return ssh.Marshal(struct {
		Signal     string
		CoreDumped bool
		Error      string
		Lang       string
	}{
		Signal: sig,
	})
}

func validUploadPackBanner() []byte {
	const oid = "0123456789abcdef0123456789abcdef01234567"
	first := oid + " HEAD\x00symref=HEAD:refs/heads/main\n"
	second := oid + " refs/heads/main\n"
	return []byte(pktLine(first) + pktLine(second) + "0000")
}

func TestUpstreamSSHShimFailsClosedOnMissingOrSignalExit(t *testing.T) {
	helperBin := testHelperBinary(t)
	const expectedCmd = "git-upload-pack 'acme/widgets.git'"

	cases := []struct {
		name   string
		onExec customUpstreamSessionFunc
	}{
		{
			name: "signal_killed_exit_signal_only",
			onExec: func(_ net.Conn, sc *ssh.ServerConn, ch ssh.Channel, _ string) {
				_, _ = ch.Write(validUploadPackBanner())
				_ = ch.CloseWrite()
				_, _ = ch.SendRequest("exit-signal", false, exitSignalPayload("KILL"))
				_ = ch.Close()
				_ = sc.Close()
			},
		},
		{
			name: "exit_status_zero_then_exit_signal",
			onExec: func(_ net.Conn, sc *ssh.ServerConn, ch ssh.Channel, _ string) {
				_, _ = ch.Write(validUploadPackBanner())
				_ = ch.CloseWrite()
				var zero [4]byte
				_, _ = ch.SendRequest("exit-status", false, zero[:])
				_, _ = ch.SendRequest("exit-signal", false, exitSignalPayload("TERM"))
				_ = ch.Close()
				_ = sc.Close()
			},
		},
		{
			name: "abrupt_channel_eof_without_exit_status",
			onExec: func(_ net.Conn, sc *ssh.ServerConn, ch ssh.Channel, _ string) {
				_, _ = ch.Write(validUploadPackBanner())
				_ = ch.CloseWrite()
				_ = ch.Close()
				_ = sc.Close()
			},
		},
		{
			name: "abrupt_tcp_drop_mid_stream",
			onExec: func(rawConn net.Conn, _ *ssh.ServerConn, ch ssh.Channel, _ string) {
				_, _ = ch.Write(validUploadPackBanner()[:20])
				_ = rawConn.Close()
			},
		},
		{
			name: "exit_status_256_does_not_wrap_to_zero",
			onExec: func(_ net.Conn, sc *ssh.ServerConn, ch ssh.Channel, _ string) {
				_, _ = ch.Write(validUploadPackBanner())
				_ = ch.CloseWrite()
				var code [4]byte
				binary.BigEndian.PutUint32(code[:], 256)
				_, _ = ch.SendRequest("exit-status", false, code[:])
				_ = ch.Close()
				_ = sc.Close()
			},
		},
		{
			name: "malformed_exit_status_payload",
			onExec: func(_ net.Conn, sc *ssh.ServerConn, ch ssh.Channel, _ string) {
				_, _ = ch.Write(validUploadPackBanner())
				_ = ch.CloseWrite()
				_, _ = ch.SendRequest("exit-status", false, []byte{0, 0})
				_ = ch.Close()
				_ = sc.Close()
			},
		},
		{
			name: "exit_status_zero_masked_by_tcp_reset",
			onExec: func(rawConn net.Conn, _ *ssh.ServerConn, ch ssh.Channel, _ string) {
				_, _ = ch.Write(validUploadPackBanner()[:20])
				var zero [4]byte
				// Wait for the gateway to receive and reply to exit-status=0 before
				// resetting the TCP connection so ordering is deterministic.
				_, _ = ch.SendRequest("exit-status", true, zero[:])
				if tcpConn, ok := rawConn.(*net.TCPConn); ok {
					_ = tcpConn.SetLinger(0)
				}
				_ = rawConn.Close()
			},
		},
		{
			name: "exit_status_zero_then_tcp_eof_without_channel_eof_or_close",
			onExec: func(rawConn net.Conn, _ *ssh.ServerConn, ch ssh.Channel, _ string) {
				_, _ = ch.Write(validUploadPackBanner()[:20])
				var zero [4]byte
				// Orderly TCP FIN after exit-status=0 without SSH_MSG_CHANNEL_EOF
				// or SSH_MSG_CHANNEL_CLOSE must still fail closed (255).
				_, _ = ch.SendRequest("exit-status", true, zero[:])
				if tcpConn, ok := rawConn.(*net.TCPConn); ok {
					_ = tcpConn.CloseWrite()
				} else {
					_ = rawConn.Close()
				}
			},
		},
		{
			name: "channel_eof_and_exit_status_zero_then_tcp_eof_without_channel_close",
			onExec: func(rawConn net.Conn, _ *ssh.ServerConn, ch ssh.Channel, _ string) {
				_, _ = ch.Write(validUploadPackBanner())
				_ = ch.CloseWrite()
				var zero [4]byte
				_, _ = ch.SendRequest("exit-status", true, zero[:])
				if tcpConn, ok := rawConn.(*net.TCPConn); ok {
					_ = tcpConn.CloseWrite()
				} else {
					_ = rawConn.Close()
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			up := startCustomSSHUpstream(t, tc.onExec)
			h, err := New(Config{
				DataDir:      t.TempDir(),
				SSHKeyPEM:    up.ownerPEM,
				UpstreamAddr: up.addr,
				HostKeys:     []string{up.hostKey},
				BinaryPath:   helperBin,
			}, newConcAuth(t, "alice"), auditlog.New(io.Discard, 50))
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			t.Cleanup(func() { _ = h.Close() })

			// 1. Direct SSH shim invocation must exit 255 (never 0).
			var shimExit int
			err = h.withUpstreamSSH(t.Context(), expectedCmd, func(sockPath, token string) error {
				cmd := exec.CommandContext(t.Context(), h.sshShimPath, "git@upstream.invalid", expectedCmd)
				cmd.Env = h.cleanGitEnv(h.upstreamSSHEnv(sockPath, token)...)
				cmd.Stdin = strings.NewReader("0000")
				runErr := cmd.Run()
				if runErr == nil {
					shimExit = 0
					return nil
				}
				var exitErr *exec.ExitError
				if errors.As(runErr, &exitErr) {
					shimExit = exitErr.ExitCode()
				} else {
					shimExit = -1
				}
				return runErr
			})
			if err == nil || shimExit != 255 {
				t.Fatalf("shim exit = %d, err = %v; want exit 255", shimExit, err)
			}

			// 2. End-to-end mirror refresh must fail closed despite valid banner output.
			entry := h.repoEntry(4242)
			entry.mu.Lock()
			_, _, refreshErr := h.ensureAndRefreshMirrorLocked(t.Context(), 4242, "acme", "widgets")
			entry.mu.Unlock()
			if refreshErr == nil {
				t.Fatal("ensureAndRefreshMirrorLocked unexpectedly succeeded without valid exit-status")
			}
		})
	}
}

func TestTailBufferSlidingWindowAndBounds(t *testing.T) {
	const limit = 128
	tb := newTailBuffer(limit)
	if got := tb.String(); got != "" {
		t.Fatalf("empty tailBuffer = %q, want empty", got)
	}

	_, _ = tb.Write([]byte("exact-small"))
	if got := tb.String(); got != "exact-small" {
		t.Fatalf("small write = %q, want %q", got, "exact-small")
	}

	// Stream 1 MiB across varying prime chunk sizes and verify exact tail + fixed cap.
	tb = newTailBuffer(limit)
	const total = 1 << 20
	stream := make([]byte, total)
	for i := range stream {
		stream[i] = byte('a' + (i % 26))
	}
	chunkSizes := []int{1, 3, 7, 19, 64, 127, 128, 129, 509, 4096}
	pos := 0
	step := 0
	for pos < len(stream) {
		cs := chunkSizes[step%len(chunkSizes)]
		step++
		end := min(pos+cs, len(stream))
		n, err := tb.Write(stream[pos:end])
		if err != nil || n != end-pos {
			t.Fatalf("Write(%d): n=%d err=%v", end-pos, n, err)
		}
		pos = end
	}
	if cap(tb.buf) != limit {
		t.Fatalf("tailBuffer internal cap = %d, want %d", cap(tb.buf), limit)
	}
	want := diagTruncatedPrefix + string(stream[len(stream)-limit:])
	if got := tb.String(); got != want {
		t.Fatalf("truncated tail mismatch:\ngot:  %q\nwant: %q", got, want)
	}
}

func TestUpstreamHugeStderrBoundedAndPreservesErrorTail(t *testing.T) {
	helperBin := testHelperBinary(t)
	const (
		spamBytes    = 4 << 20 // 4 MiB of stderr diagnostics
		finalMarker  = "FINAL_UPSTREAM_FAILURE: storage offline\n"
		uploadBanner = true
	)
	_ = uploadBanner

	// 1. Failing upstream after 4 MiB stderr spam: error keeps truncated tail and stays bounded.
	t.Run("huge_stderr_on_failure_keeps_bounded_tail", func(t *testing.T) {
		var callCount int
		var mu sync.Mutex
		up := startCustomSSHUpstream(t, func(_ net.Conn, sc *ssh.ServerConn, ch ssh.Channel, _ string) {
			mu.Lock()
			callCount++
			call := callCount
			mu.Unlock()

			// Call 1: fail during ls-remote (exercises runGitStdoutLimited stderr tail).
			// Call 2 succeeds ls-remote; Call 3 fails during git fetch (exercises runGitCombined tail).
			if call == 2 {
				_, _ = ch.Write(validUploadPackBanner())
				_, _ = io.Copy(io.Discard, ch)
				_ = ch.CloseWrite()
				var zero [4]byte
				_, _ = ch.SendRequest("exit-status", false, zero[:])
				_ = ch.Close()
				return
			}

			chunk := bytes.Repeat([]byte("remote: noisy upstream diagnostic line 0123456789abcdef\n"), 512)
			written := 0
			for written < spamBytes {
				n, err := ch.Stderr().Write(chunk)
				written += n
				if err != nil {
					break
				}
			}
			_, _ = ch.Stderr().Write([]byte(finalMarker))
			_ = ch.CloseWrite()
			var one [4]byte
			binary.BigEndian.PutUint32(one[:], 1)
			_, _ = ch.SendRequest("exit-status", false, one[:])
			_ = ch.Close()
		})

		h, err := New(Config{
			DataDir:      t.TempDir(),
			SSHKeyPEM:    up.ownerPEM,
			UpstreamAddr: up.addr,
			HostKeys:     []string{up.hostKey},
			BinaryPath:   helperBin,
		}, newConcAuth(t, "alice"), auditlog.New(io.Discard, 50))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		t.Cleanup(func() { _ = h.Close() })

		for _, phase := range []string{"ls_remote_stderr", "fetch_combined_stderr"} {
			entry := h.repoEntry(5150)
			entry.mu.Lock()
			_, _, refreshErr := h.ensureAndRefreshMirrorLocked(t.Context(), 5150, "acme", "widgets")
			entry.mu.Unlock()
			if refreshErr == nil {
				t.Fatalf("%s: expected error, got nil", phase)
			}
			msg := refreshErr.Error()
			if len(msg) > defaultGitDiagBytes+1024 {
				t.Fatalf("%s: error message was not bounded: len=%d", phase, len(msg))
			}
			if !strings.Contains(msg, "... [truncated]") {
				t.Fatalf("%s: expected truncation marker in error, got: %q", phase, msg)
			}
			if !strings.Contains(msg, strings.TrimSpace(finalMarker)) {
				t.Fatalf("%s: expected trailing error marker %q in: %q", phase, strings.TrimSpace(finalMarker), msg)
			}
		}
	})

	// 2. Successful upstream fetch emitting 4 MiB of stderr noise must drain cleanly without hanging.
	t.Run("huge_stderr_on_success_drains_without_blocking", func(t *testing.T) {
		srcDir := t.TempDir()
		srcBare := filepath.Join(srcDir, "acme", "widgets.git")
		if err := os.MkdirAll(filepath.Dir(srcBare), 0o700); err != nil {
			t.Fatal(err)
		}
		concGitMust(t, "", "init", "--quiet", "--bare", "-b", "main", srcBare)
		work := filepath.Join(t.TempDir(), "seed")
		concGitMust(t, "", "init", "--quiet", "-b", "main", work)
		concGitMust(t, work, "config", "user.name", "Owner")
		concGitMust(t, work, "config", "user.email", "owner@example.com")
		if err := os.WriteFile(filepath.Join(work, "hello.txt"), []byte("hello\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		concGitMust(t, work, "add", "hello.txt")
		concGitMust(t, work, "commit", "-m", "seed")
		wantOID := strings.TrimSpace(concGitMust(t, work, "rev-parse", "HEAD"))
		concGitMust(t, work, "push", "--quiet", srcBare, "HEAD:refs/heads/main")

		up := startCustomSSHUpstream(t, func(_ net.Conn, sc *ssh.ServerConn, ch ssh.Channel, _ string) {
			chunk := bytes.Repeat([]byte("remote: progress line 0123456789abcdef0123456789abcdef\n"), 512)
			var spamWG sync.WaitGroup
			spamWG.Add(1)
			go func() {
				defer spamWG.Done()
				written := 0
				for written < spamBytes {
					n, err := ch.Stderr().Write(chunk)
					written += n
					if err != nil {
						return
					}
				}
			}()

			cmd := exec.Command("git", "upload-pack", srcBare)
			cmd.Env = concGitEnv()
			stdin, _ := cmd.StdinPipe()
			stdout, _ := cmd.StdoutPipe()
			if err := cmd.Start(); err != nil {
				spamWG.Wait()
				return
			}
			go func() {
				_, _ = io.Copy(stdin, ch)
				_ = stdin.Close()
			}()
			_, _ = io.Copy(ch, stdout)
			code := uint32(0)
			if err := cmd.Wait(); err != nil {
				code = 1
			}
			spamWG.Wait()
			_ = ch.CloseWrite()
			var buf [4]byte
			binary.BigEndian.PutUint32(buf[:], code)
			_, _ = ch.SendRequest("exit-status", false, buf[:])
			_ = ch.Close()
		})

		h, err := New(Config{
			DataDir:      t.TempDir(),
			SSHKeyPEM:    up.ownerPEM,
			UpstreamAddr: up.addr,
			HostKeys:     []string{up.hostKey},
			BinaryPath:   helperBin,
		}, newConcAuth(t, "alice"), auditlog.New(io.Discard, 50))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		t.Cleanup(func() { _ = h.Close() })

		entry := h.repoEntry(5151)
		entry.mu.Lock()
		_, head, refreshErr := h.ensureAndRefreshMirrorLocked(t.Context(), 5151, "acme", "widgets")
		entry.mu.Unlock()
		if refreshErr != nil {
			t.Fatalf("refresh with noisy stderr failed: %v", refreshErr)
		}
		if head.oid != wantOID {
			t.Fatalf("head.oid = %q, want %q", head.oid, wantOID)
		}
	})
}

func TestOversizedGitStdoutAndRefSnapshotCanceled(t *testing.T) {
	helperBin := testHelperBinary(t)

	t.Run("oversized_ls_remote_stdout_cancels_subprocess", func(t *testing.T) {
		up := startCustomSSHUpstream(t, func(_ net.Conn, sc *ssh.ServerConn, ch ssh.Channel, _ string) {
			const oid = "0123456789abcdef0123456789abcdef01234567"
			_, _ = ch.Write([]byte(pktLine(oid + " HEAD\x00symref=HEAD:refs/heads/main\n")))
			// Stream fake advertised refs indefinitely until the gateway kills git.
			for i := 0; i < 200_000; i++ {
				line := fmt.Sprintf("%s refs/heads/spam-%06d\n", oid, i)
				if _, err := ch.Write([]byte(pktLine(line))); err != nil {
					break
				}
			}
			_ = ch.Close()
			_ = sc.Close()
		})

		h, err := New(Config{
			DataDir:      t.TempDir(),
			SSHKeyPEM:    up.ownerPEM,
			UpstreamAddr: up.addr,
			HostKeys:     []string{up.hostKey},
			BinaryPath:   helperBin,
		}, newConcAuth(t, "alice"), auditlog.New(io.Discard, 50))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		h.maxRefSnapshotBytes = 8 << 10
		h.maxLSRemoteBytes = 4 << 10
		t.Cleanup(func() { _ = h.Close() })

		entry := h.repoEntry(6161)
		entry.mu.Lock()
		_, _, refreshErr := h.ensureAndRefreshMirrorLocked(t.Context(), 6161, "acme", "widgets")
		entry.mu.Unlock()
		if !errors.Is(refreshErr, errOutputLimitExceeded) {
			t.Fatalf("refreshErr = %v, want errOutputLimitExceeded", refreshErr)
		}
	})

	t.Run("run_git_stdout_limited_cancels_subprocess_on_overflow", func(t *testing.T) {
		e := newConcEnv(t, "alice")
		for i := 0; i < 10; i++ {
			concGitMust(t, e.upRepo, "update-ref", fmt.Sprintf("refs/heads/over-%d", i), e.mainOID)
		}
		args := append(e.h.baseGitArgs(false), "-C", e.upRepo, "for-each-ref")
		_, err := e.h.runGitStdoutLimited(t.Context(), 64, args, nil)
		if !errors.Is(err, errOutputLimitExceeded) {
			t.Fatalf("runGitStdoutLimited err = %v, want errOutputLimitExceeded", err)
		}
	})

	t.Run("ref_snapshot_record_and_byte_limits_enforced", func(t *testing.T) {
		e := newConcEnv(t, "alice")
		for i := 0; i < 6; i++ {
			concGitMust(t, e.upRepo, "update-ref", fmt.Sprintf("refs/heads/b-%d", i), e.mainOID)
		}
		if out, err := e.lsRemote("alice"); err != nil {
			t.Fatalf("populate mirror: %v\n%s", err, out)
		}
		mp := e.h.mirrorPath(42)
		// Locate actual populated mirror directory.
		entries, err := os.ReadDir(e.h.mirrorsDir)
		if err != nil {
			t.Fatal(err)
		}
		for _, ent := range entries {
			if strings.HasSuffix(ent.Name(), ".git") {
				mp = filepath.Join(e.h.mirrorsDir, ent.Name())
				break
			}
		}

		e.h.maxRefSnapshotRecords = 3
		if _, err := e.h.snapshotMirrorRefs(t.Context(), mp); err == nil || !strings.Contains(err.Error(), "exceeded 3 ref limit") {
			t.Fatalf("record limit err = %v, want exceeded 3 ref limit", err)
		}
		e.h.maxRefSnapshotRecords = 0

		e.h.maxRefSnapshotBytes = 100
		if _, err := e.h.snapshotMirrorRefs(t.Context(), mp); err == nil || !strings.Contains(err.Error(), "exceeded 100-byte limit") {
			t.Fatalf("byte limit err = %v, want exceeded 100-byte limit", err)
		}
	})
}

func makeInstrumentedGitWrapper(t *testing.T) (wrapperPath, logPath, controlDir string) {
	t.Helper()
	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	controlDir = t.TempDir()
	logPath = filepath.Join(controlDir, "git-subcommands.log")
	wrapperPath = filepath.Join(controlDir, "git-wrap")
	script := fmt.Sprintf(`#!/bin/sh
REAL_GIT='%s'
LOG_FILE='%s'
CTRL_DIR='%s'
sub=""
prev_c=0
for arg in "$@"; do
  if [ "$prev_c" = "1" ]; then
    prev_c=0
    continue
  fi
  case "$arg" in
    -c|-C) prev_c=1 ;;
    -*) ;;
    *) sub="$arg"; break ;;
  esac
done
printf '%%s\n' "$sub" >> "$LOG_FILE"
if [ "$sub" = "prune" ] && [ -f "$CTRL_DIR/prune_sleep" ]; then
  sleep "$(cat "$CTRL_DIR/prune_sleep")"
fi
if [ "$sub" = "gc" ] && [ -f "$CTRL_DIR/gc_sleep" ]; then
  sleep "$(cat "$CTRL_DIR/gc_sleep")"
fi
exec "$REAL_GIT" "$@"
`, strings.ReplaceAll(realGit, "'", `'\''`),
		strings.ReplaceAll(logPath, "'", `'\''`),
		strings.ReplaceAll(controlDir, "'", `'\''`))
	if err := os.WriteFile(wrapperPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return wrapperPath, logPath, controlDir
}

func readSubcommandCounts(t *testing.T, logPath string) (prunes, gcs int) {
	t.Helper()
	raw, err := os.ReadFile(logPath)
	if errors.Is(err, os.ErrNotExist) {
		return 0, 0
	}
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		switch strings.TrimSpace(line) {
		case "prune":
			prunes++
		case "gc":
			gcs++
		}
	}
	return prunes, gcs
}

func setConcHandler(e *concEnv, fn func(*Handler)) {
	e.assertHandlersReturned()
	next := *e.h
	fn(&next)
	e.h = &next
	e.bridge.setHandler(&next)
}

func TestPostPushPruneDecoupledFromDialTimeoutAndSlowGC(t *testing.T) {
	gitWrap, logPath, ctrlDir := makeInstrumentedGitWrapper(t)
	var auditBuf bytes.Buffer
	var auditMu sync.Mutex
	safeLogWriter := writerFunc(func(p []byte) (int, error) {
		auditMu.Lock()
		defer auditMu.Unlock()
		return auditBuf.Write(p)
	})

	repoID := githubrepo.ID(concOwner + "/" + concRepo)
	auth := newConcAuth(t, "alice")
	e := newConcEnvWithAuthorizer(t, githubpolicy.PushPolicy{ForceOwnPrefix: true}, auth, func(cfg *Config) {
		cfg.GitBin = gitWrap
		cfg.DialTimeout = 120 * time.Millisecond
		cfg.PruneTimeout = 3 * time.Second
		cfg.GCTimeout = 250 * time.Millisecond
	})
	setConcHandler(e, func(h *Handler) {
		h.log = auditlog.New(safeLogWriter, 200)
	})

	// 1. Routine push uses cheap `git prune`, never `git gc`, and succeeds even
	//    when prune takes longer (250ms) than DialTimeout (120ms).
	if err := os.WriteFile(filepath.Join(ctrlDir, "prune_sleep"), []byte("0.25"), 0o600); err != nil {
		t.Fatal(err)
	}
	branch := concRef("alice", "routine")
	c1 := e.commit(e.mainOID, "routine commit 1")
	if out, err := e.push("alice", c1, branch); err != nil {
		t.Fatalf("routine push failed despite PruneTimeout > prune_sleep: %v\n%s", err, out)
	}
	_ = os.Remove(filepath.Join(ctrlDir, "prune_sleep"))

	prunes, gcs := readSubcommandCounts(t, logPath)
	if prunes != 1 || gcs != 0 {
		t.Fatalf("after routine push: prunes=%d gcs=%d, want prunes=1 gcs=0", prunes, gcs)
	}
	if _, err := os.Stat(e.h.dirtyMarkerPath(repoID)); !os.IsNotExist(err) {
		t.Fatalf("dirty marker remained after routine push prune: %v", err)
	}

	// Fast-forward update also uses cheap `git prune`, not `git gc`.
	c2 := e.commit(c1, "routine commit 2")
	if out, err := e.push("alice", c2, branch); err != nil {
		t.Fatalf("fast-forward push failed: %v\n%s", err, out)
	}
	prunes, gcs = readSubcommandCounts(t, logPath)
	if prunes != 2 || gcs != 0 {
		t.Fatalf("after fast-forward push: prunes=%d gcs=%d, want prunes=2 gcs=0", prunes, gcs)
	}

	// 2. Failure injection: slow `git gc` on a force-push exceeds GCTimeout (250ms),
	//    is terminated promptly, logs git_mirror_prune_failed, and retains .needs-prune.
	if err := os.WriteFile(filepath.Join(ctrlDir, "gc_sleep"), []byte("3"), 0o600); err != nil {
		t.Fatal(err)
	}
	cRewrite := e.commit(e.mainOID, "rewritten branch tip")
	start := time.Now()
	out, err := concGit(e.local, e.clientEnv("alice"), "push", "--force", e.url(), cRewrite+":"+branch)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("force-push failed: %v\n%s", err, out)
	}
	if elapsed >= 2500*time.Millisecond {
		t.Fatalf("slow gc was not bounded by GCTimeout (elapsed=%v)", elapsed)
	}
	if _, err := os.Stat(e.h.dirtyMarkerPath(repoID)); err != nil {
		t.Fatalf("expected .needs-prune to stay set after timed-out gc: %v", err)
	}
	auditMu.Lock()
	logged := auditBuf.String()
	auditMu.Unlock()
	if !strings.Contains(logged, `"msg":"git_mirror_prune_failed"`) {
		t.Fatalf("expected git_mirror_prune_failed audit log, got:\n%s", logged)
	}

	// While slow gc persists, fetches fail closed because refresh gc also times out.
	if out, err := e.lsRemote("alice"); err == nil {
		t.Fatalf("fetch succeeded while mirror dirty and gc still timing out:\n%s", out)
	}

	// Once gc completes within GCTimeout, the next fetch runs full gc, clears
	// .needs-prune, and serves the repository cleanly.
	_ = os.Remove(filepath.Join(ctrlDir, "gc_sleep"))
	setConcHandler(e, func(h *Handler) {
		h.gcTimeout = 5 * time.Second
	})
	if out, err := e.lsRemote("alice"); err != nil {
		t.Fatalf("recovery fetch after slow gc cleared failed: %v\n%s", err, out)
	}
	if _, err := os.Stat(e.h.dirtyMarkerPath(repoID)); !os.IsNotExist(err) {
		t.Fatalf("dirty marker survived recovery gc: %v", err)
	}
	_, gcs = readSubcommandCounts(t, logPath)
	if gcs < 3 {
		t.Fatalf("expected full gc calls across force-push, failed refresh, and recovery refresh; got gcs=%d", gcs)
	}

	// 3. Packfile accumulation reaching fullGCPackLimit (>= 2 packs) triggers
	//    full gc to consolidate packs back to 1, after which routine pushes
	//    return to cheap `git prune`.
	e.assertHandlersReturned()
	mp := e.h.mirrorPath(repoID)
	extraBlob := strings.TrimSpace(concGitMust(t, mp, "hash-object", "-w", "--stdin"))
	_ = extraBlob
	packCmd := exec.CommandContext(t.Context(), "git", "-C", mp, "pack-objects", filepath.Join(mp, "objects", "pack", "extra"))
	packCmd.Stdin = strings.NewReader(e.mainOID + "\n")
	if out, err := packCmd.CombinedOutput(); err != nil {
		t.Fatalf("pack-objects extra pack: %v\n%s", err, string(out))
	}
	setConcHandler(e, func(h *Handler) {
		h.fullGCPackLimit = 2
	})
	beforePrunes, beforeGCs := readSubcommandCounts(t, logPath)
	c3 := e.commit(cRewrite, "routine commit triggering pack-limit gc")
	if out, err := e.push("alice", c3, branch); err != nil {
		t.Fatalf("pack-limit routine push failed: %v\n%s", err, out)
	}
	afterPrunes, afterGCs := readSubcommandCounts(t, logPath)
	if afterGCs != beforeGCs+1 || afterPrunes != beforePrunes+1 {
		// Refresh consolidated the 2 packs via 1 full gc, then post-push saw 1 pack and used 1 cheap prune.
		t.Fatalf("pack-limit push: prunes %d->%d, gcs %d->%d; want +1 prune, +1 gc", beforePrunes, afterPrunes, beforeGCs, afterGCs)
	}

	// 4. Loose-object accumulation reaching fullGCLooseLimit triggers periodic
	//    full gc to repack reachable loose objects so mirror tree walks stay cheap.
	setConcHandler(e, func(h *Handler) {
		h.fullGCPackLimit = defaultFullGCPackLimit
		h.fullGCLooseLimit = 2
	})
	beforePrunes, beforeGCs = readSubcommandCounts(t, logPath)
	c4 := e.commit(c3, "routine commit triggering loose-object limit gc")
	if out, err := e.push("alice", c4, branch); err != nil {
		t.Fatalf("loose-limit routine push failed: %v\n%s", err, out)
	}
	afterPrunes, afterGCs = readSubcommandCounts(t, logPath)
	if afterGCs < beforeGCs+1 {
		t.Fatalf("expected loose-object limit to trigger full gc: gcs %d->%d (prunes %d->%d)", beforeGCs, afterGCs, beforePrunes, afterPrunes)
	}
	if gotLoose := countLooseObjectsUpTo(filepath.Join(mp, "objects"), 10); gotLoose != 0 {
		t.Fatalf("expected 0 loose objects after loose-limit full gc, got %d", gotLoose)
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func randomIncompressibleBlob(t *testing.T, n int) []byte {
	t.Helper()
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	return buf
}

func commitBlobInRepo(t *testing.T, bareRepo, parentOID string, data []byte, msg string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "git", "-C", bareRepo, "hash-object", "-w", "--stdin")
	cmd.Stdin = bytes.NewReader(data)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("hash-object: %v\n%s", err, string(out))
	}
	blobOID := strings.TrimSpace(string(out))

	treeCmd := exec.CommandContext(t.Context(), "git", "-C", bareRepo, "mktree")
	treeCmd.Stdin = strings.NewReader(fmt.Sprintf("100644 blob %s\tpayload.bin\n", blobOID))
	treeOut, err := treeCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("mktree: %v\n%s", err, string(treeOut))
	}
	treeOID := strings.TrimSpace(string(treeOut))
	return strings.TrimSpace(concGitMust(t, bareRepo, "commit-tree", treeOID, "-p", parentOID, "-m", msg))
}

func runChunkedRawReceivePack(t *testing.T, h *Handler, sessionID string, stdinPayload []byte) (stdout, stderr []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	server, client := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.HandleExec(ctx, sshgw.GitExecRequest{
			SessionID: sessionID,
			Command:   "git-receive-pack '" + concOwner + "/" + concRepo + ".git'",
			Channel:   &frameChannel{conn: server},
		})
	}()

	var outBuf, errBuf bytes.Buffer
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		for {
			typ, payload, err := readFrame(client)
			if err != nil {
				return
			}
			switch typ {
			case frameStdout:
				outBuf.Write(payload)
			case frameStderr:
				errBuf.Write(payload)
			}
		}
	}()

	writeDone := make(chan struct{})
	go func() {
		defer close(writeDone)
		const chunkSize = 32 << 10
		for off := 0; off < len(stdinPayload); off += chunkSize {
			end := min(off+chunkSize, len(stdinPayload))
			if err := writeFrame(client, frameStdin, stdinPayload[off:end]); err != nil {
				return
			}
		}
		_ = writeFrame(client, frameStdinEOF, nil)
	}()

	<-done
	_ = client.Close()
	<-writeDone
	<-readDone
	return outBuf.Bytes(), errBuf.Bytes()
}

func TestMirrorDiskAndPackBudgetsEnforced(t *testing.T) {
	t.Run("startup_cleans_orphaned_init_dirs", func(t *testing.T) {
		dataDir := t.TempDir()
		staleInit := filepath.Join(dataDir, "mirrors-id", ".init-crashed")
		if err := os.MkdirAll(staleInit, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(staleInit, "orphan.pack"), make([]byte, 4096), 0o600); err != nil {
			t.Fatal(err)
		}

		up := startFakeUpstream(t)
		t.Cleanup(up.Close)
		h, err := New(Config{
			DataDir:      dataDir,
			SSHKeyPEM:    up.ownerPEM,
			UpstreamAddr: up.addr,
			HostKeys:     []string{up.hostKey},
			BinaryPath:   testHelperBinary(t),
		}, newConcAuth(t, "alice"), auditlog.New(io.Discard, 50))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		t.Cleanup(func() { _ = h.Close() })
		if _, err := os.Stat(staleInit); !os.IsNotExist(err) {
			t.Fatalf("stale .init-crashed survived Handler startup: %v", err)
		}
	})

	t.Run("push_exceeding_max_pack_size_rejected_with_clear_error", func(t *testing.T) {
		var logBuf bytes.Buffer
		var logMu sync.Mutex
		auth := newConcAuth(t, "alice")
		e := newConcEnvWithAuthorizer(t, githubpolicy.PushPolicy{}, auth, func(cfg *Config) {
			cfg.Limits = gitpolicy.LimitsConfig{
				MirrorDisk:     10 << 20,
				MirrorRepoDisk: 5 << 20,
				MaxPackSize:    64 << 10, // 64 KiB pack limit
			}
		})
		setConcHandler(e, func(h *Handler) {
			h.log = auditlog.New(writerFunc(func(p []byte) (int, error) {
				logMu.Lock()
				defer logMu.Unlock()
				return logBuf.Write(p)
			}), 200)
		})

		bigCommit := commitBlobInRepo(t, e.local, e.mainOID, randomIncompressibleBlob(t, 160<<10), "oversized push")
		branch := concRef("alice", "too-big")
		out, err := e.push("alice", bigCommit, branch)
		if err == nil {
			t.Fatalf("oversized push unexpectedly succeeded:\n%s", out)
		}
		if !strings.Contains(out, "git mirror disk budget") {
			t.Fatalf("missing clear budget error in push output:\n%s", out)
		}
		if refsOf(t, e.upRepo)[branch] != "" {
			t.Fatal("oversized push modified upstream")
		}
		logMu.Lock()
		logged := logBuf.String()
		logMu.Unlock()
		if !strings.Contains(logged, `"reason":"mirror_budget_exceeded"`) {
			t.Fatalf("expected mirror_budget_exceeded audit reason, got:\n%s", logged)
		}

		// Subsequent small push within budget still succeeds cleanly.
		smallCommit := e.commit(e.mainOID, "fits within pack budget")
		if out, err := e.push("alice", smallCommit, concRef("alice", "small-ok")); err != nil {
			t.Fatalf("small push after rejected oversized push failed: %v\n%s", err, out)
		}

		// Crafted receive-pack framing (0001 delim, 0002 response-end, or
		// unadvertised push-options capability) with an oversized pack between
		// MaxPackSize (64 KiB) and maxPreReceiveBytes (1 MiB) must still hit
		// mirror_budget_exceeded rather than falling back to receive_pack_rejected.
		objs := concGitMust(t, e.local, "rev-list", "--objects", bigCommit, "^"+e.mainOID)
		packCmd := exec.CommandContext(t.Context(), "git", "-C", e.local, "pack-objects", "--quiet", "--stdout")
		packCmd.Stdin = strings.NewReader(objs)
		bigPack, err := packCmd.Output()
		if err != nil {
			t.Fatalf("pack-objects: %v", err)
		}
		if len(bigPack) <= 64<<10 || len(bigPack) >= maxPreReceiveBytes {
			t.Fatalf("test pack size %d not in (64KiB, 1MiB)", len(bigPack))
		}
		zeroOID := strings.Repeat("0", 40)
		for _, tc := range []struct {
			name   string
			header string
		}{
			{
				name:   "delim_0001",
				header: pktLine(zeroOID+" "+bigCommit+" "+concRef("alice", "crafted-0001")+"\x00report-status\n") + "0001",
			},
			{
				name:   "response_end_0002",
				header: pktLine(zeroOID+" "+bigCommit+" "+concRef("alice", "crafted-0002")+"\x00report-status\n") + "0002",
			},
			{
				name:   "unadvertised_push_options",
				header: pktLine(zeroOID+" "+bigCommit+" "+concRef("alice", "crafted-pushopts")+"\x00report-status push-options\n") + "0000",
			},
		} {
			t.Run("crafted_"+tc.name, func(t *testing.T) {
				logMu.Lock()
				logBuf.Reset()
				logMu.Unlock()

				payload := append([]byte(tc.header), bigPack...)
				_, stderrOut := runChunkedRawReceivePack(t, e.h, "alice", payload)
				if !strings.Contains(string(stderrOut), "git mirror disk budget") {
					t.Fatalf("crafted %s missing gateway budget stderr, got:\n%s", tc.name, string(stderrOut))
				}
				logMu.Lock()
				entry := logBuf.String()
				logMu.Unlock()
				if !strings.Contains(entry, `"reason":"mirror_budget_exceeded"`) {
					t.Fatalf("crafted %s expected mirror_budget_exceeded audit reason, got:\n%s", tc.name, entry)
				}
			})
		}
	})

	t.Run("per_repo_and_aggregate_mirror_disk_budgets_refuse_further_growth", func(t *testing.T) {
		var logBuf bytes.Buffer
		var logMu sync.Mutex
		var liveLimitsMu sync.Mutex
		liveLimits := gitpolicy.LimitsConfig{
			MirrorDisk:     cfgval.ByteSize(500 << 10),
			MirrorRepoDisk: cfgval.ByteSize(350 << 10),
			MaxPackSize:    cfgval.ByteSize(350 << 10),
		}
		auth := newConcAuth(t, "alice")
		repoID := githubrepo.ID(concOwner + "/" + concRepo)
		e := newConcEnvWithAuthorizer(t, githubpolicy.PushPolicy{}, auth, func(cfg *Config) {
			cfg.Limits = liveLimits
			cfg.LiveLimits = func() gitpolicy.LimitsConfig {
				liveLimitsMu.Lock()
				defer liveLimitsMu.Unlock()
				return liveLimits
			}
		})
		setConcHandler(e, func(h *Handler) {
			h.log = auditlog.New(writerFunc(func(p []byte) (int, error) {
				logMu.Lock()
				defer logMu.Unlock()
				return logBuf.Write(p)
			}), 200)
		})

		// 1. Seed ~220 KiB incompressible commit on primary repo; initial fetch succeeds.
		seedCommit := commitBlobInRepo(t, e.local, e.mainOID, randomIncompressibleBlob(t, 220<<10), "repo1 base")
		concGitMust(t, e.local, "push", "--quiet", e.upRepo, seedCommit+":refs/heads/main")
		if out, err := e.lsRemote("alice"); err != nil {
			t.Fatalf("initial fetch within budget failed: %v\n%s", err, out)
		}

		// 2. Push another ~200 KiB to primary repo (would exceed 350 KiB per-repo budget):
		//    pre-receive hook measures usage and refuses without running compaction.
		overRepoCommit := commitBlobInRepo(t, e.local, seedCommit, randomIncompressibleBlob(t, 200<<10), "exceeds repo budget")
		out, err := e.push("alice", overRepoCommit, concRef("alice", "over-repo"))
		if err == nil || !strings.Contains(out, "git mirror disk budget") {
			t.Fatalf("push exceeding per-repo budget: err=%v\n%s", err, out)
		}
		if refsOf(t, e.upRepo)[concRef("alice", "over-repo")] != "" {
			t.Fatal("rejected over-budget push reached upstream")
		}

		// 3. Upstream grows primary repo past 350 KiB directly: the fetch that leaves
		//    the mirror over budget keeps the fetched state (no rollback), runs GC once,
		//    emits git_mirror_over_budget, and blocks further pushes and growth fetches.
		concGitMust(t, e.local, "push", "--quiet", e.upRepo, overRepoCommit+":refs/heads/upstream-huge")
		out, err = e.lsRemote("alice")
		if err != nil || !strings.Contains(out, overRepoCommit) {
			t.Fatalf("fetch crossing soft budget failed or dropped upstream state: err=%v\n%s", err, out)
		}
		mp := e.h.mirrorPath(repoID)
		if got := strings.TrimSpace(concGitMust(t, mp, "rev-parse", "refs/heads/upstream-huge")); got != overRepoCommit {
			t.Fatalf("mirror did not keep fetched upstream-huge tip: got %s, want %s", got, overRepoCommit)
		}
		logMu.Lock()
		logged := logBuf.String()
		logMu.Unlock()
		if !strings.Contains(logged, `"msg":"git_mirror_over_budget"`) {
			t.Fatalf("expected git_mirror_over_budget alert in audit log, got:\n%s", logged)
		}

		// Further pushes to the over-budget repo are refused immediately with a
		// remedy pointing to limits.mirror_repo_disk and limits.mirror_disk.
		tinyPushCommit := e.commit(seedCommit, "tiny push while over budget")
		out, err = e.push("alice", tinyPushCommit, concRef("alice", "blocked-while-over"))
		if err == nil || !strings.Contains(out, "git mirror disk budget exceeded") || !strings.Contains(out, "limits.mirror_repo_disk") || !strings.Contains(out, "limits.mirror_disk") {
			t.Fatalf("push to over-budget repo missing remedy: err=%v\n%s", err, out)
		}

		// Non-growing fetches still succeed while upstream has no new objects.
		if out, err := e.lsRemote("alice"); err != nil || !strings.Contains(out, overRepoCommit) {
			t.Fatalf("non-growing fetch on over-budget mirror failed: %v\n%s", err, out)
		}

		// When upstream adds new refs with missing objects while the mirror is
		// over budget, reads (ls-remote, clone, fetch) of upstream refs whose
		// tips already exist in the mirror continue to succeed without
		// downloading the new upstream objects, while locally satisfiable ref
		// aliases/deletions still apply.
		moreUpstream := e.commit(overRepoCommit, "more upstream growth while over budget")
		concGitMust(t, e.local, "push", "--quiet", e.upRepo, moreUpstream+":refs/heads/upstream-more")
		concGitMust(t, e.upRepo, "update-ref", "refs/heads/local-alias", seedCommit)

		out, err = e.lsRemote("alice")
		if err != nil {
			t.Fatalf("ls-remote on over-budget mirror after upstream growth failed: %v\n%s", err, out)
		}
		if !strings.Contains(out, seedCommit+"\trefs/heads/main") || !strings.Contains(out, seedCommit+"\trefs/heads/local-alias") {
			t.Fatalf("ls-remote did not serve existing main and local-alias tips:\n%s", out)
		}
		if strings.Contains(out, moreUpstream) {
			t.Fatalf("over-budget mirror unexpectedly advertised new upstream objects:\n%s", out)
		}
		if _, err := concGit(mp, nil, "cat-file", "-e", moreUpstream); err == nil {
			t.Fatalf("over-budget read downloaded new object %s", moreUpstream)
		}

		agentClone := filepath.Join(t.TempDir(), "alice-clone")
		if out, err := concGit("", e.clientEnv("alice"), "clone", "--quiet", e.url(), agentClone); err != nil {
			t.Fatalf("agent clone of over-budget mirror failed: %v\n%s", err, out)
		}
		if got := strings.TrimSpace(concGitMust(t, agentClone, "rev-parse", "HEAD")); got != seedCommit {
			t.Fatalf("agent clone HEAD = %s, want existing mirror tip %s", got, seedCommit)
		}
		if out, err := concGit(agentClone, e.clientEnv("alice"), "fetch", "--quiet", "origin"); err != nil {
			t.Fatalf("agent fetch of over-budget mirror failed: %v\n%s", err, out)
		}

		// Raising limits via live reload unblocks growth fetches and pushes.
		liveLimitsMu.Lock()
		liveLimits.MirrorDisk = cfgval.ByteSize(700 << 10)
		liveLimits.MirrorRepoDisk = cfgval.ByteSize(550 << 10)
		liveLimitsMu.Unlock()
		if out, err := e.lsRemote("alice"); err != nil || !strings.Contains(out, moreUpstream) {
			t.Fatalf("fetch after raising limits failed: %v\n%s", err, out)
		}

		// Lower limits back to 350 KiB / 500 KiB, then delete oversized upstream
		// branches while advancing main by another commit: the next read prunes
		// and GCs the mirror back under budget, clears overBudget automatically,
		// fetches the new main commit, and restores push capability without
		// manual operator action.
		liveLimitsMu.Lock()
		liveLimits.MirrorDisk = cfgval.ByteSize(500 << 10)
		liveLimits.MirrorRepoDisk = cfgval.ByteSize(350 << 10)
		liveLimitsMu.Unlock()
		concGitMust(t, e.upRepo, "update-ref", "-d", "refs/heads/upstream-more")
		concGitMust(t, e.upRepo, "update-ref", "-d", "refs/heads/upstream-huge")
		afterShrinkMain := e.commit(seedCommit, "main commit after upstream shrank")
		concGitMust(t, e.local, "push", "--quiet", e.upRepo, afterShrinkMain+":refs/heads/main")
		if out, err := concGit(agentClone, e.clientEnv("alice"), "fetch", "--quiet", "origin"); err != nil {
			t.Fatalf("agent fetch after upstream shrank failed: %v\n%s", err, out)
		}
		if got := strings.TrimSpace(concGitMust(t, agentClone, "rev-parse", "origin/main")); got != afterShrinkMain {
			t.Fatalf("origin/main after shrink recovery = %s, want %s", got, afterShrinkMain)
		}
		recoveredPushCommit := e.commit(afterShrinkMain, "push after mirror shrank")
		if out, err := e.push("alice", recoveredPushCommit, concRef("alice", "recovered-push")); err != nil {
			t.Fatalf("push after mirror shrank back under budget failed: %v\n%s", err, out)
		}

		// 4. Second repository with ~310 KiB fits per-repo (< 350 KiB) and pushes
		//    aggregate usage (~220 + 310 = 530 KiB) past MirrorDisk (500 KiB):
		//    its initial fetch keeps the mirror and alerts, after which new repo
		//    mirrors (repo3) and further pushes across repos are refused.
		repo2Name := concRepo + "-second"
		upRepo2 := filepath.Join(e.up.reposDir, concOwner, repo2Name+".git")
		concGitMust(t, "", "init", "--quiet", "--bare", "-b", "main", upRepo2)
		repo2Commit := commitBlobInRepo(t, e.local, e.mainOID, randomIncompressibleBlob(t, 310<<10), "repo2 base")
		concGitMust(t, e.local, "push", "--quiet", upRepo2, repo2Commit+":refs/heads/main")

		repo2URL := "git@gateway.invalid:" + concOwner + "/" + repo2Name + ".git"
		if out, err := concGit("", e.clientEnv("alice"), "ls-remote", repo2URL); err != nil || !strings.Contains(out, repo2Commit) {
			t.Fatalf("repo2 initial fetch crossing aggregate soft bound failed: %v\n%s", err, out)
		}

		// Third repository initial fetch is refused because aggregate usage is now >= MirrorDisk.
		repo3Name := concRepo + "-third"
		upRepo3 := filepath.Join(e.up.reposDir, concOwner, repo3Name+".git")
		concGitMust(t, "", "init", "--quiet", "--bare", "-b", "main", upRepo3)
		concGitMust(t, e.local, "push", "--quiet", upRepo3, e.mainOID+":refs/heads/main")
		repo3URL := "git@gateway.invalid:" + concOwner + "/" + repo3Name + ".git"
		out, err = concGit("", e.clientEnv("alice"), "ls-remote", repo3URL)
		if err == nil || !strings.Contains(out, "git mirror disk budget exceeded") {
			t.Fatalf("repo3 initial fetch above aggregate budget was not refused: err=%v\n%s", err, out)
		}
		leftovers, err := readDirMatching(e.h.mirrorsDir, func(name string) bool {
			return strings.HasPrefix(name, ".init-")
		})
		if err != nil || len(leftovers) != 0 {
			t.Fatalf("refused initial clone left .init-* dirs: %v (err=%v)", leftovers, err)
		}

		// Pushes to primary repo are also refused while aggregate usage exceeds MirrorDisk.
		cBlockedTotal := e.commit(recoveredPushCommit, "blocked by aggregate budget")
		out, err = e.push("alice", cBlockedTotal, concRef("alice", "recovered-push"))
		if err == nil || !strings.Contains(out, "git mirror disk budget exceeded") {
			t.Fatalf("push above aggregate MirrorDisk was not refused: err=%v\n%s", err, out)
		}
	})

	t.Run("filesystem_headroom_floor_preserves_space_for_state_commits", func(t *testing.T) {
		var fakeAvail atomic.Int64
		fakeAvail.Store(512 << 20) // 512 MiB available initially
		auth := newConcAuth(t, "alice")
		e := newConcEnvWithAuthorizer(t, githubpolicy.PushPolicy{}, auth, func(cfg *Config) {
			cfg.statfsAvail = func(string) (int64, bool) {
				return fakeAvail.Load(), true
			}
		})
		if out, err := e.lsRemote("alice"); err != nil {
			t.Fatalf("initial fetch: %v\n%s", err, out)
		}
		// Inject low free filesystem space below the 64 MiB reserve floor.
		fakeAvail.Store(16 << 20) // 16 MiB < 64 MiB reserve
		out, err := e.lsRemote("alice")
		if err == nil || !strings.Contains(out, "insufficient free disk space in git mirror volume") {
			t.Fatalf("fetch under low disk headroom: err=%v\n%s", err, out)
		}
		c := e.commit(e.mainOID, "blocked by low fs headroom")
		out, err = e.push("alice", c, concRef("alice", "low-disk"))
		if err == nil || !strings.Contains(out, "insufficient free disk space in git mirror volume") {
			t.Fatalf("push under low disk headroom: err=%v\n%s", err, out)
		}
		if !SameFilesystem(e.h.mirrorsDir, filepath.Dir(e.h.mirrorsDir)) {
			t.Fatal("expected SameFilesystem to report true for parent and child directory on Linux")
		}
	})

	t.Run("recoverable_dirty_or_uncompacted_over_budget_mirror_runs_gc_before_deciding", func(t *testing.T) {
		auth := newConcAuth(t, "alice")
		repoID := githubrepo.ID(concOwner + "/" + concRepo)
		e := newConcEnvWithAuthorizer(t, githubpolicy.PushPolicy{}, auth, func(cfg *Config) {
			cfg.Limits = gitpolicy.LimitsConfig{
				MirrorDisk:     cfgval.ByteSize(600 << 10),
				MirrorRepoDisk: cfgval.ByteSize(350 << 10),
				MaxPackSize:    cfgval.ByteSize(350 << 10),
			}
		})

		// Populate an over-budget mirror (~220 KiB main + ~200 KiB large branch > 350 KiB).
		seedCommit := commitBlobInRepo(t, e.local, e.mainOID, randomIncompressibleBlob(t, 220<<10), "base within budget")
		hugeCommit := commitBlobInRepo(t, e.local, seedCommit, randomIncompressibleBlob(t, 200<<10), "oversized branch")
		concGitMust(t, e.local, "push", "--quiet", e.upRepo, seedCommit+":refs/heads/main")
		concGitMust(t, e.local, "push", "--quiet", e.upRepo, hugeCommit+":refs/heads/large")
		if out, err := e.lsRemote("alice"); err != nil || !strings.Contains(out, hugeCommit) {
			t.Fatalf("populate over-budget mirror: err=%v\n%s", err, out)
		}

		// Simulate interruption after completing the deletion fetch of `large`
		// with `.needs-prune` persisted on disk before full GC could run, and
		// then advance upstream `main` by a new commit.
		e.assertHandlersReturned()
		concGitMust(t, e.upRepo, "update-ref", "-d", "refs/heads/large")
		mp := e.h.mirrorPath(repoID)
		entry := e.h.repoEntry(repoID)
		entry.mu.Lock()
		if err := e.h.markMirrorDirtyLocked(repoID, entry); err != nil {
			entry.mu.Unlock()
			t.Fatal(err)
		}
		concGitMust(t, mp, "update-ref", "-d", "refs/heads/large")
		entry.mu.Unlock()

		nextMain := e.commit(seedCommit, "small commit after interrupted deletion")
		concGitMust(t, e.local, "push", "--quiet", e.upRepo, nextMain+":refs/heads/main")

		// First ordinary read must run pending recovery GC, recompute usage back
		// under 350 KiB, clear overBudget, and fetch/serve nextMain immediately.
		cloneDir := filepath.Join(t.TempDir(), "recovered-clone")
		if out, err := concGit("", e.clientEnv("alice"), "clone", "--quiet", e.url(), cloneDir); err != nil {
			t.Fatalf("clone after interrupted deletion failed: %v\n%s", err, out)
		}
		if got := strings.TrimSpace(concGitMust(t, cloneDir, "rev-parse", "HEAD")); got != nextMain {
			t.Fatalf("clone HEAD = %s, want %s", got, nextMain)
		}
		if _, err := os.Stat(e.h.dirtyMarkerPath(repoID)); !os.IsNotExist(err) {
			t.Fatalf("dirty marker survived recovery: %v", err)
		}

		// Even without `.needs-prune`, uncompacted unreachable objects pushing
		// the mirror over budget are GCed first before deciding over-budget.
		e.assertHandlersReturned()
		junkCmd := exec.CommandContext(t.Context(), "git", "-C", mp, "hash-object", "-w", "--stdin")
		junkCmd.Stdin = bytes.NewReader(randomIncompressibleBlob(t, 180<<10))
		if out, err := junkCmd.CombinedOutput(); err != nil {
			t.Fatalf("write unreachable blob: %v\n%s", err, string(out))
		}
		afterJunkMain := e.commit(nextMain, "main commit while uncompacted junk sits in mirror")
		concGitMust(t, e.local, "push", "--quiet", e.upRepo, afterJunkMain+":refs/heads/main")

		if out, err := concGit(cloneDir, e.clientEnv("alice"), "fetch", "--quiet", "origin"); err != nil {
			t.Fatalf("fetch with reclaimable uncompacted objects failed: %v\n%s", err, out)
		}
		if got := strings.TrimSpace(concGitMust(t, cloneDir, "rev-parse", "origin/main")); got != afterJunkMain {
			t.Fatalf("origin/main = %s, want %s", got, afterJunkMain)
		}
		pushCommit := e.commit(afterJunkMain, "push after gc reclaimed budget")
		if out, err := e.push("alice", pushCommit, concRef("alice", "post-gc-push")); err != nil {
			t.Fatalf("push after gc reclaimed budget failed: %v\n%s", err, out)
		}
	})

	t.Run("over_budget_refresh_applies_checked_ls_remote_tips_without_refetch_toctou", func(t *testing.T) {
		realGit, err := exec.LookPath("git")
		if err != nil {
			t.Fatal(err)
		}
		ctrlDir := t.TempDir()
		logPath := filepath.Join(ctrlDir, "git-ops.log")
		hookScript := filepath.Join(ctrlDir, "on-ls-remote.sh")
		wrapPath := filepath.Join(ctrlDir, "git-wrap")
		wrapper := fmt.Sprintf(`#!/bin/sh
REAL_GIT='%s'
LOG_FILE='%s'
HOOK='%s'
sub=""
prev_c=0
for arg in "$@"; do
  if [ "$prev_c" = "1" ]; then
    prev_c=0
    continue
  fi
  case "$arg" in
    -c|-C) prev_c=1 ;;
    -*) ;;
    *) sub="$arg"; break ;;
  esac
done
printf '%%s\n' "$sub" >> "$LOG_FILE"
"$REAL_GIT" "$@"
rc=$?
if [ "$rc" -eq 0 ] && [ "$sub" = "ls-remote" ] && [ -x "$HOOK" ]; then
  "$HOOK"
fi
exit "$rc"
`, strings.ReplaceAll(realGit, "'", `'\''`),
			strings.ReplaceAll(logPath, "'", `'\''`),
			strings.ReplaceAll(hookScript, "'", `'\''`))
		if err := os.WriteFile(wrapPath, []byte(wrapper), 0o755); err != nil {
			t.Fatal(err)
		}

		auth := newConcAuth(t, "alice")
		repoID := githubrepo.ID(concOwner + "/" + concRepo)
		e := newConcEnvWithAuthorizer(t, githubpolicy.PushPolicy{}, auth, func(cfg *Config) {
			cfg.GitBin = wrapPath
			cfg.Limits = gitpolicy.LimitsConfig{
				MirrorDisk:     cfgval.ByteSize(600 << 10),
				MirrorRepoDisk: cfgval.ByteSize(350 << 10),
				MaxPackSize:    cfgval.ByteSize(350 << 10),
			}
		})

		// Seed mirror over 350 KiB budget (~420 KiB reachable), including a branch
		// `refs/heads/topic` that will be swapped for `refs/heads/topic/sub` (D/F swap).
		seedCommit := commitBlobInRepo(t, e.local, e.mainOID, randomIncompressibleBlob(t, 220<<10), "base")
		hugeCommit := commitBlobInRepo(t, e.local, seedCommit, randomIncompressibleBlob(t, 200<<10), "huge")
		concGitMust(t, e.local, "push", "--quiet", e.upRepo, seedCommit+":refs/heads/main")
		concGitMust(t, e.local, "push", "--quiet", e.upRepo, seedCommit+":refs/heads/topic")
		concGitMust(t, e.local, "push", "--quiet", e.upRepo, hugeCommit+":refs/heads/huge")
		if out, err := e.lsRemote("alice"); err != nil || !strings.Contains(out, hugeCommit) {
			t.Fatalf("seed over-budget mirror: err=%v\n%s", err, out)
		}

		// Replace `refs/heads/topic` with `refs/heads/topic/sub` and advertise
		// `refs/heads/checked-alias` to an already-local commit (so all OIDs in
		// ls-remote exist locally AND refs differ from beforeRefs), and stage a
		// concurrent upstream push that fires the instant ls-remote finishes.
		concGitMust(t, e.upRepo, "update-ref", "-d", "refs/heads/topic")
		concGitMust(t, e.upRepo, "update-ref", "refs/heads/topic/sub", seedCommit)
		concGitMust(t, e.upRepo, "update-ref", "refs/heads/checked-alias", seedCommit)
		racedCommit := commitBlobInRepo(t, e.local, seedCommit, randomIncompressibleBlob(t, 120<<10), "raced post-ls-remote growth")
		// Push racedCommit into upstream under a hidden non-heads/non-tags ref first
		// so the hook can flip refs/heads/main and refs/heads/raced-new atomically
		// right after ls-remote exits.
		concGitMust(t, e.local, "push", "--quiet", e.upRepo, racedCommit+":refs/staging/raced")

		hookBody := fmt.Sprintf(`#!/bin/sh
rm -f '%s'
'%s' -C '%s' update-ref refs/heads/main '%s'
'%s' -C '%s' update-ref refs/heads/raced-new '%s'
`,
			strings.ReplaceAll(hookScript, "'", `'\''`),
			strings.ReplaceAll(realGit, "'", `'\''`),
			strings.ReplaceAll(e.upRepo, "'", `'\''`),
			racedCommit,
			strings.ReplaceAll(realGit, "'", `'\''`),
			strings.ReplaceAll(e.upRepo, "'", `'\''`),
			racedCommit,
		)
		if err := os.WriteFile(hookScript, []byte(hookBody), 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(logPath)

		out, err := e.lsRemote("alice")
		if err != nil {
			t.Fatalf("over-budget read during concurrent upstream update failed: %v\n%s", err, out)
		}
		if !strings.Contains(out, seedCommit+"\trefs/heads/checked-alias") || !strings.Contains(out, seedCommit+"\trefs/heads/topic/sub") || strings.Contains(out, "\trefs/heads/topic\n") {
			t.Fatalf("checked-alias or topic/sub D/F swap from ls-remote snapshot was not applied:\n%s", out)
		}
		if !strings.Contains(out, seedCommit+"\trefs/heads/main") || strings.Contains(out, racedCommit) {
			t.Fatalf("over-budget refresh leaked or downloaded post-ls-remote raced commit:\n%s", out)
		}

		mp := e.h.mirrorPath(repoID)
		if _, err := concGit(mp, nil, "cat-file", "-e", racedCommit); err == nil {
			t.Fatalf("over-budget refresh downloaded uninspected raced object %s", racedCommit)
		}
		opsRaw, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatal(err)
		}
		for op := range strings.SplitSeq(string(opsRaw), "\n") {
			if strings.TrimSpace(op) == "fetch" {
				t.Fatalf("over-budget refresh spawned a second upstream git fetch:\n%s", string(opsRaw))
			}
		}
	})

	t.Run("over_budget_force_push_to_missing_object_deletes_ref_and_scrubs_old_commits", func(t *testing.T) {
		auth := newConcAuth(t, "alice")
		repoID := githubrepo.ID(concOwner + "/" + concRepo)
		e := newConcEnvWithAuthorizer(t, githubpolicy.PushPolicy{}, auth, func(cfg *Config) {
			cfg.Limits = gitpolicy.LimitsConfig{
				MirrorDisk:     cfgval.ByteSize(600 << 10),
				MirrorRepoDisk: cfgval.ByteSize(350 << 10),
				MaxPackSize:    cfgval.ByteSize(350 << 10),
			}
		})

		// Seed mirror over 350 KiB budget via `keep` (~200 KiB) + `huge` (~200 KiB)
		// plus `main` pointing to a distinct commit `purgedMain` that will be
		// force-pushed out of upstream history.
		baseCommit := commitBlobInRepo(t, e.local, e.mainOID, randomIncompressibleBlob(t, 200<<10), "shared base")
		hugeCommit := commitBlobInRepo(t, e.local, baseCommit, randomIncompressibleBlob(t, 200<<10), "huge branch keeping mirror over budget")
		purgedMain := commitBlobInRepo(t, e.local, baseCommit, []byte("purged history payload\n"), "old main to be purged")
		concGitMust(t, e.local, "push", "--quiet", e.upRepo, baseCommit+":refs/heads/keep")
		concGitMust(t, e.local, "push", "--quiet", e.upRepo, hugeCommit+":refs/heads/huge")
		concGitMust(t, e.local, "push", "--quiet", e.upRepo, purgedMain+":refs/heads/main")
		if out, err := e.lsRemote("alice"); err != nil || !strings.Contains(out, purgedMain+"\trefs/heads/main") {
			t.Fatalf("initial over-budget mirror seed failed: err=%v\n%s", err, out)
		}

		mp := e.h.mirrorPath(repoID)
		if _, err := concGit(mp, nil, "cat-file", "-e", purgedMain); err != nil {
			t.Fatalf("expected purgedMain in mirror before rewrite: %v", err)
		}

		// Upstream force-pushes `main` to a new commit not present in the mirror.
		rewrittenMain := e.commit(baseCommit, "rewritten main without purged commit")
		concGitMust(t, e.local, "push", "--quiet", "--force", e.upRepo, rewrittenMain+":refs/heads/main")

		// Next read must delete `refs/heads/main` from the mirror and scrub
		// `purgedMain` via full GC so old commits are unreachable via clone/fetch,
		// while `keep` and `huge` continue serving normally.
		lsOut, err := e.lsRemote("alice")
		if err != nil {
			t.Fatalf("ls-remote after upstream force-push while over budget failed: %v\n%s", err, lsOut)
		}
		if strings.Contains(lsOut, "refs/heads/main") || strings.Contains(lsOut, purgedMain) || strings.Contains(lsOut, rewrittenMain) {
			t.Fatalf("over-budget mirror still advertised stale or missing main tip:\n%s", lsOut)
		}
		if !strings.Contains(lsOut, baseCommit+"\trefs/heads/keep") || !strings.Contains(lsOut, hugeCommit+"\trefs/heads/huge") {
			t.Fatalf("other unchanged refs did not keep serving:\n%s", lsOut)
		}
		if _, err := concGit(mp, nil, "cat-file", "-e", purgedMain); err == nil {
			t.Fatalf("purged commit %s remained in mirror object store after scrub", purgedMain)
		}

		cloneDir := filepath.Join(t.TempDir(), "clone-after-purge")
		if out, err := concGit("", e.clientEnv("alice"), "clone", "--quiet", e.url(), cloneDir); err != nil {
			t.Fatalf("clone of remaining refs after main purge failed: %v\n%s", err, out)
		}
		if _, err := concGit(cloneDir, nil, "cat-file", "-e", purgedMain); err == nil {
			t.Fatalf("purged commit %s was transferred by clone", purgedMain)
		}
		if out, err := concGit(cloneDir, e.clientEnv("alice"), "fetch", "origin", purgedMain); err == nil {
			t.Fatalf("direct fetch of purged OID %s unexpectedly succeeded:\n%s", purgedMain, out)
		}
		if got := strings.TrimSpace(concGitMust(t, cloneDir, "rev-parse", "origin/keep")); got != baseCommit {
			t.Fatalf("origin/keep = %s, want %s", got, baseCommit)
		}
		if got := strings.TrimSpace(concGitMust(t, cloneDir, "rev-parse", "origin/huge")); got != hugeCommit {
			t.Fatalf("origin/huge = %s, want %s", got, hugeCommit)
		}
	})
}
