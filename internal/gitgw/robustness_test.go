package gitgw

import (
	"bytes"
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
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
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
