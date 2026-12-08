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

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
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
