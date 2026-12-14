package sshgw

import (
	"bytes"
	"context"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/relaygrid"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/sshtest"
)

func TestBoxExecRedialsStalledConnection(t *testing.T) {
	const dialTimeout = 10 * time.Second
	for _, fault := range []string{"stdin", "channel-open", "exec-reply", "retry-exhausted"} {
		t.Run(fault, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				keys := relaygrid.NewKeys(t)
				frozen := relaygrid.Case{End: relaygrid.FreezeAfterReply, Sink: relaygrid.Fast,
					FirstChunk: []byte("first\n"), Input: []byte{}, IgnoreStdin: fault == "stdin",
					Events: []relaygrid.Event{relaygrid.Stdout, relaygrid.Exit, relaygrid.EOF}}
				healthy := relaygrid.Case{End: relaygrid.Wait, Sink: relaygrid.Fast, Input: []byte{},
					FirstChunk: []byte("second\n"), Events: frozen.Events}
				var logBuf sshtest.SyncBuffer
				var server sync.WaitGroup
				var dials atomic.Int32
				ctx, cancel := context.WithCancel(t.Context())
				srv := &Server{
					svc: gridBoxCredentials{creds: &sshpolicy.BoxCredentials{
						Box: "web", Account: "deploy", Addr: "box.test:22",
						HostKey: keys.HostKey, PrivateKey: secret.New(keys.ClientPEM),
					}},
					log: auditlog.New(&logBuf, 10), dialTimeout: dialTimeout,
					dialContext: func(context.Context, string, string) (net.Conn, error) {
						n := dials.Add(1)
						cli, box := sshtest.NewMemPipes("box.test:22")
						server.Go(func() {
							switch {
							case fault == "retry-exhausted" || fault == "exec-reply" && n == 1:
								playBoxWithMissingExecReply(box, keys.Server, n == 1)
							case n > 1:
								relaygrid.Play(healthy, box, keys.Server, &relaygrid.Observed{})
							default:
								relaygrid.Play(frozen, box, keys.Server, &relaygrid.Observed{})
							}
						})
						return cli, nil
					},
				}
				bc := &bastionConn{srv: srv, sessionID: "s1", mode: "exec", box: "web", account: "deploy", ctx: ctx, cancel: cancel}
				defer func() {
					cancel()
					bc.mu.Lock()
					up := bc.upstream
					bc.mu.Unlock()
					bc.resetUpstream(up)
					bc.wg.Wait()
					server.Wait()
				}()

				run := func(command string, stdin []byte, want time.Duration, failed bool) {
					t.Helper()
					var out, errOut sshtest.SyncBuffer
					agent := &gridAgentChannel{stdout: &out, stderr: &errOut, stdin: bytes.NewReader(stdin)}
					reqs := make(chan *ssh.Request)
					defer close(reqs)
					done := make(chan struct{})
					start := time.Now()
					go func() {
						defer close(done)
						bc.proxyToUpstream(agent, &ssh.Request{Type: "exec"}, reqs, "", "exec", command, func() {})
					}()
					select {
					case <-done:
					case <-time.After(time.Hour):
						cancel()
						bc.mu.Lock()
						up := bc.upstream
						bc.mu.Unlock()
						bc.resetUpstream(up)
						<-done
						t.Fatalf("%s exec hung on a stalled box (dials=%d)", command, dials.Load())
					}
					status, problems := agent.status()
					if failed {
						if status != 255 || out.String() != "" || !strings.HasPrefix(errOut.String(), "gateway: could not run the command on box web (log ") {
							t.Errorf("retry exhaustion exit=%d, stdout=%q, stderr=%q", status, out.String(), errOut.String())
						}
					} else if status != 0 || out.String() != command+"\n" || errOut.String() != "" || len(problems) != 0 {
						t.Errorf("%s exit=%d, stdout=%q, stderr=%q, problems=%v", command, status, out.String(), errOut.String(), problems)
					}
					if elapsed := time.Since(start); elapsed != want {
						t.Errorf("%s exec took %v, want %v", command, elapsed, want)
					}
				}

				if fault == "stdin" {
					run("first", make([]byte, 3<<20), 15*time.Second, false)
					run("second", nil, 0, false)
				} else {
					run("first", nil, 0, false)
					if fault == "retry-exhausted" {
						run("second", nil, 2*dialTimeout, true)
					} else {
						run("second", nil, dialTimeout, false)
					}
				}
				if got := dials.Load(); got != 2 {
					t.Errorf("dialed the box %d times, want 2", got)
				}
			})
		})
	}
}

func playBoxWithMissingExecReply(conn net.Conn, cfg *ssh.ServerConfig, replyFirst bool) {
	defer conn.Close()
	box, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	defer box.Close()
	go ssh.DiscardRequests(reqs)
	for first := replyFirst; ; first = false {
		nc, ok := <-chans
		if !ok {
			return
		}
		ch, requests, err := nc.Accept()
		if err != nil {
			return
		}
		go func() {
			for r := range requests {
				if r.Type != "exec" || !first {
					continue
				}
				_ = r.Reply(true, nil)
				_, _ = io.WriteString(ch, "first\n")
				_, _ = ch.SendRequest("exit-status", false, exitStatusPayload(0))
				_ = ch.CloseWrite()
				_ = ch.Close()
			}
		}()
	}
}
