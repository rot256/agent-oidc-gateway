package sshgw

import (
	"bytes"
	"context"
	"encoding/json"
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
	"github.com/rot256/agent-oidc-gateway/internal/sshwire"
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
				var dials, secondExecs atomic.Int32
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
							case fault == "exec-reply":
								playBoxWithMissingExecReply(box, keys.Server, n == 1, &secondExecs)
							case fault == "retry-exhausted" && n > 1:
								playBoxWithMissingChannelReply(box, keys.Server)
							case n > 1:
								relaygrid.Play(healthy, box, keys.Server, &relaygrid.Observed{})
							default:
								relaygrid.Play(frozen, box, keys.Server, &relaygrid.Observed{})
							}
						})
						return cli, nil
					},
				}
				bc := &boxConn{srv: srv, sessionID: "s1", mode: "exec", box: "web", account: "deploy", ctx: ctx, cancel: cancel}
				defer func() {
					cancel()
					bc.mu.Lock()
					up := bc.upstream
					bc.mu.Unlock()
					bc.resetUpstream(up)
					bc.wg.Wait()
					server.Wait()
				}()

				run := func(command string, stdin []byte, want time.Duration, wantError string) string {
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
					if wantError != "" {
						if status != 255 || out.String() != "" || !strings.HasPrefix(errOut.String(), wantError) || len(problems) != 0 {
							t.Errorf("%s exit=%d, stdout=%q, stderr=%q, problems=%v", command, status, out.String(), errOut.String(), problems)
						}
					} else if status != 0 || out.String() != command+"\n" || errOut.String() != "" || len(problems) != 0 {
						t.Errorf("%s exit=%d, stdout=%q, stderr=%q, problems=%v", command, status, out.String(), errOut.String(), problems)
					}
					if elapsed := time.Since(start); elapsed != want {
						t.Errorf("%s exec took %v, want %v", command, elapsed, want)
					}
					return errOut.String()
				}

				switch fault {
				case "stdin":
					run("first", make([]byte, 3<<20), 15*time.Second, "")
					run("second", nil, 0, "")
				case "channel-open":
					run("first", nil, 0, "")
					run("second", nil, dialTimeout, "")
				case "retry-exhausted":
					run("first", nil, 0, "")
					run("second", nil, 2*dialTimeout, "Bxtion: could not run the command on box web (log ")
				case "exec-reply":
					run("first", nil, 0, "")
					diagnostic := run("second", nil, dialTimeout, "Bxtion: relay lost contact with the box; the command may or may not have run (log ")
					if got := secondExecs.Load(); got != 1 {
						t.Errorf("box received %d exec requests for the second command, want 1", got)
					}
					if got := dials.Load(); got != 1 {
						t.Errorf("exec reply timeout triggered %d dials, want only the initial dial", got)
					}
					checkUnknownBoxExecAudit(t, logBuf.String(), diagnostic)
					run("third", nil, 0, "")
				}
				if got := dials.Load(); got != 2 {
					t.Errorf("dialed the box %d times, want 2", got)
				}
			})
		})
	}
}

func checkUnknownBoxExecAudit(t *testing.T, logs, diagnostic string) {
	t.Helper()
	found := 0
	for line := range strings.SplitSeq(logs, "\n") {
		var entry map[string]any
		if json.Unmarshal([]byte(line), &entry) != nil || entry["msg"] != "ssh_upstream_failed" {
			continue
		}
		found++
		id, _ := entry["log_id"].(string)
		if entry["result"] != "unknown" || entry["stage"] != "exec_reply" || entry["exit_status"] != float64(255) ||
			id == "" || !strings.HasSuffix(diagnostic, "(log "+id+")\n") {
			t.Errorf("expected an unknown exec outcome with its diagnostic log id, got %s", line)
		}
	}
	if found != 1 {
		t.Errorf("got %d upstream failure audits, want 1", found)
	}
}

func playBoxWithMissingChannelReply(conn net.Conn, cfg *ssh.ServerConfig) {
	defer conn.Close()
	box, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	defer box.Close()
	go ssh.DiscardRequests(reqs)
	for range chans {
		// Hold open the transport without acknowledging the session request.
	}
}

func playBoxWithMissingExecReply(conn net.Conn, cfg *ssh.ServerConfig, dropReply bool, secondExecs *atomic.Int32) {
	defer conn.Close()
	box, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	defer box.Close()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		ch, requests, err := nc.Accept()
		if err != nil {
			return
		}
		go func() {
			for r := range requests {
				var exec struct{ Command string }
				if r.Type != "exec" || ssh.Unmarshal(r.Payload, &exec) != nil {
					continue
				}
				if exec.Command == "second" {
					secondExecs.Add(1)
					if dropReply {
						continue
					}
				}
				_ = r.Reply(true, nil)
				_, _ = io.WriteString(ch, exec.Command+"\n")
				_, _ = sshwire.SendExitStatus(ch, sshwire.ExitOK)
				_ = ch.CloseWrite()
				_ = ch.Close()
			}
		}()
	}
}
