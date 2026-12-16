package sshgw

import (
	"bytes"
	"context"
	"io"
	"net"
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

type delayedCloseAgent struct {
	*gridAgentChannel
	requests chan *ssh.Request
	delay    time.Duration
}

func (a delayedCloseAgent) Read([]byte) (int, error) {
	<-a.requests
	return 0, io.EOF
}

func (a delayedCloseAgent) Close() error {
	time.AfterFunc(a.delay, func() { close(a.requests) })
	return nil
}

func TestBoxStdinTeardownPreservesSibling(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		agentClose, siblingExit time.Duration
		boxCloses, pauseBox     bool
	}{
		{"agent-keeps-stdin-open", 40 * time.Second, time.Minute, false, false},
		{"slow-close-reply", 20 * time.Second, 21 * time.Second, true, false},
		{"upstream-stalled", 0, time.Minute, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				keys := relaygrid.NewKeys(t)
				var logBuf sshtest.SyncBuffer
				var server sync.WaitGroup
				srv := &Server{
					svc: gridBoxCredentials{creds: &sshpolicy.BoxCredentials{
						Box: "web", Account: "deploy", Addr: "box.test:22",
						HostKey: keys.HostKey, PrivateKey: secret.New(keys.ClientPEM),
					}},
					log:         auditlog.New(&logBuf, 10),
					dialTimeout: 10 * time.Second,
					dialContext: func(context.Context, string, string) (net.Conn, error) {
						cli, box := sshtest.NewMemPipes("box.test:22")
						server.Go(func() {
							playStdinTeardownBox(box, keys.Server, tc.siblingExit, tc.boxCloses, tc.pauseBox)
						})
						return cli, nil
					},
				}
				ctx, cancel := context.WithCancel(t.Context())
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

				var sibOut, sibErr, out, errOut sshtest.SyncBuffer
				sibling := &gridAgentChannel{stdout: &sibOut, stderr: &sibErr}
				sibReqs := make(chan *ssh.Request)
				defer close(sibReqs)
				sibDone := make(chan struct{})
				go func() {
					defer close(sibDone)
					bc.proxyToUpstream(sibling, &ssh.Request{Type: "exec"}, sibReqs, "", "exec", "long", func() {})
				}()
				synctest.Wait()
				bc.mu.Lock()
				shared := bc.upstream
				bc.mu.Unlock()

				output := &gridAgentChannel{stdout: &out, stderr: &errOut}
				var agent ssh.Channel = output
				reqs := make(chan *ssh.Request)
				if tc.pauseBox {
					output.stdin = bytes.NewReader(make([]byte, 3<<20))
					defer close(reqs)
				} else {
					agent = delayedCloseAgent{gridAgentChannel: output, requests: reqs, delay: tc.agentClose}
				}
				start := time.Now()
				done := make(chan struct{})
				go func() {
					defer close(done)
					bc.proxyToUpstream(agent, &ssh.Request{Type: "exec"}, reqs, "", "exec", "short", func() {})
				}()
				<-done
				var want time.Duration
				if tc.pauseBox {
					want = 15 * time.Second
				}
				if elapsed := time.Since(start); elapsed != want {
					t.Errorf("short handler returned in %v, want %v", elapsed, want)
				}

				if tc.pauseBox {
					bc.mu.Lock()
					cached := bc.upstream
					bc.mu.Unlock()
					if shared == nil || cached != nil {
						t.Error("stalled connection is still available for new sessions")
					}
					var nextOut, nextErr sshtest.SyncBuffer
					next := &gridAgentChannel{stdout: &nextOut, stderr: &nextErr}
					nextReqs := make(chan *ssh.Request)
					start := time.Now()
					bc.proxyToUpstream(next, &ssh.Request{Type: "exec"}, nextReqs, "", "exec", "next", func() {})
					close(nextReqs)
					status, problems := next.status()
					if time.Since(start) != 0 || status != 0 || nextOut.String() != "next done\n" || nextErr.String() != "" || len(problems) != 0 {
						t.Errorf("new session did not finish on a fresh box connection: exit=%d, stdout=%q, stderr=%q, problems=%v", status, nextOut.String(), nextErr.String(), problems)
					}
				}

				<-sibDone
				bc.mu.Lock()
				cached := bc.upstream
				bc.mu.Unlock()
				if tc.pauseBox {
					if cached == nil || cached == shared {
						t.Error("fresh connection did not remain cached")
					}
					closed := make(chan struct{})
					go func() { _ = shared.Wait(); close(closed) }()
					select {
					case <-closed:
					case <-time.After(time.Second):
						_ = shared.Close()
						<-closed
						t.Error("retired connection stayed open after its last channel ended")
					}
				} else if shared == nil || cached != shared {
					t.Error("shared box connection was retired")
				}
				for _, command := range []struct {
					name        string
					agent       *gridAgentChannel
					out, stderr string
				}{
					{"short", output, out.String(), errOut.String()},
					{"long", sibling, sibOut.String(), sibErr.String()},
				} {
					status, problems := command.agent.status()
					if status != 0 || len(problems) != 0 || command.out != command.name+" done\n" || command.stderr != "" {
						t.Errorf("%s exit=%d, stdout=%q, stderr=%q, problems=%v", command.name, status, command.out, command.stderr, problems)
					}
				}
			})
		})
	}
}

func playStdinTeardownBox(conn *sshtest.MemPipe, cfg *ssh.ServerConfig, siblingExit time.Duration, boxCloses, pauseBox bool) {
	defer conn.Close()
	box, chans, requests, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	defer box.Close()
	var pauseWhenConfirmed atomic.Bool
	go func() {
		for req := range requests {
			if req.Type == "keepalive@openssh.com" && pauseWhenConfirmed.Swap(false) {
				conn.StallReads()
				time.AfterFunc(20*time.Second, conn.ResumeReads)
			}
			_ = req.Reply(false, nil)
		}
	}()
	var sessions sync.WaitGroup
	defer sessions.Wait()
	disconnected := make(chan struct{})
	defer close(disconnected)
	for nc := range chans {
		ch, reqs, err := nc.Accept()
		if err != nil {
			return
		}
		sessions.Go(func() {
			req, ok := <-reqs
			if !ok {
				return
			}
			var exec struct{ Command string }
			if req.Type != "exec" || ssh.Unmarshal(req.Payload, &exec) != nil {
				_ = req.Reply(false, nil)
				return
			}
			_ = req.Reply(true, nil)
			go ssh.DiscardRequests(reqs)
			if pauseBox && exec.Command == "short" {
				synctest.Wait()
				pauseWhenConfirmed.Store(true)
			} else {
				go func() { _, _ = io.Copy(io.Discard, ch) }()
			}
			if exec.Command == "long" {
				select {
				case <-time.After(siblingExit):
				case <-disconnected:
					return
				}
			}
			_, _ = io.WriteString(ch, exec.Command+" done\n")
			_, _ = sshwire.SendExitStatus(ch, sshwire.ExitOK)
			_ = ch.CloseWrite()
			if boxCloses {
				_ = ch.Close()
			}
		})
	}
}
