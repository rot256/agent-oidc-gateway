package sshgw

import (
	"context"
	"io"
	"net"
	"sync"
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
		boxCloses               bool
	}{
		{"agent-keeps-stdin-open", 40 * time.Second, time.Minute, false},
		{"slow-close-reply", 20 * time.Second, 21 * time.Second, true},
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
							playStdinTeardownBox(box, keys.Server, tc.siblingExit, tc.boxCloses)
						})
						return cli, nil
					},
				}
				ctx, cancel := context.WithCancel(t.Context())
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

				agent := delayedCloseAgent{
					gridAgentChannel: &gridAgentChannel{stdout: &out, stderr: &errOut},
					requests:         make(chan *ssh.Request), delay: tc.agentClose,
				}
				start := time.Now()
				done := make(chan struct{})
				go func() {
					defer close(done)
					bc.proxyToUpstream(agent, &ssh.Request{Type: "exec"}, agent.requests, "", "exec", "short", func() {})
				}()
				<-done
				if elapsed := time.Since(start); elapsed != 0 {
					t.Errorf("short handler returned in %v, want immediate return with the agent's read pending", elapsed)
				}
				<-sibDone
				bc.mu.Lock()
				cached := bc.upstream
				bc.mu.Unlock()
				if shared == nil || cached != shared {
					t.Error("shared box connection was retired")
				}
				for _, command := range []struct {
					name        string
					agent       *gridAgentChannel
					out, stderr string
				}{
					{"short", agent.gridAgentChannel, out.String(), errOut.String()},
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

func playStdinTeardownBox(conn net.Conn, cfg *ssh.ServerConfig, siblingExit time.Duration, boxCloses bool) {
	defer conn.Close()
	box, chans, requests, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	defer box.Close()
	go ssh.DiscardRequests(requests)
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
			go func() { _, _ = io.Copy(io.Discard, ch) }()
			if exec.Command == "long" {
				select {
				case <-time.After(siblingExit):
				case <-disconnected:
					return
				}
			}
			_, _ = io.WriteString(ch, exec.Command+" done\n")
			_, _ = ch.SendRequest("exit-status", false, exitStatusPayload(0))
			_ = ch.CloseWrite()
			if boxCloses {
				_ = ch.Close()
			}
		})
	}
}
