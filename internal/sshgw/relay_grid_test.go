package sshgw

import (
	"context"
	"encoding/binary"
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

// TestBoxRelayCompletionGrid runs every relaygrid case through box exec's
// relay (proxyToUpstream) and compares the exit status the agent's ssh
// would report, and the bytes it received, with the oracle computed from
// the script (relay-completion design, rule 93).
func TestBoxRelayCompletionGrid(t *testing.T) {
	for _, c := range relaygrid.Cases() {
		t.Run(c.Name(), func(t *testing.T) {
			var got uint32
			var stdout, stderr []byte
			synctest.Test(t, func(t *testing.T) {
				got, stdout, stderr = runBoxGridCase(t, c)
			})
			known, isKnown := knownBoxGridFailures(c)
			relaygrid.Judge(t, c, got, stdout, stderr, known, isKnown)
		})
	}
}

// gridAgentChannel is the agent's side of a box exec channel: it sends no
// stdin, takes stdout and stderr into the case's sinks, and records the
// exit request the relay forwards.
type gridAgentChannel struct {
	stdout, stderr io.Writer

	mu      sync.Mutex
	exit    []byte
	gotExit bool
}

func (a *gridAgentChannel) Read([]byte) (int, error)    { return 0, io.EOF }
func (a *gridAgentChannel) Write(p []byte) (int, error) { return a.stdout.Write(p) }
func (a *gridAgentChannel) Close() error                { return nil }
func (a *gridAgentChannel) CloseWrite() error           { return nil }
func (a *gridAgentChannel) Stderr() io.ReadWriter       { return gridStderr{a.stderr} }
func (a *gridAgentChannel) SendRequest(name string, _ bool, payload []byte) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if name == "exit-status" && len(payload) == 4 {
		a.exit, a.gotExit = append([]byte(nil), payload...), true
	}
	return true, nil
}

// status is what the agent's ssh reports: the forwarded exit status, or
// 255 when the channel ended without one.
func (a *gridAgentChannel) status() uint32 {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.gotExit {
		return 255
	}
	return binary.BigEndian.Uint32(a.exit)
}

type gridStderr struct{ io.Writer }

func (gridStderr) Read([]byte) (int, error) { return 0, io.EOF }

type gridBoxCredentials struct {
	Authority
	creds *sshpolicy.BoxCredentials
}

func (g gridBoxCredentials) BoxCredentials(_, _ string) (*sshpolicy.BoxCredentials, error) {
	return g.creds, nil
}

// runBoxGridCase plays one case through proxyToUpstream and returns what
// the agent's ssh reports and the bytes the agent received.
func runBoxGridCase(t *testing.T, c relaygrid.Case) (uint32, []byte, []byte) {
	keys := relaygrid.NewKeys(t)
	var logBuf sshtest.SyncBuffer
	var server sync.WaitGroup
	defer server.Wait()
	srv := &Server{
		svc: gridBoxCredentials{creds: &sshpolicy.BoxCredentials{
			Box: "web", Account: "deploy", Addr: "box.test:22",
			HostKey: keys.HostKey, PrivateKey: secret.New(keys.ClientPEM),
		}},
		log:         auditlog.New(&logBuf, 10),
		dialTimeout: 10 * time.Second,
		dialContext: func(context.Context, string, string) (net.Conn, error) {
			cli, s := sshtest.NewMemPipes("box.test:22")
			server.Add(1)
			go func() {
				defer server.Done()
				relaygrid.Play(c, s, keys.Server)
			}()
			return cli, nil
		},
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	bc := &bastionConn{srv: srv, sessionID: "s1", mode: "exec", box: "web", account: "deploy", ctx: ctx, cancel: cancel}
	defer func() {
		if up := bc.upstream; up != nil {
			_ = up.Close()
		}
	}()

	release := make(chan struct{})
	stdout, stderr := relaygrid.NewSinks(c, release)
	agent := &gridAgentChannel{stdout: stdout, stderr: stderr}
	inReqs := make(chan *ssh.Request)
	done := make(chan struct{})
	go func() {
		defer close(done)
		bc.proxyToUpstream(agent, &ssh.Request{Type: "exec"}, inReqs, "", "exec", "build", func() {})
	}()
	if c.Sink == relaygrid.Slow {
		// Everything the upstream and the transport do happens first.
		synctest.Wait()
		close(release)
	}
	select {
	case <-done:
		close(inReqs)
		bc.wg.Wait()
		return agent.status(), stdout.Bytes(), stderr.Bytes()
	case <-time.After(time.Hour):
		// Still waiting after an hour of fake time: report it, then
		// close the agent's channel to unblock the relay.
		close(inReqs)
		<-done
		bc.wg.Wait()
		return relaygrid.Hung, nil, nil
	}
}

// knownBoxGridFailures lists the grid cases the box relay gets wrong, and
// why: none.
func knownBoxGridFailures(relaygrid.Case) (relaygrid.Known, bool) {
	return relaygrid.Known{}, false
}
