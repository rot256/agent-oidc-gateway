package sshgw

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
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
// relay (proxyToUpstream) and checks, against the oracle computed from the
// script (relay-completion design, rule 93): the one exit request the
// agent received, every byte of output it received, the keepalive the
// box saw, and the ssh_bastion_channel audit entry with, for a 255, its
// reason, log id and the stderr message naming them.
func TestBoxRelayCompletionGrid(t *testing.T) {
	for _, c := range relaygrid.Cases() {
		t.Run(c.Name(), func(t *testing.T) {
			var got relaygrid.Outcome
			synctest.Test(t, func(t *testing.T) {
				got = runBoxGridCase(t, c)
			})
			relaygrid.Judge(t, c, got)
		})
	}
}

func TestBoxConflictingExitRequests(t *testing.T) {
	for _, end := range []relaygrid.End{relaygrid.Wait, relaygrid.SignalBeforeReply, relaygrid.QueuedSignalBeforeReply} {
		t.Run(string(end), func(t *testing.T) {
			c := relaygrid.Case{End: end, Sink: relaygrid.Fast, Events: []relaygrid.Event{relaygrid.Exit}}
			if end == relaygrid.Wait {
				c.Events = append(c.Events, relaygrid.Signal)
			}
			c.Events = append(c.Events, relaygrid.EOF)
			var got relaygrid.Outcome
			synctest.Test(t, func(t *testing.T) { got = runBoxGridCase(t, c) })
			relaygrid.Judge(t, c, got)
		})
	}
}

func TestBoxKeepaliveTimeout(t *testing.T) {
	for _, end := range []relaygrid.End{relaygrid.NoReply, relaygrid.StallKeepalive} {
		t.Run(string(end), func(t *testing.T) {
			c := relaygrid.Case{
				End: end, Sink: relaygrid.Fast, Input: []byte{},
				Events: []relaygrid.Event{relaygrid.Exit, relaygrid.EOF},
			}
			var got relaygrid.Outcome
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				got = runBoxGridCase(t, c)
				if elapsed := time.Since(start); elapsed != UpstreamKeepaliveTimeout {
					t.Errorf("box relay finished after %v, want %v", elapsed, UpstreamKeepaliveTimeout)
				}
			})
			relaygrid.Judge(t, c, got)
		})
	}
}

// gridAgentChannel is the agent's side of a box exec channel: it sends no
// stdin, takes stdout and stderr into the case's sinks, and records the
// exit requests the relay sends.
type gridAgentChannel struct {
	stdout, stderr io.Writer

	mu    sync.Mutex
	exits []*ssh.Request
}

func (a *gridAgentChannel) Read([]byte) (int, error)    { return 0, io.EOF }
func (a *gridAgentChannel) Write(p []byte) (int, error) { return a.stdout.Write(p) }
func (a *gridAgentChannel) Close() error                { return nil }
func (a *gridAgentChannel) CloseWrite() error           { return nil }
func (a *gridAgentChannel) Stderr() io.ReadWriter       { return gridStderr{a.stderr} }
func (a *gridAgentChannel) SendRequest(name string, _ bool, payload []byte) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if name == "exit-status" || name == "exit-signal" {
		a.exits = append(a.exits, &ssh.Request{Type: name, Payload: append([]byte(nil), payload...)})
	}
	return true, nil
}

// status is the exit request the agent received: its status,
// relaygrid.SignalOutcome for a signal, relaygrid.NoExit for none. More
// than one is a problem.
func (a *gridAgentChannel) status() (uint32, []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case len(a.exits) == 0:
		return relaygrid.NoExit, nil
	case len(a.exits) > 1:
		return 0, []string{fmt.Sprintf("the agent received %d exit requests, want one", len(a.exits))}
	case a.exits[0].Type == "exit-signal":
		return relaygrid.SignalOutcome, nil
	case len(a.exits[0].Payload) != 4:
		return 0, []string{"malformed exit-status sent to the agent"}
	}
	return binary.BigEndian.Uint32(a.exits[0].Payload), nil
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
// the agent received and what the box saw.
func runBoxGridCase(t *testing.T, c relaygrid.Case) relaygrid.Outcome {
	keys := relaygrid.NewKeys(t)
	var logBuf sshtest.SyncBuffer
	var server sync.WaitGroup
	defer server.Wait()
	obs := &relaygrid.Observed{}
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
				relaygrid.Play(c, s, keys.Server, obs)
			}()
			return cli, nil
		},
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	bc := &bastionConn{srv: srv, sessionID: "s1", mode: "exec", box: "web", account: "deploy", ctx: ctx, cancel: cancel}
	defer func() {
		bc.mu.Lock()
		up := bc.upstream
		bc.mu.Unlock()
		if up != nil {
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
	case <-time.After(time.Hour):
		// Still waiting after an hour of fake time: report it, then
		// close the agent's channel to unblock the relay.
		close(inReqs)
		cancel()
		bc.mu.Lock()
		up := bc.upstream
		bc.mu.Unlock()
		bc.resetUpstream(up)
		<-done
		bc.wg.Wait()
		return relaygrid.Outcome{Status: relaygrid.Hung}
	}
	status, problems := agent.status()
	errOut, more := checkBoxAudit(logBuf.String(), status, stderr.Bytes())
	return relaygrid.Outcome{
		Status:   status,
		Stdout:   stdout.Bytes(),
		Stderr:   errOut,
		Observed: obs,
		Problems: append(problems, more...),
	}
}

// checkBoxAudit checks the relay's ssh_bastion_channel entry against the
// exit status the agent received: one entry with that status; for a 255,
// a reason and a log id, and the stderr message naming them, which it
// removes from stderr to return the box's own output.
func checkBoxAudit(logs string, status uint32, stderr []byte) ([]byte, []string) {
	var entries []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(logs), "\n") {
		var e map[string]any
		if json.Unmarshal([]byte(line), &e) == nil && e["msg"] == "ssh_bastion_channel" {
			entries = append(entries, e)
		}
	}
	if len(entries) != 1 {
		return stderr, []string{fmt.Sprintf("%d ssh_bastion_channel audit entries, want one", len(entries))}
	}
	e := entries[0]
	var problems []string
	if got, ok := e["exit_status"].(float64); !ok || uint32(got) != status {
		problems = append(problems, fmt.Sprintf("audit exit_status %v, want %d", e["exit_status"], status))
	}
	reason, _ := e["reason"].(string)
	logID, _ := e["log_id"].(string)
	if status != 255 {
		if reason != "" || logID != "" {
			problems = append(problems, fmt.Sprintf("audit reason %q for exit status %d", reason, status))
		}
		return stderr, problems
	}
	switch reason {
	case boxReasonOutputIncomplete, boxReasonNoExitStatus, boxReasonUnconfirmed:
	default:
		problems = append(problems, fmt.Sprintf("audit reason %q for a 255", reason))
	}
	if logID == "" {
		return stderr, append(problems, "no log_id in the audit entry for a 255")
	}
	msg := []byte(boxIncompleteMessage("web", reason, logID))
	if !bytes.HasPrefix(msg, []byte("gateway: box web: ")) || !bytes.Contains(msg, []byte(logID)) || !bytes.HasSuffix(stderr, msg) {
		return stderr, append(problems, fmt.Sprintf("the agent's stderr does not end with the gateway's message %q", msg))
	}
	return stderr[:len(stderr)-len(msg)], problems
}
