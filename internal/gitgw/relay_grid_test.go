package gitgw

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zksecurity/baxter/internal/auditlog"
	"github.com/zksecurity/baxter/internal/sshgw"
	"github.com/zksecurity/baxter/internal/testfixture/enrolled"
	"github.com/zksecurity/baxter/internal/testfixture/relaygrid"
	"github.com/zksecurity/baxter/internal/testfixture/sshtest"
)

type gridMode string

const (
	gridFetch     gridMode = "fetch"
	gridNoFlush   gridMode = "push-no-flush"
	gridEmptyPush gridMode = "push-empty"
	gridPush      gridMode = "push-update"
)

func gridCommand(mode gridMode) string {
	exec := "git-receive-pack"
	if mode == gridFetch {
		exec = "git-upload-pack"
	}
	return exec + " '" + concOwner + "/" + concRepo + ".git'"
}

func gridPushRef(t *testing.T) string {
	t.Helper()
	return "refs/heads/" + enrolled.BranchPrefix(t, concIdentityName("alice")).String() + "grid"
}

func gridPushInput(t *testing.T, mode gridMode, capability string) []byte {
	t.Helper()
	if mode == gridEmptyPush {
		return []byte("0000")
	}
	ref := gridPushRef(t)
	command := strings.Repeat("0", 40) + " " + strings.Repeat("1", 40) + " " + ref
	if capability != "" {
		command += "\x00" + capability
	}
	return []byte(testPktLine(command+"\n") + "0000PACK")
}

// TestRelayCompletionGrid goes through HandleExec, including repository
// admission, the push advertisement, and the empty and forwarded push paths.
func TestRelayCompletionGrid(t *testing.T) {
	for _, mode := range []gridMode{gridFetch, gridEmptyPush, gridPush} {
		t.Run(string(mode), func(t *testing.T) {
			var advertisement, stdin []byte
			if mode != gridFetch {
				advertisement = []byte(testPktLine("receive-pack advertisement\n") + "0000")
				stdin = gridPushInput(t, mode, "")
			}
			for _, c := range relaygrid.Cases() {
				c.Prefix, c.Input = advertisement, stdin
				t.Run(c.Name(), func(t *testing.T) {
					got := runGitGridCase(t, mode, c, gridFault{})
					relaygrid.Judge(t, c, got)
				})
			}
		})
	}
}

type gridFault struct {
	advertisement bool
	delivery      bool // fail one post-advertisement write after the upstream audit
	timeout       bool
	cancel        string
	refusal       string
}

func TestPushAdvertisementEndsWithoutFlush(t *testing.T) {
	for _, end := range []relaygrid.End{relaygrid.Wait, relaygrid.FIN} {
		t.Run(string(end), func(t *testing.T) {
			c := relaygrid.Case{
				End: end, Sink: relaygrid.Fast, Prefix: []byte(testPktLine("advertisement without flush\n")),
				Events: []relaygrid.Event{relaygrid.Stderr, relaygrid.Exit, relaygrid.EOF},
			}
			got := runGitGridCase(t, gridNoFlush, c, gridFault{})
			relaygrid.Judge(t, c, got)
		})
	}
}

func TestPushAdvertisementWriteFailure(t *testing.T) {
	c := relaygrid.Case{
		// The server waits for commands, with stderr open.
		End: relaygrid.Wait, Sink: relaygrid.Fail, Prefix: []byte(testPktLine("advertisement\n") + "0000"),
		Input: []byte{},
	}
	got := runGitGridCase(t, gridEmptyPush, c, gridFault{advertisement: true})
	relaygrid.Judge(t, c, got)
	if len(got.Stdout) != 0 {
		t.Fatalf("delivered %q after first write failed", got.Stdout)
	}
}

func TestPushRefusalDelivery(t *testing.T) {
	for _, fault := range []string{"healthy", "unpack", "ng", "sideband", "short", "upstream-stderr", "fallback-stderr"} {
		t.Run(fault, func(t *testing.T) {
			c := relaygrid.Case{End: relaygrid.Wait, Sink: relaygrid.Fast, Prefix: []byte("0000"), Input: []byte("0000")}
			if fault == "upstream-stderr" {
				c.StderrPrefix = []byte("remote: receive-pack banner\n")
			}
			got := runGitGridCase(t, gridPush, c, gridFault{refusal: fault})
			if len(got.Problems) > 0 {
				t.Fatal(strings.Join(got.Problems, "; "))
			}
			if fault == "healthy" {
				if got.Status != 0 || !bytes.Contains(got.Stdout, []byte("ng refs/heads/main ")) ||
					!bytes.HasSuffix(got.Stdout, []byte("0000")) || len(got.Stderr) > 0 {
					t.Fatalf("healthy refusal: status %d, stdout %q, stderr %q", got.Status, got.Stdout, got.Stderr)
				}
			} else if got.Status != 255 {
				t.Fatalf("incomplete refusal sent exit %d, want 255", got.Status)
			}
		})
	}
}

// A successful upstream can finish while the agent's read is blocked.
// Its result is logged then, but the agent must get 255 if delivery fails.
func TestPushDeliveryFailsAfterUpstreamSuccess(t *testing.T) {
	for _, mode := range []gridMode{gridNoFlush, gridEmptyPush, gridPush} {
		t.Run(string(mode), func(t *testing.T) {
			c := relaygrid.Case{End: relaygrid.Wait, Sink: relaygrid.Fail}
			switch mode {
			case gridNoFlush:
				c.Prefix = []byte(testPktLine("advertisement without flush\n"))
				c.Events = []relaygrid.Event{relaygrid.Stderr, relaygrid.Exit, relaygrid.EOF}
			case gridEmptyPush:
				c.Prefix = []byte("0000")
				c.Input = gridPushInput(t, mode, "")
				c.FirstChunk = []byte("post-advertisement output\n")
				c.Events = []relaygrid.Event{relaygrid.Stdout, relaygrid.Exit, relaygrid.EOF}
			case gridPush:
				c.Prefix = []byte("0000")
				c.Input = gridPushInput(t, mode, "report-status")
				ref := gridPushRef(t)
				c.FirstChunk = []byte(testPktLine("unpack ok\n") + testPktLine("ok "+ref+"\n") + "0000")
				c.Events = []relaygrid.Event{relaygrid.Stdout, relaygrid.Exit, relaygrid.EOF}
			}
			got := runGitGridCase(t, mode, c, gridFault{delivery: true})
			relaygrid.Judge(t, c, got)
			if !bytes.Equal(got.Stdout, c.Prefix) || len(got.Stderr) > 0 {
				t.Fatalf("failed delivery leaked output after the advertisement: stdout %q, stderr %q", got.Stdout, got.Stderr)
			}
		})
	}
}

func TestGitRelayKeepaliveStopsOnTimeoutOrCancellation(t *testing.T) {
	for _, tc := range []struct {
		name, cancel string
		end          relaygrid.End
	}{
		{name: "unanswered", end: relaygrid.NoReply},
		{name: "blocked-write", end: relaygrid.StallKeepalive},
		{name: "blocked-write-revoked", end: relaygrid.StallKeepalive, cancel: "revoke"},
		{name: "blocked-write-shutdown", end: relaygrid.StallKeepalive, cancel: "shutdown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := relaygrid.Case{End: tc.end, Sink: relaygrid.Fast, Input: []byte{}, Events: []relaygrid.Event{relaygrid.Exit, relaygrid.EOF}}
			got := runGitGridCase(t, gridFetch, c, gridFault{timeout: true, cancel: tc.cancel})
			if tc.cancel != "" {
				if got.Status != relaygrid.NoExit || len(got.Problems) > 0 {
					t.Fatalf("cancellation sent exit status %d, problems %v", got.Status, got.Problems)
				}
				return
			}
			relaygrid.Judge(t, c, got)
		})
	}
}

func TestGitRelayFailedWindowAdjustment(t *testing.T) {
	for _, mode := range []gridMode{gridFetch, gridEmptyPush, gridPush} {
		for _, tc := range []struct {
			name   string
			end    relaygrid.End
			stream relaygrid.Event
			events []relaygrid.Event
		}{
			{"healthy", relaygrid.Wait, relaygrid.Stdout, []relaygrid.Event{relaygrid.Exit, relaygrid.Stderr, relaygrid.Stdout, relaygrid.EOF}},
			{"stdout-after-exit", relaygrid.EarlyWriteFail, relaygrid.Stdout, []relaygrid.Event{relaygrid.Exit, relaygrid.Stderr, relaygrid.Stdout, relaygrid.EOF}},
			{"stdout-before-exit", relaygrid.EarlyWriteFail, relaygrid.Stdout, []relaygrid.Event{relaygrid.Stderr, relaygrid.Stdout, relaygrid.Exit, relaygrid.EOF}},
			{"stderr-before-exit", relaygrid.EarlyWriteFail, relaygrid.Stderr, []relaygrid.Event{relaygrid.Stderr, relaygrid.Exit, relaygrid.EOF}},
		} {
			t.Run(string(mode)+"/"+tc.name, func(t *testing.T) {
				c := relaygrid.Case{End: tc.end, Sink: relaygrid.Fast, Input: []byte{},
					Events: tc.events, FailWindowOn: tc.stream}
				large := bytes.Repeat([]byte("X"), 3<<20)
				if tc.stream == relaygrid.Stderr {
					c.StderrChunk = large
				} else {
					c.FirstChunk = large
				}
				if mode != gridFetch {
					c.Prefix = []byte("0000")
					c.Input = gridPushInput(t, mode, "")
				}
				got := runGitGridCase(t, mode, c, gridFault{})
				relaygrid.Judge(t, c, got)
				n := len(got.Stdout) - len(c.Prefix)
				if tc.stream == relaygrid.Stderr {
					n = len(got.Stderr)
				} else if !bytes.Equal(got.Stderr, relaygrid.StderrLine) {
					t.Errorf("received stderr %q, want %q", got.Stderr, relaygrid.StderrLine)
				}
				if n < 32<<10 || tc.end == relaygrid.EarlyWriteFail && n >= len(large) {
					t.Errorf("received %d bytes from the large output stream", n)
				}
			})
		}
	}
}

func TestGitRelayStdinTeardown(t *testing.T) {
	for _, mode := range []gridMode{gridFetch, gridPush} {
		for _, end := range []relaygrid.End{relaygrid.Wait, relaygrid.FreezeAfterReply} {
			t.Run(string(mode)+"/"+string(end), func(t *testing.T) {
				c := relaygrid.Case{End: end, Sink: relaygrid.Fast, IgnoreStdin: true,
					FirstChunk: []byte("hello\n"),
					Events:     []relaygrid.Event{relaygrid.Stdout, relaygrid.Exit, relaygrid.EOF}}
				if mode == gridPush {
					c.Prefix = []byte("0000")
					c.Input = gridPushInput(t, mode, "")
				}
				c.Input = append(c.Input, bytes.Repeat([]byte("X"), 3<<20)...)
				relaygrid.Judge(t, c, runGitGridCase(t, mode, c, gridFault{}))
			})
		}
	}
}

func TestGitRelayConfirmed255(t *testing.T) {
	for _, mode := range []gridMode{gridFetch, gridEmptyPush, gridPush} {
		t.Run(string(mode), func(t *testing.T) {
			c := relaygrid.Case{End: relaygrid.Wait, Sink: relaygrid.Fast, ExitStatus: 255,
				Events: []relaygrid.Event{relaygrid.Exit, relaygrid.EOF}}
			if mode != gridFetch {
				c.Prefix = []byte("0000")
				c.Input = gridPushInput(t, mode, "")
			}
			relaygrid.Judge(t, c, runGitGridCase(t, mode, c, gridFault{}))
		})
	}
}

func TestGitExitSignalBeforeKeepaliveReply(t *testing.T) {
	for _, end := range []relaygrid.End{relaygrid.SignalBeforeReply, relaygrid.QueuedSignalBeforeReply} {
		t.Run(string(end), func(t *testing.T) {
			c := relaygrid.Case{End: end, Sink: relaygrid.Fast, Events: []relaygrid.Event{relaygrid.Exit, relaygrid.EOF}}
			got := runGitGridCase(t, gridFetch, c, gridFault{})
			relaygrid.Judge(t, c, got)
		})
	}
}

func runGitGridCase(t *testing.T, mode gridMode, c relaygrid.Case, fault gridFault) (got relaygrid.Outcome) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		keys := relaygrid.NewKeys(t)
		var logBuf sshtest.SyncBuffer
		auth := newConcAuth(t, "alice")
		h, err := New(Config{
			SSHKeyPEM:    keys.ClientPEM,
			UpstreamAddr: "upstream.test:22",
			UpstreamUser: "git",
			HostKeys:     []string{keys.HostKey},
		}, auth, auditlog.New(&logBuf, 10))
		if err != nil {
			t.Fatal(err)
		}

		var startEvents chan struct{}
		if c.End == relaygrid.StallKeepalive {
			startEvents = make(chan struct{})
			c.StartEvents = startEvents
		}
		obs := &relaygrid.Observed{}
		cli, srv := sshtest.NewMemPipes("upstream.test:22")
		var server sync.WaitGroup
		defer server.Wait()
		defer cli.Close()
		h.dialContext = func(context.Context, string, string) (net.Conn, error) {
			server.Go(func() { relaygrid.Play(c, srv, keys.Server, obs) })
			return cli, nil
		}

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		release := make(chan struct{})
		outCase := c
		outCase.Prefix = nil
		stdout, stderr := relaygrid.NewSinks(outCase, release)
		var out, errOut io.Writer = stdout, stderr
		if fault.delivery {
			if mode == gridNoFlush {
				errOut = &failGridWrite{Writer: stderr, release: release}
			} else {
				out = &failGridWrite{Writer: stdout, release: release}
			}
		}
		agentInput := c.Input
		var refusalWriter *failGridWrite
		if fault.refusal != "" {
			caps := "\x00report-status"
			switch fault.refusal {
			case "unpack", "sideband":
				if fault.refusal == "sideband" {
					caps += " side-band-64k"
				}
				refusalWriter = &failGridWrite{Writer: out, match: "unpack ok"}
				out = refusalWriter
			case "short":
				refusalWriter = &failGridWrite{Writer: out, match: "unpack ok", partial: true, short: true}
				out = refusalWriter
			case "ng":
				refusalWriter = &failGridWrite{Writer: out, match: "ng refs/heads/main ", partial: true}
				out = refusalWriter
			case "upstream-stderr":
				// The banner precedes the advertisement. Hold the write error
				// until the handler has read the push and decided to refuse it.
				refusalWriter = &failGridWrite{Writer: errOut, match: "receive-pack banner", release: release}
				errOut = refusalWriter
			case "fallback-stderr":
				caps = ""
				refusalWriter = &failGridWrite{Writer: errOut, match: "Baxter: "}
				errOut = refusalWriter
			}
			agentInput = []byte(testPktLine(zeroOID+" "+strings.Repeat("a", 40)+" refs/heads/main"+caps+"\n") + "0000")
		}
		agent := &gitGridAgent{
			Reader: bytes.NewReader(agentInput), stdout: out, stderr: errOut,
			advertisement: len(c.Prefix), failAdvertisement: fault.advertisement,
			status: relaygrid.NoExit,
		}
		done := make(chan struct{})
		start := time.Now()
		go func() {
			defer close(done)
			h.HandleExec(ctx, sshgw.GitExecRequest{
				SessionID: "alice", Channel: agent, Transport: agent,
				Command: gridCommand(mode),
			})
		}()
		if startEvents != nil {
			// Settle SSH's key exchange and stdin writes before stalling any
			// writes. A goroutine waiting on the transport mutex would keep
			// synctest's clock from advancing to the relay deadline.
			synctest.Wait()
			close(startEvents)
		}
		if c.Sink == relaygrid.Slow || fault.delivery || fault.refusal == "upstream-stderr" {
			synctest.Wait()
			if fault.delivery {
				entry := gitGridAudit(logBuf.String(), "git_op")
				if len(entry) != 1 || entry[0]["exit_status"] != float64(0) || entry[0]["result"] != "ok" {
					got.Problems = append(got.Problems, fmt.Sprintf("upstream success was not audited before delivery: %v", entry))
				}
			}
			close(release)
		}
		if fault.cancel != "" {
			synctest.Wait()
			if !srv.PeerWriteStalled() {
				got.Problems = append(got.Problems, "keepalive write did not stall")
			}
			switch fault.cancel {
			case "revoke":
				auth.Revoke("alice")
			case "shutdown":
				go h.Close()
			}
		}
		select {
		case <-done:
			if fault.timeout {
				var want time.Duration
				if fault.cancel == "" {
					want = sshgw.UpstreamKeepaliveTimeout
				}
				if elapsed := time.Since(start); elapsed != want {
					got.Problems = append(got.Problems, fmt.Sprintf("handler finished after %v, want %v", elapsed, want))
				}
				if c.End == relaygrid.StallKeepalive && !srv.PeerWriteStalled() {
					got.Problems = append(got.Problems, "no stalled write occurred")
				}
			}
		case <-time.After(time.Hour):
			// Release a stuck handler before leaving the synctest bubble.
			cancel()
			_ = cli.Close()
			<-done
			got.Status = relaygrid.Hung
			return
		}
		h.Close()
		server.Wait()
		direction := DirectionPush
		if mode == gridFetch {
			direction = DirectionFetch
		}
		got.Status, got.Observed = agent.status, obs
		got.Stdout = append(agent.prefix.Bytes(), stdout.Bytes()...)
		got.Problems = append(got.Problems, agent.problems...)
		want := c.Oracle()
		if fault.refusal != "" {
			want.Failed = fault.refusal != "healthy"
			if want.Failed {
				want.Reason = "output_incomplete"
				if !refusalWriter.failed {
					got.Problems = append(got.Problems, "the agent's write fault did not occur")
				}
			}
		}
		got.Stderr, got.Problems = checkGitGridAudit(got, want, logBuf.String(), direction, stderr.Bytes(), fault)
	})
	return got
}

type gitGridAgent struct {
	io.Reader
	stdout, stderr    io.Writer
	advertisement     int
	failAdvertisement bool
	prefix            bytes.Buffer
	status            uint32
	problems          []string
}

func (a *gitGridAgent) Write(p []byte) (int, error) {
	if a.prefix.Len() < a.advertisement {
		if a.failAdvertisement {
			return 0, errors.New("agent refused the advertisement")
		}
		return a.prefix.Write(p)
	}
	return a.stdout.Write(p)
}

func (a *gitGridAgent) Close() error          { return nil }
func (a *gitGridAgent) CloseWrite() error     { return nil }
func (a *gitGridAgent) Stderr() io.ReadWriter { return gitGridStderr{a.stderr} }
func (a *gitGridAgent) SendRequest(name string, _ bool, payload []byte) (bool, error) {
	if name == "exit-status" {
		if len(payload) != 4 || a.status != relaygrid.NoExit {
			a.problems = append(a.problems, "malformed or duplicate exit-status request")
		} else {
			a.status = binary.BigEndian.Uint32(payload)
		}
	}
	return true, nil
}

type gitGridStderr struct{ io.Writer }

func (gitGridStderr) Read([]byte) (int, error) { return 0, io.EOF }

type failGridWrite struct {
	io.Writer
	release <-chan struct{}
	failed  bool
	match   string
	partial bool
	short   bool
}

func (w *failGridWrite) Write(p []byte) (int, error) {
	if w.failed || w.match != "" && !bytes.Contains(p, []byte(w.match)) {
		return w.Writer.Write(p)
	}
	if w.release != nil {
		<-w.release
	}
	w.failed = true
	n := 0
	if w.partial {
		n, _ = w.Writer.Write(p[:len(p)/2])
	}
	if w.short {
		return n, nil
	}
	return n, errors.New("agent write failed")
}

func gitGridAudit(logs, name string) []map[string]any {
	var entries []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(logs), "\n") {
		var e map[string]any
		if json.Unmarshal([]byte(line), &e) == nil && e["msg"] == name {
			entries = append(entries, e)
		}
	}
	return entries
}

func checkGitGridAudit(got relaygrid.Outcome, want relaygrid.Expectation, logs, direction string, stderr []byte, fault gridFault) ([]byte, []string) {
	problems := got.Problems
	entries := gitGridAudit(logs, "git_op")
	wantOpStatus := got.Status
	if fault.refusal == "fallback-stderr" {
		wantOpStatus = 1
	} else if fault.delivery || fault.refusal != "" {
		wantOpStatus = 0
	} else if fault.cancel != "" {
		wantOpStatus = 255
	}
	if len(entries) != 1 || entries[0]["direction"] != direction || entries[0]["exit_status"] != float64(wantOpStatus) {
		problems = append(problems, fmt.Sprintf("git_op audit = %v, want one %s with exit status %d", entries, direction, wantOpStatus))
	}

	if fault.refusal != "" && len(entries) == 1 {
		if entries[0]["result"] != "denied" || entries[0]["reason"] != "access_denied" || entries[0]["repo"] != nil {
			problems = append(problems, fmt.Sprintf("policy audit for unverified repository = %v", entries))
		}
	}
	failures := gitGridAudit(logs, "git_relay_failed")
	if !want.Failed || fault.cancel != "" {
		if fault.cancel != "" && len(stderr) > 0 {
			problems = append(problems, fmt.Sprintf("cancelled Git relay sent stderr %q", stderr))
		}
		if len(failures) != 0 {
			problems = append(problems, fmt.Sprintf("unexpected relay failure audit: %v", failures))
		}
		return stderr, problems
	}
	if len(failures) != 1 || failures[0]["direction"] != direction || failures[0]["exit_status"] != float64(255) {
		return stderr, append(problems, fmt.Sprintf("git_relay_failed audit = %v, want one %s with status 255", failures, direction))
	}
	entry := failures[0]
	if fault.refusal != "" && entry["repo"] != nil {
		problems = append(problems, fmt.Sprintf("relay audit named an unverified repository: %v", entry))
	}
	reason, _ := entry["reason"].(string)
	logID, _ := entry["log_id"].(string)
	if logID == "" {
		return stderr, append(problems, "no log_id in git_relay_failed")
	}
	if err := want.CheckReason(reason); err != nil {
		problems = append(problems, err.Error())
	}
	var phrase string
	switch reason {
	case "output_incomplete":
		phrase = "the Git response could not be relayed in full"
	case "upstream_window_failed":
		phrase = "the SSH connection failed while relaying GitHub's output"
	case "no_exit_status":
		phrase = "GitHub did not report one exit status for the command"
	case "upstream_unconfirmed":
		phrase = "Baxter could not confirm the command's result with GitHub"
	default:
		return stderr, append(problems, fmt.Sprintf("unexpected Git relay failure reason %q", reason))
	}
	msg := []byte("Baxter: " + phrase + " (log " + logID + ")\n")
	if !bytes.HasSuffix(stderr, msg) {
		return stderr, append(problems, fmt.Sprintf("stderr did not end with %q", msg))
	}
	return bytes.TrimSuffix(stderr, msg), problems
}
