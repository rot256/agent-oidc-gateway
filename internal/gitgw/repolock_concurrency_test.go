//go:build unix

package gitgw

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

// Tests for operations waiting on, or holding, the per-repo lock.

// testCancelWhileQueuedOnLock starts bob's push while alice's push holds
// the repo lock (blocked in upstream receive-pack) and, once bob's push is
// parked on the lock, revokes bob, ends bob's session or closes the
// handler. bob's push must fail without contacting upstream. alice's push
// must succeed, unless the handler was closed, in which case Close must
// return while upstream is still blocked and nothing may reach upstream.
func testCancelWhileQueuedOnLock(t *testing.T, how string) {
	baseline := runtime.NumGoroutine()
	e := newConcEnv(t, "alice", "bob")
	aliceRef, bobRef := concRef("alice", "feature"), concRef("bob", "feature")
	aliceOID, bobOID := e.commit(e.mainOID, "alice work"), e.commit(e.mainOID, "bob work")

	g := e.up.setGate("git-receive-pack")
	aliceDone := make(chan struct{})
	var aliceRes pushResult
	go func() {
		defer close(aliceDone)
		aliceRes.out, aliceRes.err = e.push("alice", aliceOID, aliceRef)
	}()
	waitOrDone(t, g.arrived, aliceDone, "alice's upstream push to block", func() string {
		return fmt.Sprintf("err=%v\n%s", aliceRes.err, aliceRes.out)
	})
	// alice's refresh is done; any later upload-pack would be bob's.
	uploadsBefore := e.up.uploadPacks.Load()

	bobDone := make(chan struct{})
	var bobRes pushResult
	go func() {
		defer close(bobDone)
		bobRes.out, bobRes.err = e.push("bob", bobOID, bobRef)
	}()
	if !waitParkedOrDone(t, "handlePush", bobDone) {
		t.Fatalf("bob's push finished while alice held the repo lock: %v\n%s", bobRes.err, bobRes.out)
	}

	switch how {
	case "revoke":
		e.auth.Revoke("bob")
	case "session end":
		e.auth.EndSession("bob")
	case "close":
		closed := make(chan struct{})
		go func() {
			defer close(closed)
			_ = e.h.Close()
		}()
		waitOrFatal(t, closed, "Close to return with upstream blocked")
		waitOrFatal(t, aliceDone, "alice's push to abort")
		waitOrFatal(t, bobDone, "bob's push to abort")
	}
	g.open()
	waitOrFatal(t, aliceDone, "alice's push")
	waitOrFatal(t, bobDone, "bob's push")

	if bobRes.err == nil {
		t.Errorf("bob's push succeeded after %s:\n%s", how, bobRes.out)
	}
	if n := e.up.uploadPacks.Load() - uploadsBefore; n != 0 {
		t.Errorf("bob's push ran %d upstream upload-packs, want none", n)
	}
	var wantLog []pushLogEntry
	if how == "close" {
		if aliceRes.err == nil {
			t.Errorf("alice's push succeeded across Close:\n%s", aliceRes.out)
		}
	} else {
		if aliceRes.err != nil {
			t.Errorf("alice's push failed: %v\n%s", aliceRes.err, aliceRes.out)
		}
		if n := e.up.receivePacks.Load(); n != 1 {
			t.Errorf("upstream receive-pack ran %d times, want once (alice's push)", n)
		}
		wantLog = []pushLogEntry{{zeroOID, aliceOID, aliceRef}}
		e.assertMirrorMatchesUpstream("alice", false)
	}
	if log := e.upstreamPushLog(); fmt.Sprint(log) != fmt.Sprint(wantLog) {
		t.Errorf("upstream push log = %v, want %v", log, wantLog)
	}
	if _, ok := refsOf(t, e.upRepo)[bobRef]; ok {
		t.Errorf("upstream has %s", bobRef)
	}

	e.assertHandlersReturned()
	e.shutdown()
	checkNoGoroutineLeak(t, baseline)
}

func TestConcurrencyRevokeWhileQueuedOnLock(t *testing.T) {
	testCancelWhileQueuedOnLock(t, "revoke")
}

func TestConcurrencySessionEndWhileQueuedOnLock(t *testing.T) {
	testCancelWhileQueuedOnLock(t, "session end")
}

func TestConcurrencyCloseWhileQueuedOnLock(t *testing.T) {
	testCancelWhileQueuedOnLock(t, "close")
}

// rawFetch is a fetch client that reads the ref advertisement and then
// goes quiet, so upload-pack stays running. With stopReading it also stops
// reading the channel after the first frame, so upload-pack's further
// output is never consumed.
type rawFetch struct {
	cancel     context.CancelFunc
	client     net.Conn
	advertised chan struct{} // closed on the first stdout frame
	returned   chan struct{} // closed when HandleExec returns
	readerDone chan struct{}
	exitCode   atomic.Int64 // -1 until an exit-status frame arrives
}

func (e *concEnv) startRawFetch(sessionID string, stopReading bool) *rawFetch {
	ctx, cancel := context.WithCancel(context.Background())
	server, client := net.Pipe()
	r := &rawFetch{
		cancel:     cancel,
		client:     client,
		advertised: make(chan struct{}),
		returned:   make(chan struct{}),
		readerDone: make(chan struct{}),
	}
	r.exitCode.Store(-1)
	go func() {
		defer close(r.returned)
		e.h.HandleExec(ctx, sshgw.GitExecRequest{
			SessionID: sessionID,
			Command:   "git-upload-pack '" + concOwner + "/" + concRepo + ".git'",
			Channel:   &frameChannel{conn: server},
		})
	}()
	go func() {
		defer close(r.readerDone)
		advertised := false
		for {
			typ, payload, err := readFrame(client)
			if err != nil {
				return
			}
			switch {
			case typ == frameStdout && !advertised:
				advertised = true
				close(r.advertised)
				if stopReading {
					return
				}
			case typ == frameExit && len(payload) == 4:
				r.exitCode.Store(int64(binary.BigEndian.Uint32(payload)))
			}
		}
	}()
	return r
}

func (r *rawFetch) close() {
	r.cancel()
	_ = r.client.Close()
	<-r.returned
	<-r.readerDone
}

// An active fetch holds the repo's shared lock so its upload-pack sees one
// consistent, pruned snapshot: a push to the same repo waits until the fetch
// finishes or is canceled, while a push and fetch on another repo complete
// without waiting.
func TestConcurrencyActiveFetchSerializesSameRepoAndAllowsOtherRepo(t *testing.T) {
	baseline := runtime.NumGoroutine()
	e := newConcEnv(t, "alice", "bob")
	bobRef := concRef("bob", "feature")
	bobOID := e.commit(e.mainOID, "bob work")

	// Set up a second repo to verify a stalled fetch on repo 1 never blocks repo 2.
	const repo2 = concRepo + "-2"
	upRepo2 := filepath.Join(e.up.reposDir, concOwner, repo2+".git")
	concGitMust(t, "", "init", "--quiet", "--bare", "-b", "main", upRepo2)
	concGitMust(t, e.local, "push", "--quiet", upRepo2, e.mainOID+":refs/heads/main")
	url2 := "git@gateway.invalid:" + concOwner + "/" + repo2 + ".git"

	fetch := e.startRawFetch("alice", true)
	defer fetch.close()
	waitOrFatal(t, fetch.advertised, "ref advertisement")

	// Push to the same repo must wait for the active fetch's shared lock.
	bobDone := make(chan struct{})
	var bobRes pushResult
	go func() {
		defer close(bobDone)
		bobRes.out, bobRes.err = e.push("bob", bobOID, bobRef)
	}()
	if !waitParkedOrDone(t, "handlePush", bobDone) {
		t.Fatalf("push mutated repo 1 while alice's fetch held the snapshot lock: %v\n%s", bobRes.err, bobRes.out)
	}

	// Push and fetch on repo 2 complete immediately while repo 1's fetch is stalled.
	if out, err := concGit(e.local, e.clientEnv("bob"), "push", "--quiet", url2, bobOID+":"+bobRef); err != nil {
		t.Fatalf("push to repo 2 while repo 1 fetch is stalled failed: %v\n%s", err, out)
	}
	if out, err := concGit("", e.clientEnv("bob"), "ls-remote", url2); err != nil || !strings.Contains(out, bobOID+"\t"+bobRef) {
		t.Fatalf("ls-remote repo 2 while repo 1 fetch is stalled: err=%v out=%q", err, out)
	}

	// Ending alice's fetch releases the shared lock and lets bob's push complete.
	fetch.close()
	waitOrFatal(t, bobDone, "bob's push after alice's fetch ends")
	if bobRes.err != nil {
		t.Fatalf("bob's push failed: %v\n%s", bobRes.err, bobRes.out)
	}
	out, err := e.lsRemote("bob")
	if err != nil {
		t.Fatalf("fetch after bob's push failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, bobOID+"\t"+bobRef) {
		t.Errorf("fetch does not list %s at %s:\n%s", bobRef, bobOID, out)
	}
	if log, want := e.upstreamPushLog(), []pushLogEntry{{zeroOID, bobOID, bobRef}}; fmt.Sprint(log) != fmt.Sprint(want) {
		t.Errorf("upstream push log = %v, want %v", log, want)
	}
	e.assertMirrorMatchesUpstream("bob", false)

	e.assertHandlersReturned()
	e.shutdown()
	checkNoGoroutineLeak(t, baseline)
}

// testCancelIdleFetch starts a fetch whose client stops after the ref
// advertisement, then revokes the fetch's grant, ends its session or
// cancels the context HandleExec got (the client's SSH connection
// dropping). The fetch must end with a failure.
func testCancelIdleFetch(t *testing.T, how string) {
	baseline := runtime.NumGoroutine()
	e := newConcEnv(t, "alice")

	fetch := e.startRawFetch("alice", false)
	defer fetch.close()
	waitOrFatal(t, fetch.advertised, "ref advertisement")

	switch how {
	case "revoke":
		e.auth.Revoke("alice")
	case "session end":
		e.auth.EndSession("alice")
	case "disconnect":
		fetch.cancel()
	}
	waitOrFatal(t, fetch.returned, "the idle fetch to end")
	fetch.close()

	if code := fetch.exitCode.Load(); code == 0 {
		t.Errorf("idle fetch reported exit status 0 after %s", how)
	}

	e.assertHandlersReturned()
	e.shutdown()
	checkNoGoroutineLeak(t, baseline)
}

func TestConcurrencyRevokeIdleFetch(t *testing.T)     { testCancelIdleFetch(t, "revoke") }
func TestConcurrencySessionEndIdleFetch(t *testing.T) { testCancelIdleFetch(t, "session end") }
func TestConcurrencyDisconnectIdleFetch(t *testing.T) { testCancelIdleFetch(t, "disconnect") }

// Repo locks are per repo: while a push to one repo holds its lock
// (blocked upstream), a push and a fetch on another repo complete.
func TestConcurrencyReposLockedIndependently(t *testing.T) {
	baseline := runtime.NumGoroutine()
	e := newConcEnv(t, "alice")
	const repo2 = concRepo + "-2"
	upRepo2 := filepath.Join(e.up.reposDir, concOwner, repo2+".git")
	concGitMust(t, "", "init", "--quiet", "--bare", "-b", "main", upRepo2)
	concGitMust(t, e.local, "push", "--quiet", upRepo2, e.mainOID+":refs/heads/main")
	url2 := "git@gateway.invalid:" + concOwner + "/" + repo2 + ".git"

	ref := concRef("alice", "feature")
	oid1, oid2 := e.commit(e.mainOID, "repo 1 work"), e.commit(e.mainOID, "repo 2 work")

	g := e.up.setGate("git-receive-pack")
	done1 := make(chan struct{})
	var res1 pushResult
	go func() {
		defer close(done1)
		res1.out, res1.err = e.push("alice", oid1, ref)
	}()
	waitOrDone(t, g.arrived, done1, "the push to the first repo to block upstream", func() string {
		return fmt.Sprintf("err=%v\n%s", res1.err, res1.out)
	})

	// These run to completion while the first repo's lock is held. The
	// push takes the second repo's lock for writing twice (refresh and
	// hook); under -short it is enough.
	if out, err := concGit(e.local, e.clientEnv("alice"), "push", "--quiet", url2, oid2+":"+ref); err != nil {
		t.Fatalf("push to the second repo failed: %v\n%s", err, out)
	}
	if !testing.Short() {
		out, err := concGit("", e.clientEnv("alice"), "ls-remote", url2)
		if err != nil {
			t.Fatalf("fetch from the second repo failed: %v\n%s", err, out)
		}
		if !strings.Contains(out, oid2+"\t"+ref) {
			t.Errorf("second repo does not list %s at %s:\n%s", ref, oid2, out)
		}
	}
	select {
	case <-done1:
		t.Fatalf("push to the first repo finished while blocked upstream: %v\n%s", res1.err, res1.out)
	default:
	}

	g.open()
	waitOrFatal(t, done1, "the push to the first repo")
	if res1.err != nil {
		t.Errorf("push to the first repo failed: %v\n%s", res1.err, res1.out)
	}
	if got := refsOf(t, e.upRepo)[ref]; got != oid1 {
		t.Errorf("first repo upstream %s = %q, want %s", ref, got, oid1)
	}
	e.assertMirrorMatchesUpstream("alice", false)
	up2, mirror2 := refsOf(t, upRepo2), refsOf(t, e.h.mirrorPath(githubrepo.ID(concOwner+"/"+repo2)))
	if up2[ref] != oid2 || fmt.Sprint(up2) != fmt.Sprint(mirror2) {
		t.Errorf("second repo: upstream %v, mirror %v, want both with %s at %s", up2, mirror2, ref, oid2)
	}

	e.assertHandlersReturned()
	e.shutdown()
	checkNoGoroutineLeak(t, baseline)
}

// A revocation that lands while the watcher is backing off after a renewal
// that did not extend the expiry is acted on by the end of the back-off
// (10ms), with no further successful re-authorization in between.
func TestTimingWatchRevokeDuringStaleBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &timingAuth{start: time.Now()}
		exp := a.start.Add(time.Second)
		grantDone := make(chan struct{})
		var revoked atomic.Bool
		a.reply = func(int) (*credservice.AuthorizationResult, error) {
			if revoked.Load() {
				return nil, errors.New("revoked")
			}
			return timingResult(exp, grantDone), nil
		}
		w := startWatch(a, time.Hour, timingResult(exp, grantDone), nil)

		// The stale renewal at 1s starts a 10ms back-off.
		time.Sleep(time.Second + time.Millisecond)
		synctest.Wait()
		if calls := a.callTimes(); len(calls) != 1 || calls[0] != time.Second {
			t.Fatalf("re-authorizations at %v, want one at 1s", calls)
		}
		revoked.Store(true)
		close(grantDone)

		time.Sleep(9 * time.Millisecond)
		synctest.Wait()
		if !w.cancelled.Load() || !w.isReturned() {
			t.Fatal("revocation during the back-off not acted on by its end")
		}
		if at := time.Duration(w.cancelAt.Load()); at < time.Second+time.Millisecond || at > time.Second+10*time.Millisecond {
			t.Errorf("cancelled at %v, want between the revocation (1.001s) and the end of the back-off (1.01s)", at)
		}
		if n := w.cancels.Load(); n != 1 {
			t.Errorf("cancelOp called %d times, want 1", n)
		}
		if calls := a.callTimes(); len(calls) > 2 {
			t.Errorf("re-authorizations at %v, want at most one after the revocation", calls)
		}
	})
}

func TestPushDoesNotAdvertiseReplacementRefs(t *testing.T) {
	for _, duringRefresh := range []bool{false, true} {
		name := "while queued"
		if duringRefresh {
			name = "during refresh"
		}
		t.Run(name, func(t *testing.T) {
			const session = "alice"
			e := newConcEnv(t, session)
			const privateRef = "refs/heads/replacement-only"
			concGitMust(t, e.upRepo, "update-ref", privateRef, e.mainOID)
			oid := e.commit(e.mainOID, "queued push")
			var release func()
			var gate *execGate
			lock := e.h.repoLock(githubrepo.ID(concOwner + "/" + concRepo))
			if duringRefresh {
				gate = e.up.setGate("git-upload-pack")
				release = gate.open
				defer release()
			} else {
				lock.Lock()
				release = sync.OnceFunc(lock.Unlock)
				defer release()
			}

			done := make(chan struct{})
			var res pushResult
			go func() {
				defer close(done)
				env := append(e.clientEnv(session), "GIT_TRACE_PACKET=1")
				res.out, res.err = concGit(e.local, env, "push", e.url(), oid+":"+concRef(session, "work"))
			}()
			if gate != nil {
				waitOrDone(t, gate.arrived, done, "push to start upstream refresh", func() string {
					return fmt.Sprintf("err=%v\n%s", res.err, res.out)
				})
			} else if !waitParkedOrDone(t, "handlePush", done) {
				t.Fatalf("push finished before waiting for repo lock: %v\n%s", res.err, res.out)
			}
			e.auth.replacement.Store(true)
			release()
			waitOrFatal(t, done, "push to be refused")
			if res.err == nil || strings.Contains(res.out, privateRef) {
				t.Fatalf("replacement refs were not safely refused: %v\n%s", res.err, res.out)
			}
			if !duringRefresh && e.up.uploadPacks.Load() != 0 {
				t.Fatal("queued push contacted the replacement repository")
			}
		})
	}
}

// stalledPushOutput simulates SSH flow control: after the advertisement is
// consumed, a data write cannot complete until the transport closes.
type stalledPushOutput struct {
	ssh.Channel
	armed   <-chan struct{}
	blocked chan struct{}
	closed  <-chan struct{}
}

func (s stalledPushOutput) Write(p []byte) (int, error) {
	select {
	case <-s.armed:
		close(s.blocked)
		<-s.closed
		return 0, net.ErrClosed
	default:
		return s.Channel.Write(p)
	}
}

type closeSignalTransport struct {
	io.Closer
	once   sync.Once
	closed chan struct{}
}

func (c *closeSignalTransport) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Closer.Close()
}

func TestConcurrencyStalledPushOutputDoesNotHoldRepoLock(t *testing.T) {
	e := newConcEnv(t, "alice", "bob")
	e.h.opTimeout = 5 * time.Second
	ref := concRef("alice", "feature")
	oid := e.commit(e.mainOID, "alice work")
	armed, blocked := make(chan struct{}), make(chan struct{})
	transport := &closeSignalTransport{closed: make(chan struct{})}
	e.bridge.mu.Lock()
	e.bridge.wrapExec = func(req *sshgw.GitExecRequest) {
		if req.SessionID == "alice" {
			transport.Closer = req.Transport
			req.Transport = transport
			req.Channel = stalledPushOutput{Channel: req.Channel, armed: armed, blocked: blocked, closed: transport.closed}
		}
	}
	e.bridge.mu.Unlock()
	// Unblock the fixture even on failure, so shutdown does not mask it.
	defer transport.once.Do(func() { close(transport.closed) })

	upstreamPush := e.up.setGate("git-receive-pack")
	pushDone := make(chan struct{})
	var push pushResult
	go func() {
		defer close(pushDone)
		push.out, push.err = e.push("alice", oid, ref)
	}()
	waitOrDone(t, upstreamPush.arrived, pushDone, "upstream push to start", func() string {
		return fmt.Sprintf("err=%v\n%s", push.err, push.out)
	})
	close(armed)
	upstreamPush.open()
	waitOrFatal(t, blocked, "push output to stall")

	fetchDone := make(chan struct{})
	var fetch pushResult
	go func() {
		defer close(fetchDone)
		fetch.out, fetch.err = e.lsRemote("bob")
	}()
	select {
	case <-fetchDone:
		select {
		case <-transport.closed:
			t.Fatal("repo was released only when the stalled push timed out")
		default:
		}
	case <-transport.closed:
		t.Fatal("fetch could not complete while push output was stalled")
	case <-time.After(e.h.opTimeout):
		t.Fatal("fetch was blocked past the push operation timeout")
	}
	if fetch.err != nil || !strings.Contains(fetch.out, oid+"\t"+ref) {
		t.Fatalf("fetch did not see the completed push: %v\n%s", fetch.err, fetch.out)
	}
	select {
	case <-pushDone:
		if push.err == nil {
			t.Fatalf("stalled push received a successful exit status:\n%s", push.out)
		}
	case <-time.After(e.h.opTimeout):
		t.Fatal("operation timeout did not close the stalled push transport")
	}
	e.assertHandlersReturned()
}
