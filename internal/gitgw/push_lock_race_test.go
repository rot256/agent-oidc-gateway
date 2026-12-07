//go:build unix

package gitgw

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// hookPause holds the next pre-receive hook after it has finished (and so
// after the push reached upstream) but before receive-pack updates the
// mirror refs.
type hookPause struct {
	t      testing.TB
	dir    string
	hooked chan string // hook exit code, once the hook has finished
}

// pauseNextHook arms the wrapper installed by newConcEnv to hold the next
// pre-receive hook.
func (e *concEnv) pauseNextHook() *hookPause {
	e.t.Helper()
	for _, name := range []string{"hooked", "resume"} {
		if err := syscall.Mkfifo(filepath.Join(e.helperDir, name), 0o600); err != nil {
			e.t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(e.helperDir, "pause"), nil, 0o600); err != nil {
		e.t.Fatal(err)
	}
	p := &hookPause{t: e.t, dir: e.helperDir, hooked: make(chan string, 1)}
	go func() {
		// Opening a FIFO for reading blocks until the hook opens it.
		b, err := os.ReadFile(filepath.Join(p.dir, "hooked"))
		if err != nil {
			b = []byte("read error: " + err.Error())
		}
		p.hooked <- strings.TrimSpace(string(b))
	}()
	return p
}

// wait blocks until the hook has finished and returns its exit code.
func (p *hookPause) wait() string {
	p.t.Helper()
	select {
	case rc := <-p.hooked:
		return rc
	case <-time.After(10 * time.Second):
		p.t.Fatal("timed out waiting for the pre-receive hook")
		return ""
	}
}

// resume lets the held receive-pack continue.
func (p *hookPause) resume() {
	p.t.Helper()
	f, err := os.OpenFile(filepath.Join(p.dir, "resume"), os.O_WRONLY, 0)
	if err != nil {
		p.t.Fatal(err)
	}
	_ = f.Close()
}

// parkedOnRepoLock reports whether a goroutine running (*Handler).fn is
// parked acquiring a repo lock.
func parkedOnRepoLock(fn string) bool {
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, 2*len(buf))
	}
	for _, g := range strings.Split(string(buf), "\n\n") {
		header, _, _ := strings.Cut(g, "\n")
		parked := strings.Contains(header, "[sync.Mutex.Lock") || strings.Contains(header, "[sync.RWMutex.Lock") || strings.Contains(header, "[semacquire")
		lockedCall := strings.Contains(g, "sync.(*Mutex).Lock(") || strings.Contains(g, "sync.(*RWMutex).Lock(")
		if parked && lockedCall && strings.Contains(g, "gitgw.(*Handler)."+fn+"(") {
			return true
		}
	}
	return false
}

// waitParkedOrDone polls until a goroutine running (*Handler).fn is parked
// on a repo lock (true) or done is closed (false).
func waitParkedOrDone(t testing.TB, fn string, done <-chan struct{}) bool {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		select {
		case <-done:
			return false
		default:
		}
		if parkedOnRepoLock(fn) {
			return true
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s neither finished nor parked on a repo lock", fn)
		}
		time.Sleep(time.Millisecond)
	}
}

// A fetch arriving after a push's pre-receive hook has pushed upstream, but
// before receive-pack has updated the mirror ref, must not refresh the
// mirror in between: the refresh would create the ref first and
// receive-pack would then fail the push, telling the client that a push
// upstream had accepted was rejected.
func TestConcurrencyFetchBeforeMirrorRefUpdate(t *testing.T) {
	baseline := runtime.NumGoroutine()
	e := newConcEnv(t, "alice")
	ref := concRef("alice", "feature")
	oid := e.commit(e.mainOID, "alice work")

	pause := e.pauseNextHook()
	pushDone := make(chan struct{})
	var pushRes pushResult
	go func() {
		defer close(pushDone)
		pushRes.out, pushRes.err = e.push("alice", oid, ref)
	}()
	if rc := pause.wait(); rc != "0" {
		pause.resume()
		<-pushDone
		t.Fatalf("pre-receive hook exited %s:\n%s", rc, pushRes.out)
	}
	// The hook allowed the push, so upstream has it.
	if log := e.upstreamPushLog(); len(log) != 1 || log[0] != (pushLogEntry{zeroOID, oid, ref}) {
		t.Fatalf("upstream push log = %v, want the one push", log)
	}

	fetchDone := make(chan struct{})
	var fetchRes pushResult
	go func() {
		defer close(fetchDone)
		fetchRes.out, fetchRes.err = e.lsRemote("alice")
	}()
	// Either the fetch waits for the push to finish, or it completes (and
	// refreshes the mirror) while receive-pack is still held.
	waitParkedOrDone(t, "handleFetch", fetchDone)
	pause.resume()

	waitOrFatal(t, pushDone, "push")
	waitOrFatal(t, fetchDone, "fetch")
	if pushRes.err != nil {
		t.Errorf("push accepted upstream was reported failed: %v\n%s", pushRes.err, pushRes.out)
	}
	if fetchRes.err != nil {
		t.Errorf("fetch failed: %v\n%s", fetchRes.err, fetchRes.out)
	} else if !strings.Contains(fetchRes.out, oid+"\t"+ref) {
		t.Errorf("fetch after the push does not list %s at %s:\n%s", ref, oid, fetchRes.out)
	}
	if log := e.upstreamPushLog(); len(log) != 1 {
		t.Errorf("upstream push log = %v, want the one push", log)
	}
	e.assertMirrorMatchesUpstream("alice", false)

	e.assertHandlersReturned()
	e.shutdown()
	checkNoGoroutineLeak(t, baseline)
}
