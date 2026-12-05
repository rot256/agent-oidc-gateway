package gitgw

import (
	"runtime"
	"testing"
)

// testCloseDuringOperation closes the handler while a fetch or push is
// blocked on upstream (gate names the blocked upstream command). Close must
// cancel the operation and return without waiting for upstream; operations
// arriving after Close must fail without contacting upstream; nothing may
// leak. HandleExec calls arriving after Close used to call wg.Add on a
// WaitGroup that Close was already waiting on.
func testCloseDuringOperation(t *testing.T, gate string) {
	baseline := runtime.NumGoroutine()
	e := newConcEnv(t, "alice")
	ref := "refs/heads/agent/alice/feature"
	oid := e.commit(e.mainOID, "alice work")

	g := e.up.setGate(gate)
	done := make(chan struct{})
	var res pushResult
	go func() {
		defer close(done)
		if gate == "git-receive-pack" {
			res.out, res.err = e.push("alice", oid, ref)
		} else {
			res.out, res.err = e.lsRemote("alice")
		}
	}()
	waitOrFatal(t, g.arrived, "upstream exec to block")

	closed := make(chan struct{})
	go func() {
		defer close(closed)
		_ = e.h.Close()
	}()
	waitOrFatal(t, closed, "Close to return with upstream blocked")
	waitOrFatal(t, done, "operation to abort")
	g.open()
	if res.err == nil {
		t.Fatalf("operation succeeded across Close:\n%s", res.out)
	}

	upBefore := e.up.uploadPacks.Load() + e.up.receivePacks.Load()
	if out, err := e.push("alice", oid, ref); err == nil {
		t.Errorf("push after Close succeeded:\n%s", out)
	}
	if out, err := e.lsRemote("alice"); err == nil {
		t.Errorf("fetch after Close succeeded:\n%s", out)
	}
	if got := e.up.uploadPacks.Load() + e.up.receivePacks.Load(); got != upBefore {
		t.Errorf("operations after Close reached upstream (%d new execs)", got-upBefore)
	}
	if log := e.upstreamPushLog(); len(log) != 0 {
		t.Errorf("upstream accepted %v", log)
	}
	if _, ok := refsOf(t, e.upRepo)[ref]; ok {
		t.Errorf("upstream has %s", ref)
	}

	e.assertHandlersReturned()
	e.shutdown()
	checkNoGoroutineLeak(t, baseline)
}

func TestConcurrencyCloseDuringFetch(t *testing.T) { testCloseDuringOperation(t, "git-upload-pack") }
func TestConcurrencyCloseDuringPush(t *testing.T)  { testCloseDuringOperation(t, "git-receive-pack") }
