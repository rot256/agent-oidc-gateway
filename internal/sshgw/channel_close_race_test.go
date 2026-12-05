package sshgw_test

import (
	"fmt"
	"sync"
	"testing"
)

// TestConcurrencyChannelCloseTearsDownUpstreamExec closes individual exec
// and sftp channels while their upstream commands are still running and
// other channels on the same connection keep working. Closing a channel ends
// that session, so the matching upstream exec or sftp server must be torn
// down even though the client connection stays up; a command that ignores
// stdin EOF must not keep running on the box until the whole connection goes
// away.
func TestConcurrencyChannelCloseTearsDownUpstreamExec(t *testing.T) {
	env := newConcEnv(t)
	env.serve()
	sess := env.newSession(t)
	base := takeGoroutineBaseline()

	nExecs := concScale(8, 3)
	client := env.dialBox(t, sess)

	var wg sync.WaitGroup
	for i := 0; i < nExecs; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := client.NewSession()
			if err != nil {
				t.Errorf("NewSession: %v", err)
				return
			}
			stdin, err := s.StdinPipe()
			if err != nil {
				t.Errorf("StdinPipe: %v", err)
				return
			}
			if i%2 == 0 {
				err = s.Start("block")
			} else {
				err = s.RequestSubsystem("sftp")
			}
			if err != nil {
				t.Errorf("start %d: %v", i, err)
				return
			}
			// Half-closing stdin must not end the exec; only closing the
			// channel does.
			if err := stdin.Close(); err != nil {
				t.Errorf("close stdin: %v", err)
			}
			<-env.target.blockStarts
			_ = s.Close()
		}()
	}
	wg.Wait()
	if t.Failed() {
		t.FailNow()
	}

	waitFor(t, "upstream execs torn down after channel close", func() bool {
		return env.target.activeExecs.Load() == 0
	})

	// The connection and its upstream stay usable.
	for i := 0; i < 2; i++ {
		if err := runCat(client, fmt.Appendf(nil, "after-close-%d", i)); err != nil {
			t.Fatalf("exec after channel close: %v", err)
		}
	}
	if got := env.target.activeConns.Load(); got != 1 {
		t.Fatalf("upstream connections = %d, want 1", got)
	}

	_ = client.Close()
	waitFor(t, "upstream connection closed", func() bool { return env.target.activeConns.Load() == 0 })
	waitGoroutines(t, base)
}
