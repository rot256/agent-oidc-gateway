package sshgw_test

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// TestConcurrencyBoxSessionLimitKeepsSiblings has the box refuse session
// channels beyond a per-connection limit (OpenSSH's MaxSessions) while
// several execs share the bastion connection's upstream. A refused channel
// open is the box's answer for that one exec: the gateway must refuse the
// exec and leave the shared upstream connection, and the execs running on
// it, alone. It must not tear the upstream down and retry on a new
// connection, which would kill the running execs and sidestep the box's
// limit. The refused exec reports why with exit status 255, as the gateway
// does for every box it cannot start a command on.
func TestConcurrencyBoxSessionLimitKeepsSiblings(t *testing.T) {
	env := newConcEnv(t)
	const limit = 2
	env.target.maxSessions.Store(limit)
	env.serve()
	sess := env.newSession(t)
	base := takeGoroutineBaseline()

	client := env.dialBox(t, sess)
	siblings := make([]<-chan error, limit)
	var siblingSess []*ssh.Session
	for i := range siblings {
		s, done := startBlocking(t, client)
		siblings[i] = done
		siblingSess = append(siblingSess, s)
	}
	env.target.waitBlockStarts(t, limit)

	// Execs beyond the limit, issued concurrently, must all be refused.
	nExtra := concScale(6, 3)
	var ran atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < nExtra; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := client.NewSession()
			if err != nil {
				t.Errorf("NewSession %d: %v", i, err)
				return
			}
			defer s.Close()
			var stderr bytes.Buffer
			s.Stderr = &stderr
			if err := s.Start("block"); err != nil {
				t.Errorf("exec %d beyond the limit: %v, want it to report the refusal", i, err)
				return
			}
			done := make(chan error, 1)
			go func() { done <- s.Wait() }()
			select {
			case err := <-done:
				var exitErr *ssh.ExitError
				if !errors.As(err, &exitErr) || exitErr.ExitStatus() != 255 ||
					!strings.HasPrefix(stderr.String(), "gateway: could not run the command on box "+concBox+" (log ") {
					t.Errorf("exec %d beyond the limit: %v, stderr %q", i, err, stderr.String())
				}
			case <-time.After(10 * time.Second):
				ran.Add(1)
			}
		}()
	}
	wg.Wait()
	if n := ran.Load(); n != 0 {
		t.Errorf("%d execs beyond the box's session limit ran", n)
	}
	// Each refused exec has had its answer, so any redial it caused has
	// already been accepted by the box.
	if n := env.target.accepted.Load(); n != 1 {
		t.Errorf("box accepted %d connections, want the single shared upstream", n)
	}

	// Nothing has ended the siblings or replaced their upstream connection.
	for i, done := range siblings {
		select {
		case err := <-done:
			t.Errorf("running exec %d ended when the box refused another channel: %v", i, err)
		default:
		}
	}
	if got := env.target.activeExecs.Load(); got != limit {
		t.Errorf("running upstream execs = %d, want %d", got, limit)
	}
	if got := env.target.activeConns.Load(); got != 1 {
		t.Errorf("upstream connections = %d, want 1", got)
	}

	if t.Failed() {
		t.FailNow()
	}

	// Once a slot frees up, the same upstream serves new execs again.
	_ = siblingSess[0].Close()
	waitFor(t, "box session slot freed", func() bool { return env.target.openSessions.Load() == limit-1 })
	if err := runCat(client, fmt.Appendf(nil, "after-limit")); err != nil {
		t.Errorf("exec after a slot freed: %v", err)
	}
	if got := env.target.activeConns.Load(); got != 1 {
		t.Errorf("upstream connections after a slot freed = %d, want 1", got)
	}

	_ = client.Close()
	waitFor(t, "upstream connection closed", func() bool { return env.target.activeConns.Load() == 0 })
	waitGoroutines(t, base)
}
