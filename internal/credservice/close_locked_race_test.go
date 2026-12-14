package credservice

import (
	"bytes"
	"context"
	"errors"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

// Close on a manager that is still locked, and Close racing Unlock. Helpers
// come from service_test.go (locked fixture) and close_race_test.go.

func newLockedConcManager(t *testing.T, fx lockedTestFixture) *Manager {
	t.Helper()
	mgr, err := NewManager(fx.encYAML, fx.loadOptions(true), auditlog.New(&bytes.Buffer{}, 20), WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	t.Cleanup(func() { _ = mgr.Close() })
	if !mgr.IsLocked() {
		t.Fatalf("manager did not start locked")
	}
	return mgr
}

// concAssertClosed checks that a closed manager serves nothing.
func concAssertClosed(t *testing.T, mgr *Manager, what string) {
	t.Helper()
	ctx := context.Background()
	if res, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Pairs: []PairInput{{Permission: "github:contents:read", Target: concRepo}},
	}); !errors.Is(err, ErrClosed) {
		t.Errorf("%s: RequestAccess = %+v, %v; want ErrClosed", what, res, err)
	}
	if _, err := mgr.Admit(nil); !errors.Is(err, ErrClosed) {
		t.Errorf("%s: admission = %v, want ErrClosed", what, err)
	}
	if _, err := mgr.StatusSnapshot(ctx); !errors.Is(err, ErrClosed) {
		t.Errorf("%s: StatusSnapshot = %v, want ErrClosed", what, err)
	}
}

// TestConcurrencyCloseWhileLocked closes a manager that never unlocked. A
// later Unlock must fail rather than bring up a fresh core (with a sweeper
// goroutine nothing would stop) and serve requests after Close.
func TestConcurrencyCloseWhileLocked(t *testing.T) {
	fx := newLockedTestFixture(t)
	baseline := runtime.NumGoroutine()

	for range concN(2, 1) {
		mgr := newLockedConcManager(t, fx)
		closeWithin(t, mgr)
		if err := mgr.Unlock(context.Background(), config.UnlockInput{Passphrase: secret.New(fx.passphrase)}); !errors.Is(err, ErrClosed) {
			t.Errorf("Unlock after Close = %v, want ErrClosed", err)
		}
		concAssertClosed(t, mgr, "Unlock after Close")
		closeWithin(t, mgr) // idempotent
		if t.Failed() {
			return
		}
	}
	waitForGoroutines(t, baseline)
}

// TestConcurrencyCloseRacesUnlock runs Close while Unlock is decrypting
// the config (even rounds) or right after Unlock activated the core (odd
// rounds). Whichever wins, once both have returned the manager serves
// nothing and no goroutine is left behind.
func TestConcurrencyCloseRacesUnlock(t *testing.T) {
	fx := newLockedTestFixture(t)
	baseline := runtime.NumGoroutine()
	var unlockWon, closeWon int

	for round := range concN(4, 1) {
		mgr := newLockedConcManager(t, fx)
		var (
			unlockErr error
			wg        sync.WaitGroup
		)
		start := make(chan struct{})
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			unlockErr = mgr.Unlock(context.Background(), config.UnlockInput{Passphrase: secret.New(fx.passphrase)})
		}()
		go func() {
			defer wg.Done()
			<-start
			if round%2 == 1 {
				deadline := time.Now().Add(5 * time.Second)
				for mgr.IsLocked() && time.Now().Before(deadline) {
					runtime.Gosched()
				}
			}
			if err := mgr.Close(); err != nil {
				t.Errorf("Close: %v", err)
			}
		}()
		close(start)
		waitTimeout(t, &wg, 10*time.Second, "Unlock and Close")

		switch {
		case unlockErr == nil:
			unlockWon++
		case errors.Is(unlockErr, ErrClosed):
			closeWon++
		default:
			t.Errorf("Unlock = %v, want nil or ErrClosed", unlockErr)
		}
		concAssertClosed(t, mgr, "Close racing Unlock")
		if t.Failed() {
			return
		}
	}
	waitForGoroutines(t, baseline)
	t.Logf("Unlock finished first in %d rounds, Close in %d", unlockWon, closeWon)
}
