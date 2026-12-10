package credservice

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

// Shutdown tests: Close with parked waiters, armed timers and live grants,
// and Close racing in-flight calls. Helpers come from concurrency_test.go.

// waitForGoroutines polls until the goroutine count drops to baseline.
func waitForGoroutines(t *testing.T, baseline int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		n := runtime.NumGoroutine()
		if n <= baseline {
			return
		}
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<20)
			buf = buf[:runtime.Stack(buf, true)]
			t.Fatalf("goroutine leak: %d running, baseline %d\n%s", n, baseline, buf)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// closeWithin calls Close and fails with a goroutine dump if it hangs.
func closeWithin(t *testing.T, mgr *Manager) {
	t.Helper()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := mgr.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()
	waitTimeout(t, &wg, 5*time.Second, "Close")
}

func TestConcurrencyCloseStopsActiveAuthority(t *testing.T) {
	baseline := runtime.NumGoroutine()
	for range concN(4, 1) {
		mgr := newConcManager(t, concConfig(t))
		s := concApprovedSession(t, mgr)
		ctx := t.Context()
		pair := concPair(t, "github:contents:read", concRepo)
		result, err := mgr.Authorize(ctx, s.identity, pair)
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				for range 20 {
					_, err := mgr.Authorize(ctx, s.identity, pair)
					if err != nil && !errors.Is(err, ErrClosed) && !errors.Is(err, ErrInvalidSession) {
						t.Errorf("authorization during close: %v", err)
					}
				}
			})
		}
		closeWithin(t, mgr)
		waitTimeout(t, &wg, time.Second, "authorizations")
		if !isClosed(result.Done) {
			t.Error("grant stayed live after close")
		}
		if _, err := mgr.Authorize(ctx, s.identity, pair); !errors.Is(err, ErrClosed) {
			t.Fatalf("authorization after close: %v", err)
		}
	}
	waitForGoroutines(t, baseline)
}

func TestConcurrencyCloseReleasesGoroutines(t *testing.T) {
	baseline := runtime.NumGoroutine()
	for range concN(4, 1) {
		mgr := newConcManager(t, concConfig(t))
		held := concApprovedSession(t, mgr)
		pending, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Identity: held.identity, Pairs: []PairInput{{Permission: "github:pull-requests:write", Target: "acme/widgets"}}})
		if err != nil {
			t.Fatal(err)
		}
		grant, err := mgr.Authorize(t.Context(), held.identity, concPair(t, "github:contents:read", concRepo))
		if err != nil {
			t.Fatal(err)
		}
		cert, err := mgr.IssueSSHCertificate(t.Context(), held.identity, concUserPubKey(t))
		if err != nil {
			t.Fatal(err)
		}
		sshDone, live := mgr.SessionLive(cert.Principal)
		if !live {
			t.Fatal("SSH authority was never live")
		}
		closeWithin(t, mgr)
		if !isClosed(grant.Done) || !isClosed(sshDone) {
			t.Fatal("shutdown left live authority")
		}
		if _, err := mgr.ApprovePageView(t.Context(), pending.RequestID); !errors.Is(err, ErrClosed) {
			t.Fatalf("approval page after close: %v", err)
		}
	}
	waitForGoroutines(t, baseline)
}

func TestConcurrencyCloseDuringInflightCalls(t *testing.T) {
	baseline := runtime.NumGoroutine()
	for range concN(6, 2) {
		entered, resume := make(chan struct{}, 2), make(chan struct{})
		unblock := sync.OnceFunc(func() { close(resume) })
		defer unblock()
		var block atomic.Bool
		mgr := newConcManager(t, concConfig(t), WithGitHubRepoResolver(func(ctx context.Context, slug string) (int64, error) {
			if block.Load() {
				entered <- struct{}{}
				<-resume
			}
			return githubrepo.Resolve(ctx, slug)
		}))
		held := concApprovedSession(t, mgr)
		pending, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Identity: held.identity, Pairs: []PairInput{{Permission: "github:pull-requests:write", Target: "acme/widgets"}}})
		if err != nil {
			t.Fatal(err)
		}
		terms := approveCtxWithTerms(t.Context(), mgr, pending.RequestID)
		pair := concPair(t, "github:contents:read", concRepo)
		result := make(chan error, 2)
		block.Store(true)
		go func() {
			_, err := mgr.Authorize(t.Context(), held.identity, pair)
			result <- err
		}()
		go func() {
			_, err := mgr.ApproveRequest(terms, pending.RequestID, concApprover, nil)
			result <- err
		}()
		for range 2 {
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("operation did not reach repository lookup")
			}
		}
		closeWithin(t, mgr)
		unblock()
		for range 2 {
			select {
			case err := <-result:
				if !errors.Is(err, ErrClosed) {
					t.Errorf("in-flight operation returned %v after shutdown", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("operation did not return after shutdown")
			}
		}
	}
	waitForGoroutines(t, baseline)
}

func TestConcurrencyCloseStaleCoreCalls(t *testing.T) {
	mgr := newConcManager(t, concConfig(t))
	held := concApprovedSession(t, mgr)
	pending, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Identity: held.identity, Pairs: []PairInput{{Permission: "github:pull-requests:write", Target: "acme/widgets"}}})
	if err != nil {
		t.Fatal(err)
	}
	core := mgr.core
	ctx := approveCtxWithTerms(t.Context(), mgr, pending.RequestID)
	pair := concPair(t, "github:contents:read", concRepo)
	pub := concUserPubKey(t)
	closeWithin(t, mgr)

	_, requestErr := core.RequestAccess(ctx, RequestAccessInput{Identity: held.identity, Pairs: []PairInput{{Permission: "github:contents:read", Target: concAutoRepo}}})
	_, authErr := core.Authorize(ctx, held.identity, pair)
	_, generationErr := core.AuthorizeSession(ctx, held.id, pair)
	_, sshErr := core.IssueSSHCertificate(ctx, held.identity, pub)
	_, signErr := core.SignCommit(ctx, held.id, []byte(concCommit))
	_, approvalErr := core.ApproveRequest(ctx, pending.RequestID, concApprover, nil)
	_, viewErr := core.ApprovePageView(ctx, pending.RequestID)
	releaseErr := core.ReleaseAccess(ctx, held.identity)
	for name, err := range map[string]error{
		"request": requestErr, "authorize": authErr, "authorize generation": generationErr,
		"SSH certificate": sshErr, "sign": signErr, "approve": approvalErr, "approval view": viewErr, "release": releaseErr,
	} {
		if err == nil {
			t.Errorf("%s on the closed core succeeded", name)
		}
	}
	if _, live := core.SessionLive(held.id); live {
		t.Fatal("the closed core retained a live authority generation")
	}
}

// An authorization that passed the closing check before Close withdrew the
// enrollment authority must still report ErrClosed, not ErrLocked.
func TestAuthorizeAfterAuthorityWithdrawnIsClosed(t *testing.T) {
	mgr := newConcManager(t, concConfig(t))
	s := concApprovedSession(t, mgr)
	pair := concPair(t, "github:contents:read", concRepo)
	c, err := mgr.getCore()
	if err != nil {
		t.Fatal(err)
	}
	// The interleaving: the closing flag was still clear when the core
	// checked it, then Close withdrew the authority.
	mgr.enrollment.WithdrawAuthority()
	if _, err := c.Authorize(t.Context(), s.identity, pair); !errors.Is(err, ErrClosed) {
		t.Fatalf("Authorize after authority withdrawal = %v, want ErrClosed", err)
	}
	closeWithin(t, mgr)
}
