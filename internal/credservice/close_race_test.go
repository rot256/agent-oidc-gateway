package credservice

import (
	"context"
	"io"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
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

// concFullSession is a session with a pending request, an approved 3d lease
// grant (lease timer armed), a token, and an approval-free grant.
type concFullSession struct {
	key, id, pendingID, pendingTerms, token string
}

func concBuildFullSession(t *testing.T, mgr *Manager) concFullSession {
	t.Helper()
	ctx := context.Background()
	auto, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Pairs: []PairInput{{Permission: "github:read", Target: concAutoRepo}},
	})
	if err != nil || !auto.GrantedImmediately {
		t.Fatalf("auto RequestAccess: res=%+v err=%v", auto, err)
	}
	lease, err := mgr.RequestAccess(ctx, RequestAccessInput{
		SessionKey: auto.SessionKey,
		Lifetime:   "3d",
		Pairs: []PairInput{
			{Permission: "github:write", Target: concRepo},
			{Permission: "token:use", Target: concSecret + "@" + concSecretDest},
			{Permission: "sign:commit", Target: ""},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	approveRequest(t, mgr, lease.RequestID)
	st, err := mgr.AccessStatus(ctx, AccessStatusInput{SessionKey: auto.SessionKey, RequestID: lease.RequestID})
	if err != nil || len(st.Tokens) != 1 {
		t.Fatalf("AccessStatus lease: st=%+v err=%v", st, err)
	}
	pending, err := mgr.RequestAccess(ctx, RequestAccessInput{
		SessionKey: auto.SessionKey,
		Pairs:      []PairInput{{Permission: "github:merge", Target: concRepo}},
	})
	if err != nil || pending.Status != RequestPending {
		t.Fatalf("pending RequestAccess: res=%+v err=%v", pending, err)
	}
	view, err := mgr.ApprovePageView(ctx, pending.RequestID)
	if err != nil {
		t.Fatalf("pending ApprovePageView: %v", err)
	}
	return concFullSession{key: auto.SessionKey, id: auto.SessionID, pendingID: pending.RequestID, pendingTerms: view.Terms, token: st.Tokens[0].Token}
}

// concCallTarget is the part of the call surface shared by *Manager and
// *memoryCore, so the after-Close checks can also go straight to a core
// fetched before Close, as a call already in flight would.
type concCallTarget interface {
	RequestAccess(ctx context.Context, req RequestAccessInput) (*RequestAccessResult, error)
	Authorize(ctx context.Context, client, sessionKey string, pair grants.Pair) (*AuthorizationResult, error)
	AuthorizeSession(ctx context.Context, sessionID string, pair grants.Pair) (*AuthorizationResult, error)
	AuthorizeToken(ctx context.Context, rawToken, requestedDest string) (*TokenAuthResult, error)
	SessionLive(sessionID string) (<-chan struct{}, bool)
	IssueSSHCertificate(ctx context.Context, client, sessionKey, publicKey string) (*sshpolicy.SSHCertificateResult, error)
	SignCommit(ctx context.Context, sessionID string, payload []byte) (*SignCommitResult, error)
	ApproveRequest(ctx context.Context, requestID, actorUsername string, actorGroups []string) (*ApproveRequestResult, error)
	AccessStatus(ctx context.Context, req AccessStatusInput) (*AccessStatusResult, error)
	ReleaseAccess(ctx context.Context, client, sessionKey string) error
}

// concAfterCloseCalls lists every agent- and approver-facing call that must
// fail once Close has returned. Each returns nil when the call (wrongly)
// succeeded.
func concAfterCloseCalls(mgr concCallTarget, s concFullSession, pubKey string) map[string]func() error {
	ctx := context.Background()
	readPair, _ := grants.ParsePair("github:read", concAutoRepo, nil)
	return map[string]func() error{
		"RequestAccess(new)": func() error {
			_, err := mgr.RequestAccess(ctx, RequestAccessInput{
				Pairs: []PairInput{{Permission: "github:read", Target: concAutoRepo}},
			})
			return err
		},
		"RequestAccess(existing)": func() error {
			_, err := mgr.RequestAccess(ctx, RequestAccessInput{
				SessionKey: s.key,
				Pairs:      []PairInput{{Permission: "github:read", Target: concAutoRepo}},
			})
			return err
		},
		"Authorize": func() error {
			_, err := mgr.Authorize(ctx, "", s.key, readPair)
			return err
		},
		"AuthorizeSession": func() error {
			_, err := mgr.AuthorizeSession(ctx, s.id, readPair)
			return err
		},
		"AuthorizeToken": func() error {
			_, err := mgr.AuthorizeToken(ctx, s.token, concSecretDest)
			return err
		},
		"SessionLive": func() error {
			if _, ok := mgr.SessionLive(s.id); !ok {
				return errConcNotLive
			}
			return nil
		},
		"IssueSSHCertificate": func() error {
			_, err := mgr.IssueSSHCertificate(ctx, "", s.key, pubKey)
			return err
		},
		"SignCommit": func() error {
			_, err := mgr.SignCommit(ctx, s.id, []byte("payload"))
			return err
		},
		"ApproveRequest": func() error {
			_, err := mgr.ApproveRequest(WithApprovalTerms(ctx, s.pendingTerms), s.pendingID, concApprover, nil)
			return err
		},
		"AccessStatus": func() error {
			_, err := mgr.AccessStatus(ctx, AccessStatusInput{SessionKey: s.key, RequestID: s.pendingID})
			return err
		},
		"ReleaseAccess": func() error {
			return mgr.ReleaseAccess(ctx, "", s.key)
		},
	}
}

// TestConcurrencyCloseReleasesGoroutines closes a manager holding pending
// requests, parked long-poll waiters, lease timers and live grants, and
// checks that waiters are released, later calls fail, and no goroutine
// outlives Close.
func TestConcurrencyCloseReleasesGoroutines(t *testing.T) {
	cfg := concConfig(t)
	pubKey := concUserPubKey(t)
	ctx := context.Background()
	baseline := runtime.NumGoroutine()
	const sessions = 3

	for range concN(6, 2) {
		mgr, err := NewUnlocked(cfg, auditlog.New(io.Discard, 20), WithGitHubRepoResolver(githubrepo.Resolve), WithClock(newConcClock().Now))
		if err != nil {
			t.Fatal(err)
		}
		// Stops the sweeper if the test fails before its own Close.
		t.Cleanup(func() { _ = mgr.Close() })
		var (
			full []concFullSession
			wg   sync.WaitGroup
		)
		for range sessions {
			s := concBuildFullSession(t, mgr)
			full = append(full, s)
			for range maxPollsPerSession {
				wg.Add(1)
				go func() {
					defer wg.Done()
					st, err := mgr.AccessStatus(ctx, AccessStatusInput{
						SessionKey: s.key, RequestID: s.pendingID, WaitSeconds: maxWaitSeconds,
					})
					// Close either cancels the wait or ends the request.
					if err == nil && st.Status == RequestPending {
						t.Errorf("long-poll returned still-pending request after Close")
					}
				}()
			}
			waitActivePolls(t, mgr, s.id, maxPollsPerSession)
		}

		closeWithin(t, mgr)
		waitTimeout(t, &wg, 5*time.Second, "long-poll waiters after Close")
		closeWithin(t, mgr) // idempotent

		for _, s := range full {
			for name, call := range concAfterCloseCalls(mgr, s, pubKey) {
				if call() == nil {
					t.Errorf("%s succeeded after Close", name)
				}
			}
		}
		if t.Failed() {
			return
		}
	}
	waitForGoroutines(t, baseline)
}

// TestConcurrencyCloseDuringInflightCalls closes the manager while workers
// hammer every entry point. Close must not panic or deadlock, every waiter
// must be released, and every call that started after Close returned must
// fail.
func TestConcurrencyCloseDuringInflightCalls(t *testing.T) {
	cfg := concConfig(t)
	pubKey := concUserPubKey(t)
	ctx := context.Background()
	baseline := runtime.NumGoroutine()
	const workers = 6
	const sessions = 3
	const post = 2

	for range concN(8, 2) {
		mgr, err := NewUnlocked(cfg, auditlog.New(io.Discard, 20), WithGitHubRepoResolver(githubrepo.Resolve), WithClock(newConcClock().Now))
		if err != nil {
			t.Fatal(err)
		}
		// Stops the sweeper if the test fails before its own Close.
		t.Cleanup(func() { _ = mgr.Close() })
		var full []concFullSession
		for range sessions {
			full = append(full, concBuildFullSession(t, mgr))
		}

		var (
			closed   atomic.Bool
			calls    atomic.Int64
			late     sync.Map // call name -> struct{}
			wg, pwg  sync.WaitGroup
			pollWake atomic.Int64
		)
		// Parked long-pollers on every pending request.
		for _, s := range full {
			for range maxPollsPerSession {
				pwg.Add(1)
				go func() {
					defer pwg.Done()
					st, err := mgr.AccessStatus(ctx, AccessStatusInput{
						SessionKey: s.key, RequestID: s.pendingID, WaitSeconds: maxWaitSeconds,
					})
					if err == nil && st.Status == RequestPending {
						t.Errorf("long-poll returned still-pending request")
					}
					pollWake.Add(1)
				}()
			}
		}
		start := make(chan struct{})
		for w := range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				s := full[w%len(full)]
				ops := concAfterCloseCalls(mgr, s, pubKey)
				names := make([]string, 0, len(ops))
				for name := range ops {
					names = append(names, name)
				}
				for after := 0; after < post; {
					startedAfter := closed.Load()
					for _, name := range names {
						// Before Close, skip calls that would tear down the
						// fixture the other calls exercise.
						if !startedAfter && (name == "ReleaseAccess" || name == "ApproveRequest") {
							continue
						}
						if ops[name]() == nil && startedAfter {
							late.Store(name, struct{}{})
						}
						calls.Add(1)
						runtime.Gosched()
					}
					if startedAfter {
						after++
					}
				}
			}()
		}
		close(start)
		for calls.Load() < int64(4*workers) {
			runtime.Gosched()
		}
		// Two concurrent Close calls must both return.
		var cwg sync.WaitGroup
		for range 2 {
			cwg.Add(1)
			go func() {
				defer cwg.Done()
				if err := mgr.Close(); err != nil {
					t.Errorf("Close: %v", err)
				}
			}()
		}
		waitTimeout(t, &cwg, 5*time.Second, "concurrent Close")
		closed.Store(true)
		waitTimeout(t, &wg, 10*time.Second, "workers after Close")
		waitTimeout(t, &pwg, 5*time.Second, "long-poll waiters after Close")

		if n := pollWake.Load(); n != int64(sessions*maxPollsPerSession) {
			t.Errorf("%d long-polls returned, want %d", n, sessions*maxPollsPerSession)
		}
		late.Range(func(k, _ any) bool {
			t.Errorf("%s succeeded after Close returned", k)
			return true
		})
		if t.Failed() {
			return
		}
	}
	waitForGoroutines(t, baseline)
}

// TestConcurrencyCloseStaleCoreCalls models calls that were already past
// the Manager's core lookup when Close ran: they reach the closed core
// directly and must fail all the same.
func TestConcurrencyCloseStaleCoreCalls(t *testing.T) {
	cfg := concConfig(t)
	pubKey := concUserPubKey(t)
	baseline := runtime.NumGoroutine()
	const sessions = 3

	for range concN(6, 2) {
		mgr, err := NewUnlocked(cfg, auditlog.New(io.Discard, 20), WithGitHubRepoResolver(githubrepo.Resolve), WithClock(newConcClock().Now))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = mgr.Close() })
		var full []concFullSession
		for range sessions {
			full = append(full, concBuildFullSession(t, mgr))
		}
		core, err := mgr.getCore()
		if err != nil {
			t.Fatal(err)
		}
		closeWithin(t, mgr)

		for _, s := range full {
			for name, call := range concAfterCloseCalls(core, s, pubKey) {
				if call() == nil {
					t.Errorf("%s on the core succeeded after Close", name)
				}
			}
		}
		if t.Failed() {
			return
		}
	}
	waitForGoroutines(t, baseline)
}
