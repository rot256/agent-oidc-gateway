package credservice

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

// Contention tests for the credential service. Each test hammers one Manager
// from many goroutines and asserts invariants that only depend on
// happens-before edges the test itself establishes (atomics observed after a
// call returned, mutex-ordered phase flags, channel barriers).

const (
	concRepo       = "example/test-repo"
	concAutoRepo   = "example/auto-repo"
	concSecret     = "test-api"
	concSecretDest = "https://api.example.com"
	concApprover   = "approver-1"
	concCommit     = "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n" +
		"author Example Owner <owner@example.com> 1700000000 +0000\n" +
		"committer Example Owner <owner@example.com> 1700000000 +0000\n\nmessage\n"
)

// concN sizes a workload: full iterations by default, reduced under -short.
func concN(full, short int) int {
	if testing.Short() {
		return short
	}
	return full
}

func concYieldOn(round, side int) {
	if round%2 == side {
		runtime.Gosched()
	}
}

func concEd25519PEM(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block))
}

func concUserPubKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
}

// concConfig extends testConfig with an SSH CA, a commit-signing key, a
// tokenized secret, and an approval-free github:contents:read target.
func concConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := testConfig()
	cfg.SSH.CAKey = secret.New(concEd25519PEM(t))
	cfg.Signing.Key = secret.New(concEd25519PEM(t))
	cfg.GitHub.Identity.Name = "Example Owner"
	cfg.GitHub.Identity.Email = "owner@example.com"
	cfg.Secrets[concSecret] = secretpolicy.SecretConfig{
		Value:        secret.New("test-secret-value"),
		Destinations: []string{concSecretDest},
		Inject:       secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
	}
	cfg.CredentialGroups["auto-read"] = []string{"github:contents:read " + concAutoRepo, "github:contents:write " + concAutoRepo + "@*"}
	cfg.Access["auto-read"] = &config.AccessEntry{None: true}
	return cfg
}

func newConcManager(t *testing.T, cfg *config.Config, opts ...ManagerOption) *Manager {
	t.Helper()
	mgr, err := newTestManager(t, cfg, auditlog.New(io.Discard, 20), append([]ManagerOption{WithGitHubRepoResolver(githubrepo.Resolve)}, opts...)...)
	if err != nil {
		t.Fatalf("NewUnlocked: %v", err)
	}
	t.Cleanup(func() { _ = mgr.Close() })
	return mgr
}

func concPair(t *testing.T, perm, target string) grants.Pair {
	t.Helper()
	p, err := grants.ParsePair(perm, target, nil)
	if err != nil {
		t.Fatalf("ParsePair(%q, %q): %v", perm, target, err)
	}
	return p
}

// waitTimeout waits for wg or fails the test with a goroutine dump.
func waitTimeout(t *testing.T, wg *sync.WaitGroup, d time.Duration, what string) {
	t.Helper()
	ch := make(chan struct{})
	go func() {
		wg.Wait()
		close(ch)
	}()
	select {
	case <-ch:
	case <-time.After(d):
		buf := make([]byte, 1<<20)
		buf = buf[:runtime.Stack(buf, true)]
		t.Fatalf("%s did not finish within %s (deadlock?)\n%s", what, d, buf)
	}
}

type concSession struct {
	identity Identity
	id       string
	grantID  string
	grants   []string
}

func concApprovedSession(t *testing.T, mgr *Manager) concSession {
	t.Helper()
	ctx := t.Context()
	identity := newTestIdentity(t, mgr)
	req, err := mgr.RequestAccess(ctx, RequestAccessInput{Identity: identity, Pairs: []PairInput{
		{Permission: "github:contents:read", Target: concRepo},
		{Permission: "token:use", Target: concSecret + "@" + concSecretDest},
		{Permission: "sign:commit"},
	}})
	if err != nil || req.Status != RequestPending {
		t.Fatalf("RequestAccess: res=%+v err=%v", req, err)
	}
	res := approveRequest(t, mgr, req.RequestID)
	return concSession{identity: identity, id: req.SessionID, grantID: res.GrantIDs[1], grants: res.GrantIDs}
}

// concCheck is one credential-use call. A nil error means the call
// succeeded; done is the cancellation channel it handed out, if any.
type concCheck struct {
	name string
	call func() (done <-chan struct{}, err error)
}

var errConcNotLive = errors.New("session not live")

// concGrantChecks are calls that need a live grant in s.
func concGrantChecks(mgr *Manager, s concSession, readPair grants.Pair) []concCheck {
	ctx := context.Background()
	return []concCheck{
		{"Authorize", func() (<-chan struct{}, error) {
			res, err := mgr.Authorize(ctx, s.identity, readPair)
			if err != nil {
				return nil, err
			}
			return res.Done, nil
		}},
		{"AuthorizeSession", func() (<-chan struct{}, error) {
			res, err := mgr.AuthorizeSession(ctx, s.id, readPair)
			if err != nil {
				return nil, err
			}
			return res.Done, nil
		}},
		{"SignCommit", func() (<-chan struct{}, error) {
			_, err := mgr.SignCommit(ctx, s.id, []byte(concCommit))
			return nil, err
		}},
	}
}

// concSessionChecks are calls that only need s to be a live session.
func concSessionChecks(mgr *Manager, s concSession, pubKey string) []concCheck {
	ctx := context.Background()
	return []concCheck{
		{"SessionLive", func() (<-chan struct{}, error) {
			done, ok := mgr.SessionLive(s.id)
			if !ok {
				return nil, errConcNotLive
			}
			return done, nil
		}},
		{"IssueSSHCertificate", func() (<-chan struct{}, error) {
			_, err := mgr.IssueSSHCertificate(ctx, s.identity, pubKey)
			return nil, err
		}},
	}
}

// concNoise returns background calls on s that must not resurrect anything.
func concNoise(mgr *Manager, s concSession) []func() {
	ctx := context.Background()
	return []func(){
		func() { _, _ = mgr.Capabilities(ctx, s.identity) },
		func() { _, _ = mgr.StatusSnapshot(ctx) },
		func() {
			// Approval-free grant on a different pair in the same session.
			_, _ = mgr.RequestAccess(ctx, RequestAccessInput{
				Identity: s.identity,
				Pairs:    []PairInput{{Permission: "github:contents:read", Target: concAutoRepo}},
			})
		},
	}
}

// runRevocationRace runs two goroutines per check, calling it in a loop,
// plus one goroutine per noise func. Once the checkers made some calls,
// revoke runs; after it returns an atomic flag is set. Every call whose
// start observed the flag must fail. Every Done channel handed out by a
// successful call must be closed once revoke has returned.
func runRevocationRace(t *testing.T, checks []concCheck, noise []func(), revoke func()) {
	t.Helper()
	const perCheck = 2
	checkers := perCheck * len(checks)
	pre := int64(4 * checkers)
	const post = 8

	var (
		revoked  atomic.Bool
		calls    atomic.Int64
		stop     atomic.Bool
		late     = make([]atomic.Int64, len(checks))
		doneMu   sync.Mutex
		doneSeen = make(map[<-chan struct{}]string)
		cwg, nwg sync.WaitGroup
	)
	start := make(chan struct{})
	for ci, chk := range checks {
		for range perCheck {
			cwg.Add(1)
			go func() {
				defer cwg.Done()
				<-start
				local := make(map[<-chan struct{}]struct{})
				for after := 0; after < post; {
					startedAfter := revoked.Load()
					done, err := chk.call()
					calls.Add(1)
					if err == nil && done != nil {
						local[done] = struct{}{}
					}
					if startedAfter {
						after++
						if err == nil {
							late[ci].Add(1)
						}
					}
					// Yield so the revoker and other checkers interleave
					// even with GOMAXPROCS=1.
					runtime.Gosched()
				}
				doneMu.Lock()
				for d := range local {
					doneSeen[d] = chk.name
				}
				doneMu.Unlock()
			}()
		}
	}
	// Noise is paced to at most one call per two checker calls so it
	// interleaves with the checkers without starving them on few CPUs.
	var noiseCalls atomic.Int64
	for _, fn := range noise {
		nwg.Add(1)
		go func() {
			defer nwg.Done()
			<-start
			for !stop.Load() {
				if noiseCalls.Load() >= calls.Load()/2 {
					runtime.Gosched()
					continue
				}
				noiseCalls.Add(1)
				fn()
				runtime.Gosched()
			}
		}()
	}
	close(start)
	for calls.Load() < pre {
		runtime.Gosched()
	}
	revoke()
	revoked.Store(true)
	cwg.Wait()
	stop.Store(true)
	nwg.Wait()

	for ci, chk := range checks {
		if n := late[ci].Load(); n != 0 {
			t.Errorf("%s succeeded %d times after revocation returned", chk.name, n)
		}
	}
	for d, name := range doneSeen {
		select {
		case <-d:
		default:
			t.Errorf("%s Done channel still open after revocation returned", name)
		}
	}
}

func TestConcurrencyRevokeGrantStopsAuthorization(t *testing.T) {
	cfg := concConfig(t)
	mgr := newConcManager(t, cfg, WithClock(time.Now))
	readPair := concPair(t, "github:contents:read", concRepo)
	ctx := context.Background()

	for range concN(50, 5) {
		s := concApprovedSession(t, mgr)
		runRevocationRace(t, concGrantChecks(mgr, s, readPair), nil, func() {
			for _, id := range s.grants {
				if err := mgr.RevokeGrant(ctx, s.id, id, concApprover, nil); err != nil {
					t.Errorf("RevokeGrant: %v", err)
				}
			}
		})
		// The last grant was removed, so the slot is released.
		if _, ok := mgr.SessionLive(s.id); ok {
			t.Error("empty slot survived revocation")
		}
		if err := mgr.RevokeGrant(ctx, s.id, s.grantID, concApprover, nil); !errors.Is(err, ErrGrantNotFound) {
			t.Errorf("second RevokeGrant = %v, want ErrGrantNotFound", err)
		}
		if t.Failed() {
			return
		}
	}
}

func TestConcurrencyReleaseAccessStopsAuthorization(t *testing.T) {
	cfg := concConfig(t)
	mgr := newConcManager(t, cfg, WithClock(time.Now))
	readPair := concPair(t, "github:contents:read", concRepo)
	ctx := context.Background()

	for range concN(50, 5) {
		s := concApprovedSession(t, mgr)
		sessDone, ok := mgr.SessionLive(s.id)
		if !ok {
			t.Fatalf("fresh session not live")
		}
		runRevocationRace(t, concGrantChecks(mgr, s, readPair), concNoise(mgr, s), func() {
			if err := mgr.ReleaseAccess(ctx, s.identity); err != nil {
				t.Errorf("ReleaseAccess: %v", err)
			}
		})
		if !isClosed(sessDone) {
			t.Error("authority remained live after release")
		}
		if t.Failed() {
			return
		}
	}
}

func TestConcurrencyRevokeSessionStopsAuthorization(t *testing.T) {
	cfg := concConfig(t)
	mgr := newConcManager(t, cfg, WithClock(time.Now))
	readPair := concPair(t, "github:contents:read", concRepo)
	pubKey := concUserPubKey(t)
	ctx := context.Background()

	for range concN(50, 5) {
		s := concApprovedSession(t, mgr)
		sessDone, ok := mgr.SessionLive(s.id)
		if !ok {
			t.Fatalf("fresh session not live")
		}
		checks := append(concGrantChecks(mgr, s, readPair), concSessionChecks(mgr, s, pubKey)...)
		runRevocationRace(t, checks, concNoise(mgr, s), func() {
			if err := mgr.RevokeSession(ctx, s.id, concApprover, nil); err != nil {
				t.Errorf("RevokeSession: %v", err)
			}
		})
		select {
		case <-sessDone:
		default:
			t.Errorf("SessionLive channel still open after RevokeSession")
		}
		if err := mgr.RevokeSession(ctx, s.id, concApprover, nil); !errors.Is(err, ErrGrantNotFound) {
			t.Errorf("second RevokeSession = %v, want ErrGrantNotFound", err)
		}
		if t.Failed() {
			return
		}
	}
}

func TestConcurrencyRevokeAllStopsAuthorization(t *testing.T) {
	cfg := concConfig(t)
	mgr := newConcManager(t, cfg, WithClock(time.Now))
	readPair := concPair(t, "github:contents:read", concRepo)
	pubKey := concUserPubKey(t)
	ctx := context.Background()
	const sessions = 3

	for range concN(30, 3) {
		var (
			checks []concCheck
			noise  []func()
			dones  []<-chan struct{}
		)
		for range sessions {
			s := concApprovedSession(t, mgr)
			d, ok := mgr.SessionLive(s.id)
			if !ok {
				t.Fatalf("fresh session not live")
			}
			dones = append(dones, d)
			checks = append(checks, concGrantChecks(mgr, s, readPair)[:2]...)
			checks = append(checks, concSessionChecks(mgr, s, pubKey)[0])
			noise = append(noise, concNoise(mgr, s)[0])
		}
		runRevocationRace(t, checks, noise, func() {
			// Earlier rounds were fully revoked and nothing creates sessions
			// concurrently, so the count is exact.
			n, err := mgr.RevokeAll(ctx, concApprover, nil)
			if err != nil || n != sessions {
				t.Errorf("RevokeAll = %d, %v; want %d, nil", n, err, sessions)
			}
		})
		for i, d := range dones {
			select {
			case <-d:
			default:
				t.Errorf("session %d SessionLive channel open after RevokeAll", i)
			}
		}
		if t.Failed() {
			return
		}
	}
}

// concSessionRevoke ends a session's grants in one of the three ways an
// agent or approver can, chosen by index, and returns the call's name.

func concGrantCount(t *testing.T, mgr *Manager, id string) int {
	t.Helper()
	snapshot, err := mgr.StatusSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, slot := range snapshot.Sessions {
		if slot.ID == id {
			return len(slot.Grants)
		}
	}
	return -1
}

func TestConcurrencyApproveRequestOnce(t *testing.T) {
	mgr := newConcManager(t, concConfig(t))
	for range concN(16, 3) {
		identity := newTestIdentity(t, mgr)
		req, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Identity: identity, Pairs: []PairInput{
			{Permission: "github:contents:read", Target: concRepo},
			{Permission: "token:use", Target: concSecret + "@" + concSecretDest},
		}})
		if err != nil {
			t.Fatal(err)
		}
		ctx := approveCtxWithTerms(t.Context(), mgr, req.RequestID)
		var wins atomic.Int32
		var calls sync.WaitGroup
		start := make(chan struct{})
		for range 8 {
			calls.Go(func() {
				<-start
				res, err := mgr.ApproveRequest(ctx, req.RequestID, concApprover, nil)
				switch {
				case err == nil && res.Status == RequestApproved:
					wins.Add(1)
				case errors.Is(err, ErrRequestNotPending) && res.Status == RequestApproved:
				default:
					t.Errorf("approval returned %+v, %v", res, err)
				}
			})
			calls.Go(func() {
				<-start
				view, err := mgr.ApprovePageView(ctx, req.RequestID)
				if err != nil || (view.State != RequestPending && view.State != RequestApproved) {
					t.Errorf("approval view returned %+v, %v", view, err)
				}
			})
		}
		close(start)
		waitTimeout(t, &calls, 5*time.Second, "approvals")
		if grants := concGrantCount(t, mgr, req.SessionID); wins.Load() != 1 || grants != 2 {
			t.Fatalf("got %d approval wins and %d grants, want one win and two grants", wins.Load(), grants)
		}
	}
}

func TestConcurrencyApproveVersusDecline(t *testing.T) {
	mgr := newConcManager(t, concConfig(t))
	var winners = map[RequestState]int{}
	for round := range concN(30, 5) {
		identity := newTestIdentity(t, mgr)
		req := timingRequest(t, mgr, identity, "", nil)
		ctx := approveCtxWithTerms(t.Context(), mgr, req.RequestID)
		var approved, declined atomic.Int32
		var calls sync.WaitGroup
		start := make(chan struct{})
		for range 4 {
			calls.Go(func() {
				<-start
				concYieldOn(round, 0)
				if _, err := mgr.ApproveRequest(ctx, req.RequestID, concApprover, nil); err == nil {
					approved.Add(1)
				} else if !errors.Is(err, ErrRequestNotPending) {
					t.Errorf("approve: %v", err)
				}
			})
			calls.Go(func() {
				<-start
				concYieldOn(round, 1)
				if err := mgr.DeclineRequest(ctx, req.RequestID, concApprover, nil); err == nil {
					declined.Add(1)
				} else if !errors.Is(err, ErrRequestNotPending) {
					t.Errorf("decline: %v", err)
				}
			})
		}
		close(start)
		waitTimeout(t, &calls, 5*time.Second, "approvals and declines")
		if approved.Load()+declined.Load() != 1 {
			t.Fatalf("expected one winner, got %d approvals and %d declines", approved.Load(), declined.Load())
		}
		want := RequestDeclined
		if approved.Load() == 1 {
			want = RequestApproved
		}
		winners[want]++
		view, err := mgr.ApprovePageView(ctx, req.RequestID)
		if err != nil || view.State != want {
			t.Fatalf("terminal view returned %+v, %v, want %q", view, err, want)
		}
		_, err = mgr.Authorize(ctx, identity, timingPair(t))
		if (err == nil) != (want == RequestApproved) {
			t.Fatalf("authorization after %s returned %v", want, err)
		}
	}
	t.Logf("outcomes: %v", winners)
}

func TestConcurrencyApproveVersusExpiry(t *testing.T) {
	mgr := newConcManager(t, concConfig(t))
	for round := range concN(20, 4) {
		identity := newTestIdentity(t, mgr)
		req := timingRequest(t, mgr, identity, "", nil)
		ctx := approveCtxWithTerms(t.Context(), mgr, req.RequestID)
		var wins atomic.Int32
		var calls sync.WaitGroup
		start := make(chan struct{})
		for range 6 {
			calls.Go(func() {
				<-start
				concYieldOn(round, 0)
				res, err := mgr.ApproveRequest(ctx, req.RequestID, concApprover, nil)
				if err == nil {
					wins.Add(1)
				} else if !errors.Is(err, ErrRequestNotPending) || (res.Status != RequestApproved && res.Status != RequestExpired) {
					t.Errorf("approve: %+v, %v", res, err)
				}
			})
		}
		calls.Go(func() {
			<-start
			concYieldOn(round, 1)
			core := mgr.core
			core.mu.Lock()
			defer core.mu.Unlock()
			pr := core.pendingByID[req.RequestID]
			core.expirePendingIfDueLocked(pr, pr.expiresAt)
		})
		close(start)
		waitTimeout(t, &calls, 5*time.Second, "approvals and expiry")
		want := RequestExpired
		if wins.Load() == 1 {
			want = RequestApproved
		} else if wins.Load() > 1 {
			t.Fatalf("%d approvals succeeded", wins.Load())
		}
		view, err := mgr.ApprovePageView(ctx, req.RequestID)
		if err != nil || view.State != want {
			t.Fatalf("terminal view returned %+v, %v, want %q", view, err, want)
		}
		_, err = mgr.Authorize(ctx, identity, timingPair(t))
		if (err == nil) != (want == RequestApproved) {
			t.Fatalf("authorization after %s returned %v", want, err)
		}
	}
}

func TestConcurrencyRevokeAllWithConcurrentApprovals(t *testing.T) {
	mgr := newConcManager(t, concConfig(t))
	for range concN(12, 3) {
		var calls sync.WaitGroup
		start := make(chan struct{})
		const slots = 8
		ids := make([]string, 0, slots)
		for index := range slots {
			identity := newTestIdentity(t, mgr)
			req := timingRequest(t, mgr, identity, "", nil)
			ids = append(ids, req.SessionID)
			if index == 0 {
				approveRequest(t, mgr, req.RequestID)
				continue
			}
			ctx := approveCtxWithTerms(t.Context(), mgr, req.RequestID)
			calls.Go(func() {
				<-start
				if _, err := mgr.ApproveRequest(ctx, req.RequestID, concApprover, nil); err != nil && !errors.Is(err, ErrRequestNotPending) && !errors.Is(err, ErrRequestNotFound) {
					t.Errorf("approve during RevokeAll: %v", err)
				}
			})
		}
		close(start)
		if n, err := mgr.RevokeAll(t.Context(), concApprover, nil); err != nil || n != slots {
			t.Fatalf("RevokeAll = %d, %v, want %d", n, err, slots)
		}
		waitTimeout(t, &calls, 5*time.Second, "approvals and global revoke")
		for _, id := range ids {
			if _, live := mgr.SessionLive(id); live {
				t.Errorf("authority %s survived RevokeAll", id)
			}
		}
	}
}

func TestConcurrencyApproveDeclineRaceSessionEnd(t *testing.T) {
	mgr := newConcManager(t, concConfig(t))
	for round := range concN(30, 5) {
		identity := newTestIdentity(t, mgr)
		held, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Identity: identity, Lifetime: "never",
			Pairs: []PairInput{{Permission: "github:contents:read", Target: concAutoRepo}},
		})
		if err != nil || !held.GrantedImmediately {
			t.Fatalf("establish authority: %+v, %v", held, err)
		}
		req := timingRequest(t, mgr, identity, "", nil)
		ctx := approveCtxWithTerms(t.Context(), mgr, req.RequestID)
		var wins atomic.Int32
		var calls sync.WaitGroup
		start := make(chan struct{})
		for range 3 {
			calls.Go(func() {
				<-start
				concYieldOn(round, 0)
				if _, err := mgr.ApproveRequest(ctx, req.RequestID, concApprover, nil); err == nil {
					wins.Add(1)
				} else if !errors.Is(err, ErrRequestNotPending) && !errors.Is(err, ErrRequestNotFound) {
					t.Errorf("approve: %v", err)
				}
			})
			calls.Go(func() {
				<-start
				concYieldOn(round, 1)
				if err := mgr.DeclineRequest(ctx, req.RequestID, concApprover, nil); err == nil {
					wins.Add(1)
				} else if !errors.Is(err, ErrRequestNotPending) && !errors.Is(err, ErrRequestNotFound) {
					t.Errorf("decline: %v", err)
				}
			})
		}
		close(start)
		if round%2 == 0 {
			err = mgr.ReleaseAccess(ctx, identity)
		} else {
			err = mgr.RevokeSession(ctx, req.SessionID, concApprover, nil)
		}
		if err != nil {
			t.Fatal(err)
		}
		waitTimeout(t, &calls, 5*time.Second, "approve, decline and revoke")
		view, err := mgr.ApprovePageView(ctx, req.RequestID)
		if round%2 == 0 {
			if wins.Load() > 1 || err != nil || view.State == RequestPending {
				t.Fatalf("request ended with %d winners and view %+v, %v", wins.Load(), view, err)
			}
		} else {
			if wins.Load() > 1 || !errors.Is(err, ErrRequestNotFound) {
				t.Fatalf("revoked request ended with %d winners and view %+v, %v; want ErrRequestNotFound", wins.Load(), view, err)
			}
		}
		if _, live := mgr.SessionLive(req.SessionID); live {
			t.Fatal("authority remained live")
		}
		if _, err := mgr.Authorize(ctx, identity, timingPair(t)); err == nil {
			t.Fatal("stale admission authorized after release or revoke")
		}
		if _, err := mgr.AuthorizeSession(ctx, req.SessionID, timingPair(t)); err == nil {
			t.Fatal("stale generation authorized after release or revoke")
		}
	}
}
