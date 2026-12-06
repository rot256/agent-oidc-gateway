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

// concYieldOn yields a few times when round%2 == side. Racing tests let
// the two sides take turns holding back, so that both outcomes come up
// even with GOMAXPROCS=1 and no race detector. Only the outcome counts
// that tests log depend on it, never an assertion.
func concYieldOn(round, side int) {
	if round%2 == side {
		for range 4 {
			runtime.Gosched()
		}
	}
}

// concClock is a goroutine-safe fake clock for WithClock.
type concClock struct{ ns atomic.Int64 }

func newConcClock() *concClock {
	c := &concClock{}
	c.ns.Store(time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC).UnixNano())
	return c
}

func (c *concClock) Now() time.Time          { return time.Unix(0, c.ns.Load()).UTC() }
func (c *concClock) Advance(d time.Duration) { c.ns.Add(int64(d)) }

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
// tokenized secret, and an approval-free github:read target.
func concConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := testConfig()
	cfg.SSH.CAKey = concEd25519PEM(t)
	cfg.Signing.Key = concEd25519PEM(t)
	cfg.GitHub.Identity.Name = "Example Owner"
	cfg.GitHub.Identity.Email = "owner@example.com"
	cfg.Secrets[concSecret] = secretpolicy.SecretConfig{
		Value:        "test-secret-value",
		Destinations: []string{concSecretDest},
		Inject:       secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
	}
	cfg.CredentialGroups["auto-read"] = []string{"github:read " + concAutoRepo}
	cfg.Access["auto-read"] = &config.AccessEntry{None: true}
	return cfg
}

func newConcManager(t *testing.T, cfg *config.Config, opts ...ManagerOption) *Manager {
	t.Helper()
	mgr, err := NewUnlocked(cfg, auditlog.New(io.Discard, 20), append([]ManagerOption{WithGitHubRepoResolver(githubrepo.Resolve)}, opts...)...)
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

// waitActivePolls blocks until session sid has n registered long-polls, so
// the test knows its waiters are parked inside AccessStatus.
func waitActivePolls(t *testing.T, mgr *Manager, sid string, n int) {
	t.Helper()
	c, err := mgr.getCore()
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		c.mu.Lock()
		got := -1
		if s, ok := c.sessionsByID[sid]; ok {
			got = s.activePolls
		}
		c.mu.Unlock()
		if got == n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("session has %d active polls, want %d", got, n)
		}
		runtime.Gosched()
	}
}

// concSession is a session holding one grant per approved pair and one token.
type concSession struct {
	key     string
	id      string
	grantID string
	grants  []string
	token   string
}

func concApprovedSession(t *testing.T, mgr *Manager) concSession {
	t.Helper()
	ctx := context.Background()
	req, err := mgr.RequestAccess(ctx, RequestAccessInput{Pairs: []PairInput{
		{Permission: "github:read", Target: concRepo},
		{Permission: "token:use", Target: concSecret + "@" + concSecretDest},
		{Permission: "sign:commit", Target: ""},
	}})
	if err != nil || req.Status != RequestPending {
		t.Fatalf("RequestAccess: res=%+v err=%v", req, err)
	}
	res := approveRequest(t, mgr, req.RequestID)
	st, err := mgr.AccessStatus(ctx, AccessStatusInput{SessionKey: req.SessionKey, RequestID: req.RequestID})
	if err != nil || st.Status != RequestApproved || len(st.Tokens) != 1 {
		t.Fatalf("AccessStatus after approve: st=%+v err=%v", st, err)
	}
	if n := concGrantCount(t, mgr, req.SessionID); n != 3 {
		t.Fatalf("fixture session holds %d grants, want 3", n)
	}
	return concSession{key: req.SessionKey, id: req.SessionID, grantID: res.GrantIDs[1], grants: res.GrantIDs, token: st.Tokens[0].Token}
}

// concGrantCount returns the number of grants StatusSnapshot shows for sid,
// or -1 when the session is not listed.
func concGrantCount(t *testing.T, mgr *Manager, sid string) int {
	t.Helper()
	snap, err := mgr.StatusSnapshot(context.Background())
	if err != nil {
		t.Fatalf("StatusSnapshot: %v", err)
	}
	for _, sv := range snap.Sessions {
		if sv.ID == sid {
			return len(sv.Grants)
		}
	}
	return -1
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
			res, err := mgr.Authorize(ctx, "", s.key, readPair)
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
		{"AuthorizeToken", func() (<-chan struct{}, error) {
			res, err := mgr.AuthorizeToken(ctx, s.token, concSecretDest)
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
			_, err := mgr.IssueSSHCertificate(ctx, "", s.key, pubKey)
			return nil, err
		}},
	}
}

// concNoise returns background calls on s that must not resurrect anything.
func concNoise(mgr *Manager, s concSession) []func() {
	ctx := context.Background()
	return []func(){
		func() { _, _ = mgr.Capabilities(ctx, "", s.key) },
		func() { _, _ = mgr.StatusSnapshot(ctx) },
		func() {
			// Approval-free grant on a different pair in the same session.
			_, _ = mgr.RequestAccess(ctx, RequestAccessInput{
				SessionKey: s.key,
				Pairs:      []PairInput{{Permission: "github:read", Target: concAutoRepo}},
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
	mgr := newConcManager(t, cfg, WithClock(newConcClock().Now))
	readPair := concPair(t, "github:read", concRepo)
	ctx := context.Background()

	for range concN(50, 5) {
		s := concApprovedSession(t, mgr)
		runRevocationRace(t, concGrantChecks(mgr, s, readPair), concNoise(mgr, s), func() {
			for _, id := range s.grants {
				if err := mgr.RevokeGrant(ctx, s.id, id, concApprover, nil); err != nil {
					t.Errorf("RevokeGrant: %v", err)
				}
			}
		})
		// The grant is gone but the session itself stays live.
		if _, ok := mgr.SessionLive(s.id); !ok {
			t.Errorf("session ended by RevokeGrant")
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
	mgr := newConcManager(t, cfg, WithClock(newConcClock().Now))
	readPair := concPair(t, "github:read", concRepo)
	ctx := context.Background()

	for range concN(50, 5) {
		s := concApprovedSession(t, mgr)
		sessDone, ok := mgr.SessionLive(s.id)
		if !ok {
			t.Fatalf("fresh session not live")
		}
		runRevocationRace(t, concGrantChecks(mgr, s, readPair), concNoise(mgr, s), func() {
			if err := mgr.ReleaseAccess(ctx, "", s.key); err != nil {
				t.Errorf("ReleaseAccess: %v", err)
			}
		})
		// ReleaseAccess ends grants and pending requests but, by design,
		// not the session: its key stays valid until it idles out.
		if _, ok := mgr.SessionLive(s.id); !ok {
			t.Errorf("session ended by ReleaseAccess")
		}
		select {
		case <-sessDone:
			t.Errorf("SessionLive channel closed by ReleaseAccess")
		default:
		}
		if n := concGrantCount(t, mgr, s.id); n > 1 {
			// Only the approval-free noise grant may have been re-created.
			t.Errorf("session holds %d grants after release, want <= 1", n)
		}
		if t.Failed() {
			return
		}
	}
}

func TestConcurrencyRevokeSessionStopsAuthorization(t *testing.T) {
	cfg := concConfig(t)
	mgr := newConcManager(t, cfg, WithClock(newConcClock().Now))
	readPair := concPair(t, "github:read", concRepo)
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
	mgr := newConcManager(t, cfg, WithClock(newConcClock().Now))
	readPair := concPair(t, "github:read", concRepo)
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

// TestConcurrencyApproveRequestOnce races many approvers on one request and
// then many access_status readers: exactly one approval wins, exactly one
// grant is created, and the token is minted exactly once.
func TestConcurrencyApproveRequestOnce(t *testing.T) {
	cfg := concConfig(t)
	mgr := newConcManager(t, cfg, WithClock(newConcClock().Now))
	ctx := context.Background()
	const approvers = 8
	const readers = 8

	for range concN(40, 5) {
		req, err := mgr.RequestAccess(ctx, RequestAccessInput{Pairs: []PairInput{
			{Permission: "github:read", Target: concRepo},
			{Permission: "token:use", Target: concSecret + "@" + concSecretDest},
		}})
		if err != nil || req.Status != RequestPending {
			t.Fatalf("RequestAccess: res=%+v err=%v", req, err)
		}

		var (
			wins, tokens atomic.Int64
			grantIDs     sync.Map
			wg           sync.WaitGroup
		)
		start := make(chan struct{})
		statusOnce := func(wait int) {
			st, err := mgr.AccessStatus(ctx, AccessStatusInput{
				SessionKey: req.SessionKey, RequestID: req.RequestID, WaitSeconds: wait,
			})
			if err != nil {
				t.Errorf("AccessStatus(wait=%d): %v", wait, err)
				return
			}
			if wait > 0 && st.Status != RequestApproved {
				t.Errorf("long-poll woke with %q, want approved", st.Status)
			}
			if st.Status == RequestApproved {
				tokens.Add(int64(len(st.Tokens)))
			} else if len(st.Tokens) != 0 {
				t.Errorf("tokens issued while status %q", st.Status)
			}
		}
		// Two long-pollers (the per-session cap) wait across the approval.
		for range maxPollsPerSession {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				statusOnce(30)
			}()
		}
		approveCtx := approveCtxWithTerms(ctx, mgr, req.RequestID)
		for range approvers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				res, err := mgr.ApproveRequest(approveCtx, req.RequestID, concApprover, nil)
				switch {
				case err == nil:
					wins.Add(1)
					grantIDs.Store(res.GrantID, true)
				case errors.Is(err, ErrRequestNotPending):
					if res == nil || res.Status != RequestApproved {
						t.Errorf("losing approver saw %+v, want status approved", res)
					}
				default:
					t.Errorf("ApproveRequest: unexpected error %v", err)
				}
			}()
		}
		for range readers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				statusOnce(0)
			}()
		}
		close(start)
		wg.Wait()
		// All approvers returned, so the request is terminal: one more read
		// must not mint a second token.
		statusOnce(0)

		if n := wins.Load(); n != 1 {
			t.Fatalf("%d approvals succeeded, want exactly 1", n)
		}
		if n := concGrantCount(t, mgr, req.SessionID); n != 2 {
			t.Fatalf("session holds %d grants, want 2", n)
		}
		if n := tokens.Load(); n != 1 {
			t.Fatalf("%d tokens issued across access_status calls, want exactly 1", n)
		}
	}
}

// TestConcurrencyApproveVersusDecline races approvers against decliners on
// one request: exactly one wins and every observer agrees on the outcome.
func TestConcurrencyApproveVersusDecline(t *testing.T) {
	cfg := concConfig(t)
	mgr := newConcManager(t, cfg, WithClock(newConcClock().Now))
	readPair := concPair(t, "github:read", concRepo)
	ctx := context.Background()
	const each = 4
	var approvedRounds, declinedRounds int

	for round := range concN(60, 8) {
		req, err := mgr.RequestAccess(ctx, RequestAccessInput{
			Pairs: []PairInput{{Permission: "github:read", Target: concRepo}},
		})
		if err != nil {
			t.Fatal(err)
		}
		var (
			approveWins, declineWins atomic.Int64
			loserStates              sync.Map
			wg                       sync.WaitGroup
		)
		approveCtx := approveCtxWithTerms(ctx, mgr, req.RequestID)
		start := make(chan struct{})
		for range each {
			wg.Add(2)
			go func() {
				defer wg.Done()
				<-start
				concYieldOn(round, 0)
				res, err := mgr.ApproveRequest(approveCtx, req.RequestID, concApprover, nil)
				switch {
				case err == nil:
					approveWins.Add(1)
				case errors.Is(err, ErrRequestNotPending) && res != nil:
					loserStates.Store(res.Status, true)
				default:
					t.Errorf("ApproveRequest: res=%+v err=%v", res, err)
				}
			}()
			go func() {
				defer wg.Done()
				<-start
				concYieldOn(round, 1)
				err := mgr.DeclineRequest(ctx, req.RequestID, concApprover, nil)
				switch {
				case err == nil:
					declineWins.Add(1)
				case errors.Is(err, ErrRequestNotPending):
				default:
					t.Errorf("DeclineRequest: %v", err)
				}
			}()
		}
		close(start)
		wg.Wait()

		a, d := approveWins.Load(), declineWins.Load()
		if a+d != 1 {
			t.Fatalf("approve wins=%d decline wins=%d, want exactly one winner", a, d)
		}
		want := RequestDeclined
		if a == 1 {
			want = RequestApproved
			approvedRounds++
		} else {
			declinedRounds++
		}
		loserStates.Range(func(k, _ any) bool {
			if k.(RequestState) != want {
				t.Errorf("losing approver saw state %q, winner state %q", k, want)
			}
			return true
		})
		st, err := mgr.AccessStatus(ctx, AccessStatusInput{SessionKey: req.SessionKey, RequestID: req.RequestID})
		if err != nil || st.Status != want {
			t.Fatalf("AccessStatus = %+v, %v; want %q", st, err, want)
		}
		_, authErr := mgr.Authorize(ctx, "", req.SessionKey, readPair)
		grantsHeld := concGrantCount(t, mgr, req.SessionID)
		if want == RequestApproved {
			if authErr != nil || grantsHeld != 1 {
				t.Fatalf("approved: Authorize=%v grants=%d", authErr, grantsHeld)
			}
		} else if !errors.Is(authErr, ErrRequestDeclined) || grantsHeld != 0 {
			t.Fatalf("declined: Authorize=%v (want ErrRequestDeclined) grants=%d (want 0)", authErr, grantsHeld)
		}
	}
	t.Logf("approve won %d rounds, decline won %d", approvedRounds, declinedRounds)
}

// TestConcurrencyApproveVersusExpiry races approvers against the clock
// crossing the request's expiry: either the request is approved (and a
// grant exists) or it expired (and no grant ever existed), never both.
func TestConcurrencyApproveVersusExpiry(t *testing.T) {
	cfg := concConfig(t)
	clk := newConcClock()
	// An approval may be stamped just before the clock jumps; keep terminal
	// requests queryable past the jump so the final state can be read back.
	mgr := newConcManager(t, cfg, WithClock(clk.Now), WithTerminalGrace(time.Hour))
	readPair := concPair(t, "github:read", concRepo)
	ctx := context.Background()
	const approvers = 4
	var approvedRounds, expiredRounds int

	// Each round advances the clock by requestExpiryDuration; keep the total
	// well inside the 12h grant lifetime so approved grants stay live.
	for round := range concN(30, 5) {
		req, err := mgr.RequestAccess(ctx, RequestAccessInput{
			Pairs: []PairInput{{Permission: "github:read", Target: concRepo}},
		})
		if err != nil {
			t.Fatal(err)
		}
		var (
			wins        atomic.Int64
			loserStates sync.Map
			wg          sync.WaitGroup
		)
		approveCtx := approveCtxWithTerms(ctx, mgr, req.RequestID)
		start := make(chan struct{})
		for range approvers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				concYieldOn(round, 0)
				res, err := mgr.ApproveRequest(approveCtx, req.RequestID, concApprover, nil)
				switch {
				case err == nil:
					wins.Add(1)
				case errors.Is(err, ErrRequestNotPending) && res != nil:
					loserStates.Store(res.Status, true)
				default:
					t.Errorf("ApproveRequest: res=%+v err=%v", res, err)
				}
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			concYieldOn(round, 1)
			clk.Advance(requestExpiryDuration)
			// Observe the request so the expiry is applied under the lock.
			if _, err := mgr.ApprovePageView(ctx, req.RequestID); err != nil {
				t.Errorf("ApprovePageView: %v", err)
			}
		}()
		close(start)
		wg.Wait()

		w := wins.Load()
		if w > 1 {
			t.Fatalf("%d approvals succeeded", w)
		}
		want := RequestExpired
		if w == 1 {
			want = RequestApproved
			approvedRounds++
		} else {
			expiredRounds++
		}
		loserStates.Range(func(k, _ any) bool {
			if k.(RequestState) != want {
				t.Errorf("losing approver saw state %q, final state %q", k, want)
			}
			return true
		})
		st, err := mgr.AccessStatus(ctx, AccessStatusInput{SessionKey: req.SessionKey, RequestID: req.RequestID})
		if err != nil || st.Status != want {
			t.Fatalf("AccessStatus = %+v, %v; want %q", st, err, want)
		}
		pv, err := mgr.ApprovePageView(ctx, req.RequestID)
		if err != nil || pv.State != want {
			t.Fatalf("ApprovePageView = %+v, %v; want %q", pv, err, want)
		}
		_, authErr := mgr.Authorize(ctx, "", req.SessionKey, readPair)
		grantsHeld := concGrantCount(t, mgr, req.SessionID)
		if want == RequestApproved {
			if authErr != nil || grantsHeld != 1 {
				t.Fatalf("approved: Authorize=%v grants=%d", authErr, grantsHeld)
			}
		} else if !errors.Is(authErr, ErrRequestExpired) || grantsHeld != 0 {
			t.Fatalf("expired: Authorize=%v (want ErrRequestExpired) grants=%d (want 0)", authErr, grantsHeld)
		}
	}
	t.Logf("approve won %d rounds, expiry won %d", approvedRounds, expiredRounds)
}

// TestConcurrencyRevokeAllWithConcurrentApprovals runs RevokeAll while
// producers keep creating sessions and approving grants. Everything approved
// before RevokeAll was called is dead afterwards, and the returned count plus
// the surviving sessions equals the number of sessions ever created.
func TestConcurrencyRevokeAllWithConcurrentApprovals(t *testing.T) {
	cfg := concConfig(t)
	cfg.Clients = map[string]config.ClientConfig{"": {MaxSessions: 10000}}
	readPair := concPair(t, "github:read", concRepo)
	autoPair := concPair(t, "github:read", concAutoRepo)
	ctx := context.Background()
	const producers = 4
	const post = 6

	type record struct {
		key, id  string
		pair     grants.Pair
		approved bool
		before   bool // approval returned before RevokeAll was called
	}

	for range concN(15, 3) {
		mgr := newConcManager(t, cfg, WithClock(newConcClock().Now))
		var (
			phaseMu   sync.Mutex
			revoking  bool
			revoked   atomic.Bool
			approvals atomic.Int64
			recMu     sync.Mutex
			recs      []record
			wg        sync.WaitGroup
		)
		for p := range producers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				after := 0
				for n := 0; after < post; n++ {
					if revoked.Load() {
						after++
					}
					auto := (n+p)%2 == 0
					rec := record{pair: readPair}
					if auto {
						rec.pair = autoPair
						res, err := mgr.RequestAccess(ctx, RequestAccessInput{
							Pairs: []PairInput{{Permission: "github:read", Target: concAutoRepo}},
						})
						if err != nil || !res.GrantedImmediately {
							t.Errorf("auto RequestAccess: res=%+v err=%v", res, err)
							return
						}
						rec.key, rec.id, rec.approved = res.SessionKey, res.SessionID, true
					} else {
						res, err := mgr.RequestAccess(ctx, RequestAccessInput{
							Pairs: []PairInput{{Permission: "github:read", Target: concRepo}},
						})
						if err != nil {
							t.Errorf("RequestAccess: %v", err)
							return
						}
						rec.key, rec.id = res.SessionKey, res.SessionID
						_, err = mgr.ApproveRequest(approveCtxWithTerms(ctx, mgr, res.RequestID), res.RequestID, concApprover, nil)
						switch {
						case err == nil:
							rec.approved = true
						case errors.Is(err, ErrRequestNotFound),
							errors.Is(err, ErrRequestNotPending),
							errors.Is(err, ErrInvalidSession):
							// RevokeAll ended the session and its request
							// first. Which error that yields is an
							// implementation detail; liveness is checked
							// below.
						default:
							t.Errorf("ApproveRequest: %v", err)
						}
					}
					if rec.approved {
						approvals.Add(1)
						phaseMu.Lock()
						rec.before = !revoking
						phaseMu.Unlock()
					}
					recMu.Lock()
					recs = append(recs, rec)
					recMu.Unlock()
					runtime.Gosched()
				}
			}()
		}

		prodDone := make(chan struct{})
		go func() {
			wg.Wait()
			close(prodDone)
		}()
	spin:
		for approvals.Load() < 4*producers {
			select {
			case <-prodDone:
				break spin
			default:
				runtime.Gosched()
			}
		}
		phaseMu.Lock()
		revoking = true
		phaseMu.Unlock()
		count, err := mgr.RevokeAll(ctx, concApprover, nil)
		if err != nil {
			t.Fatalf("RevokeAll: %v", err)
		}
		revoked.Store(true)
		wg.Wait()

		before, survivors := 0, 0
		for _, r := range recs {
			_, live := mgr.SessionLive(r.id)
			_, authErr := mgr.Authorize(ctx, "", r.key, r.pair)
			if live {
				survivors++
			}
			if r.before {
				before++
				if live || authErr == nil {
					t.Errorf("session approved before RevokeAll still usable: live=%v authorize=%v", live, authErr)
				}
			}
			if r.approved && live != (authErr == nil) {
				t.Errorf("approved session: live=%v but Authorize=%v", live, authErr)
			}
		}
		if count+survivors != len(recs) {
			t.Errorf("RevokeAll count %d + survivors %d != sessions created %d", count, survivors, len(recs))
		}
		if count < before {
			t.Errorf("RevokeAll count %d < %d sessions approved before it", count, before)
		}
		if t.Failed() {
			return
		}
	}
}

// concSessionRevoke ends a session's grants in one of the three ways an
// agent or approver can, chosen by index, and returns the call's name.
func concSessionRevoke(ctx context.Context, mgr *Manager, index int, sid, key, grantID string) (string, error) {
	switch index % 3 {
	case 0:
		return "RevokeGrant", mgr.RevokeGrant(ctx, sid, grantID, concApprover, nil)
	case 1:
		return "ReleaseAccess", mgr.ReleaseAccess(ctx, "", key)
	default:
		return "RevokeSession", mgr.RevokeSession(ctx, sid, concApprover, nil)
	}
}

// TestConcurrencyTokenMintRacesRevocation approves a token:use request and
// races the access_status reads that mint its token against RevokeGrant,
// ReleaseAccess or RevokeSession. At most one token is ever minted, no read
// that started after the revocation returned hands one out, and once the
// revocation has returned every minted token is dead.
func TestConcurrencyTokenMintRacesRevocation(t *testing.T) {
	cfg := concConfig(t)
	mgr := newConcManager(t, cfg, WithClock(newConcClock().Now))
	ctx := context.Background()
	const readers = 4
	const post = 4
	var mintedFirst, revokedFirst int

	for round := range concN(60, 6) {
		req, err := mgr.RequestAccess(ctx, RequestAccessInput{Pairs: []PairInput{
			{Permission: "github:read", Target: concRepo},
			{Permission: "token:use", Target: concSecret + "@" + concSecretDest},
		}})
		if err != nil || req.Status != RequestPending {
			t.Fatalf("RequestAccess: res=%+v err=%v", req, err)
		}
		res := approveRequest(t, mgr, req.RequestID)

		var (
			revoked     atomic.Bool
			lateTokens  atomic.Int64
			tokMu       sync.Mutex
			tokens      []string
			revokerName string
			wg          sync.WaitGroup
		)
		start := make(chan struct{})
		for range readers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				concYieldOn(round/3, 0)
				for after := 0; after < post; {
					startedAfter := revoked.Load()
					st, err := mgr.AccessStatus(ctx, AccessStatusInput{
						SessionKey: req.SessionKey, RequestID: req.RequestID,
					})
					switch {
					case err == nil:
						if len(st.Tokens) > 0 {
							tokMu.Lock()
							for _, tk := range st.Tokens {
								tokens = append(tokens, tk.Token)
							}
							tokMu.Unlock()
							if startedAfter {
								lateTokens.Add(int64(len(st.Tokens)))
							}
						}
					case errors.Is(err, ErrRequestNotFound), errors.Is(err, ErrInvalidSession):
						// ReleaseAccess forgets the request; RevokeSession
						// forgets the session.
					default:
						t.Errorf("AccessStatus: %v", err)
					}
					if startedAfter {
						after++
					}
					runtime.Gosched()
				}
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			concYieldOn(round/3, 1)
			name, err := concSessionRevoke(ctx, mgr, round, req.SessionID, req.SessionKey, res.GrantIDs[1])
			revokerName = name
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			revoked.Store(true)
		}()
		close(start)
		waitTimeout(t, &wg, 10*time.Second, "token readers")

		if len(tokens) > 1 {
			t.Fatalf("%s round: %d tokens minted for one approval, want <= 1", revokerName, len(tokens))
		}
		if n := lateTokens.Load(); n != 0 {
			t.Errorf("%s round: %d tokens handed out by reads started after revocation returned", revokerName, n)
		}
		for _, tk := range tokens {
			if _, err := mgr.AuthorizeToken(ctx, tk, concSecretDest); err == nil {
				t.Errorf("%s round: token minted in the race still authorizes after revocation", revokerName)
			}
		}
		if len(tokens) == 1 {
			mintedFirst++
		} else {
			revokedFirst++
		}
		if t.Failed() {
			return
		}
	}
	t.Logf("token minted before revocation in %d rounds, not at all in %d", mintedFirst, revokedFirst)
}

// TestConcurrencyApproveDeclineRaceSessionEnd races approvers and decliners
// on a pending request against ReleaseAccess or RevokeSession on its
// session, with the per-session maximum of access_status long-polls parked
// on the request. At most one of approve and decline wins, every parked
// long-poll is woken and never reports the request still pending, and once
// everything has returned nothing approved in the race is usable: Authorize,
// AuthorizeSession and every token handed to a long-poll fail.
func TestConcurrencyApproveDeclineRaceSessionEnd(t *testing.T) {
	cfg := concConfig(t)
	mgr := newConcManager(t, cfg, WithClock(newConcClock().Now))
	readPair := concPair(t, "github:read", concRepo)
	ctx := context.Background()
	const each = 3
	outcomes := map[string]int{}

	for round := range concN(60, 6) {
		release := round%2 == 0
		req, err := mgr.RequestAccess(ctx, RequestAccessInput{Pairs: []PairInput{
			{Permission: "github:read", Target: concRepo},
			{Permission: "token:use", Target: concSecret + "@" + concSecretDest},
		}})
		if err != nil || req.Status != RequestPending {
			t.Fatalf("RequestAccess: res=%+v err=%v", req, err)
		}

		var (
			approveWins, declineWins atomic.Int64
			tokMu                    sync.Mutex
			tokens                   []string
			pwg, wg                  sync.WaitGroup
		)
		for range maxPollsPerSession {
			pwg.Add(1)
			go func() {
				defer pwg.Done()
				st, err := mgr.AccessStatus(ctx, AccessStatusInput{
					SessionKey: req.SessionKey, RequestID: req.RequestID, WaitSeconds: maxWaitSeconds,
				})
				if err != nil {
					t.Errorf("parked AccessStatus: %v", err)
					return
				}
				if st.Status == RequestPending {
					t.Errorf("parked AccessStatus woke with the request still pending")
				}
				tokMu.Lock()
				for _, tk := range st.Tokens {
					tokens = append(tokens, tk.Token)
				}
				tokMu.Unlock()
			}()
		}
		waitActivePolls(t, mgr, req.SessionID, maxPollsPerSession)

		approveCtx := approveCtxWithTerms(ctx, mgr, req.RequestID)
		start := make(chan struct{})
		for range each {
			wg.Add(2)
			go func() {
				defer wg.Done()
				<-start
				concYieldOn(round/2, 0)
				res, err := mgr.ApproveRequest(approveCtx, req.RequestID, concApprover, nil)
				switch {
				case err == nil:
					approveWins.Add(1)
				case errors.Is(err, ErrRequestNotPending) && res != nil,
					errors.Is(err, ErrRequestNotFound),
					errors.Is(err, ErrInvalidSession):
				default:
					t.Errorf("ApproveRequest: res=%+v err=%v", res, err)
				}
			}()
			go func() {
				defer wg.Done()
				<-start
				concYieldOn(round/4, 0)
				err := mgr.DeclineRequest(ctx, req.RequestID, concApprover, nil)
				switch {
				case err == nil:
					declineWins.Add(1)
				case errors.Is(err, ErrRequestNotPending), errors.Is(err, ErrRequestNotFound):
				default:
					t.Errorf("DeclineRequest: %v", err)
				}
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			concYieldOn(round/2, 1)
			var err error
			if release {
				err = mgr.ReleaseAccess(ctx, "", req.SessionKey)
			} else {
				err = mgr.RevokeSession(ctx, req.SessionID, concApprover, nil)
			}
			if err != nil {
				t.Errorf("end session (release=%v): %v", release, err)
			}
		}()
		close(start)
		waitTimeout(t, &wg, 10*time.Second, "approvers, decliners and revoker")
		waitTimeout(t, &pwg, 10*time.Second, "parked long-polls")

		a, d := approveWins.Load(), declineWins.Load()
		if a+d > 1 {
			t.Fatalf("approve wins=%d decline wins=%d, want at most one", a, d)
		}
		switch {
		case a == 1:
			outcomes["approved"]++
		case d == 1:
			outcomes["declined"]++
		default:
			outcomes["ended"]++
		}
		if _, err := mgr.Authorize(ctx, "", req.SessionKey, readPair); err == nil {
			t.Errorf("release=%v: Authorize succeeded after the session's grants ended", release)
		}
		if _, err := mgr.AuthorizeSession(ctx, req.SessionID, readPair); err == nil {
			t.Errorf("release=%v: AuthorizeSession succeeded after the session's grants ended", release)
		}
		if len(tokens) > 1 {
			t.Errorf("release=%v: %d tokens minted for one request", release, len(tokens))
		}
		for _, tk := range tokens {
			if _, err := mgr.AuthorizeToken(ctx, tk, concSecretDest); err == nil {
				t.Errorf("release=%v: token from a parked long-poll still authorizes", release)
			}
		}
		// Whether the request is still queryable afterwards is an
		// implementation detail; it must not be pending or hand out tokens.
		if st, err := mgr.AccessStatus(ctx, AccessStatusInput{SessionKey: req.SessionKey, RequestID: req.RequestID}); err == nil && (st.Status == RequestPending || len(st.Tokens) != 0) {
			t.Errorf("release=%v: AccessStatus after session end = %+v", release, st)
		}
		_, live := mgr.SessionLive(req.SessionID)
		grantsHeld := concGrantCount(t, mgr, req.SessionID)
		if release {
			if !live || grantsHeld != 0 {
				t.Errorf("after ReleaseAccess: live=%v grants=%d, want live with 0 grants", live, grantsHeld)
			}
		} else if live || grantsHeld != -1 {
			t.Errorf("after RevokeSession: live=%v grants=%d, want gone", live, grantsHeld)
		}
		if t.Failed() {
			return
		}
	}
	t.Logf("outcomes: %v", outcomes)
}
