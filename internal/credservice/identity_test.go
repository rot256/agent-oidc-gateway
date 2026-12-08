package credservice

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/enroll"
	"github.com/rot256/agent-oidc-gateway/internal/namestore"
	cffake "github.com/rot256/agent-oidc-gateway/internal/testfixture/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

func newTestManager(t testing.TB, cfg *config.Config, log *auditlog.Logger, opts ...ManagerOption) (*Manager, error) {
	t.Helper()
	options := managerOpts{now: time.Now}
	for _, option := range opts {
		option(&options)
	}
	return NewUnlocked(enrolled.Config(t, cfg, options.now()), log, opts...)
}

func newTestIdentity(t testing.TB, mgr *Manager) Identity {
	t.Helper()
	_, identity := enrollTestPeer(t, mgr)
	return identity
}

func enrollTestPeer(t testing.TB, mgr *Manager) (*http.Request, Identity) {
	t.Helper()
	// Distinct enrollment timestamps in a synctest bubble.
	time.Sleep(time.Nanosecond)
	req, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token, "workspace")
	return req, admitTestPeer(t, mgr, req)
}

func admitTestPeer(t testing.TB, mgr *Manager, req *http.Request) Identity {
	t.Helper()
	identity, err := mgr.Admit(req)
	if err != nil {
		t.Fatal(err)
	}
	return identity
}

func TestActiveSlotsExcludeTerminalRequests(t *testing.T) {
	cfg := enrolled.Config(t, testConfig(), time.Now())
	client := cfg.Clients[enrolled.Client]
	client.MaxSessions = 1
	cfg.Clients[enrolled.Client] = client
	mgr, err := NewUnlocked(cfg, nil, WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	first, second := newTestIdentity(t, mgr), newTestIdentity(t, mgr)
	if len(mgr.core.active) != 0 {
		t.Fatal("admission allocated an active slot")
	}
	input := RequestAccessInput{Identity: first, Pairs: []PairInput{{Permission: "github:read", Target: "acme/widgets"}}}
	req, err := mgr.RequestAccess(t.Context(), input)
	if err != nil {
		t.Fatal(err)
	}
	input.Identity = second
	if _, err := mgr.RequestAccess(t.Context(), input); err == nil {
		t.Fatal("pending request did not consume the active slot")
	}
	if err := mgr.DeclineRequest(t.Context(), req.RequestID, "approver-1", nil); err != nil {
		t.Fatal(err)
	}
	if view, err := mgr.ApprovePageView(t.Context(), req.RequestID); err != nil || view.State != RequestDeclined {
		t.Fatalf("terminal summary missing: %v", err)
	}
	if _, err := mgr.RequestAccess(t.Context(), input); err != nil {
		t.Fatalf("terminal request consumed a slot: %v", err)
	}
}

func TestEnrollmentCutoffRetractsGrantAndPendingAuthority(t *testing.T) {
	cfg := testConfig()
	mgr, core := reloadTestCore(t, cfg, WithGitHubRepoResolver(githubrepo.Resolve))
	req, issued := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token, "cutoff")
	identity, err := mgr.Admit(req)
	if err != nil {
		t.Fatal(err)
	}
	input := RequestAccessInput{Identity: identity, Pairs: []PairInput{{Permission: "github:read", Target: "acme/widgets"}}, Lifetime: "never"}
	held, err := mgr.RequestAccess(t.Context(), input)
	if err != nil {
		t.Fatal(err)
	}
	approveRequest(t, mgr, held.RequestID)
	pair := concPair(t, "github:read", "acme/widgets")
	use, err := mgr.Authorize(t.Context(), identity, pair)
	if err != nil {
		t.Fatal(err)
	}
	input.Pairs[0].Target = "acme/other"
	pending, err := mgr.RequestAccess(t.Context(), input)
	if err != nil {
		t.Fatal(err)
	}

	next := *cfg
	next.Clients = maps.Clone(cfg.Clients)
	client := next.Clients[enrolled.Client]
	enrolledAt, err := time.Parse(time.RFC3339Nano, issued.EnrolledAt)
	if err != nil {
		t.Fatal(err)
	}
	client.IdentitiesNotBefore = config.NewUTCTimestamp(enrolledAt)
	next.Clients[enrolled.Client] = client
	if err := mgr.applyConfig(core, &next, nil); err != nil {
		t.Fatal(err)
	}
	if !isClosed(use.Done) {
		t.Fatal("cutoff left a live grant")
	}
	if _, err := mgr.Admit(req); err == nil {
		t.Fatal("cutoff accepted existing peer")
	}
	if view, err := mgr.ApprovePageView(t.Context(), pending.RequestID); err != nil || view.State != RequestExpired {
		t.Fatalf("cutoff left pending authority: %#v, %v", view, err)
	}
	if _, err := mgr.RequestAccess(t.Context(), input); err == nil {
		t.Fatal("retired admission installed new authority")
	}
}

func TestConcurrencyResetFencesRequestAfterRepositoryLookup(t *testing.T) {
	cfg := testConfig()
	cfg.CredentialGroups["auto"] = []string{"github:read acme/widgets"}
	cfg.Access["auto"] = &config.AccessEntry{None: true}
	entered, resume := make(chan struct{}), make(chan struct{})
	mgr, err := newTestManager(t, cfg, nil, WithGitHubRepoResolver(func(ctx context.Context, _ string) (int64, error) {
		close(entered)
		select {
		case <-resume:
			return 100, nil
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	identity := newTestIdentity(t, mgr)
	result := make(chan error, 1)
	go func() {
		_, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Identity: identity, Pairs: []PairInput{{Permission: "github:read", Target: "acme/widgets"}}})
		result <- err
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("request did not reach repository lookup")
	}
	if _, err := mgr.RevokeAll(t.Context(), "approver-1", nil); err != nil {
		t.Fatal(err)
	}
	close(resume)
	if err := <-result; !errors.Is(err, ErrConfigChanged) {
		t.Fatalf("stale request result: %v", err)
	}
	if len(mgr.core.active) != 0 {
		t.Fatal("stale request installed authority")
	}
}

func TestRenewalExtendsActiveAuthorityDeadline(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	var elapsed atomic.Int64
	clock := func() time.Time { return now.Add(time.Duration(elapsed.Load())) }
	cfg := enrolled.Config(t, testConfig(), now)
	cfg.AgentIdentity.CertLifetime = config.Duration(48 * time.Hour)
	mgr, err := NewUnlocked(cfg, nil, WithClock(clock), WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	client, issued := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token, "renewal")
	identity, err := mgr.Admit(client)
	if err != nil {
		t.Fatal(err)
	}
	request, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Identity: identity, Lifetime: "never", Pairs: []PairInput{
		{Permission: "github:read", Target: "acme/widgets"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	approveRequest(t, mgr, request.RequestID)
	pair := concPair(t, "github:read", "acme/widgets")
	use, err := mgr.Authorize(t.Context(), identity, pair)
	if err != nil {
		t.Fatal(err)
	}

	elapsed.Store(int64(time.Hour))
	renew := httptest.NewRequest(http.MethodPost, enrolled.Origin+enroll.RouteRenew, nil)
	renew.TLS = client.TLS
	out := httptest.NewRecorder()
	mgr.AgentHandler().ServeHTTP(out, renew)
	var response enroll.RenewResponse
	if err := json.Unmarshal(out.Body.Bytes(), &response); err != nil || out.Code != http.StatusOK || !response.Renewed || response.PrincipalID != issued.PrincipalID {
		t.Fatalf("renewal returned %d and %v", out.Code, err)
	}
	if old, err := mgr.Admit(client); err != nil || old.ID() != identity.ID() {
		t.Fatalf("renewal invalidated a still-valid leaf: %v", err)
	}

	elapsed.Store(int64(48 * time.Hour))
	if _, err := mgr.Authorize(t.Context(), identity, pair); err == nil {
		t.Fatal("expired leaf used the extended slot")
	}
	if _, live := mgr.SessionLive(request.SessionID); !live || isClosed(use.Done) {
		t.Fatal("renewal failed to extend active authority beyond the previous leaf")
	}
	elapsed.Store(int64(49 * time.Hour))
	if _, live := mgr.SessionLive(request.SessionID); live || !isClosed(use.Done) {
		t.Fatal("authority stayed live past the renewed certificate deadline")
	}
}

func TestIdentityAuthorityRetiresOnPolicyChange(t *testing.T) {
	for _, change := range []string{"issuer rotation", "client removal", "max identity age"} {
		t.Run(change, func(t *testing.T) {
			now := time.Now().UTC().Truncate(time.Second)
			var elapsed atomic.Int64
			clock := func() time.Time { return now.Add(time.Duration(elapsed.Load())) }
			cfg := concConfig(t)
			mgr, core := reloadTestCore(t, cfg, WithClock(clock), WithGitHubRepoResolver(githubrepo.Resolve))
			peer, identity := enrollTestPeer(t, mgr)
			elapsed.Store(int64(2 * time.Hour))
			held := timingRequest(t, mgr, identity, "never", nil)
			approveRequest(t, mgr, held.RequestID)
			pending, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Identity: identity, Pairs: []PairInput{
				{Permission: "github:pr", Target: "acme/widgets"},
			}})
			if err != nil {
				t.Fatal(err)
			}
			use, err := mgr.Authorize(t.Context(), identity, timingPair(t))
			if err != nil {
				t.Fatal(err)
			}
			cert, err := mgr.IssueSSHCertificate(t.Context(), identity, concUserPubKey(t))
			if err != nil {
				t.Fatal(err)
			}
			sshDone, live := mgr.SessionLive(cert.Principal)
			if !live {
				t.Fatal("SSH authority was never live")
			}

			next := *cfg
			switch change {
			case "issuer rotation":
				ca := enrolled.Namespace(t, clock())
				ca.NameStateDir, ca.NamespaceID = cfg.AgentIdentity.NameStateDir, cfg.AgentIdentity.NamespaceID
				next.AgentIdentity = ca
			case "client removal":
				next.Clients = nil
			case "max identity age":
				ca := *cfg.AgentIdentity
				ca.MaxIdentityAge = config.Duration(time.Hour)
				next.AgentIdentity = &ca
			}
			if err := mgr.applyConfig(core, &next, nil); err != nil {
				t.Fatal(err)
			}
			if !isClosed(use.Done) || !isClosed(sshDone) {
				t.Fatal("policy change left grant or SSH authority live")
			}
			if _, err := mgr.Admit(peer); err == nil {
				t.Fatal("retired enrollment was admitted")
			}
			assertPendingRetired(t, mgr, pending.RequestID)
		})
	}
}

func assertPendingRetired(t *testing.T, mgr *Manager, id string) {
	t.Helper()
	view, err := mgr.ApprovePageView(t.Context(), id)
	if err != nil || view.State != RequestExpired {
		t.Fatalf("pending authority survived retirement: %+v, %v", view, err)
	}
	if _, err := mgr.ApproveRequest(t.Context(), id, concApprover, nil); !errors.Is(err, ErrRequestNotPending) {
		t.Fatalf("retired request can be approved: %v", err)
	}
}

func TestOwnerResetRequiresFreshAdmission(t *testing.T) {
	for _, all := range []bool{false, true} {
		t.Run(fmt.Sprint("all=", all), func(t *testing.T) {
			mgr := newConcManager(t, concConfig(t))
			peer, identity := enrollTestPeer(t, mgr)
			held := timingRequest(t, mgr, identity, "never", nil)
			approveRequest(t, mgr, held.RequestID)
			// A different target remains pending even with the never grant.
			pending, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Identity: identity, Pairs: []PairInput{{Permission: "github:pr", Target: "acme/widgets"}}})
			if err != nil {
				t.Fatal(err)
			}
			use, err := mgr.Authorize(t.Context(), identity, timingPair(t))
			if err != nil {
				t.Fatal(err)
			}
			if all {
				_, err = mgr.RevokeAll(t.Context(), concApprover, nil)
			} else {
				err = mgr.RevokeSession(t.Context(), held.SessionID, concApprover, nil)
			}
			if err != nil {
				t.Fatal(err)
			}
			if !isClosed(use.Done) {
				t.Fatal("reset left a live grant")
			}
			assertPendingRetired(t, mgr, pending.RequestID)
			input := RequestAccessInput{Identity: identity, Pairs: []PairInput{{Permission: "github:read", Target: concAutoRepo}}}
			if _, err := mgr.RequestAccess(t.Context(), input); !errors.Is(err, ErrConfigChanged) {
				t.Fatalf("stale identity remained authorized: %v", err)
			}
			input.Identity = admitTestPeer(t, mgr, peer)
			newGrant, err := mgr.RequestAccess(t.Context(), input)
			if err != nil || newGrant.SessionID == held.SessionID || !newGrant.GrantedImmediately {
				t.Fatalf("fresh admission did not create new authority: %+v, %v", newGrant, err)
			}
		})
	}
}

func TestIdentityMustBeSealedByCurrentCore(t *testing.T) {
	first := newConcManager(t, concConfig(t))
	second := newConcManager(t, concConfig(t))
	foreign := newTestIdentity(t, first)
	for _, identity := range []Identity{{}, foreign} {
		if _, err := second.Capabilities(t.Context(), identity); !errors.Is(err, ErrInvalidSession) {
			t.Fatalf("unrecognized identity returned capabilities: %v", err)
		}
		if _, err := second.RequestAccess(t.Context(), RequestAccessInput{Identity: identity, Pairs: []PairInput{{Permission: "github:read", Target: concAutoRepo}}}); !errors.Is(err, ErrInvalidSession) {
			t.Fatalf("unrecognized identity requested authority: %v", err)
		}
	}
}

func TestConcurrencyTargetedResetPreservesUnrelatedAdmission(t *testing.T) {
	for _, release := range []bool{false, true} {
		t.Run(fmt.Sprint("release=", release), func(t *testing.T) {
			entered := make(chan struct{})
			resume := make(chan struct{})
			unblock := sync.OnceFunc(func() { close(resume) })
			defer unblock()
			mgr := newConcManager(t, concConfig(t), WithGitHubRepoResolver(func(ctx context.Context, slug string) (int64, error) {
				if slug == concAutoRepo {
					close(entered)
					select {
					case <-resume:
					case <-ctx.Done():
						return 0, ctx.Err()
					}
				}
				return githubrepo.Resolve(ctx, slug)
			}))
			first, second := concApprovedSession(t, mgr), newTestIdentity(t, mgr)
			result := make(chan error, 1)
			go func() {
				_, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Identity: second, Pairs: []PairInput{{Permission: "github:read", Target: concAutoRepo}}})
				result <- err
			}()
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("unrelated request did not reach repository lookup")
			}
			var err error
			if release {
				err = mgr.ReleaseAccess(t.Context(), first.identity)
			} else {
				err = mgr.RevokeSession(t.Context(), first.id, concApprover, nil)
			}
			if err != nil {
				t.Fatal(err)
			}
			unblock()
			if err := <-result; err != nil {
				t.Fatalf("targeted reset disrupted unrelated admission: %v", err)
			}
		})
	}
}

func TestAuthorityBoundsAndExpiredApprovalAvoidsRepositoryLookup(t *testing.T) {
	for _, bound := range []string{"leaf expiry", "leaf start", "issuer start"} {
		t.Run(bound, func(t *testing.T) {
			now := time.Now().UTC().Truncate(time.Second)
			var elapsed atomic.Int64
			var resolutions atomic.Int64
			clock := func() time.Time { return now.Add(time.Duration(elapsed.Load())) }
			cfg := enrolled.Config(t, concConfig(t), now)
			var issuerStart time.Time
			if bound == "issuer start" {
				ca, err := agentpki.GenerateCA("Test CA", now.Add(30*time.Second), 365*24*time.Hour)
				if err != nil {
					t.Fatal(err)
				}
				cfg.AgentIdentity.CACert, cfg.AgentIdentity.CAKey = string(ca.CertPEM), string(ca.KeyPEM)
				issuerStart = ca.Cert.NotBefore
			}
			mgr, err := NewUnlocked(cfg, auditlog.New(io.Discard, 20), WithClock(clock), WithGitHubRepoResolver(func(ctx context.Context, slug string) (int64, error) {
				resolutions.Add(1)
				return githubrepo.Resolve(ctx, slug)
			}))
			if err != nil {
				t.Fatal(err)
			}
			defer mgr.Close()
			peer, identity := enrollTestPeer(t, mgr)
			leaf := peer.TLS.PeerCertificates[0]
			if bound == "leaf expiry" {
				elapsed.Store(int64(leaf.NotAfter.Add(-time.Minute).Sub(now)))
			}
			held := timingRequest(t, mgr, identity, "never", nil)
			approveRequest(t, mgr, held.RequestID)
			pending, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Identity: identity, Pairs: []PairInput{{Permission: "github:pr", Target: "acme/widgets"}}})
			if err != nil {
				t.Fatal(err)
			}
			terms := approveCtxWithTerms(t.Context(), mgr, pending.RequestID)
			open, err := mgr.AuthorizeSession(t.Context(), held.SessionID, timingPair(t))
			if err != nil {
				t.Fatal(err)
			}
			resolved := resolutions.Load()
			switch bound {
			case "leaf start":
				elapsed.Store(int64(leaf.NotBefore.Add(-time.Nanosecond).Sub(now)))
			case "issuer start":
				elapsed.Store(int64(issuerStart.Add(-time.Nanosecond).Sub(now)))
			case "leaf expiry":
				elapsed.Store(int64(leaf.NotAfter.Sub(now)))
			}
			if _, err := mgr.Admit(peer); err == nil {
				t.Fatal("admitted a leaf outside its validity interval")
			}
			if _, err := mgr.ApproveRequest(terms, pending.RequestID, concApprover, nil); err == nil || resolutions.Load() != resolved {
				t.Fatalf("approval of invalid authority reached repository lookup or succeeded: %v", err)
			}
			if _, err := mgr.AuthorizeSession(t.Context(), held.SessionID, timingPair(t)); err == nil || !isClosed(open.Done) {
				t.Fatalf("derived use survived validity boundary: %v", err)
			}
			if _, live := mgr.SessionLive(held.SessionID); live {
				t.Fatal("generation remained live outside the validity interval")
			}
		})
	}
}

func TestRepositoryAuthorizationCannotOutliveIdentity(t *testing.T) {
	for _, lifetime := range []string{"never", "30d"} {
		t.Run(lifetime, func(t *testing.T) {
			cfg := testConfig()
			mgr := newConcManager(t, cfg)
			identity := newTestIdentity(t, mgr)
			refresh := false
			held := timingRequest(t, mgr, identity, lifetime, &refresh)
			approveRequest(t, mgr, held.RequestID)
			auth, err := mgr.Authorize(t.Context(), identity, timingPair(t))
			if err != nil || !auth.ExpiresAt.Equal(identity.principal().NotAfter()) {
				t.Fatalf("repository authorization did not retain the leaf deadline: %+v, %v", auth, err)
			}
		})
	}
}

func TestAuthorityAuditBindsEnrollmentToGrantGeneration(t *testing.T) {
	log := auditlog.New(io.Discard, 40)
	mgr, err := newTestManager(t, testConfig(), log, WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	identity := newTestIdentity(t, mgr)
	req := timingRequest(t, mgr, identity, "never", nil)
	approved := approveRequest(t, mgr, req.RequestID)
	if err := mgr.ReleaseAccess(t.Context(), identity); err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, entry := range log.Tail() {
		attrs := map[string]string{}
		for _, attr := range entry.Attrs {
			attrs[attr.Key] = attr.Value
		}
		switch entry.Message {
		case "identity_authority_started", "identity_authority_ended":
			seen[entry.Message]++
			if attrs["session"] != req.SessionID || attrs["principal_id"] != identity.ID() || attrs["client"] != enrolled.Client || attrs["request"] != "" || attrs["pairs"] != "" {
				t.Fatalf("authority audit fields = %v", attrs)
			}
			if entry.Message == "identity_authority_ended" && attrs["reason"] != "released_by_identity" {
				t.Fatalf("retirement reason = %q", attrs["reason"])
			}
		case "grant_approved":
			seen[entry.Message]++
			if attrs["session"] != req.SessionID || attrs["grant"] != approved.GrantID {
				t.Fatalf("grant audit fields = %v", attrs)
			}
		}
	}
	if len(seen) != 3 || seen["identity_authority_started"] != 1 || seen["identity_authority_ended"] != 1 || seen["grant_approved"] != 1 {
		t.Fatalf("missing or duplicate audit records: %v", seen)
	}
}

func TestTerminalSummaryGraceIsEnforcedOnLookup(t *testing.T) {
	now := time.Now().UTC()
	var elapsed atomic.Int64
	mgr := newConcManager(t, concConfig(t), WithClock(func() time.Time {
		return now.Add(time.Duration(elapsed.Load()))
	}), WithSweeperInterval(time.Hour))
	identity := newTestIdentity(t, mgr)
	req := timingRequest(t, mgr, identity, "", nil)
	if err := mgr.DeclineRequest(t.Context(), req.RequestID, concApprover, nil); err != nil {
		t.Fatal(err)
	}
	elapsed.Store(int64(defaultTerminalRequestGrace - time.Nanosecond))
	if view, err := mgr.ApprovePageView(t.Context(), req.RequestID); err != nil || view.State != RequestDeclined {
		t.Fatalf("terminal summary before grace boundary: %+v, %v", view, err)
	}
	elapsed.Store(int64(defaultTerminalRequestGrace))
	if _, err := mgr.ApprovePageView(t.Context(), req.RequestID); !errors.Is(err, ErrRequestNotFound) {
		t.Fatalf("terminal summary at grace boundary: %v", err)
	}
}

func TestTerminalSummariesEvictOldest(t *testing.T) {
	mgr := newConcManager(t, concConfig(t))
	core := mgr.core
	core.mu.Lock()
	defer core.mu.Unlock()
	var n int
	add := func(principal string) *pendingRequest {
		n++
		id := fmt.Sprint(n)
		hash := sha256.Sum256([]byte(id))
		req := &pendingRequest{id: id, hash: hash, principalID: principal, state: RequestPending}
		core.pendingByHash[hash] = req
		core.markPendingTerminalLocked(req, RequestDeclined, "request_declined", core.now().UTC())
		return req
	}
	oldest := add("first")
	sentinel := add("second")
	next := add("first")
	for range maxTerminalPerIdentity - 1 {
		add("first")
	}
	if core.terminalByID["first"].Len() != maxTerminalPerIdentity || core.pendingByHash[oldest.hash] != nil || core.pendingByHash[next.hash] == nil || core.pendingByHash[sentinel.hash] == nil {
		t.Fatal("per-identity cap did not evict only that identity's oldest summary")
	}
	for i := core.terminal.Len(); i <= maxTerminalRequests; i++ {
		add(fmt.Sprintf("distinct-%d", i))
	}
	if core.terminal.Len() != maxTerminalRequests || len(core.pendingByHash) != maxTerminalRequests || core.pendingByHash[sentinel.hash] != nil || core.pendingByHash[next.hash] == nil {
		t.Fatal("global cap did not evict the globally oldest summary")
	}
}

func TestNamespaceFenceCancelsCoreAuthority(t *testing.T) {
	entered, resume := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(resume) })
	defer unblock()
	cfg := concConfig(t)
	mgr, core := reloadTestCore(t, cfg, WithGitHubRepoResolver(func(ctx context.Context, slug string) (int64, error) {
		if slug == concAutoRepo {
			close(entered)
			select {
			case <-resume:
			case <-ctx.Done():
				return 0, ctx.Err()
			}
		}
		return githubrepo.Resolve(ctx, slug)
	}))
	peer, identity := enrollTestPeer(t, mgr)
	held := timingRequest(t, mgr, identity, "never", nil)
	approveRequest(t, mgr, held.RequestID)
	pending, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Identity: identity, Pairs: []PairInput{{Permission: "github:pr", Target: "acme/widgets"}}})
	if err != nil {
		t.Fatal(err)
	}
	use, err := mgr.Authorize(t.Context(), identity, timingPair(t))
	if err != nil {
		t.Fatal(err)
	}
	cert, err := mgr.IssueSSHCertificate(t.Context(), identity, concUserPubKey(t))
	if err != nil {
		t.Fatal(err)
	}
	sshDone, live := mgr.SessionLive(cert.Principal)
	if !live {
		t.Fatal("SSH authority was never live")
	}
	result := make(chan error, 1)
	go func() {
		_, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Identity: identity, Pairs: []PairInput{{Permission: "github:read", Target: concAutoRepo}}})
		result <- err
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("pre-admitted request did not reach repository lookup")
	}

	// Simulate failure after creating the dirty marker but before the rename.
	dir := cfg.AgentIdentity.NameStateDir
	snapshot := filepath.Join(dir, namestore.SnapshotFilename)
	if err := os.Rename(snapshot, snapshot+".saved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(snapshot, 0700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Remove(snapshot); err != nil {
			t.Error(err)
		}
		if err := os.Rename(snapshot+".saved", snapshot); err != nil {
			t.Error(err)
		}
	})
	next := *cfg
	next.Clients = maps.Clone(cfg.Clients)
	client := next.Clients[enrolled.Client]
	client.IdentitiesNotBefore = config.NewUTCTimestamp(identity.principal().EnrolledAt())
	next.Clients[enrolled.Client] = client
	if err := mgr.applyConfig(core, &next, nil); !errors.Is(err, namestore.ErrFenced) {
		t.Fatalf("reload error = %v, want namespace fence", err)
	}
	if !mgr.enrollment.IsLocked() || !isClosed(use.Done) || !isClosed(sshDone) {
		t.Fatal("namespace fence left enrollment, grant, or SSH authority live")
	}
	if _, err := mgr.Admit(peer); err == nil {
		t.Fatal("namespace fence admitted the existing peer")
	}
	assertPendingRetired(t, mgr, pending.RequestID)
	unblock()
	if err := <-result; !errors.Is(err, ErrLocked) {
		t.Fatalf("pre-admitted request did not return locked after namespace fence: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, namestore.FencedFilename)); err != nil {
		t.Fatalf("persistent fence marker: %v", err)
	}
}

func TestFailedInteractiveUnlockRetainsNamespaceWriter(t *testing.T) {
	fixture := newLockedTestFixture(t)
	dir, ns := fixture.identityConfig.NameStateDir, fixture.identityConfig.NamespaceID
	store, err := namestore.Open(dir, ns)
	if err != nil {
		t.Fatal(err)
	}
	err = store.CommitConfigState(map[string]namestore.ClientCutoffSpec{
		"claude": {HasCutoff: true, CutoffUnixNano: time.Now().Add(-time.Hour).UnixNano()},
	})
	if closeErr := store.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := NewManager(fixture.encYAML, fixture.loadOptions(true), auditlog.New(io.Discard, 20))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	unlock := config.UnlockInput{Passphrase: fixture.passphrase}
	for range 2 {
		if err := mgr.Unlock(t.Context(), unlock); !errors.Is(err, namestore.ErrCutoffDecrease) || !mgr.IsLocked() || !mgr.enrollment.IsLocked() {
			t.Fatalf("interactive unlock under durable cutoff rejection: %v", err)
		}
		store, err := namestore.Open(dir, ns)
		if err == nil {
			_ = store.Close()
		}
		if !errors.Is(err, namestore.ErrLockedByOther) {
			t.Fatalf("failed unlock did not retain writer lock: %v", err)
		}
	}
}

func TestNamespaceLockPrecedesCloudflareWorker(t *testing.T) {
	cfg := enrolled.Config(t, concConfig(t), time.Now())
	first, err := NewUnlocked(cfg, auditlog.New(io.Discard, 20))
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	var calls atomic.Int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer upstream.Close()
	rival := *cfg
	rival.Cloudflare = &cloudflare.Config{
		AccountID: cffake.AccountID, APIToken: cffake.AdminToken, EgressIPs: []string{"127.0.0.1"},
		Scopes: map[string]cloudflare.Scope{"workers": {PermissionGroups: []string{cffake.WorkersID}}},
	}
	pemCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: upstream.Certificate().Raw})
	second, err := NewUnlocked(&rival, auditlog.New(io.Discard, 20),
		WithCloudflareOptions(cloudflare.WithBaseURL(upstream.URL), cloudflare.WithUpstreamCA(string(pemCA))),
		WithClock(func() time.Time {
			time.Sleep(50 * time.Millisecond)
			return time.Now()
		}))
	if second != nil {
		_ = second.Close()
	}
	if !errors.Is(err, namestore.ErrLockedByOther) || calls.Load() != 0 {
		t.Fatalf("second writer returned %v and made %d Cloudflare calls", err, calls.Load())
	}
}

func TestSessionLimitReservesGrantSlotsAndIsolatesSSHOnly(t *testing.T) {
	cfg := enrolled.Config(t, concConfig(t), time.Now())
	client := cfg.Clients[enrolled.Client]
	client.MaxSessions = 4
	cfg.Clients[enrolled.Client] = client
	cfg.AgentIdentity.EnrollRateLimit = 100

	mgr, err := NewUnlocked(cfg, auditlog.New(io.Discard, 20), WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	pubKey := concUserPubKey(t)
	newID := func() Identity {
		t.Helper()
		time.Sleep(time.Millisecond)
		return newTestIdentity(t, mgr)
	}

	// 1. Zero-grant SSH-only flood hits its own bounded cap (4) without consuming max_sessions.
	sshOnlyIDs := make([]Identity, 4)
	for i := range sshOnlyIDs {
		sshOnlyIDs[i] = newID()
		if _, err := mgr.IssueSSHCertificate(t.Context(), sshOnlyIDs[i], pubKey); err != nil {
			t.Fatalf("SSH-only cert #%d failed: %v", i, err)
		}
	}
	if _, err := mgr.IssueSSHCertificate(t.Context(), newID(), pubKey); !errors.Is(err, errActiveLimit) {
		t.Fatalf("5th SSH-only cert = %v, want errActiveLimit", err)
	}

	// 2. Pending-only identities can use at most half of max_sessions (2 of 4),
	//    unaffected by the 4 zero-grant SSH-only slots.
	manualPair := []PairInput{{Permission: "github:read", Target: "acme/widgets"}}
	for i := range 2 {
		if _, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Identity: newID(), Pairs: manualPair}); err != nil {
			t.Fatalf("pending-only request #%d failed: %v", i, err)
		}
	}
	if _, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Identity: newID(), Pairs: manualPair}); !errors.Is(err, errActiveLimit) {
		t.Fatalf("3rd pending-only request = %v, want errActiveLimit", err)
	}
	// Promoting an existing SSH-only slot to pending-only must also obey pendingCap.
	if _, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Identity: sshOnlyIDs[0], Pairs: manualPair}); !errors.Is(err, errActiveLimit) {
		t.Fatalf("SSH-only promotion to pending = %v, want errActiveLimit", err)
	}

	// 3. The remaining half of max_sessions (2 of 4) is reserved for identities obtaining grants.
	autoPair := []PairInput{{Permission: "github:read", Target: concAutoRepo}}
	grantedIDs := make([]Identity, 2)
	grantedResults := make([]*RequestAccessResult, 2)
	for i := range 2 {
		id := newID()
		res, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Identity: id, Pairs: autoPair})
		if err != nil || !res.GrantedImmediately {
			t.Fatalf("reserved grant slot #%d = (%+v, %v)", i, res, err)
		}
		// Granted identity can mint an SSH cert on its existing slot even when SSH-only pool is full.
		if _, err := mgr.IssueSSHCertificate(t.Context(), id, pubKey); err != nil {
			t.Fatalf("SSH cert on granted slot #%d failed: %v", i, err)
		}
		grantedIDs[i] = id
		grantedResults[i] = res
	}
	// Now all 4 max_sessions slots are occupied (2 pending + 2 granted).
	if _, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Identity: newID(), Pairs: autoPair}); !errors.Is(err, errActiveLimit) {
		t.Fatalf("grant request at full max_sessions = %v, want errActiveLimit", err)
	}

	// 4. Revoking the last grant on a granted+SSH slot leaves it alive for its
	//    SSH cert, but it must remain in max_sessions and never move into the
	//    full SSH-only pool.
	if err := mgr.RevokeGrant(t.Context(), grantedResults[0].SessionID, grantedResults[0].GrantID, concApprover, nil); err != nil {
		t.Fatalf("RevokeGrant on granted+SSH slot: %v", err)
	}
	mgr.core.mu.Lock()
	counted, pendingOnly, sshOnly := mgr.core.clientSlotCountsLocked(enrolled.Client, mgr.core.now().UTC())
	mgr.core.mu.Unlock()
	if counted != 4 || pendingOnly != 2 || sshOnly != 4 {
		t.Fatalf("slot counts after revoking grant on SSH-backed slot = (counted=%d, pendingOnly=%d, sshOnly=%d), want (4, 2, 4)", counted, pendingOnly, sshOnly)
	}
	// The draining counted slot still occupies max_sessions, so a new grant identity
	// is still refused, and the draining slot itself cannot bypass pendingCap.
	if _, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Identity: newID(), Pairs: autoPair}); !errors.Is(err, errActiveLimit) {
		t.Fatalf("new grant identity while draining slot holds max_sessions = %v, want errActiveLimit", err)
	}
	if _, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Identity: grantedIDs[0], Pairs: manualPair}); !errors.Is(err, errActiveLimit) {
		t.Fatalf("draining counted slot pending request at pendingCap = %v, want errActiveLimit", err)
	}
	// Renewing SSH on the draining slot keeps it in max_sessions without touching sshOnly.
	if _, err := mgr.IssueSSHCertificate(t.Context(), grantedIDs[0], pubKey); err != nil {
		t.Fatalf("SSH renewal on draining counted slot: %v", err)
	}
	// Releasing the draining slot frees its max_sessions slot while leaving sshOnly intact.
	if err := mgr.ReleaseAccess(t.Context(), grantedIDs[0]); err != nil {
		t.Fatalf("ReleaseAccess on draining counted slot: %v", err)
	}
	if res, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Identity: newID(), Pairs: autoPair}); err != nil || !res.GrantedImmediately {
		t.Fatalf("new grant identity after releasing draining slot = (%+v, %v)", res, err)
	}
}

func TestTerminalSummariesFairPerClient(t *testing.T) {
	cfg := enrolled.Config(t, concConfig(t), time.Now())
	cfg.Clients["client-b"] = config.ClientConfig{
		TokenHash: config.HashClientToken("gwc_terminal_fair_client_b_0000000000000000000A"),
	}
	mgr, err := NewUnlocked(cfg, auditlog.New(io.Discard, 20))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	core := mgr.core
	core.mu.Lock()
	defer core.mu.Unlock()
	var n int
	add := func(client, principal string) *pendingRequest {
		n++
		id := fmt.Sprint(n)
		hash := sha256.Sum256([]byte(id))
		req := &pendingRequest{
			id:          id,
			hash:        hash,
			principalID: principal,
			identity:    IdentityView{Client: client},
			state:       RequestPending,
		}
		core.pendingByHash[hash] = req
		core.markPendingTerminalLocked(req, RequestDeclined, "request_declined", core.now().UTC())
		return req
	}

	sentinelB := add("client-b", "honest-b")
	clientShare := maxTerminalRequests / 2
	for i := range clientShare + 200 {
		add(enrolled.Client, fmt.Sprintf("flood-%d", i%256))
	}
	if core.pendingByHash[sentinelB.hash] == nil {
		t.Fatal("one client's terminal request flood evicted another client's summary")
	}
	if got := core.terminalByClient[enrolled.Client].Len(); got != clientShare {
		t.Fatalf("flooding client retained %d terminal summaries, want fair share %d", got, clientShare)
	}
}
