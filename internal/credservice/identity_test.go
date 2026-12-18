package credservice

import (
	"context"
	"crypto/mldsa"
	"crypto/x509"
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
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/enroll"
	"github.com/rot256/agent-oidc-gateway/internal/enrollproto"
	"github.com/rot256/agent-oidc-gateway/internal/namestore"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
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
	req, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token)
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
	input := RequestAccessInput{Identity: first, Pairs: []PairInput{{Permission: "github:contents:read", Target: "acme/widgets"}}}
	req, err := mgr.RequestAccess(t.Context(), input)
	if err != nil {
		t.Fatal(err)
	}
	input.Identity = second
	if _, err := mgr.RequestAccess(t.Context(), input); err == nil {
		t.Fatal("pending request did not consume the active slot")
	}
	if err := mgr.DeclineRequest(requestNonceCtx(t.Context(), mgr, req.RequestID), req.RequestID, "approver-1", nil); err != nil {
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
	req, issued := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token)
	identity, err := mgr.Admit(req)
	if err != nil {
		t.Fatal(err)
	}
	input := RequestAccessInput{Identity: identity, Pairs: []PairInput{{Permission: "github:contents:read", Target: "acme/widgets"}}, Lifetime: "never"}
	held, err := mgr.RequestAccess(t.Context(), input)
	if err != nil {
		t.Fatal(err)
	}
	approveRequest(t, mgr, held.RequestID)
	pair := concPair(t, "github:contents:read", "acme/widgets")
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
	assertPendingDeleted(t, mgr, pending.RequestID)
	if _, err := mgr.RequestAccess(t.Context(), input); err == nil {
		t.Fatal("retired admission installed new authority")
	}
}

func TestConcurrencyResetFencesRequestAfterRepositoryLookup(t *testing.T) {
	cfg := testConfig()
	cfg.CredentialGroups["auto"] = []string{"github:contents:read acme/widgets"}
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
		_, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Identity: identity, Pairs: []PairInput{{Permission: "github:contents:read", Target: "acme/widgets"}}})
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

func rotationBody(t *testing.T) string {
	t.Helper()
	_, csr := enrolled.CSR(t)
	raw, err := json.Marshal(enrollproto.RenewRequest{CSR: csr})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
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
	client, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token)
	identity, err := mgr.Admit(client)
	if err != nil {
		t.Fatal(err)
	}
	request, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Identity: identity, Lifetime: "never", Pairs: []PairInput{
		{Permission: "github:contents:read", Target: "acme/widgets"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	approveRequest(t, mgr, request.RequestID)
	pair := concPair(t, "github:contents:read", "acme/widgets")
	use, err := mgr.Authorize(t.Context(), identity, pair)
	if err != nil {
		t.Fatal(err)
	}

	elapsed.Store(int64(time.Hour))
	next := stageReplacement(t, mgr, client, identity)
	current, err := mgr.Admit(next)
	if err != nil || current.ID() != identity.ID() {
		t.Fatalf("admit replacement: %v", err)
	}
	if _, err := mgr.Admit(client); err == nil {
		t.Fatal("admitted retired connection")
	}
	if _, err := mgr.Authorize(t.Context(), identity, pair); err == nil {
		t.Fatal("retired key used cached authority")
	}
	if _, err := mgr.Authorize(t.Context(), current, pair); err != nil {
		t.Fatalf("lost approved access: %v", err)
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
				{Permission: "github:pull-requests:write", Target: "acme/widgets"},
			}})
			if err != nil {
				t.Fatal(err)
			}
			use, err := mgr.Authorize(t.Context(), identity, timingPair(t))
			if err != nil {
				t.Fatal(err)
			}
			stream, err := openTestStream(t, identity)
			if err != nil {
				t.Fatal(err)
			}
			sshDone, live := mgr.SessionLive(stream.SessionID)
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
			assertPendingDeleted(t, mgr, pending.RequestID)
		})
	}
}

func assertPendingRetired(t *testing.T, mgr *Manager, id string) {
	t.Helper()
	view, err := mgr.ApprovePageView(t.Context(), id)
	if err != nil || view.State != RequestExpired {
		t.Fatalf("pending authority survived retirement: %+v, %v", view, err)
	}
	if _, err := mgr.ApproveRequest(viewApproveCtx(t.Context(), view), id, concApprover, nil); !errors.Is(err, ErrRequestNotPending) {
		t.Fatalf("retired request can be approved: %v", err)
	}
}

func assertPendingDeleted(t *testing.T, mgr *Manager, id string) {
	t.Helper()
	if view, err := mgr.ApprovePageView(t.Context(), id); !errors.Is(err, ErrRequestNotFound) {
		t.Fatalf("pending authority survived deletion: %+v, %v", view, err)
	}
	if _, err := mgr.ApproveRequest(t.Context(), id, concApprover, nil); !errors.Is(err, ErrRequestNotFound) {
		t.Fatalf("deleted request approve = %v, want ErrRequestNotFound", err)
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
			pending, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Lifetime: "default", Identity: identity, Pairs: []PairInput{{Permission: "github:pull-requests:write", Target: "acme/widgets"}}})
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
			assertPendingDeleted(t, mgr, pending.RequestID)
			input := RequestAccessInput{Lifetime: "default", Identity: identity, Pairs: []PairInput{{Permission: "github:contents:read", Target: concAutoRepo}}}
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
		if _, err := second.RequestAccess(t.Context(), RequestAccessInput{Identity: identity, Pairs: []PairInput{{Permission: "github:contents:read", Target: concAutoRepo}}}); !errors.Is(err, ErrInvalidSession) {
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
				_, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Identity: second, Pairs: []PairInput{{Permission: "github:contents:read", Target: concAutoRepo}}})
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
			pending, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Identity: identity, Pairs: []PairInput{{Permission: "github:pull-requests:write", Target: "acme/widgets"}}})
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
	if err := mgr.DeclineRequest(requestNonceCtx(t.Context(), mgr, req.RequestID), req.RequestID, concApprover, nil); err != nil {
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
		req := &pendingRequest{id: id, principalID: principal, state: RequestPending}
		core.pendingByID[id] = req
		core.markPendingTerminalLocked(req, RequestDeclined, reasonRequestDeclined, core.now().UTC())
		return req
	}
	oldest := add("first")
	sentinel := add("second")
	next := add("first")
	for range maxTerminalPerIdentity - 1 {
		add("first")
	}
	if core.terminalByID["first"].Len() != maxTerminalPerIdentity || core.pendingByID[oldest.id] != nil || core.pendingByID[next.id] == nil || core.pendingByID[sentinel.id] == nil {
		t.Fatal("per-identity cap did not evict only that identity's oldest summary")
	}
	for i := core.terminal.Len(); i <= maxTerminalRequests; i++ {
		add(fmt.Sprintf("distinct-%d", i))
	}
	if core.terminal.Len() != maxTerminalRequests || len(core.pendingByID) != maxTerminalRequests || core.pendingByID[sentinel.id] != nil || core.pendingByID[next.id] == nil {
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
	pending, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Identity: identity, Pairs: []PairInput{{Permission: "github:pull-requests:write", Target: "acme/widgets"}}})
	if err != nil {
		t.Fatal(err)
	}
	use, err := mgr.Authorize(t.Context(), identity, timingPair(t))
	if err != nil {
		t.Fatal(err)
	}
	stream, err := openTestStream(t, identity)
	if err != nil {
		t.Fatal(err)
	}
	sshDone, live := mgr.SessionLive(stream.SessionID)
	if !live {
		t.Fatal("SSH authority was never live")
	}
	result := make(chan error, 1)
	go func() {
		_, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Identity: identity, Pairs: []PairInput{{Permission: "github:contents:read", Target: concAutoRepo}}})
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
	assertPendingDeleted(t, mgr, pending.RequestID)
	unblock()
	if err := <-result; !errors.Is(err, ErrStoreFenced) {
		t.Fatalf("pre-admitted request did not return store fenced after namespace fence: %v", err)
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
	unlock := config.UnlockInput{Passphrase: secret.New(fixture.passphrase)}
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
		AccountID: cffake.AccountID, APIToken: secret.New(cffake.AdminToken), EgressIPs: []string{"127.0.0.1"},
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

	newID := func() Identity {
		t.Helper()
		time.Sleep(time.Millisecond)
		return newTestIdentity(t, mgr)
	}

	// 1. Zero-grant SSH-only flood hits its own bounded cap (4) without consuming max_sessions.
	sshOnlyIDs := make([]Identity, 4)
	for i := range sshOnlyIDs {
		sshOnlyIDs[i] = newID()
		if _, err := openTestStream(t, sshOnlyIDs[i]); err != nil {
			t.Fatalf("SSH-only stream #%d failed: %v", i, err)
		}
	}
	if _, err := openTestStream(t, newID()); !errors.Is(err, ErrActiveIdentityLimit) {
		t.Fatalf("5th SSH-only stream = %v, want ErrActiveIdentityLimit", err)
	}

	// 2. Pending-only identities can use at most half of max_sessions (2 of 4),
	//    unaffected by the 4 zero-grant SSH-only slots.
	manualPair := []PairInput{{Permission: "github:contents:read", Target: "acme/widgets"}}
	for i := range 2 {
		if _, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Lifetime: "default", Identity: newID(), Pairs: manualPair}); err != nil {
			t.Fatalf("pending-only request #%d failed: %v", i, err)
		}
	}
	if _, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Lifetime: "default", Identity: newID(), Pairs: manualPair}); !errors.Is(err, ErrActiveIdentityLimit) {
		t.Fatalf("3rd pending-only request = %v, want ErrActiveIdentityLimit", err)
	}
	// Promoting an existing SSH-only slot to pending-only must also obey pendingCap.
	if _, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Lifetime: "default", Identity: sshOnlyIDs[0], Pairs: manualPair}); !errors.Is(err, ErrActiveIdentityLimit) {
		t.Fatalf("SSH-only promotion to pending = %v, want ErrActiveIdentityLimit", err)
	}

	// 3. The remaining half of max_sessions (2 of 4) is reserved for identities obtaining grants.
	autoPair := []PairInput{{Permission: "github:contents:read", Target: concAutoRepo}}
	grantedIDs := make([]Identity, 2)
	grantedResults := make([]*RequestAccessResult, 2)
	for i := range 2 {
		id := newID()
		res, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Lifetime: "default", Identity: id, Pairs: autoPair})
		if err != nil || !res.GrantedImmediately {
			t.Fatalf("reserved grant slot #%d = (%+v, %v)", i, res, err)
		}
		// Granted identity can open a stream on its existing slot even when SSH-only pool is full.
		if _, err := openTestStream(t, id); err != nil {
			t.Fatalf("SSH cert on granted slot #%d failed: %v", i, err)
		}
		grantedIDs[i] = id
		grantedResults[i] = res
	}
	// Now all 4 max_sessions slots are occupied (2 pending + 2 granted).
	if _, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Lifetime: "default", Identity: newID(), Pairs: autoPair}); !errors.Is(err, ErrActiveIdentityLimit) {
		t.Fatalf("grant request at full max_sessions = %v, want ErrActiveIdentityLimit", err)
	}

	// 4. Revoking the last grant on a granted+SSH slot leaves it alive for its
	//    SSH stream, but it must remain in max_sessions and never move into the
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
	if _, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Lifetime: "default", Identity: newID(), Pairs: autoPair}); !errors.Is(err, ErrActiveIdentityLimit) {
		t.Fatalf("new grant identity while draining slot holds max_sessions = %v, want ErrActiveIdentityLimit", err)
	}
	if _, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Lifetime: "default", Identity: grantedIDs[0], Pairs: manualPair}); !errors.Is(err, ErrActiveIdentityLimit) {
		t.Fatalf("draining counted slot pending request at pendingCap = %v, want ErrActiveIdentityLimit", err)
	}
	// Opening another stream on the draining slot keeps it in max_sessions without touching sshOnly.
	if _, err := openTestStream(t, grantedIDs[0]); err != nil {
		t.Fatalf("Parallel stream on draining counted slot: %v", err)
	}
	// Releasing the draining slot frees its max_sessions slot while leaving sshOnly intact.
	if err := mgr.ReleaseAccess(t.Context(), grantedIDs[0]); err != nil {
		t.Fatalf("ReleaseAccess on draining counted slot: %v", err)
	}
	if res, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Lifetime: "default", Identity: newID(), Pairs: autoPair}); err != nil || !res.GrantedImmediately {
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
		req := &pendingRequest{
			id:          id,
			principalID: principal,
			identity:    IdentityView{Client: client},
			state:       RequestPending,
		}
		core.pendingByID[id] = req
		core.markPendingTerminalLocked(req, RequestDeclined, reasonRequestDeclined, core.now().UTC())
		return req
	}

	sentinelB := add("client-b", "honest-b")
	clientShare := maxTerminalRequests / 2
	for i := range clientShare + 200 {
		add(enrolled.Client, fmt.Sprintf("flood-%d", i%256))
	}
	if core.pendingByID[sentinelB.id] == nil {
		t.Fatal("one client's terminal request flood evicted another client's summary")
	}
	if got := core.terminalByClient[enrolled.Client].Len(); got != clientShare {
		t.Fatalf("flooding client retained %d terminal summaries, want fair share %d", got, clientShare)
	}
}

type blockingAuditWriter struct {
	armed       atomic.Bool
	entered     chan struct{}
	release     chan struct{}
	once        sync.Once
	releaseOnce sync.Once

	mu  sync.Mutex
	buf []byte
}

func newBlockingAuditWriter() *blockingAuditWriter {
	return &blockingAuditWriter{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
}

func (w *blockingAuditWriter) unblock() {
	w.armed.Store(false)
	w.releaseOnce.Do(func() { close(w.release) })
}

func (w *blockingAuditWriter) Write(p []byte) (int, error) {
	if w.armed.Load() {
		w.once.Do(func() { close(w.entered) })
		<-w.release
	}
	w.mu.Lock()
	w.buf = append(w.buf, p...)
	w.mu.Unlock()
	return len(p), nil
}

func (w *blockingAuditWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return string(w.buf)
}

type parsedAuditLine struct {
	Msg          string `json:"msg"`
	Session      string `json:"session"`
	PrincipalID  string `json:"principal_id"`
	Alert        bool   `json:"alert"`
	Dropped      uint64 `json:"dropped"`
	TotalDropped uint64 `json:"total_dropped"`
	Seq          int    `json:"seq"`
}

func parseAuditLines(t *testing.T, raw string) []parsedAuditLine {
	t.Helper()
	var lines []parsedAuditLine
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if line == "" {
			continue
		}
		var rec parsedAuditLine
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("unmarshal audit line %q: %v", line, err)
		}
		lines = append(lines, rec)
	}
	return lines
}

func TestStalledAuditSinkDoesNotBlockRevocation(t *testing.T) {
	w := newBlockingAuditWriter()

	cfg := enrolled.Config(t, concConfig(t), time.Now())
	cfg.AgentIdentity.EnrollRateLimit = 100
	mgr, err := NewUnlocked(cfg, auditlog.New(w, 200), WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	defer w.unblock()

	id1 := newTestIdentity(t, mgr)
	time.Sleep(time.Millisecond)
	id2 := newTestIdentity(t, mgr)

	// Establish a live grant and SSH stream on id1 before stalling the audit sink.
	autoPair := concPair(t, "github:contents:read", concAutoRepo)
	granted, err := mgr.RequestAccess(t.Context(), RequestAccessInput{
		Lifetime: "default",
		Identity: id1,
		Pairs:    []PairInput{{Permission: "github:contents:read", Target: concAutoRepo}},
	})
	if err != nil || !granted.GrantedImmediately {
		t.Fatalf("seed auto grant = (%+v, %v)", granted, err)
	}
	auth1, err := mgr.Authorize(t.Context(), id1, autoPair)
	if err != nil {
		t.Fatalf("seed Authorize: %v", err)
	}
	stream1, err := openTestStream(t, id1)
	if err != nil {
		t.Fatalf("seed openStream: %v", err)
	}
	sshDone, live := mgr.SessionLive(stream1.SessionID)
	if !live {
		t.Fatal("seed SSH session not live")
	}

	// Opening a stream for id2 starts a new slot and queues an audit event.
	w.armed.Store(true)
	sshErrCh := make(chan error, 1)
	go func() {
		_, err := openTestStream(t, id2)
		sshErrCh <- err
	}()
	select {
	case <-w.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("openStream did not reach the stalled audit writer")
	}

	// While openStream is blocked inside the audit writer, owner revocation
	// must complete and return immediately without waiting on emitMu or the sink.
	revokeErrCh := make(chan error, 1)
	go func() {
		revokeErrCh <- mgr.RevokeSession(t.Context(), granted.SessionID, concApprover, nil)
	}()
	select {
	case err := <-revokeErrCh:
		if err != nil {
			t.Fatalf("RevokeSession during stalled audit = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("RevokeSession blocked while audit writer was stalled")
	}
	select {
	case <-auth1.Done:
	case <-time.After(2 * time.Second):
		t.Fatal("grant authority remained live while audit writer was stalled")
	}
	select {
	case <-sshDone:
	case <-time.After(2 * time.Second):
		t.Fatal("SSH session authority remained live while audit writer was stalled")
	}
	if _, err := mgr.Authorize(t.Context(), id1, autoPair); !errors.Is(err, ErrConfigChanged) {
		t.Fatalf("Authorize after revocation during stalled audit = %v, want ErrConfigChanged", err)
	}

	// Unblock the audit sink and verify all events flush in causal order.
	w.unblock()
	if err := <-sshErrCh; err != nil {
		t.Fatalf("openStream after unblocking audit = %v", err)
	}
	mgr.audit.wait()

	// Also verify revocation does not block when it is the very first writer to
	// hit a newly stalled sink.
	w2 := newBlockingAuditWriter()
	cfg2 := enrolled.Config(t, concConfig(t), time.Now())
	cfg2.AgentIdentity.EnrollRateLimit = 100
	mgr2, err := NewUnlocked(cfg2, auditlog.New(w2, 200), WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr2.Close()
	defer w2.unblock()

	id3 := newTestIdentity(t, mgr2)
	stream3, err := openTestStream(t, id3)
	if err != nil {
		t.Fatalf("seed id3 SSH stream: %v", err)
	}
	w2.armed.Store(true)
	firstRevokeCh := make(chan error, 1)
	go func() {
		firstRevokeCh <- mgr2.RevokeSession(t.Context(), stream3.SessionID, concApprover, nil)
	}()
	select {
	case err := <-firstRevokeCh:
		if err != nil {
			t.Fatalf("first-writer RevokeSession during stalled audit = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("first-writer RevokeSession blocked on stalled audit sink")
	}
	select {
	case <-w2.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("background drain did not reach stalled sink")
	}
	w2.unblock()
	mgr2.audit.wait()

	lines := parseAuditLines(t, w.String())
	var startedIdx, endedIdx, revokedIdx = -1, -1, -1
	for i, rec := range lines {
		if rec.Session != granted.SessionID {
			continue
		}
		switch rec.Msg {
		case "identity_authority_started":
			startedIdx = i
		case "identity_authority_ended":
			endedIdx = i
		case "session_revoked":
			revokedIdx = i
		}
	}
	if startedIdx < 0 || endedIdx < 0 || revokedIdx < 0 || !(startedIdx < endedIdx && endedIdx < revokedIdx) {
		t.Fatalf("unexpected audit order for revoked session %s: started=%d ended=%d revoked=%d\n%s",
			granted.SessionID, startedIdx, endedIdx, revokedIdx, w.String())
	}
	lines2 := parseAuditLines(t, w2.String())
	var ended2, revoked2 = -1, -1
	for i, rec := range lines2 {
		if rec.Session != stream3.SessionID {
			continue
		}
		switch rec.Msg {
		case "identity_authority_ended":
			ended2 = i
		case "session_revoked":
			revoked2 = i
		}
	}
	if ended2 < 0 || revoked2 < 0 || !(ended2 < revoked2) {
		t.Fatalf("unexpected first-writer revocation audit sequence: ended=%d revoked=%d\n%s", ended2, revoked2, w2.String())
	}
}

type yieldingAuditWriter struct {
	mu  sync.Mutex
	buf []byte
}

func (w *yieldingAuditWriter) Write(p []byte) (int, error) {
	runtime.Gosched()
	w.mu.Lock()
	w.buf = append(w.buf, p...)
	w.mu.Unlock()
	return len(p), nil
}

func (w *yieldingAuditWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return string(w.buf)
}

func TestConcurrentCreateRevokeAuditOrder(t *testing.T) {
	w := &yieldingAuditWriter{}
	cfg := enrolled.Config(t, concConfig(t), time.Now())
	client := cfg.Clients[enrolled.Client]
	client.MaxSessions = 64
	cfg.Clients[enrolled.Client] = client
	cfg.AgentIdentity.EnrollRateLimit = 200

	mgr, err := NewUnlocked(cfg, auditlog.New(w, 512), WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	const count = 24
	ids := make([]Identity, count)
	for i := range ids {
		if i > 0 {
			time.Sleep(time.Millisecond)
		}
		ids[i] = newTestIdentity(t, mgr)
	}

	var wg sync.WaitGroup
	errs := make(chan error, count*2)
	for _, id := range ids {
		wg.Add(2)
		go func(id Identity) {
			defer wg.Done()
			if _, err := openTestStream(t, id); err != nil && !errors.Is(err, ErrConfigChanged) {
				errs <- fmt.Errorf("openStream(%s): %w", id.ID(), err)
			}
		}(id)
		go func(id Identity) {
			defer wg.Done()
			for {
				err := mgr.RevokeIdentity(t.Context(), id.ID(), concApprover, nil)
				if err == nil {
					return
				}
				if !errors.Is(err, ErrGrantNotFound) {
					errs <- fmt.Errorf("RevokeIdentity(%s): %w", id.ID(), err)
					return
				}
				runtime.Gosched()
			}
		}(id)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	mgr.audit.wait()

	lines := parseAuditLines(t, w.String())
	sessionOfPrincipal := make(map[string]string, count)
	startedAt := make(map[string]int, count)
	endedAt := make(map[string]int, count)
	revokedAt := make(map[string]int, count)
	for i, rec := range lines {
		switch rec.Msg {
		case "identity_authority_started":
			startedAt[rec.Session] = i
			sessionOfPrincipal[rec.PrincipalID] = rec.Session
		case "identity_authority_ended":
			endedAt[rec.Session] = i
		case "session_revoked":
			revokedAt[rec.PrincipalID] = i
		}
	}
	for _, id := range ids {
		sid := sessionOfPrincipal[id.ID()]
		if sid == "" {
			t.Fatalf("missing identity_authority_started for principal %s", id.ID())
		}
		sIdx, okS := startedAt[sid]
		eIdx, okE := endedAt[sid]
		rIdx, okR := revokedAt[id.ID()]
		if !okS || !okE || !okR {
			t.Fatalf("incomplete audit events for principal %s (session %s): started=%v ended=%v revoked=%v",
				id.ID(), sid, okS, okE, okR)
		}
		if !(sIdx < eIdx && eIdx < rIdx) {
			t.Fatalf("out-of-order audit events for principal %s (session %s): started=%d ended=%d revoked=%d",
				id.ID(), sid, sIdx, eIdx, rIdx)
		}
	}
}

func TestStalledAuditSinkDoesNotBlockReload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fx := newLockedTestFixture(t)
		w := newBlockingAuditWriter()
		mgr, err := NewManager(fx.encYAML, fx.loadOptions(true), auditlog.New(w, 200), WithGitHubRepoResolver(githubrepo.Resolve))
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.Close()
		defer w.unblock()

		if err := mgr.Unlock(t.Context(), config.UnlockInput{Passphrase: secret.New(fx.passphrase)}); err != nil {
			t.Fatalf("Unlock: %v", err)
		}

		// Seed a manual grant that reload 1 will revoke by changing the GitHub token.
		peer, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, "gwc_locked_transition_token_0123456789________A")
		identity := admitTestPeer(t, mgr, peer)
		req, err := mgr.RequestAccess(t.Context(), RequestAccessInput{
			Identity: identity,
			Pairs:    []PairInput{{Permission: "github:contents:read", Target: concRepo}},
		})
		if err != nil {
			t.Fatalf("RequestAccess: %v", err)
		}
		approveRequest(t, mgr, req.RequestID)
		auth, err := mgr.Authorize(t.Context(), identity, concPair(t, "github:contents:read", concRepo))
		if err != nil {
			t.Fatalf("Authorize: %v", err)
		}

		raw1 := fx.encryptYAML(t, []byte(strings.Replace(string(fx.plainYAML), "token: ghp_test", "token: ghp_rotated_1", 1)))
		raw2 := fx.encryptYAML(t, []byte(strings.Replace(string(fx.plainYAML), "token: ghp_test", "token: ghp_rotated_2", 1)))

		reloadWhileStalled := func(label string, raw []byte) {
			t.Helper()
			result := make(chan error, 1)
			go func() { result <- mgr.Reload(raw) }()

			// Once the reload is quiescent, it must have returned while the
			// writer is still held by the test.
			synctest.Wait()
			select {
			case err := <-result:
				if err != nil {
					t.Fatalf("%s Reload during stalled audit = %v", label, err)
				}
			default:
				t.Fatalf("%s Reload blocked on stalled audit sink", label)
			}
		}

		// Drain setup events so that the first reload stalls the writer.
		mgr.audit.wait()
		w.armed.Store(true)
		reloadWhileStalled("first", raw1)
		if !isClosed(w.entered) {
			t.Fatal("reload audit drain did not reach stalled sink")
		}
		if !isClosed(auth.Done) {
			t.Fatal("policy change did not revoke the grant while the audit sink was stalled")
		}

		reloadWhileStalled("second", raw2)

		// Re-admitting peer sees the revoked grant immediately even while sink is stalled.
		if _, err := mgr.Authorize(t.Context(), admitTestPeer(t, mgr, peer), concPair(t, "github:contents:read", concRepo)); !errors.Is(err, ErrInvalidSession) && !errors.Is(err, ErrAccessDenied) {
			t.Fatalf("Authorize after policy reload = %v, want ErrInvalidSession or ErrAccessDenied", err)
		}

		w.unblock()
		mgr.audit.wait()

		lines := parseAuditLines(t, w.String())
		var policyRevokeIdx = -1
		var reloadedIndices []int
		for i, rec := range lines {
			switch rec.Msg {
			case "grant_revoked_policy_change":
				policyRevokeIdx = i
			case "config_reloaded":
				reloadedIndices = append(reloadedIndices, i)
			}
		}
		if policyRevokeIdx < 0 || len(reloadedIndices) != 2 || !(policyRevokeIdx < reloadedIndices[0] && reloadedIndices[0] < reloadedIndices[1]) {
			t.Fatalf("unexpected reload audit sequence: policyRevoke=%d reloaded=%v\n%s",
				policyRevokeIdx, reloadedIndices, w.String())
		}
	})
}

func TestAuditOverflowReportsDroppedEventsAndStatus(t *testing.T) {
	w := newBlockingAuditWriter()
	cfg := enrolled.Config(t, concConfig(t), time.Now())
	mgr, err := NewUnlocked(cfg, auditlog.New(w, 200), WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	defer w.unblock()

	mgr.audit.setCap(4)

	// Stall the sink with one in-flight event, then enqueue 7 more: 4 fill the
	// bounded ring and 3 overflow (never dropped silently).
	w.armed.Store(true)
	mgr.audit.enqueue(deferredAudit{level: auditInfo, event: "probe_event", args: []any{"seq", 0}})
	mgr.audit.drainAsync()
	select {
	case <-w.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("drainer did not reach stalled sink")
	}
	for seq := 1; seq <= 7; seq++ {
		mgr.audit.enqueue(deferredAudit{level: auditInfo, event: "probe_event", args: []any{"seq", seq}})
	}

	snap, err := mgr.StatusSnapshot(t.Context())
	if err != nil {
		t.Fatalf("StatusSnapshot: %v", err)
	}
	if snap.AuditDropped != 3 || snap.AuditWriteErrors != 0 {
		t.Fatalf("StatusSnapshot audit counters = (dropped=%d, writeErrors=%d), want (3, 0)", snap.AuditDropped, snap.AuditWriteErrors)
	}

	// Unblock and wait for drain: surviving events arrive in FIFO order followed
	// by one audit_events_dropped alert reporting the exact dropped count.
	w.unblock()
	mgr.audit.wait()

	// Subsequent event after recovery is delivered cleanly.
	mgr.audit.emit(auditInfo, "probe_event", "seq", 8)

	lines := parseAuditLines(t, w.String())
	var probeSeqs []int
	var dropLines []parsedAuditLine
	var dropIdx = -1
	var seq8Idx = -1
	for i, rec := range lines {
		switch rec.Msg {
		case "probe_event":
			probeSeqs = append(probeSeqs, rec.Seq)
			if rec.Seq == 8 {
				seq8Idx = i
			}
		case "audit_events_dropped":
			dropIdx = i
			dropLines = append(dropLines, rec)
		}
	}
	if len(dropLines) != 1 || !dropLines[0].Alert || dropLines[0].Dropped != 3 || dropLines[0].TotalDropped != 3 {
		t.Fatalf("audit_events_dropped lines = %+v, want 1 alert with dropped=3 total_dropped=3", dropLines)
	}
	wantSeqs := []int{0, 1, 2, 3, 4, 8}
	if len(probeSeqs) != len(wantSeqs) {
		t.Fatalf("probe_event seqs = %v, want %v", probeSeqs, wantSeqs)
	}
	for i, want := range wantSeqs {
		if probeSeqs[i] != want {
			t.Fatalf("probe_event seqs = %v, want %v", probeSeqs, wantSeqs)
		}
	}
	if !(dropIdx >= 0 && seq8Idx > dropIdx) {
		t.Fatalf("expected audit_events_dropped (idx=%d) before post-recovery event seq=8 (idx=%d)", dropIdx, seq8Idx)
	}
	// Even after recovery and alert emission, Close must report lifetime loss
	// rather than returning nil.
	closeErr := mgr.Close()
	if closeErr == nil {
		t.Fatal("Close after overflow drops = nil, want non-nil loss error")
	}
	if !strings.Contains(closeErr.Error(), "3 dropped") {
		t.Fatalf("Close error = %q, want mention of 3 dropped", closeErr.Error())
	}
}

func TestUnlockAuditOrderedBeforeReloadAndShutdown(t *testing.T) {
	t.Run("reload during paused onUnlock", func(t *testing.T) {
		fx := newLockedTestFixture(t)
		w := &yieldingAuditWriter{}
		entered := make(chan struct{})
		resume := make(chan struct{})
		mgr, err := NewManager(fx.encYAML, fx.loadOptions(true), auditlog.New(w, 200),
			WithGitHubRepoResolver(githubrepo.Resolve),
			WithOnUnlock(func(*config.Config) {
				close(entered)
				<-resume
			}),
		)
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.Close()

		unlockErrCh := make(chan error, 1)
		go func() {
			unlockErrCh <- mgr.Unlock(t.Context(), config.UnlockInput{Passphrase: secret.New(fx.passphrase)})
		}()
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("onUnlock callback did not run")
		}

		// Trigger both a failed and a successful reload while onUnlock is still paused.
		if err := mgr.Reload([]byte("not: valid: sops")); err == nil {
			t.Fatal("expected invalid Reload to fail")
		}
		raw1 := fx.encryptYAML(t, []byte(strings.Replace(string(fx.plainYAML), "token: ghp_test", "token: ghp_rotated_unlock", 1)))
		if err := mgr.Reload(raw1); err != nil {
			t.Fatalf("valid Reload during paused onUnlock: %v", err)
		}

		close(resume)
		if err := <-unlockErrCh; err != nil {
			t.Fatalf("Unlock: %v", err)
		}
		mgr.audit.wait()

		lines := parseAuditLines(t, w.String())
		unlockIdx, failIdx, okIdx := -1, -1, -1
		for i, rec := range lines {
			switch rec.Msg {
			case "gateway_unlocked":
				unlockIdx = i
			case "config_reload_failed":
				failIdx = i
			case "config_reloaded":
				okIdx = i
			}
		}
		if unlockIdx < 0 || failIdx < 0 || okIdx < 0 || !(unlockIdx < failIdx && failIdx < okIdx) {
			t.Fatalf("expected gateway_unlocked < config_reload_failed < config_reloaded, got unlock=%d fail=%d ok=%d\n%s",
				unlockIdx, failIdx, okIdx, w.String())
		}
	})

	t.Run("close during paused onUnlock", func(t *testing.T) {
		fx := newLockedTestFixture(t)
		w := &yieldingAuditWriter{}
		entered := make(chan struct{})
		resume := make(chan struct{})
		mgr, err := NewManager(fx.encYAML, fx.loadOptions(true), auditlog.New(w, 200),
			WithGitHubRepoResolver(githubrepo.Resolve),
			WithOnUnlock(func(*config.Config) {
				close(entered)
				<-resume
			}),
		)
		if err != nil {
			t.Fatal(err)
		}

		unlockErrCh := make(chan error, 1)
		go func() {
			unlockErrCh <- mgr.Unlock(t.Context(), config.UnlockInput{Passphrase: secret.New(fx.passphrase)})
		}()
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("onUnlock callback did not run")
		}

		// Close while onUnlock is still paused: gateway_unlocked was already
		// enqueued at publication time, so it must be delivered before Close returns.
		if err := mgr.Close(); err != nil {
			t.Fatalf("Close during paused onUnlock: %v", err)
		}
		beforeResume := w.String()
		close(resume)
		if err := <-unlockErrCh; err != nil {
			t.Fatalf("Unlock: %v", err)
		}

		lines := parseAuditLines(t, beforeResume)
		unlockIdx := -1
		for i, rec := range lines {
			if rec.Msg == "gateway_unlocked" {
				unlockIdx = i
				break
			}
		}
		if unlockIdx < 0 {
			t.Fatalf("gateway_unlocked missing before Close returned:\n%s", beforeResume)
		}
		if afterResume := w.String(); afterResume != beforeResume {
			t.Fatalf("late audit event emitted after Close returned:\nbefore:\n%s\nafter:\n%s", beforeResume, afterResume)
		}
	})
}

func TestAuditCloseBoundedTimeoutOnStalledSink(t *testing.T) {
	w := newBlockingAuditWriter()
	defer w.unblock()

	cfg := enrolled.Config(t, concConfig(t), time.Now())
	mgr, err := NewUnlocked(cfg, auditlog.New(w, 200), WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	mgr.audit.setCap(2)
	mgr.audit.mu.Lock()
	mgr.audit.closeTimeout = 100 * time.Millisecond
	mgr.audit.mu.Unlock()

	w.armed.Store(true)
	mgr.audit.enqueue(deferredAudit{level: auditInfo, event: "stalled_0"})
	mgr.audit.drainAsync()
	select {
	case <-w.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("drainer did not reach stalled sink")
	}
	for i := 1; i <= 4; i++ {
		mgr.audit.enqueue(deferredAudit{level: auditInfo, event: fmt.Sprintf("stalled_%d", i)})
	}

	start := time.Now()
	closeErr := mgr.Close()
	elapsed := time.Since(start)
	if elapsed > 2*time.Second {
		t.Fatalf("Close took %v on stalled sink, expected bounded timeout", elapsed)
	}
	if closeErr == nil {
		t.Fatal("Close on stalled sink = nil, want delivery error")
	}
	if !strings.Contains(closeErr.Error(), "undelivered") || !strings.Contains(closeErr.Error(), "dropped") {
		t.Fatalf("Close error = %q, want undelivered and dropped counts", closeErr.Error())
	}

	// Unblock so the stalled background drainer exits cleanly before the test ends.
	w.unblock()
	mgr.audit.wait()
}

type failingAuditWriter struct {
	err error
}

func (w failingAuditWriter) Write([]byte) (int, error) {
	return 0, w.err
}

func TestAuditCloseReportsSinkWriteFailure(t *testing.T) {
	cfg := enrolled.Config(t, concConfig(t), time.Now())
	mgr, err := NewUnlocked(cfg, auditlog.New(failingAuditWriter{err: errors.New("disk full")}, 200),
		WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}

	id := newTestIdentity(t, mgr)
	if _, err := openTestStream(t, id); err != nil {
		t.Fatalf("openStream: %v", err)
	}
	snap, err := mgr.StatusSnapshot(t.Context())
	if err != nil {
		t.Fatalf("StatusSnapshot: %v", err)
	}
	if snap.AuditWriteErrors == 0 {
		t.Fatalf("StatusSnapshot.AuditWriteErrors = 0, want > 0")
	}
	closeErr := mgr.Close()
	if closeErr == nil {
		t.Fatal("Close after sink write errors = nil, want delivery error")
	}
	if !strings.Contains(closeErr.Error(), "sink write errors") || !strings.Contains(closeErr.Error(), "disk full") {
		t.Fatalf("Close error = %q, want sink write error with cause", closeErr.Error())
	}
}

type pausingResponseWriter struct {
	*httptest.ResponseRecorder
	entered     chan struct{}
	release     chan struct{}
	enterOnce   sync.Once
	releaseOnce sync.Once
}

func newPausingResponseWriter() *pausingResponseWriter {
	return &pausingResponseWriter{
		ResponseRecorder: httptest.NewRecorder(),
		entered:          make(chan struct{}),
		release:          make(chan struct{}),
	}
}

func (w *pausingResponseWriter) unblock() {
	w.releaseOnce.Do(func() { close(w.release) })
}

func (w *pausingResponseWriter) Write(p []byte) (int, error) {
	w.enterOnce.Do(func() { close(w.entered) })
	<-w.release
	return w.ResponseRecorder.Write(p)
}

func TestCloseWaitsForInFlightHTTPProducerAndReportsUnfinished(t *testing.T) {
	t.Run("finishes before deadline and delivers agent_control", func(t *testing.T) {
		w := &yieldingAuditWriter{}
		cfg := enrolled.Config(t, concConfig(t), time.Now())
		mgr, err := NewUnlocked(cfg, auditlog.New(w, 200), WithGitHubRepoResolver(githubrepo.Resolve))
		if err != nil {
			t.Fatal(err)
		}
		peer, _ := enrollTestPeer(t, mgr)
		handler := mgr.AgentHandler()

		rw := newPausingResponseWriter()
		defer rw.unblock()
		req := httptest.NewRequest(http.MethodGet, enrolled.Origin+routeCapabilities, nil)
		req.TLS = peer.TLS

		reqDone := make(chan struct{})
		go func() {
			defer close(reqDone)
			handler.ServeHTTP(rw, req)
		}()
		select {
		case <-rw.entered:
		case <-time.After(2 * time.Second):
			t.Fatal("GET /gw/v1/capabilities did not reach paused ResponseWriter")
		}

		closeErrCh := make(chan error, 1)
		go func() {
			closeErrCh <- mgr.Close()
		}()
		// Give Close a moment to enter the producer wait, then release the writer
		// well before the 5s deadline.
		time.Sleep(30 * time.Millisecond)
		rw.unblock()
		<-reqDone

		if err := <-closeErrCh; err != nil {
			t.Fatalf("Close after in-flight HTTP producer finished = %v, want nil", err)
		}
		if rw.Code != http.StatusOK {
			t.Fatalf("GET status = %d, want 200", rw.Code)
		}
		lines := parseAuditLines(t, w.String())
		found := false
		for _, rec := range lines {
			if rec.Msg == "agent_control" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("agent_control record missing after Close returned:\n%s", w.String())
		}
	})

	t.Run("unfinished producer past deadline fails Close", func(t *testing.T) {
		w := &yieldingAuditWriter{}
		cfg := enrolled.Config(t, concConfig(t), time.Now())
		mgr, err := NewUnlocked(cfg, auditlog.New(w, 200), WithGitHubRepoResolver(githubrepo.Resolve))
		if err != nil {
			t.Fatal(err)
		}
		mgr.audit.mu.Lock()
		mgr.audit.closeTimeout = 100 * time.Millisecond
		mgr.audit.mu.Unlock()

		peer, _ := enrollTestPeer(t, mgr)
		handler := mgr.AgentHandler()

		rw := newPausingResponseWriter()
		defer rw.unblock()
		req := httptest.NewRequest(http.MethodGet, enrolled.Origin+routeCapabilities, nil)
		req.TLS = peer.TLS

		reqDone := make(chan struct{})
		go func() {
			defer close(reqDone)
			handler.ServeHTTP(rw, req)
		}()
		select {
		case <-rw.entered:
		case <-time.After(2 * time.Second):
			t.Fatal("GET /gw/v1/capabilities did not reach paused ResponseWriter")
		}

		start := time.Now()
		closeErr := mgr.Close()
		elapsed := time.Since(start)
		if elapsed > 2*time.Second {
			t.Fatalf("Close took %v with stalled HTTP producer, expected bounded deadline", elapsed)
		}
		if closeErr == nil || !strings.Contains(closeErr.Error(), "in-flight producers did not finish") {
			t.Fatalf("Close error = %v, want unfinished producer error", closeErr)
		}

		// Releasing the writer after Close must complete cleanly with no race.
		rw.unblock()
		<-reqDone
	})
}

func TestCloseReportsEnrollmentSinkWriteFailure(t *testing.T) {
	cfg := enrolled.Config(t, concConfig(t), time.Now())
	mgr, err := NewUnlocked(cfg, auditlog.New(failingAuditWriter{err: errors.New("enroll sink broken")}, 200),
		WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}

	// Only perform an enrollment (no core operations) against a failing sink.
	enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token)

	snap, err := mgr.StatusSnapshot(t.Context())
	if err != nil {
		t.Fatalf("StatusSnapshot: %v", err)
	}
	if snap.AuditWriteErrors == 0 {
		t.Fatalf("StatusSnapshot.AuditWriteErrors = 0 after enrollment on failing sink, want > 0")
	}
	closeErr := mgr.Close()
	if closeErr == nil {
		t.Fatal("Close after enrollment sink write failure = nil, want delivery error")
	}
	if !strings.Contains(closeErr.Error(), "sink write errors") || !strings.Contains(closeErr.Error(), "enroll sink broken") {
		t.Fatalf("Close error = %q, want sink write error with cause", closeErr.Error())
	}
}

func TestReloadProviderWarningDoesNotBlockCloseOnStalledSink(t *testing.T) {
	fx := newLockedTestFixture(t)
	w := newBlockingAuditWriter()
	defer w.unblock()

	mgr, err := NewManager(fx.encYAML, fx.loadOptions(true), auditlog.New(w, 200), WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	mgr.audit.mu.Lock()
	mgr.audit.closeTimeout = 120 * time.Millisecond
	mgr.audit.mu.Unlock()

	if err := mgr.Unlock(t.Context(), config.UnlockInput{Passphrase: secret.New(fx.passphrase)}); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	mgr.audit.wait()

	// Build a reloaded config that introduces an AWS template with an oversized
	// session_policy (> 2048 chars), causing aws.NewVendor to emit
	// aws_template_policy_size_warning during applyReload while reloadMu is held.
	oversizedPolicy := `{"Version":"2012-10-17","Statement":[{"Sid":"` + strings.Repeat("a", 2100) + `","Effect":"Allow","Action":"sts:GetCallerIdentity","Resource":"*"}]}`
	awsBlock := "\naws:\n  region: us-east-1\n  access-key-id: AKIAIOSFODNN7EXAMPLE\n  secret-access-key: test-aws-secret\n  templates:\n    oversized:\n      role-arn: arn:aws:iam::123456789012:role/test\n      source-ip-from-agent: false\n      session-policy: '" + oversizedPolicy + "'\n"
	rawWithAWS := fx.encryptYAML(t, append(append([]byte(nil), fx.plainYAML...), []byte(awsBlock)...))

	// Stall the audit sink before reloading with the warning-emitting AWS config.
	w.armed.Store(true)
	reloadCh := make(chan error, 1)
	go func() {
		reloadCh <- mgr.Reload(rawWithAWS)
	}()
	select {
	case err := <-reloadCh:
		if err != nil {
			t.Fatalf("Reload with AWS warning during stalled audit = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Reload blocked in provider warning while audit sink was stalled")
	}
	select {
	case <-w.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("queued provider warning did not reach stalled sink")
	}

	// Close must return within the bounded deadline even while the provider warning
	// is stalled in the sink.
	start := time.Now()
	closeErr := mgr.Close()
	elapsed := time.Since(start)
	if elapsed > 2*time.Second {
		t.Fatalf("Close took %v on stalled provider warning, expected bounded deadline", elapsed)
	}
	if closeErr == nil || !strings.Contains(closeErr.Error(), "undelivered") {
		t.Fatalf("Close error = %v, want undelivered error", closeErr)
	}

	w.unblock()
	mgr.audit.wait()
	if !strings.Contains(w.String(), `"aws_template_policy_size_warning"`) {
		t.Fatalf("expected aws_template_policy_size_warning in flushed audit log:\n%s", w.String())
	}
}

func TestCloseHonorsDeadlineWhenEnrollmentHoldsLock(t *testing.T) {
	var armed atomic.Bool
	var clockCalls atomic.Int32
	entered := make(chan struct{})
	release := make(chan struct{})
	var enterOnce, releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()

	clock := func() time.Time {
		if armed.Load() {
			// Call #1 is enrollRateCheckLocked; call #2 is inside ServeEnroll's
			// reservation/issuance critical section right before namestore.Reserve.
			if clockCalls.Add(1) == 2 {
				enterOnce.Do(func() { close(entered) })
				<-release
			}
		}
		return time.Now()
	}

	cfg := enrolled.Config(t, concConfig(t), time.Now())
	mgr, err := NewUnlocked(cfg, auditlog.New(io.Discard, 200),
		WithClock(clock),
		WithGitHubRepoResolver(githubrepo.Resolve),
	)
	if err != nil {
		t.Fatal(err)
	}
	mgr.audit.mu.Lock()
	mgr.audit.closeTimeout = 100 * time.Millisecond
	mgr.audit.mu.Unlock()

	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	csrPEM, err := agentpki.CreateCSR(priv)
	if err != nil {
		t.Fatal(err)
	}

	// Start a real enrollment whose clock sample pauses while holding enrollment.mu
	// immediately before durable namestore reservation.
	armed.Store(true)
	enrollRec := httptest.NewRecorder()
	enrollDone := make(chan struct{})
	go func() {
		defer close(enrollDone)
		body, _ := json.Marshal(enrollproto.EnrollRequest{
			Origin: enrolled.Origin,
			CSR:    string(csrPEM),
		})
		req := httptest.NewRequest(http.MethodPost, enrolled.Origin+enroll.RouteEnroll, strings.NewReader(string(body)))
		req.Header.Set("Authorization", "Bearer "+enrolled.Token)
		mgr.AgentHandler().ServeHTTP(enrollRec, req)
	}()

	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("ServeEnroll did not reach the paused clock inside enrollment.mu")
	}

	// Close with a 100ms budget must NOT block waiting for enrollment.mu to be
	// released; it must return promptly with a timeout and unfinished-producer error.
	start := time.Now()
	closeErr := mgr.Close()
	elapsed := time.Since(start)
	if elapsed > 400*time.Millisecond {
		t.Fatalf("Close blocked for %v while enrollment held lock, want bounded ~100ms deadline", elapsed)
	}
	if closeErr == nil {
		t.Fatal("Close while enrollment held lock = nil, want bounded timeout error")
	}
	if !strings.Contains(closeErr.Error(), "shutdown cleanup timed out") || !strings.Contains(closeErr.Error(), "in-flight producers did not finish") {
		t.Fatalf("Close error = %q, want cleanup timeout and unfinished producer details", closeErr.Error())
	}

	// Release the enrollment handler: because Close already marked enrollment as
	// closing, it must refuse with HTTP 503 and commit ZERO durable enrollments.
	armed.Store(false)
	unblock()
	<-enrollDone
	_ = mgr.Close()

	if enrollRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("resumed ServeEnroll after Close = HTTP %d (%s), want 503", enrollRec.Code, enrollRec.Body.String())
	}
	rep, err := namestore.Verify(cfg.AgentIdentity.NameStateDir)
	if err != nil {
		t.Fatalf("namestore.Verify after refused post-Close enrollment: %v", err)
	}
	if rep.EnrollmentCount != 0 {
		t.Fatalf("namestore committed %d enrollments after Close began, want 0", rep.EnrollmentCount)
	}
}

func TestRevokeAllCloseAuditDeliveryAndPostCloseRace(t *testing.T) {
	t.Run("RevokeAll then Close delivers all_revoked", func(t *testing.T) {
		w := &yieldingAuditWriter{}
		cfg := enrolled.Config(t, concConfig(t), time.Now())
		mgr, err := NewUnlocked(cfg, auditlog.New(w, 200), WithGitHubRepoResolver(githubrepo.Resolve))
		if err != nil {
			t.Fatal(err)
		}

		id := newTestIdentity(t, mgr)
		res, err := mgr.RequestAccess(t.Context(), RequestAccessInput{
			Lifetime: "default",
			Identity: id,
			Pairs:    []PairInput{{Permission: "github:contents:read", Target: concAutoRepo}},
		})
		if err != nil || !res.GrantedImmediately {
			t.Fatalf("seed auto grant = (%+v, %v)", res, err)
		}

		n, err := mgr.RevokeAll(t.Context(), concApprover, nil)
		if err != nil || n != 1 {
			t.Fatalf("RevokeAll = (%d, %v), want (1, nil)", n, err)
		}
		if err := mgr.Close(); err != nil {
			t.Fatalf("Close after RevokeAll = %v, want nil", err)
		}

		lines := parseAuditLines(t, w.String())
		endedIdx, allRevokedIdx := -1, -1
		for i, rec := range lines {
			switch rec.Msg {
			case "identity_authority_ended":
				endedIdx = i
			case "all_revoked":
				allRevokedIdx = i
			}
		}
		if endedIdx < 0 || allRevokedIdx < 0 || !(endedIdx < allRevokedIdx) {
			t.Fatalf("expected identity_authority_ended before all_revoked, got ended=%d all_revoked=%d\n%s",
				endedIdx, allRevokedIdx, w.String())
		}
	})

	t.Run("post-getCore owner actions after Close return ErrClosed without losing audit", func(t *testing.T) {
		w := &yieldingAuditWriter{}
		cfg := enrolled.Config(t, concConfig(t), time.Now())
		mgr, err := NewUnlocked(cfg, auditlog.New(w, 200), WithGitHubRepoResolver(githubrepo.Resolve))
		if err != nil {
			t.Fatal(err)
		}

		id1 := newTestIdentity(t, mgr)
		time.Sleep(time.Millisecond)
		id2 := newTestIdentity(t, mgr)
		granted, err := mgr.RequestAccess(t.Context(), RequestAccessInput{
			Lifetime: "default",
			Identity: id1,
			Pairs:    []PairInput{{Permission: "github:contents:read", Target: concAutoRepo}},
		})
		if err != nil || !granted.GrantedImmediately {
			t.Fatalf("seed auto grant = (%+v, %v)", granted, err)
		}
		pending, err := mgr.RequestAccess(t.Context(), RequestAccessInput{
			Lifetime: "default",
			Identity: id2,
			Pairs:    []PairInput{{Permission: "github:contents:read", Target: concRepo}},
		})
		if err != nil || pending.RequestID == "" {
			t.Fatalf("seed pending request = (%+v, %v)", pending, err)
		}

		// Simulate a status handler that resolved core via getCore() just before Close().
		core := mgr.core
		if err := mgr.Close(); err != nil {
			t.Fatalf("Close = %v, want nil", err)
		}
		before := w.String()

		if _, err := core.RevokeAll(t.Context(), concApprover, nil); !errors.Is(err, ErrClosed) {
			t.Fatalf("authorized core.RevokeAll after Close = %v, want ErrClosed", err)
		}
		if _, err := core.RevokeAll(t.Context(), "unauthorized-user", nil); !errors.Is(err, ErrClosed) {
			t.Fatalf("unauthorized core.RevokeAll after Close = %v, want ErrClosed", err)
		}
		if err := core.RevokeSession(t.Context(), granted.SessionID, concApprover, nil); !errors.Is(err, ErrClosed) {
			t.Fatalf("core.RevokeSession after Close = %v, want ErrClosed", err)
		}
		if err := core.RevokeIdentity(t.Context(), id1.ID(), concApprover, nil); !errors.Is(err, ErrClosed) {
			t.Fatalf("core.RevokeIdentity after Close = %v, want ErrClosed", err)
		}
		if err := core.RevokeGrant(t.Context(), granted.SessionID, granted.GrantID, concApprover, nil); !errors.Is(err, ErrClosed) {
			t.Fatalf("core.RevokeGrant after Close = %v, want ErrClosed", err)
		}
		if _, err := core.ApproveRequest(t.Context(), pending.RequestID, concApprover, nil); !errors.Is(err, ErrClosed) {
			t.Fatalf("core.ApproveRequest after Close = %v, want ErrClosed", err)
		}
		if err := core.DeclineRequest(t.Context(), pending.RequestID, concApprover, nil); !errors.Is(err, ErrClosed) {
			t.Fatalf("core.DeclineRequest after Close = %v, want ErrClosed", err)
		}
		if _, err := core.StatusSnapshot(t.Context()); !errors.Is(err, ErrClosed) {
			t.Fatalf("core.StatusSnapshot after Close = %v, want ErrClosed", err)
		}
		if after := w.String(); after != before {
			t.Fatalf("unexpected audit lines written after Close:\nbefore:\n%s\nafter:\n%s", before, after)
		}
		if dropped, writeErrs := mgr.audit.stats(); dropped != 0 || writeErrs != 0 {
			t.Fatalf("audit stats after Close = (dropped=%d, writeErrs=%d), want (0, 0)", dropped, writeErrs)
		}
	})
}

func stageReplacement(t *testing.T, mgr *Manager, client *http.Request, identity Identity) *http.Request {
	t.Helper()
	renew := httptest.NewRequest(http.MethodPost, enrolled.Origin+enroll.RouteRenew, strings.NewReader(rotationBody(t)))
	renew.TLS = client.TLS
	out := httptest.NewRecorder()
	mgr.AgentHandler().ServeHTTP(out, renew)
	var response enrollproto.RenewResponse
	if err := json.Unmarshal(out.Body.Bytes(), &response); err != nil || out.Code != http.StatusOK || !response.Renewed || response.PrincipalID != identity.ID() {
		t.Fatalf("renewal returned %d and %v", out.Code, err)
	}
	if old, err := mgr.Admit(client); err != nil || old.ID() != identity.ID() {
		t.Fatalf("renewal invalidated a still-valid leaf: %v", err)
	}

	next := client.Clone(t.Context())
	state := *client.TLS
	leaf := enrolled.Certificate(t, response.Certificate)
	state.PeerCertificates = []*x509.Certificate{leaf}
	state.VerifiedChains = [][]*x509.Certificate{{leaf, client.TLS.VerifiedChains[0][1]}}
	next.TLS = &state

	return next
}
