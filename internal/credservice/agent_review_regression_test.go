package credservice

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	cffake "github.com/rot256/agent-oidc-gateway/internal/testfixture/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

const autoRequestBody = `{"pairs":[{"permission":"github:contents:read","target":"example/auto-repo"}]}`

type gatedBody struct {
	*strings.Reader
	entered chan struct{}
	resume  <-chan struct{}
}

func (b *gatedBody) Read(buf []byte) (int, error) {
	if b.entered != nil {
		close(b.entered)
		b.entered = nil
		<-b.resume
	}
	return b.Reader.Read(buf)
}

func startBodyRead(t *testing.T, m *Manager, peer *http.Request, body string, resume <-chan struct{}) <-chan *httptest.ResponseRecorder {
	t.Helper()
	entered := make(chan struct{})
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, enrolled.Origin+routeRequests,
		&gatedBody{Reader: strings.NewReader(body), entered: entered, resume: resume})
	req.TLS = peer.TLS
	out := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		rec := httptest.NewRecorder()
		m.AgentHandler().ServeHTTP(rec, req)
		out <- rec
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("request never reached body read")
	}
	return out
}

func TestAgentReleaseFencesAdmittedBodyRead(t *testing.T) {
	for name, release := range map[string]string{
		"pair": `{"pairs":[{"permission":"github:read","target":"example/auto-repo"}]}`,
		"all":  `{"all":true}`,
	} {
		t.Run(name, func(t *testing.T) {
			m := newConcManager(t, concConfig(t), WithGitHubRepoResolver(func(context.Context, string) (int64, error) {
				t.Error("superseded submission reached repository lookup")
				return 123, nil
			}))
			peer, _ := enrollTestPeer(t, m)
			resume := make(chan struct{})
			out := startBodyRead(t, m, peer, autoRequestBody, resume)
			releaseResult := control(m, t.Context(), peer, http.MethodPost, routeRelease, release)
			close(resume)
			controlResult[struct{}](t, releaseResult, http.StatusOK)
			controlProblem(t, <-out, http.StatusConflict)
			caps := controlResult[CapabilitiesResult](t, control(m, t.Context(), peer, http.MethodGet, routeCapabilities, ""), http.StatusOK)
			if len(caps.LiveGrantTerms) != 0 {
				t.Fatalf("pre-release body installed a grant: %+v", caps.LiveGrantTerms)
			}
		})
	}
}

func TestAgentSubmissionLimitIncludesFencedBodies(t *testing.T) {
	m := newConcManager(t, concConfig(t))
	peer, _ := enrollTestPeer(t, m)
	resume := make(chan struct{})
	var results []<-chan *httptest.ResponseRecorder
	for range maxSubmissionsPerIdentity {
		results = append(results, startBodyRead(t, m, peer, autoRequestBody, resume))
	}
	ctx := t.Context()
	p := controlProblem(t, control(m, ctx, peer, http.MethodPost, routeRequests, autoRequestBody), http.StatusTooManyRequests)
	if p.Code != "limit_reached" {
		t.Fatalf("submission cap: %+v", p)
	}
	controlResult[releaseResult](t, control(m, ctx, peer, http.MethodPost, routeRelease, `{"all":true}`), http.StatusOK)
	controlProblem(t, control(m, ctx, peer, http.MethodPost, routeRequests, autoRequestBody), http.StatusTooManyRequests)
	close(resume)
	for _, result := range results {
		controlProblem(t, <-result, http.StatusConflict)
	}
	for range maxSubmissionsPerIdentity + 1 {
		controlProblem(t, control(m, ctx, peer, http.MethodPost, routeRequests, "{"), http.StatusBadRequest)
	}
	controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests, autoRequestBody), http.StatusOK)
}

func TestAgentReleaseUnqualifiedTokenDestination(t *testing.T) {
	for _, ambiguous := range []bool{false, true} {
		t.Run(fmt.Sprint("ambiguous=", ambiguous), func(t *testing.T) {
			cfg := concConfig(t)
			cfg.Access["secrets"] = &config.AccessEntry{None: true}
			if ambiguous {
				cfg.Secrets["another"] = cfg.Secrets[concSecret]
			}
			m := newConcManager(t, cfg)
			peer, _ := enrollTestPeer(t, m)
			ctx := t.Context()
			res := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
				`{"pairs":[{"permission":"token:use","target":"test-api@https://api.example.com"}]}`), http.StatusOK)
			release := control(m, ctx, peer, http.MethodPost, routeRelease,
				`{"pairs":[{"permission":"token:use","target":"https://api.example.com:443"}]}`)
			if ambiguous {
				p := controlProblem(t, release, http.StatusBadRequest)
				if len(p.Pairs) != 1 || p.Pairs[0].Code != "unresolved_destination" {
					t.Fatalf("ambiguous origin: %+v", p)
				}
				caps := controlResult[CapabilitiesResult](t, control(m, ctx, peer, http.MethodGet, routeCapabilities, ""), http.StatusOK)
				if len(caps.LiveGrantTerms) != 1 {
					t.Fatalf("ambiguous release changed grants: %+v", caps.LiveGrantTerms)
				}
				return
			}
			out := controlResult[releaseResult](t, release, http.StatusOK)
			if !slices.Equal(out.ReleasedGrantIDs, []string{res.Pairs[0].GrantID}) {
				t.Fatalf("unique destination failed to release grant: %+v", out)
			}
		})
	}
}

func submitNeverPairs(t *testing.T, m *Manager, peer *http.Request, pairs []PairInput) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(requestBody{Pairs: pairs, Defaults: requestOptions{Lifetime: "never"}})
	if err != nil {
		t.Fatal(err)
	}
	return control(m, t.Context(), peer, http.MethodPost, routeRequests, string(body))
}

func autoBranchRead(i int) PairInput {
	return PairInput{Permission: "github:contents:write", Target: fmt.Sprintf("%s@branch-%d", concAutoRepo, i)}
}

func fillBranchGrants(t *testing.T, m *Manager, peer *http.Request, count int) {
	t.Helper()
	for start := 0; start < count; start += maxPairsPerRequest {
		var batch []PairInput
		for i := start; i < min(start+maxPairsPerRequest, count); i++ {
			batch = append(batch, autoBranchRead(i))
		}
		controlResult[submission](t, submitNeverPairs(t, m, peer, batch), http.StatusOK)
	}
}

func TestAgentHeldHetznerScopeAtCapacity(t *testing.T) {
	for _, family := range []string{"hcloud", "hetzner:storage"} {
		t.Run(family, func(t *testing.T) {
			cfg := concConfig(t)
			cfg.Hetzner.Projects = map[string]hetznerpolicy.HetznerProjectConfig{"staging": {Token: secret.New("test-key"), ScopeLabelKeys: []string{"env"}}}
			cfg.CredentialGroups["hetzner-auto"] = []string{family + ":write staging*", family + ":dangerous staging*"}
			cfg.Access["hetzner-auto"] = &config.AccessEntry{None: true}
			m := newConcManager(t, cfg)
			peer, _ := enrollTestPeer(t, m)
			write := PairInput{Permission: family + ":write", Target: "staging[env=dev]"}
			danger := PairInput{Permission: family + ":dangerous", Target: write.Target}
			submit := func(pairs ...PairInput) submission {
				t.Helper()
				return controlResult[submission](t, submitNeverPairs(t, m, peer, pairs), http.StatusOK)
			}
			initial := submit(write, danger)
			danger.Target = "staging" // The write pair narrows this to env=dev.
			assertHeld := func() {
				t.Helper()
				result := submit(write, danger)
				for i, original := range initial.Pairs {
					if got := result.Pairs[i]; got.Outcome != "held" || got.GrantID != original.GrantID {
						t.Fatalf("pair %d should reuse %s: %+v", i, original.GrantID, got)
					}
				}
			}
			assertHeld()

			// An additional labeled grant cannot be combined with the first
			// to cover a project request whose effective scope needs both.
			prodWrite := PairInput{Permission: write.Permission, Target: "staging[env=prod]"}
			prodDanger := PairInput{Permission: danger.Permission, Target: prodWrite.Target}
			submit(prodWrite, prodDanger)
			fillBranchGrants(t, m, peer, maxLiveGrantsPerIdentity-4)
			explicitHeld := submit(write, PairInput{Permission: danger.Permission, Target: write.Target})
			for i, original := range initial.Pairs {
				if got := explicitHeld.Pairs[i]; got.Outcome != "held" || got.GrantID != original.GrantID {
					t.Fatalf("explicit label pair %d should reuse %s: %+v", i, original.GrantID, got)
				}
			}
			problem := controlProblem(t, submitNeverPairs(t, m, peer, []PairInput{write, prodWrite, danger}), http.StatusTooManyRequests)
			if problem.Code != "limit_reached" {
				t.Fatalf("expected a new grant to require capacity: %+v", problem)
			}
		})
	}
}

func TestAgentLiveGrantAndPendingCaps(t *testing.T) {
	cfg := concConfig(t)
	m := newConcManager(t, cfg)
	peer, owner := enrollTestPeer(t, m)
	ctx := t.Context()
	send := func(pairs []PairInput) *httptest.ResponseRecorder {
		t.Helper()
		return submitNeverPairs(t, m, peer, pairs)
	}
	fillBranchGrants(t, m, peer, maxLiveGrantsPerIdentity-1)
	controlProblem(t, send([]PairInput{autoBranchRead(maxLiveGrantsPerIdentity - 1), autoBranchRead(maxLiveGrantsPerIdentity)}), http.StatusTooManyRequests)
	if last := controlResult[submission](t, send([]PairInput{autoBranchRead(maxLiveGrantsPerIdentity - 1)}), http.StatusOK); last.Pairs[0].Outcome != "new" {
		t.Fatalf("rejected batch consumed remaining capacity: %+v", last)
	}
	if held := controlResult[submission](t, send([]PairInput{autoBranchRead(0)}), http.StatusOK); held.Pairs[0].Outcome != "held" {
		t.Fatalf("held at capacity: %+v", held)
	}

	manual := RequestAccessInput{Identity: owner, Pairs: []PairInput{{Permission: "sign:commit"}}}
	req, err := m.RequestAccess(ctx, manual)
	if err != nil {
		t.Fatal(err)
	}
	// Repeating the same manual pair appends idempotently to the single pending request.
	req2, err := m.RequestAccess(ctx, manual)
	if err != nil || req2.RequestID != req.RequestID {
		t.Fatalf("repeat pending request = %+v, %v; want same ID %s", req2, err, req.RequestID)
	}
	view, err := m.ApprovePageView(ctx, req.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.ApproveRequest(viewApproveCtx(ctx, view), req.RequestID, concApprover, nil); !errors.Is(err, errLiveGrantLimit) {
		t.Fatalf("manual approval bypassed live grant cap: %v", err)
	}
	page := controlResult[requestPage](t, control(m, ctx, peer, http.MethodGet, routeRequests, ""), http.StatusOK)
	pendingCount := 0
	for _, r := range page.Requests {
		if r.Status == RequestPending {
			pendingCount++
		}
	}
	if pendingCount != 1 {
		t.Fatalf("pending request count = %d, want 1", pendingCount)
	}
}

func TestAgentPrivatePairsAbsentFromAudit(t *testing.T) {
	cfg := concConfig(t)
	cfg.CredentialGroups["auto-read"] = []string{"github:contents:read private/*"}
	cfg.CredentialGroups["all-github"] = append(cfg.CredentialGroups["all-github"], "github:contents:write private/*@*")
	var output bytes.Buffer
	log := auditlog.New(&output, 64)
	m, err := newTestManager(t, cfg, log, WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	peer, owner := enrollTestPeer(t, m)
	ctx := t.Context()
	controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"github:contents:read","target":"private/ordinary-target"}],"defaults":{"lifetime":"37m12s"}}`), http.StatusOK)
	r, err := m.RequestAccess(ctx, RequestAccessInput{Identity: owner, Lifetime: "42m13s", Pairs: []PairInput{
		{Permission: "github:contents:write", Target: "private/ordinary-target@ordinary-branch"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	approveRequest(t, m, r.RequestID)
	// Losing approver eligibility revokes the manual grant. Removing the
	// approval-free rule on reload revokes the automatic grant.
	m.RecordUserIdentity(cfg.IDP.Issuer, concApprover, "former-approver", nil)
	next := *m.Config()
	next.Access = maps.Clone(next.Access)
	delete(next.Access, "auto-read")
	if err := m.applyConfig(m.core, &next, nil); err != nil {
		t.Fatal(err)
	}
	tail, err := json.Marshal(log.Tail())
	if err != nil {
		t.Fatal(err)
	}
	for _, data := range [][]byte{output.Bytes(), tail} {
		if n := bytes.Count(data, []byte("grant_revoked_policy_change")); n != 2 {
			t.Fatalf("expected two policy revocations in audit, got %d", n)
		}
		for _, marker := range []string{"ordinary-target", "ordinary-branch", "37m12s", "42m13s"} {
			if bytes.Contains(data, []byte(marker)) {
				t.Fatalf("audit exposed private metadata %q", marker)
			}
		}
		for _, event := range []string{"grant_auto_approved", "request_created", "grant_approved"} {
			if !bytes.Contains(data, []byte(event)) {
				t.Fatalf("audit test missed event %q", event)
			}
		}
	}
}

func TestAgentSlidingHeldRequiresRemainingTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newConcManager(t, concConfig(t))
		peer, _ := enrollTestPeer(t, m)
		send := func(lifetime string) RequestPairResult {
			t.Helper()
			body := fmt.Sprintf(`{"defaults":{"lifetime":%q,"refresh":true},"pairs":[{"permission":"github:contents:read","target":"example/auto-repo"}]}`, lifetime)
			return controlResult[submission](t, control(m, t.Context(), peer, http.MethodPost, routeRequests, body), http.StatusOK).Pairs[0]
		}
		first := send("1h")
		time.Sleep(55 * time.Minute)
		held := send("4m")
		extension := send("30m")
		if held.Outcome != "held" || held.GrantID != first.GrantID || !held.ExpiresAt.Equal(*first.ExpiresAt) ||
			extension.Outcome != "extension" || extension.GrantID == first.GrantID || time.Until(*extension.ExpiresAt) != 30*time.Minute {
			t.Fatalf("sliding coverage used nominal duration: first=%+v held=%+v extension=%+v", first, held, extension)
		}
	})
}

func TestAgentReleaseNeverCancelsPendingRequest(t *testing.T) {
	for _, held := range []bool{false, true} {
		t.Run(fmt.Sprint("held=", held), func(t *testing.T) {
			m := newConcManager(t, concConfig(t))
			peer, owner := enrollTestPeer(t, m)
			ctx := t.Context()
			auto := PairInput{Permission: "github:contents:read", Target: concAutoRepo}
			manual := PairInput{Permission: "sign:commit"}
			if held {
				if _, err := m.RequestAccess(ctx, RequestAccessInput{Identity: owner, Lifetime: "never", Pairs: []PairInput{auto}}); err != nil {
					t.Fatal(err)
				}
			}
			res, err := m.RequestAccess(ctx, RequestAccessInput{Identity: owner, Lifetime: "never", Pairs: []PairInput{auto, manual}})
			if err != nil {
				t.Fatal(err)
			}
			release := func(body string) releaseResult {
				return controlResult[releaseResult](t, control(m, ctx, peer, http.MethodPost, routeRelease, body), http.StatusOK)
			}
			x := release(`{"pairs":[{"permission":"github:contents:read","target":"example/auto-repo"}]}`)
			v := controlResult[requestView](t, control(m, ctx, peer, http.MethodGet, routeRequests+"/"+res.RequestID, ""), http.StatusOK)
			if len(x.ReleasedGrantIDs) != 1 || v.Status != RequestPending || v.ApprovalURL != res.ApproveURL {
				t.Fatalf("release of non-manual pair canceled pending review: %+v %+v", x, v)
			}
			// Releasing a pair that matches a pending manual pair must leave the pending request untouched.
			x = release(`{"pairs":[{"permission":"sign:commit"}]}`)
			v = controlResult[requestView](t, control(m, ctx, peer, http.MethodGet, routeRequests+"/"+res.RequestID, ""), http.StatusOK)
			if len(x.ReleasedGrantIDs) != 0 || v.Status != RequestPending || v.ApprovalURL != res.ApproveURL {
				t.Fatalf("manual pair release touched pending request: %+v %+v", x, v)
			}
			// Releasing --all must also leave the pending request untouched.
			x = release(`{"all":true}`)
			v = controlResult[requestView](t, control(m, ctx, peer, http.MethodGet, routeRequests+"/"+res.RequestID, ""), http.StatusOK)
			if v.Status != RequestPending || v.ApprovalURL != res.ApproveURL {
				t.Fatalf("release --all touched pending request: %+v %+v", x, v)
			}
			// Only DELETE /gw/v1/requests (gw clear) cancels the pending request.
			cleared := controlResult[clearPendingResult](t, control(m, ctx, peer, http.MethodDelete, routeRequests, ""), http.StatusOK)
			if !slices.Equal(cleared.CanceledRequestIDs, []string{res.RequestID}) {
				t.Fatalf("clear pending: %+v", cleared)
			}
		})
	}
}

func TestAgentRejectsDisjointHetznerPairs(t *testing.T) {
	for _, family := range []string{"hcloud", "hetzner:storage"} {
		t.Run(family, func(t *testing.T) {
			cfg := concConfig(t)
			cfg.Hetzner.Projects = map[string]hetznerpolicy.HetznerProjectConfig{"staging": {Token: secret.New("test-key"), ScopeLabelKeys: []string{"team", "env"}}}
			cfg.CredentialGroups["hetzner-auto"] = []string{family + ":write staging*", family + ":dangerous staging*"}
			cfg.Access["hetzner-auto"] = &config.AccessEntry{None: true}
			m := newConcManager(t, cfg)
			peer, _ := enrollTestPeer(t, m)
			ctx := t.Context()
			body := fmt.Sprintf(`{"pairs":[{"permission":%q,"target":"staging[env=dev]"},{"permission":%q,"target":"staging[env=prod]"}]}`,
				family+":write", family+":dangerous")
			p := controlProblem(t, control(m, ctx, peer, http.MethodPost, routeRequests, body), http.StatusBadRequest)
			if len(p.Pairs) != 1 || p.Pairs[0].Code != "conflicting_scope" || p.Pairs[0].Index != 1 || p.Pairs[0].Suggestion == "" {
				t.Fatalf("disjoint scopes: %+v", p)
			}
			caps := controlResult[CapabilitiesResult](t, control(m, ctx, peer, http.MethodGet, routeCapabilities, ""), http.StatusOK)
			if len(caps.LiveGrantTerms) != 0 || len(caps.HetznerProjects) != 1 ||
				!slices.Equal(caps.HetznerProjects[0].ScopeLabelKeys, []string{"env", "team"}) {
				t.Fatalf("disjoint scope installed grants or catalog omitted label keys: %+v", caps)
			}
		})
	}
}

func TestAgentReleaseOmitsObsoleteRepoCoverage(t *testing.T) {
	repoID := int64(11)
	m := newConcManager(t, concConfig(t), WithGitHubRepoResolver(func(context.Context, string) (int64, error) { return repoID, nil }))
	peer, owner := enrollTestPeer(t, m)
	ctx := t.Context()
	oldSub := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests, `{"pairs":[{"permission":"github:contents:write","target":"example/auto-repo@*"}]}`), http.StatusOK)
	repoID = 22
	narrow := `{"pairs":[{"permission":"github:contents:write","target":"example/auto-repo@topic"}]}`
	// Requesting a changed repo ID while the old live grant is held is refused.
	if p := controlProblem(t, control(m, ctx, peer, http.MethodPost, routeRequests, narrow), http.StatusConflict); p.Code != "repository_identity_changed" {
		t.Fatalf("changed repo ID code = %q, want repository_identity_changed", p.Code)
	}
	// Release the old grant, acquire the narrow grant for ID 22, and verify release ignores any grant bound to a different repo ID.
	controlResult[releaseResult](t, control(m, ctx, peer, http.MethodPost, routeRelease, fmt.Sprintf(`{"grant_ids":[%q]}`, oldSub.Pairs[0].GrantID)), http.StatusOK)
	fresh := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests, narrow), http.StatusOK)
	// Seed a broader grant bound to the obsolete repo ID 11 directly on the slot to verify release filters by repo ID.
	m.core.mu.Lock()
	s := m.core.active[owner.ID()]
	obsoleteCtx, obsoleteCancel := context.WithCancel(s.ctx)
	obsoletePair := concPair(t, "github:contents:write", concAutoRepo+"@*")
	obsolete := &grantState{
		id: "gr_obsolete", sessionID: s.id, pairs: []grants.Pair{obsoletePair},
		repoBindings: map[string]repoBinding{concAutoRepo: {slug: concAutoRepo, id: 11}},
		approvedAt:   m.core.now().UTC(), ctx: obsoleteCtx, cancel: obsoleteCancel,
	}
	s.grants[obsolete.id] = obsolete
	s.grantOrder = append(s.grantOrder, obsolete.id)
	m.core.indexGrantLocked(s, obsolete)
	m.core.mu.Unlock()

	released := controlResult[releaseResult](t, control(m, ctx, peer, http.MethodPost, routeRelease, narrow), http.StatusOK)
	if len(released.Remaining) != 0 || !slices.Equal(released.ReleasedGrantIDs, []string{fresh.Pairs[0].GrantID}) {
		t.Fatalf("old repository shown as remaining coverage: %+v", released)
	}
	inventory := controlResult[CapabilitiesResult](t, control(m, ctx, peer, http.MethodGet, routeCapabilities, ""), http.StatusOK)
	if len(inventory.LiveGrantTerms) != 1 || inventory.LiveGrantTerms[0].RepoID != 11 {
		t.Fatalf("release removed the retained inventory: %+v", inventory.LiveGrantTerms)
	}
}

func TestAgentApproveRechecksCloudflareResource(t *testing.T) {
	fake := cffake.New(t, false)
	cfg := concConfig(t)
	cfg.CredentialGroups["dns"] = []string{"cloudflare:dns example.com"}
	cfg.Access["dns"] = &config.AccessEntry{Principals: []string{"user:" + concApprover}}
	cfg.Cloudflare = &cloudflare.Config{
		AccountID: cffake.AccountID, APIToken: secret.New(cffake.AdminToken), EgressIPs: []string{"127.0.0.1"},
		Scopes: map[string]cloudflare.Scope{"dns": {PermissionGroups: []string{cffake.DNSWriteID}}},
	}
	m := newConcManager(t, cfg, WithCloudflareOptions(cloudflare.WithBaseURL(fake.BaseURL()), cloudflare.WithUpstreamCA(fake.CAPEM)))
	peer, _ := enrollTestPeer(t, m)
	ctx := t.Context()
	req := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"cloudflare:dns","target":"example.com"},{"permission":"sign:commit"}]}`), http.StatusOK)
	if req.Status != RequestPending {
		t.Fatalf("mixed manual request was not pending: %+v", req)
	}

	view, err := m.ReviewRequest(ctx, req.RequestID, concApprover, nil)
	baseID := fake.ZoneID("example.com")
	if err != nil || len(view.PairViews) != 2 || view.PairViews[0].CloudflareResource != baseID {
		t.Fatalf("review did not record the zone binding: %+v, %v", view, err)
	}

	checkBlocked := func() {
		t.Helper()
		var failed *ApprovalEvidenceError
		_, err := m.ApproveRequest(viewApproveCtx(ctx, view), req.RequestID, concApprover, nil)
		if !errors.As(err, &failed) || !failed.Matches(view.PairViews[0].Pair) || failed.Matches(view.PairViews[1].Pair) {
			t.Fatalf("approval did not identify the failed Cloudflare binding: %v", err)
		}
		caps := controlResult[CapabilitiesResult](t, control(m, ctx, peer, http.MethodGet, routeCapabilities, ""), http.StatusOK)
		if len(caps.LiveGrantTerms) != 0 {
			t.Fatal("failed evidence check installed part of the batch")
		}
	}
	fake.SetZone("example.com", strings.Repeat("f", 32))
	checkBlocked()
	fake.SetZone("example.com", baseID)
	fake.SetZoneLookupUnavailable(true)
	checkBlocked()
	fake.SetZoneLookupUnavailable(false)
	if granted, err := m.ApproveRequest(viewApproveCtx(ctx, view), req.RequestID, concApprover, nil); err != nil || len(granted.GrantIDs) != 2 {
		t.Fatalf("unchanged zone did not allow the full batch: %+v, %v", granted, err)
	}
}

func TestAgentInvalidDefaultsSelectorsAndCursor(t *testing.T) {
	m := newConcManager(t, concConfig(t))
	peer, _ := enrollTestPeer(t, m)
	ctx := t.Context()
	for _, body := range []string{
		`{}`, `{"grant_ids":["gr_typo"]}`, `{"all":true,"grant_ids":["gr_typo"]}`,
		`{"grant_ids":[` + strings.TrimSuffix(strings.Repeat(`"gr_`+strings.Repeat("a", 64)+`",`, maxPairsPerRequest+1), ",") + `]}`,
	} {
		controlProblem(t, control(m, ctx, peer, http.MethodPost, routeRelease, body), http.StatusBadRequest)
	}
	for _, defaults := range []string{`{"lifetime":"bad"}`, `{"source_ip":"not-an-ip"}`} {
		body := `{"defaults":` + defaults + `,"pairs":[{"permission":"github:read","target":"example/auto-repo","lifetime":"30m","source_ip":"93.184.216.34"}]}`
		p := controlProblem(t, control(m, ctx, peer, http.MethodPost, routeRequests, body), http.StatusBadRequest)
		if p.Code != "invalid_request" || !strings.Contains(p.Message, "defaults.") || !strings.HasSuffix(p.Message, ".") {
			t.Fatalf("default error: %+v", p)
		}
	}
	for _, rawCursor := range []string{
		"0001-01-01T00:00:00Z/aaaaaaaa",
		"2026-12-08T12:00:00Z/" + strings.Repeat("a", 64),
	} {
		cursor := base64.RawURLEncoding.EncodeToString([]byte(rawCursor))
		controlProblem(t, control(m, ctx, peer, http.MethodGet, routeRequests+"?cursor="+cursor, ""), http.StatusBadRequest)
	}
	p := controlProblem(t, control(m, ctx, peer, http.MethodPost, routeRequests, `{"pairs":[{"permission":"ssh:box1:agent:sftp"}]}`), http.StatusBadRequest)
	if len(p.Pairs) != 1 || strings.Contains(p.Pairs[0].Usage, "sftp") {
		t.Fatalf("SSH usage: %+v", p)
	}
}

func TestAgentLongPollRejectsDeadIdentity(t *testing.T) {
	for _, mode := range []string{"leaf_expiry", "cutoff", "removal", "ca_rotation", "lock", "close"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m := newConcManager(t, concConfig(t), WithSweeperInterval(24*time.Hour))
				peer, owner := enrollTestPeer(t, m)
				if mode == "leaf_expiry" {
					time.Sleep(time.Until(owner.principal().NotAfter()) - 30*time.Second)
					owner = admitTestPeer(t, m, peer)
				}
				ctx := t.Context()
				req, err := m.RequestAccess(ctx, RequestAccessInput{Identity: owner, Pairs: []PairInput{{Permission: "sign:commit"}}})
				if err != nil {
					t.Fatal(err)
				}
				out := make(chan *httptest.ResponseRecorder, 1)
				go func() { out <- control(m, ctx, peer, http.MethodGet, routeRequests+"/"+req.RequestID+"?wait=60", "") }()
				synctest.Wait()
				want := http.StatusForbidden
				switch mode {
				case "leaf_expiry":
					time.Sleep(30 * time.Second)
					want = http.StatusUnauthorized
				case "lock":
					m.enrollment.Lock()
					want = http.StatusServiceUnavailable
				case "close":
					if err := m.Close(); err != nil {
						t.Fatal(err)
					}
					want = http.StatusServiceUnavailable
				default:
					next := *m.Config()
					switch mode {
					case "cutoff":
						next.Clients = maps.Clone(next.Clients)
						client := next.Clients[enrolled.Client]
						client.IdentitiesNotBefore = config.NewUTCTimestamp(owner.principal().EnrolledAt())
						next.Clients[enrolled.Client] = client
					case "removal":
						next.Clients = map[string]config.ClientConfig{
							"other": {TokenHash: config.HashClientToken("gwc_other_identity_12345")},
						}
					case "ca_rotation":
						issuer, err := agentpki.GenerateCA("replacement", time.Now().UTC(), 90*24*time.Hour)
						if err != nil {
							t.Fatal(err)
						}
						identity := *next.AgentIdentity
						identity.CACert, identity.CAKey = string(issuer.CertPEM), string(issuer.KeyPEM)
						next.AgentIdentity = &identity
					}
					if err := m.applyConfig(m.core, &next, nil); err != nil {
						t.Fatal(err)
					}
				}
				controlProblem(t, <-out, want)
			})
		})
	}
}
