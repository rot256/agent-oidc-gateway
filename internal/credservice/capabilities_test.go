package credservice

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

const (
	hermesToken = "gwc_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQ"
	t3Token     = "gwc_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBQ"
	otherToken  = "gwc_CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCQ"
)

func multiClientCapConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := enrolled.Config(t, testConfig(), time.Now())
	cfg.Clients = map[string]config.ClientConfig{
		"hermes": {TokenHash: config.HashClientToken(hermesToken)},
		"t3":     {TokenHash: config.HashClientToken(t3Token)},
		"other":  {TokenHash: config.HashClientToken(otherToken)},
	}
	cfg.Capabilities = map[string]config.CapabilityConfig{
		"github-read": {
			Description: "Read code, pull requests, issues and CI runs.",
			Pairs: []string{
				"github:contents:read={repo}",
				"github:pull-requests:read={repo}",
				"github:issues:read={repo}",
				"github:actions:read={repo}",
			},
		},
		"repo-dev": {
			Description: "Work on a repository on own branches, PRs and CI.",
			Pairs: []string{
				"github:contents:write={repo}@agent/{agent}/*",
				"github:pull-requests:write={repo}",
				"github:actions:write={repo}",
				"sign:commit",
			},
		},
		"hermes-only": {
			Description: "Hermes-only signing capability.",
			Clients:     []string{"hermes"},
			Pairs:       []string{"sign:commit"},
		},
	}
	cfg.CredentialGroups = map[string][]string{
		"github-read-all": {
			"github:contents:read *",
			"github:pull-requests:read *",
			"github:issues:read *",
			"github:actions:read *",
		},
		"github-read-acme": {
			"github:contents:read acme/*",
			"github:pull-requests:read acme/*",
			"github:issues:read acme/*",
			"github:actions:read acme/*",
		},
		"repo-dev-acme": {"repo-dev acme/*"},
		"hermes-sign":   {"sign:commit"},
	}
	cfg.Access = map[string]*config.AccessEntry{
		config.BuiltinPermSessions: {Principals: []string{"user:alice"}},
		config.BuiltinPermRevoke:   {Principals: []string{"user:alice"}},
		"github-read-all": {
			Clients: []string{"hermes"},
			None:    true,
		},
		"github-read-acme": {
			Clients: []string{"hermes"},
			None:    true,
		},
		"repo-dev-acme": {
			Mappings: []config.AccessEntry{
				{Clients: []string{"hermes"}, None: true},
				{Clients: []string{"t3"}, Principals: []string{"user:alice"}},
			},
		},
		"hermes-sign": {
			Clients: []string{"hermes"},
			None:    true,
		},
	}
	return cfg
}

func enrollClientIdentity(t *testing.T, mgr *Manager, token, slug string) (*http.Request, Identity) {
	t.Helper()
	time.Sleep(time.Nanosecond)
	req, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, token, slug)
	return req, admitTestPeer(t, mgr, req)
}

func TestCapabilitiesPerClientAutoManualRefusalAndAudit(t *testing.T) {
	var logBuf bytes.Buffer
	log := auditlog.New(&logBuf, 200)
	cfg := multiClientCapConfig(t)
	cfg.Signing.Key = secret.New(concEd25519PEM(t))
	mgr, err := NewUnlocked(cfg, log, WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	ctx := t.Context()
	_, hermesID := enrollClientIdentity(t, mgr, hermesToken, "hermes-bot")
	_, t3ID := enrollClientIdentity(t, mgr, t3Token, "t3-bot")
	_, otherID := enrollClientIdentity(t, mgr, otherToken, "other-bot")

	// 1. Capabilities discovery is filtered per client; standing github-read is grouped once (no redundant acme/*).
	hermesCaps, err := mgr.Capabilities(ctx, hermesID)
	if err != nil {
		t.Fatal(err)
	}
	var hermesCapNames []string
	for _, c := range hermesCaps.Capabilities {
		hermesCapNames = append(hermesCapNames, c.Name)
	}
	if !slices.Equal(hermesCapNames, []string{"github-read", "hermes-only", "repo-dev"}) {
		t.Fatalf("hermes capabilities = %v", hermesCapNames)
	}
	var standingNames []string
	for _, a := range hermesCaps.CapabilityAccess {
		if a.Standing {
			standingNames = append(standingNames, a.Name+" "+a.Target)
		}
	}
	if !slices.Contains(standingNames, "github-read *") || slices.Contains(standingNames, "github-read acme/*") {
		t.Fatalf("hermes standing CapabilityAccess = %v, want github-read * without redundant acme/*", standingNames)
	}

	t3Caps, err := mgr.Capabilities(ctx, t3ID)
	if err != nil {
		t.Fatal(err)
	}
	var t3CapNames []string
	for _, c := range t3Caps.Capabilities {
		t3CapNames = append(t3CapNames, c.Name)
	}
	if !slices.Equal(t3CapNames, []string{"repo-dev"}) {
		t.Fatalf("t3 capabilities = %v, want [repo-dev]", t3CapNames)
	}

	otherCaps, err := mgr.Capabilities(ctx, otherID)
	if err != nil {
		t.Fatal(err)
	}
	if len(otherCaps.Capabilities) != 0 {
		t.Fatalf("other capabilities = %+v, want empty", otherCaps.Capabilities)
	}

	// 2. hermes gets repo-dev=acme/app auto-approved as one set with capability recorded and audited.
	hermesReq, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Identity: hermesID,
		Pairs:    []PairInput{{Permission: "repo-dev", Target: "acme/app"}},
	})
	if err != nil || !hermesReq.GrantedImmediately || len(hermesReq.Outcomes) != 4 {
		t.Fatalf("hermes repo-dev add = %+v, %v", hermesReq, err)
	}
	for _, o := range hermesReq.Outcomes {
		if o.Capability == nil || o.Capability.Name != "repo-dev" || o.Capability.Target != "acme/app" {
			t.Fatalf("outcome missing capability ref: %+v", o)
		}
	}
	if !strings.Contains(logBuf.String(), `"msg":"grant_auto_approved"`) || !strings.Contains(logBuf.String(), `"capability":"repo-dev"`) {
		t.Fatalf("audit log missing grant_auto_approved with capability=repo-dev:\n%s", logBuf.String())
	}

	// 3. t3 gets repo-dev=acme/app pending for alice; approval grants all 4 pairs with capability ref and audit field.
	t3Req, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Identity: t3ID,
		Pairs:    []PairInput{{Permission: "repo-dev", Target: "acme/app"}},
	})
	if err != nil || t3Req.Status != RequestPending || len(t3Req.Pairs) != 4 {
		t.Fatalf("t3 repo-dev add = %+v, %v", t3Req, err)
	}
	view, err := mgr.ApprovePageView(ctx, t3Req.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Capabilities) != 1 || view.Capabilities[0].Name != "repo-dev" {
		t.Fatalf("ApprovePageView capabilities = %+v", view.Capabilities)
	}
	for _, pv := range view.PairViews {
		if pv.Capability.Name != "repo-dev" || pv.Capability.Target != "acme/app" {
			t.Fatalf("ApprovePageView pair missing capability ref: %+v", pv)
		}
	}
	approveRes, err := mgr.ApproveRequest(WithRequestNonce(WithApprovalTerms(ctx, view.Terms), view.RequestNonce), t3Req.RequestID, "alice", nil)
	if err != nil || len(approveRes.GrantIDs) != 4 {
		t.Fatalf("ApproveRequest = %+v, %v", approveRes, err)
	}
	if !strings.Contains(logBuf.String(), `"msg":"grant_approved"`) || !strings.Contains(logBuf.String(), `"capability":"repo-dev"`) {
		t.Fatalf("audit log missing grant_approved with capability=repo-dev:\n%s", logBuf.String())
	}

	// 4. Individual pair not covered outside capability rule is refused for t3.
	if _, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Identity: t3ID,
		Pairs:    []PairInput{{Permission: "sign:commit"}},
	}); err == nil {
		t.Fatal("t3 individual sign:commit unexpectedly succeeded")
	}

	// 5. other is refused for repo-dev and hermes-only without revealing other clients have them.
	for _, pair := range []PairInput{
		{Permission: "repo-dev", Target: "acme/app"},
		{Permission: "hermes-only"},
		{Permission: "github:read", Target: "acme/app"},
	} {
		_, err := mgr.RequestAccess(ctx, RequestAccessInput{Identity: otherID, Pairs: []PairInput{pair}})
		var bad *batchError
		if !errors.As(err, &bad) || len(bad.issues) != 1 || bad.issues[0].Code != errcode.InvalidPair {
			t.Fatalf("other request %+v err = %v, want invalid_pair", pair, err)
		}
		if strings.Contains(bad.issues[0].Message, "hermes") || strings.Contains(bad.issues[0].Message, "t3") {
			t.Fatalf("refusal leaked other client name: %+v", bad.issues[0])
		}
	}

	// 6. t3 requesting hermes-only is refused as unknown capability.
	if _, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Identity: t3ID,
		Pairs:    []PairInput{{Permission: "hermes-only"}},
	}); err == nil {
		t.Fatal("t3 hermes-only unexpectedly succeeded")
	}

	// 7. Partial release: for hermes, sign:commit is still covered by standing access,
	// whereas for t3 (no standing sign:commit) releasing sign:commit marks CapabilityAccess partial.
	if _, err := mgr.core.release(ctx, hermesID, releaseInput{
		Pairs: []releasePair{{Permission: "sign:commit"}},
	}); err != nil {
		t.Fatal(err)
	}
	capsAfterHermesPartial, err := mgr.Capabilities(ctx, hermesID)
	if err != nil {
		t.Fatal(err)
	}
	var hermesRepoDev *CapabilityAccess
	for i := range capsAfterHermesPartial.CapabilityAccess {
		if capsAfterHermesPartial.CapabilityAccess[i].Name == "repo-dev" && capsAfterHermesPartial.CapabilityAccess[i].Target == "acme/app" {
			hermesRepoDev = &capsAfterHermesPartial.CapabilityAccess[i]
		}
	}
	if hermesRepoDev == nil || hermesRepoDev.Partial {
		t.Fatalf("expected non-partial repo-dev for hermes (standing sign:commit covers it), got %+v", capsAfterHermesPartial.CapabilityAccess)
	}

	if _, err := mgr.core.release(ctx, t3ID, releaseInput{
		Pairs: []releasePair{{Permission: "sign:commit"}},
	}); err != nil {
		t.Fatal(err)
	}
	t3AfterPartial, err := mgr.Capabilities(ctx, t3ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(t3AfterPartial.CapabilityAccess) != 1 || !t3AfterPartial.CapabilityAccess[0].Partial {
		t.Fatalf("t3 partial CapabilityAccess = %+v", t3AfterPartial.CapabilityAccess)
	}
	var endedPerms []string
	for _, p := range t3AfterPartial.CapabilityAccess[0].Pairs {
		if !p.Live {
			endedPerms = append(endedPerms, p.Permission)
		}
	}
	if !slices.Equal(endedPerms, []string{"sign:commit"}) {
		t.Fatalf("t3 ended pairs = %v, want [sign:commit]", endedPerms)
	}

	// Releasing by capability name releases all remaining pairs of repo-dev=acme/app.
	rel, err := mgr.core.release(ctx, t3ID, releaseInput{
		Pairs: []releasePair{{Permission: "repo-dev", Target: "acme/app"}},
	})
	if err != nil || len(rel.ReleasedGrantIDs) != 3 {
		t.Fatalf("release repo-dev = %+v, %v, want 3 released grants", rel, err)
	}
	t3AfterRel, err := mgr.Capabilities(ctx, t3ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(t3AfterRel.LiveGrants) != 0 || len(t3AfterRel.CapabilityAccess) != 0 {
		t.Fatalf("expected no remaining grants for t3, got grants=%d caps=%+v", len(t3AfterRel.LiveGrants), t3AfterRel.CapabilityAccess)
	}
}

func TestCapabilityAllOrNothingRefusal(t *testing.T) {
	cfg := testConfig()
	cfg.Signing.Key = secret.New(concEd25519PEM(t))
	cfg.Capabilities = map[string]config.CapabilityConfig{
		"partial-cap": {
			Description: "Needs both contents read and sign:commit.",
			Pairs: []string{
				"github:contents:read={repo}",
				"sign:commit",
			},
		},
	}
	cfg.CredentialGroups = map[string][]string{
		"only-read": {"github:contents:read acme/*"},
	}
	cfg.Access = map[string]*config.AccessEntry{
		config.BuiltinPermSessions: {Principals: []string{"user:alice"}},
		"only-read":                {None: true},
	}
	mgr, err := newTestManager(t, cfg, nil, WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	id := newTestIdentity(t, mgr)
	_, err = mgr.RequestAccess(t.Context(), RequestAccessInput{
		Identity: id,
		Pairs:    []PairInput{{Permission: "partial-cap", Target: "acme/app"}},
	})
	var bad *batchError
	if !errors.As(err, &bad) || len(bad.issues) != 1 {
		t.Fatalf("err = %v, want 1 batchError issue", err)
	}
	issue := bad.issues[0]
	if issue.Code != errcode.PermissionDenied || issue.Capability != "partial-cap" || issue.Pair != "sign:commit" {
		t.Fatalf("issue = %+v, want permission_denied naming partial-cap and sign:commit", issue)
	}
	caps, err := mgr.Capabilities(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if len(caps.LiveGrants) != 0 {
		t.Fatalf("all-or-nothing refusal created grants: %+v", caps.LiveGrants)
	}
}

func TestReloadPerClientRemovesGrantsStandingAndPending(t *testing.T) {
	cfg := multiClientCapConfig(t)
	cfg.Signing.Key = secret.New(concEd25519PEM(t))
	mgr, err := NewUnlocked(cfg, nil, WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	ctx := t.Context()
	hermesPeer, hermesID := enrollClientIdentity(t, mgr, hermesToken, "hermes-rel")
	t3Peer, t3ID := enrollClientIdentity(t, mgr, t3Token, "t3-rel")

	// hermes gets auto-approved repo-dev grant AND uses standing github:contents:read.
	if _, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Identity: hermesID,
		Pairs:    []PairInput{{Permission: "repo-dev", Target: "acme/app"}},
	}); err != nil {
		t.Fatal(err)
	}
	standingAuth, err := mgr.Authorize(ctx, hermesID, concPair(t, "github:contents:read", "acme/app"))
	if err != nil {
		t.Fatalf("hermes standing read: %v", err)
	}
	standingCtx, cancel := standingAuth.BindContext(context.Background())
	defer cancel()

	// t3 creates a pending request for repo-dev=acme/app.
	t3Req, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Identity: t3ID,
		Pairs:    []PairInput{{Permission: "repo-dev", Target: "acme/app"}},
	})
	if err != nil || t3Req.Status != RequestPending {
		t.Fatalf("t3 pending = %+v, %v", t3Req, err)
	}

	// Reload: move hermes from auto-approved to manual (user:alice), remove hermes from github-read-all/acme,
	// and remove t3 from repo-dev-acme entirely.
	next := *cfg
	next.Access = map[string]*config.AccessEntry{
		config.BuiltinPermSessions: {Principals: []string{"user:alice"}},
		config.BuiltinPermRevoke:   {Principals: []string{"user:alice"}},
		"github-read-all": {
			Clients: []string{"other"},
			None:    true,
		},
		"github-read-acme": {
			Clients: []string{"other"},
			None:    true,
		},
		"repo-dev-acme": {
			Mappings: []config.AccessEntry{
				{Clients: []string{"hermes"}, Principals: []string{"user:alice"}},
			},
		},
		"hermes-sign": {
			Clients: []string{"hermes"},
			None:    true,
		},
	}
	if err := mgr.applyConfig(mgr.core, &next, nil); err != nil {
		t.Fatalf("applyConfig: %v", err)
	}
	hermesID = admitTestPeer(t, mgr, hermesPeer)
	t3ID = admitTestPeer(t, mgr, t3Peer)

	// hermes's auto-approved grants must be revoked because hermes moved from approvers:none to user:alice.
	hermesCaps, err := mgr.Capabilities(ctx, hermesID)
	if err != nil {
		t.Fatal(err)
	}
	if len(hermesCaps.LiveGrants) != 0 {
		t.Fatalf("hermes auto grants survived move to manual mapping: %+v", hermesCaps.LiveGrants)
	}
	// hermes's standing access in-flight context must be canceled.
	if standingCtx.Err() == nil {
		t.Fatal("hermes standing access survived client removal")
	}
	if _, err := mgr.Authorize(ctx, hermesID, concPair(t, "github:contents:read", "acme/app")); err == nil {
		t.Fatal("hermes standing read still allowed after client removal")
	}

	// t3's pending request must be canceled (expired with config_changed).
	t3Status, err := mgr.core.requestStatus(ctx, t3ID, t3Req.RequestID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if t3Status.Status != RequestExpired || t3Status.TerminalReason != reasonConfigChanged.String() {
		t.Fatalf("t3 pending status after reload = %+v, want expired/config_changed", t3Status)
	}
}
