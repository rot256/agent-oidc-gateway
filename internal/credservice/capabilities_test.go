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
	alphaToken = "gwc_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQ"
	sigmaToken = "gwc_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBQ"
	otherToken = "gwc_CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCQ"
)

func multiClientCapConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := enrolled.Config(t, testConfig(), time.Now())
	cfg.Clients = map[string]config.ClientConfig{
		"alpha": {TokenHash: config.HashClientToken(alphaToken)},
		"sigma": {TokenHash: config.HashClientToken(sigmaToken)},
		"other": {TokenHash: config.HashClientToken(otherToken)},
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
		"alpha-only": {
			Description: "Alpha-only signing capability.",
			Clients:     []string{"alpha"},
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
		"alpha-sign":    {"sign:commit"},
	}
	cfg.Access = map[string]*config.AccessEntry{
		config.BuiltinPermSessions: {Principals: []string{"user:alice"}},
		config.BuiltinPermRevoke:   {Principals: []string{"user:alice"}},
		"github-read-all": {
			Clients: []string{"alpha"},
			None:    true,
		},
		"github-read-acme": {
			Clients: []string{"alpha"},
			None:    true,
		},
		"repo-dev-acme": {
			Mappings: []config.AccessEntry{
				{Clients: []string{"alpha"}, None: true},
				{Clients: []string{"sigma"}, Principals: []string{"user:alice"}},
			},
		},
		"alpha-sign": {
			Clients: []string{"alpha"},
			None:    true,
		},
	}
	return cfg
}

func enrollClientIdentity(t *testing.T, mgr *Manager, token string) (*http.Request, Identity) {
	t.Helper()
	time.Sleep(time.Nanosecond)
	req, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, token)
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
	_, alphaID := enrollClientIdentity(t, mgr, alphaToken)
	_, sigmaID := enrollClientIdentity(t, mgr, sigmaToken)
	_, otherID := enrollClientIdentity(t, mgr, otherToken)

	// 1. Capabilities discovery is filtered per client; standing github-read is grouped once (no redundant acme/*).
	alphaCaps, err := mgr.Capabilities(ctx, alphaID)
	if err != nil {
		t.Fatal(err)
	}
	var alphaCapNames []string
	for _, c := range alphaCaps.Capabilities {
		alphaCapNames = append(alphaCapNames, c.Name)
	}
	if !slices.Equal(alphaCapNames, []string{"alpha-only", "github-read", "repo-dev"}) {
		t.Fatalf("alpha capabilities = %v", alphaCapNames)
	}
	var standingNames []string
	for _, a := range alphaCaps.CapabilityAccess {
		if a.Standing {
			standingNames = append(standingNames, a.Name+" "+a.Target)
		}
	}
	if !slices.Contains(standingNames, "github-read *") || slices.Contains(standingNames, "github-read acme/*") {
		t.Fatalf("alpha standing CapabilityAccess = %v, want github-read * without redundant acme/*", standingNames)
	}

	sigmaCaps, err := mgr.Capabilities(ctx, sigmaID)
	if err != nil {
		t.Fatal(err)
	}
	var sigmaCapNames []string
	for _, c := range sigmaCaps.Capabilities {
		sigmaCapNames = append(sigmaCapNames, c.Name)
	}
	if !slices.Equal(sigmaCapNames, []string{"repo-dev"}) {
		t.Fatalf("sigma capabilities = %v, want [repo-dev]", sigmaCapNames)
	}

	otherCaps, err := mgr.Capabilities(ctx, otherID)
	if err != nil {
		t.Fatal(err)
	}
	if len(otherCaps.Capabilities) != 0 {
		t.Fatalf("other capabilities = %+v, want empty", otherCaps.Capabilities)
	}

	// 2. alpha gets repo-dev=acme/app auto-approved as one set with capability recorded and audited.
	alphaReq, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Identity: alphaID,
		Pairs:    []PairInput{{Permission: "repo-dev", Target: "acme/app"}},
	})
	if err != nil || !alphaReq.GrantedImmediately || len(alphaReq.Outcomes) != 4 {
		t.Fatalf("alpha repo-dev add = %+v, %v", alphaReq, err)
	}
	for _, o := range alphaReq.Outcomes {
		if o.Capability == nil || o.Capability.Name != "repo-dev" || o.Capability.Target != "acme/app" {
			t.Fatalf("outcome missing capability ref: %+v", o)
		}
	}
	if !strings.Contains(logBuf.String(), `"msg":"grant_auto_approved"`) || !strings.Contains(logBuf.String(), `"capability":"repo-dev"`) {
		t.Fatalf("audit log missing grant_auto_approved with capability=repo-dev:\n%s", logBuf.String())
	}

	// 3. sigma gets repo-dev=acme/app pending for alice; approval grants all 4 pairs with capability ref and audit field.
	sigmaReq, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Identity: sigmaID,
		Pairs:    []PairInput{{Permission: "repo-dev", Target: "acme/app"}},
	})
	if err != nil || sigmaReq.Status != RequestPending || len(sigmaReq.Pairs) != 4 {
		t.Fatalf("sigma repo-dev add = %+v, %v", sigmaReq, err)
	}
	view, err := mgr.ApprovePageView(ctx, sigmaReq.RequestID)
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
	approveRes, err := mgr.ApproveRequest(WithRequestNonce(WithApprovalTerms(ctx, view.Terms), view.RequestNonce), sigmaReq.RequestID, "alice", nil)
	if err != nil || len(approveRes.GrantIDs) != 4 {
		t.Fatalf("ApproveRequest = %+v, %v", approveRes, err)
	}
	if !strings.Contains(logBuf.String(), `"msg":"grant_approved"`) || !strings.Contains(logBuf.String(), `"capability":"repo-dev"`) {
		t.Fatalf("audit log missing grant_approved with capability=repo-dev:\n%s", logBuf.String())
	}

	// 4. Individual pair not covered outside capability rule is refused for sigma.
	if _, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Identity: sigmaID,
		Pairs:    []PairInput{{Permission: "sign:commit"}},
	}); err == nil {
		t.Fatal("sigma individual sign:commit unexpectedly succeeded")
	}

	// 5. other is refused for repo-dev and alpha-only without revealing other clients have them.
	for _, pair := range []PairInput{
		{Permission: "repo-dev", Target: "acme/app"},
		{Permission: "alpha-only"},
		{Permission: "github:read", Target: "acme/app"},
	} {
		_, err := mgr.RequestAccess(ctx, RequestAccessInput{Identity: otherID, Pairs: []PairInput{pair}})
		var bad *batchError
		if !errors.As(err, &bad) || len(bad.issues) != 1 || bad.issues[0].Code != errcode.InvalidPair {
			t.Fatalf("other request %+v err = %v, want invalid_pair", pair, err)
		}
		if strings.Contains(bad.issues[0].Message, "alpha") || strings.Contains(bad.issues[0].Message, "sigma") {
			t.Fatalf("refusal leaked other client name: %+v", bad.issues[0])
		}
	}

	// 6. sigma requesting alpha-only is refused as unknown capability.
	if _, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Identity: sigmaID,
		Pairs:    []PairInput{{Permission: "alpha-only"}},
	}); err == nil {
		t.Fatal("sigma alpha-only unexpectedly succeeded")
	}

	// 7. Partial release: for alpha, sign:commit is still covered by standing access,
	// whereas for sigma (no standing sign:commit) releasing sign:commit marks CapabilityAccess partial.
	if _, err := mgr.core.release(ctx, alphaID, releaseInput{
		Pairs: []releasePair{{Permission: "sign:commit"}},
	}); err != nil {
		t.Fatal(err)
	}
	capsAfterAlphaPartial, err := mgr.Capabilities(ctx, alphaID)
	if err != nil {
		t.Fatal(err)
	}
	var alphaRepoDev *CapabilityAccess
	for i := range capsAfterAlphaPartial.CapabilityAccess {
		if capsAfterAlphaPartial.CapabilityAccess[i].Name == "repo-dev" && capsAfterAlphaPartial.CapabilityAccess[i].Target == "acme/app" {
			alphaRepoDev = &capsAfterAlphaPartial.CapabilityAccess[i]
		}
	}
	if alphaRepoDev == nil || alphaRepoDev.Partial {
		t.Fatalf("expected non-partial repo-dev for alpha (standing sign:commit covers it), got %+v", capsAfterAlphaPartial.CapabilityAccess)
	}

	if _, err := mgr.core.release(ctx, sigmaID, releaseInput{
		Pairs: []releasePair{{Permission: "sign:commit"}},
	}); err != nil {
		t.Fatal(err)
	}
	sigmaAfterPartial, err := mgr.Capabilities(ctx, sigmaID)
	if err != nil {
		t.Fatal(err)
	}
	if len(sigmaAfterPartial.CapabilityAccess) != 1 || !sigmaAfterPartial.CapabilityAccess[0].Partial {
		t.Fatalf("sigma partial CapabilityAccess = %+v", sigmaAfterPartial.CapabilityAccess)
	}
	var endedPerms []string
	for _, p := range sigmaAfterPartial.CapabilityAccess[0].Pairs {
		if !p.Live {
			endedPerms = append(endedPerms, p.Permission)
		}
	}
	if !slices.Equal(endedPerms, []string{"sign:commit"}) {
		t.Fatalf("sigma ended pairs = %v, want [sign:commit]", endedPerms)
	}

	// Releasing by capability name releases all remaining pairs of repo-dev=acme/app.
	rel, err := mgr.core.release(ctx, sigmaID, releaseInput{
		Pairs: []releasePair{{Permission: "repo-dev", Target: "acme/app"}},
	})
	if err != nil || len(rel.ReleasedGrantIDs) != 3 {
		t.Fatalf("release repo-dev = %+v, %v, want 3 released grants", rel, err)
	}
	sigmaAfterRel, err := mgr.Capabilities(ctx, sigmaID)
	if err != nil {
		t.Fatal(err)
	}
	if len(sigmaAfterRel.LiveGrants) != 0 || len(sigmaAfterRel.CapabilityAccess) != 0 {
		t.Fatalf("expected no remaining grants for sigma, got grants=%d caps=%+v", len(sigmaAfterRel.LiveGrants), sigmaAfterRel.CapabilityAccess)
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
	alphaPeer, alphaID := enrollClientIdentity(t, mgr, alphaToken)
	sigmaPeer, sigmaID := enrollClientIdentity(t, mgr, sigmaToken)

	// alpha gets auto-approved repo-dev grant AND uses standing github:contents:read.
	if _, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Identity: alphaID,
		Pairs:    []PairInput{{Permission: "repo-dev", Target: "acme/app"}},
	}); err != nil {
		t.Fatal(err)
	}
	standingAuth, err := mgr.Authorize(ctx, alphaID, concPair(t, "github:contents:read", "acme/app"))
	if err != nil {
		t.Fatalf("alpha standing read: %v", err)
	}
	standingCtx, cancel := standingAuth.BindContext(context.Background())
	defer cancel()

	// sigma creates a pending request for repo-dev=acme/app.
	sigmaReq, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Identity: sigmaID,
		Pairs:    []PairInput{{Permission: "repo-dev", Target: "acme/app"}},
	})
	if err != nil || sigmaReq.Status != RequestPending {
		t.Fatalf("sigma pending = %+v, %v", sigmaReq, err)
	}

	// Reload: move alpha from auto-approved to manual (user:alice), remove alpha from github-read-all/acme,
	// and remove sigma from repo-dev-acme entirely.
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
				{Clients: []string{"alpha"}, Principals: []string{"user:alice"}},
			},
		},
		"alpha-sign": {
			Clients: []string{"alpha"},
			None:    true,
		},
	}
	if err := mgr.applyConfig(mgr.core, &next, nil); err != nil {
		t.Fatalf("applyConfig: %v", err)
	}
	alphaID = admitTestPeer(t, mgr, alphaPeer)
	sigmaID = admitTestPeer(t, mgr, sigmaPeer)

	// alpha's auto-approved grants must be revoked because alpha moved from approvers:none to user:alice.
	alphaCaps, err := mgr.Capabilities(ctx, alphaID)
	if err != nil {
		t.Fatal(err)
	}
	if len(alphaCaps.LiveGrants) != 0 {
		t.Fatalf("alpha auto grants survived move to manual mapping: %+v", alphaCaps.LiveGrants)
	}
	// alpha's standing access in-flight context must be canceled.
	if standingCtx.Err() == nil {
		t.Fatal("alpha standing access survived client removal")
	}
	if _, err := mgr.Authorize(ctx, alphaID, concPair(t, "github:contents:read", "acme/app")); err == nil {
		t.Fatal("alpha standing read still allowed after client removal")
	}

	// sigma's pending request must be canceled (expired with config_changed).
	sigmaStatus, err := mgr.core.requestStatus(ctx, sigmaID, sigmaReq.RequestID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if sigmaStatus.Status != RequestExpired || sigmaStatus.TerminalReason != reasonConfigChanged.String() {
		t.Fatalf("sigma pending status after reload = %+v, want expired/config_changed", sigmaStatus)
	}
}
