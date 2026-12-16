package credservice

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	cffake "github.com/rot256/agent-oidc-gateway/internal/testfixture/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

const standingRepo = "example/standing"

// standingConfig gives standing access to one repository, the agent's own
// branches in it, an SSH box account, commit signing, a forwarded secret and
// a Hetzner project. Nothing else is approval-free.
func standingConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := concConfig(t)
	delete(cfg.CredentialGroups, "auto-read")
	delete(cfg.Access, "auto-read")
	cfg.Hetzner.Projects = map[string]hetznerpolicy.HetznerProjectConfig{"staging": {Token: secret.New("test-key")}}
	cfg.CredentialGroups["standing"] = []string{
		"github:contents:read " + standingRepo,
		"github:issues:read " + standingRepo,
		"github:contents:write " + standingRepo + "@agent/{agent}/*",
		"github:contents:write example/push-only@agent/{agent}/*",
		"ssh:box1:agent",
		"sign:commit",
		"token:use " + concSecret,
		"hcloud:read staging",
	}
	cfg.Access["standing"] = &config.AccessEntry{None: true}
	return cfg
}

func newStandingManager(t *testing.T, cfg *config.Config, opts ...ManagerOption) (*Manager, *auditlog.Logger) {
	t.Helper()
	log := auditlog.New(discardWriter{}, 200)
	mgr, err := newTestManager(t, cfg, log, append([]ManagerOption{WithGitHubRepoResolver(githubrepo.Resolve)}, opts...)...)
	if err != nil {
		t.Fatalf("NewUnlocked: %v", err)
	}
	t.Cleanup(func() { _ = mgr.Close() })
	return mgr, log
}

type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }

// waitStandingLog waits for the audit entry recording standing access by
// group and rule for grant.
func waitStandingLog(t *testing.T, log *auditlog.Logger, grant, group, rule string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, e := range log.Tail() {
			if e.Message != "standing_access" {
				continue
			}
			attrs := map[string]string{}
			for _, a := range e.Attrs {
				attrs[a.Key] = a.Value
			}
			if attrs["grant"] == grant && attrs["group"] == group && attrs["rule"] == rule {
				return
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("no standing_access log for grant %s by %s %q", grant, group, rule)
}

// standingSSHSession returns the session ID of an SSH certificate issued to
// identity, as the SSH Baxter sees it.
func standingSSHSession(t *testing.T, mgr *Manager, identity Identity) string {
	t.Helper()
	res, err := mgr.IssueSSHCertificate(t.Context(), identity, concUserPubKey(t))
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(res.Certificate))
	if err != nil {
		t.Fatal(err)
	}
	return pub.(*ssh.Certificate).KeyId
}

func noLiveGrants(t *testing.T, mgr *Manager, identity Identity) {
	t.Helper()
	caps, err := mgr.Capabilities(t.Context(), identity)
	if err != nil || len(caps.LiveGrants) != 0 {
		t.Fatalf("standing access shows as a grant: %+v, %v", caps, err)
	}
}

func TestStandingAccessGitHubAPI(t *testing.T) {
	mgr, log := newStandingManager(t, standingConfig(t))
	identity := newTestIdentity(t, mgr)
	res, err := mgr.Authorize(t.Context(), identity, concPair(t, "github:issues:read", standingRepo))
	if err != nil {
		t.Fatalf("approval-free GitHub read without a grant: %v", err)
	}
	waitStandingLog(t, log, res.GrantID, "standing", "github:issues:read "+standingRepo)
	noLiveGrants(t, mgr, identity)
	// As on GitHub, write implies read: a write rule covers reading.
	if _, err := mgr.Authorize(t.Context(), identity, concPair(t, "github:contents:read", "example/push-only")); err != nil {
		t.Fatalf("read under a standing write rule: %v", err)
	}
	var missing *MissingGrantError
	if _, err := mgr.Authorize(t.Context(), identity, concPair(t, "github:issues:write", standingRepo)); !errors.As(err, &missing) {
		t.Fatalf("write outside the standing rules: %v", err)
	}
}

func TestStandingAccessGitAndSSH(t *testing.T) {
	mgr, log := newStandingManager(t, standingConfig(t))
	identity := newTestIdentity(t, mgr)
	session := standingSSHSession(t, mgr, identity)
	ctx := t.Context()

	fetch, err := mgr.AuthorizeSession(ctx, session, concPair(t, "github:contents:read", standingRepo))
	if err != nil {
		t.Fatalf("git fetch: %v", err)
	}
	waitStandingLog(t, log, fetch.GrantID, "standing", "github:contents:read "+standingRepo)
	if _, err := mgr.AuthorizeGitPush(ctx, session, "example", "standing"); err != nil {
		t.Fatalf("git push admission: %v", err)
	}
	own := grants.Target{Kind: grants.TargetRepoBranch, Branch: identity.BranchPrefix().String() + "topic"}
	push, err := mgr.AuthorizeGitPush(ctx, session, "example", "standing", own)
	if err != nil {
		t.Fatalf("git push to the agent's branch: %v", err)
	}
	waitStandingLog(t, log, push.GrantID, "standing", "github:contents:write "+standingRepo+"@agent/{agent}/*")
	var missing *MissingGrantError
	if _, err := mgr.AuthorizeGitPush(ctx, session, "example", "standing", grants.Target{Kind: grants.TargetRepoBranch, Branch: "main"}); !errors.As(err, &missing) {
		t.Fatalf("git push to main: %v", err)
	}

	box, err := mgr.AuthorizeSession(ctx, session, grants.Pair{Permission: "ssh:box1:agent", Target: grants.Target{Kind: grants.TargetBox, Box: "box1"}})
	if err != nil {
		t.Fatalf("ssh: %v", err)
	}
	waitStandingLog(t, log, box.GrantID, "standing", "ssh:box1:agent")
	sign, err := mgr.AuthorizeSession(ctx, session, grants.Pair{Permission: "sign:commit"})
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	waitStandingLog(t, log, sign.GrantID, "standing", "sign:commit")
	noLiveGrants(t, mgr, identity)
}

func TestStandingAccessBearers(t *testing.T) {
	mgr, log := newStandingManager(t, standingConfig(t))
	peer, identity := enrollTestPeer(t, mgr)
	ctx := forwardingContext(bearer.RequestContext(httptest.NewRequest(http.MethodGet, enrolled.Origin+"/", nil)), identity)

	tok := controlResult[bearerOutput](t, control(mgr, t.Context(), peer, http.MethodPost, routeBearers,
		`{"audience":"token/`+concSecret+`@`+concSecretDest+`"}`), http.StatusOK)
	use, err := mgr.AuthorizeToken(ctx, tok.Token, concSecretDest, nil)
	if err != nil {
		t.Fatalf("token proxy: %v", err)
	}
	waitStandingLog(t, log, use.GrantID, "standing", "token:use "+concSecret)

	hz := controlResult[bearerOutput](t, control(mgr, t.Context(), peer, http.MethodPost, routeBearers,
		`{"audience":"hetzner/staging"}`), http.StatusOK)
	project, err := mgr.AuthorizeHetznerToken(ctx, hz.Token, "staging")
	if err != nil || !slices.Contains(project.Pairs, concPair(t, "hcloud:read", "staging")) {
		t.Fatalf("Hetzner proxy: %+v, %v", project, err)
	}
	waitStandingLog(t, log, project.GrantID, "standing", "hcloud:read staging")
	noLiveGrants(t, mgr, identity)
}

func TestStandingAccessCloudflareBearer(t *testing.T) {
	fake := cffake.New(t, false)
	cfg := testConfig()
	cfg.CredentialGroups["dns"] = []string{"cloudflare:dns example.com"}
	cfg.Access["dns"] = &config.AccessEntry{None: true}
	cfg.Cloudflare = &cloudflare.Config{
		AccountID: cffake.AccountID, APIToken: secret.New(cffake.AdminToken), EgressIPs: []string{"127.0.0.1/32"},
		Scopes: map[string]cloudflare.Scope{"dns": {PermissionGroups: []string{cffake.DNSWriteID}}},
	}
	mgr, log := newStandingManager(t, cfg, WithCloudflareOptions(cloudflare.WithBaseURL(fake.BaseURL()), cloudflare.WithUpstreamCA(fake.CAPEM)))
	peer, identity := enrollTestPeer(t, mgr)
	b := controlResult[bearerOutput](t, control(mgr, t.Context(), peer, http.MethodPost, routeBearers,
		`{"audience":"cloudflare/dns@example.com"}`), http.StatusOK)
	ctx := forwardingContext(bearer.RequestContext(httptest.NewRequest(http.MethodGet, enrolled.Origin+"/", nil)), identity)
	auth, err := mgr.AuthorizeToken(ctx, b.Token, fake.Server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := auth.LoadSecret(ctx); err != nil {
		t.Fatalf("standing Cloudflare credential: %v", err)
	}
	waitStandingLog(t, log, auth.GrantID, "dns", "cloudflare:dns example.com")
	noLiveGrants(t, mgr, identity)
}

func TestStandingAccessEndsWithReloadAndIdentity(t *testing.T) {
	cfg := standingConfig(t)
	mgr, _ := newStandingManager(t, cfg)
	peer, identity := enrollTestPeer(t, mgr)
	pair := concPair(t, "github:issues:read", standingRepo)
	use, err := mgr.Authorize(t.Context(), identity, pair)
	if err != nil {
		t.Fatal(err)
	}
	inFlight, cancel := use.BindContext(context.Background())
	defer cancel()

	// A reload that keeps the rule keeps the work in flight.
	same := *cfg
	same.CredentialGroups = map[string][]string{}
	for name, rules := range cfg.CredentialGroups {
		same.CredentialGroups[name] = slices.Clone(rules)
	}
	same.CredentialGroups["unrelated"] = []string{"github:contents:read example/unrelated"}
	same.Access = map[string]*config.AccessEntry{"unrelated": {Principals: []string{"user:" + concApprover}}}
	for name, entry := range cfg.Access {
		same.Access[name] = entry
	}
	if err := mgr.applyConfig(mgr.core, &same, nil); err != nil {
		t.Fatal(err)
	}
	if inFlight.Err() != nil {
		t.Fatal("an unrelated reload ended standing access")
	}

	// Removing the rule ends standing access at once, in flight too.
	next := same
	next.CredentialGroups = map[string][]string{}
	for name, rules := range same.CredentialGroups {
		next.CredentialGroups[name] = rules
	}
	next.CredentialGroups["standing"] = slices.DeleteFunc(slices.Clone(same.CredentialGroups["standing"]), func(rule string) bool {
		return rule == "github:contents:read "+standingRepo || rule == "github:issues:read "+standingRepo
	})
	if err := mgr.applyConfig(mgr.core, &next, nil); err != nil {
		t.Fatal(err)
	}
	identity = admitTestPeer(t, mgr, peer)
	if inFlight.Err() == nil {
		t.Fatal("removing the rule left standing access in flight")
	}
	// The record was the identity's only authority, so none is left.
	if _, err := mgr.Authorize(t.Context(), identity, pair); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("access after the rule was removed: %v", err)
	}

	// Ending the identity's authority ends standing access in flight.
	box, err := mgr.Authorize(t.Context(), identity, concPair(t, "github:contents:read", "example/push-only"))
	if err != nil {
		t.Fatal(err)
	}
	boxCtx, boxCancel := box.BindContext(context.Background())
	defer boxCancel()
	if err := mgr.RevokeIdentity(t.Context(), identity.ID(), concApprover, nil); err != nil {
		t.Fatal(err)
	}
	if boxCtx.Err() == nil {
		t.Fatal("revoking the identity left standing access in flight")
	}
}

func TestAddReportsStandingAccess(t *testing.T) {
	mgr, _ := newStandingManager(t, standingConfig(t))
	peer, identity := enrollTestPeer(t, mgr)
	add := controlResult[submission](t, control(mgr, t.Context(), peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"github:contents:read","target":"`+standingRepo+`"},{"permission":"sign:commit"}]}`), http.StatusOK)
	if add.Status != RequestApproved || len(add.Pairs) != 2 {
		t.Fatalf("add of standing pairs = %+v", add)
	}
	for _, p := range add.Pairs {
		if p.Disposition != "standing" || p.Outcome != "standing" || p.GrantID != "" || p.Lifetime != "" {
			t.Fatalf("standing pair reported as a grant: %+v", p)
		}
	}
	noLiveGrants(t, mgr, identity)

	// A request-time term asks for a grant, which the rule approves at once.
	timed := controlResult[submission](t, control(mgr, t.Context(), peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"sign:commit","lifetime":"1h"}]}`), http.StatusOK)
	if timed.Status != RequestApproved || timed.Pairs[0].Disposition != "granted_now" || timed.Pairs[0].GrantID == "" {
		t.Fatalf("add with a lifetime = %+v", timed)
	}

	caps := controlResult[CapabilitiesResult](t, control(mgr, t.Context(), peer, http.MethodGet, routeCapabilities, ""), http.StatusOK)
	if !slices.Contains(caps.Standing, config.RuleSummary{Permission: "sign:commit"}) ||
		!slices.Contains(caps.Standing, config.RuleSummary{Permission: "github:contents:read", Target: standingRepo}) {
		t.Fatalf("capabilities omit standing rules: %+v", caps.Standing)
	}
	if len(caps.HetznerProjects) != 1 || !slices.Equal(caps.HetznerProjects[0].Standing, []string{"hcloud:read=staging"}) {
		t.Fatalf("capabilities omit standing Hetzner access: %+v", caps.HetznerProjects)
	}
}

func TestStandingAccessLimit(t *testing.T) {
	cfg := standingConfig(t)
	cfg.CredentialGroups["standing"] = append(cfg.CredentialGroups["standing"], "github:contents:read example/*")
	var advance atomic.Int64
	clock := func() time.Time { return time.Now().Add(time.Duration(advance.Load())) }
	mgr, _ := newStandingManager(t, cfg, WithClock(clock))
	identity := newTestIdentity(t, mgr)
	readIn := func(ctx context.Context, repo string) (*AuthorizationResult, error) {
		advance.Add(int64(time.Millisecond))
		return mgr.Authorize(ctx, identity, concPair(t, "github:contents:read", repo))
	}
	read := func(repo string) (*AuthorizationResult, error) { return readIn(t.Context(), repo) }
	uses := make([]*AuthorizationResult, maxStandingPerIdentity)
	for i := range maxStandingPerIdentity {
		var err error
		if uses[i], err = read(fmt.Sprintf("example/repo-%d", i)); err != nil {
			t.Fatalf("repository %d: %v", i, err)
		}
	}
	// Repeated use of held standing access is not limited, and makes
	// repo-0 the most recently used record.
	if _, err := read("example/repo-0"); err != nil {
		t.Fatal(err)
	}
	// At the limit, a new repository replaces the least recently used
	// record nothing is using (repo-1), not the agent's request.
	if _, err := read("example/repo-new"); err != nil {
		t.Fatalf("standing access at the limit: %v", err)
	}
	select {
	case <-uses[1].Done:
	default:
		t.Fatal("the least recently used record was not replaced")
	}
	select {
	case <-uses[0].Done:
		t.Fatal("a recently used record was replaced")
	default:
	}

	// A record in use is never replaced: with every record held, a further
	// standing use is refused.
	var releases []func()
	defer func() {
		for _, release := range releases {
			release()
		}
	}()
	for i := range maxStandingPerIdentity {
		repo := fmt.Sprintf("example/repo-%d", i)
		if i == 1 {
			repo = "example/repo-new"
		}
		ctx, endOperation := WithOperation(t.Context())
		releases = append(releases, endOperation)
		if _, err := readIn(ctx, repo); err != nil {
			t.Fatalf("%s: %v", repo, err)
		}
	}
	if _, err := read("example/one-too-many"); !errors.Is(err, ErrStandingLimit) {
		t.Fatalf("standing access with every record in use: %v", err)
	}
	// Once an operation ends, its record can be replaced.
	releases[5]()
	if _, err := read("example/one-too-many"); err != nil {
		t.Fatalf("standing access after a use ended: %v", err)
	}
}

// An agent operation holds the standing records it is authorized under until
// it has answered: newer standing uses at the limit replace other records,
// and the final check does not turn the completed operation into a denial.
func TestAgentOperationHoldsStandingRecords(t *testing.T) {
	cfg := standingConfig(t)
	cfg.CredentialGroups["standing"] = append(cfg.CredentialGroups["standing"], "github:contents:read example/*")
	mgr, _ := newStandingManager(t, cfg)
	const route = "/gw/v1/test/standing-hold"
	var auth *AuthorizationResult
	op := JSONAgentOperation(1<<10, 1<<10, func(ctx context.Context, identity Identity, _ struct{}) (struct{}, error) {
		var err error
		if auth, err = mgr.Authorize(ctx, identity, concPair(t, "github:contents:read", "example/held")); err != nil {
			return struct{}{}, err
		}
		if err := CheckAgentOperation(ctx, auth); err != nil {
			return struct{}{}, err
		}
		for i := range maxStandingPerIdentity {
			if _, err := mgr.Authorize(context.Background(), identity, concPair(t, "github:contents:read", fmt.Sprintf("example/repo-%d", i))); err != nil {
				return struct{}{}, err
			}
		}
		return struct{}{}, nil
	}, func(struct{}, error) AgentProblem { return AgentProblem{} })
	handler := mgr.AgentHandler(map[string]AgentOperation{route: op})
	peer, _ := enrolled.Request(t, handler, enrolled.Origin, enrolled.Token)
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, enrolled.Origin+route, strings.NewReader("{}"))
	r.TLS = peer.TLS
	out := httptest.NewRecorder()
	handler.ServeHTTP(out, r)
	if out.Code != http.StatusOK {
		t.Fatalf("operation under a standing record: HTTP %d: %s", out.Code, out.Body)
	}
	select {
	case <-auth.Done:
		t.Fatal("the operation's standing record was replaced while in flight")
	default:
	}
}

// TestAddTimedReadUnderWriteOnlyStandingRule adds, with a lifetime, a read
// that only an approval-free write rule covers (write implies read at use
// time). The lifetime asks for a grant, which no rule with an approver can
// give, so the single pair is refused as such, not as a batch no one can
// approve.
func TestAddTimedReadUnderWriteOnlyStandingRule(t *testing.T) {
	cfg := standingConfig(t)
	// No rule with an approver covers GitHub.
	delete(cfg.CredentialGroups, "all-github")
	delete(cfg.Access, "all-github")
	mgr, _ := newStandingManager(t, cfg)
	peer, _ := enrollTestPeer(t, mgr)
	rec := control(mgr, t.Context(), peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"github:contents:read","target":"example/push-only","lifetime":"1h"}]}`)
	var body struct {
		Error struct {
			Code  string      `json:"code"`
			Pairs []PairIssue `json:"pairs"`
		} `json:"error"`
	}
	if rec.Code != http.StatusForbidden || json.Unmarshal(rec.Body.Bytes(), &body) != nil || len(body.Error.Pairs) != 1 {
		t.Fatalf("timed read = %d %s", rec.Code, rec.Body)
	}
	issue := body.Error.Pairs[0]
	if body.Error.Code != "permission_denied" || issue.Code != errcode.PermissionDenied || strings.Contains(issue.Message+issue.Suggestion, "batch") || strings.Contains(issue.Suggestion, "separately") {
		t.Fatalf("timed read refused as %+v", body.Error)
	}
	for _, want := range []string{"--lifetime", "standing"} {
		if !strings.Contains(issue.Message+" "+issue.Suggestion, want) {
			t.Errorf("refusal %+v does not mention %q", issue, want)
		}
	}
}
