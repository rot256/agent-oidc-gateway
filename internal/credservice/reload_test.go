package credservice

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"filippo.io/age"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
	cffake "github.com/rot256/agent-oidc-gateway/internal/testfixture/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

type observedIdentity struct {
	age.Identity
	wiped bool
}

func (id *observedIdentity) Wipe() {
	id.Identity.(interface{ Wipe() }).Wipe()
	id.wiped = true
}

type observedPassphraseProvider struct {
	config.PassphraseIdentityProvider
	current *observedIdentity
}

func (p *observedPassphraseProvider) Identities(in config.UnlockInput) ([]age.Identity, error) {
	ids, err := p.PassphraseIdentityProvider.Identities(in)
	if err != nil {
		return nil, err
	}
	p.current = &observedIdentity{Identity: ids[0]}
	return []age.Identity{p.current}, nil
}

func TestCloseReleasesIdentityInputsAndWipesRetainedIdentity(t *testing.T) {
	fx := newLockedTestFixture(t)
	raw := agekey.NewX25519(t).String()
	for _, locked := range []bool{false, true} {
		opts := fx.loadOptions(true)
		observed := &observedPassphraseProvider{}
		opts.Providers = append(opts.Providers[:1:1], observed, config.RawIdentityProvider{Identity: raw})
		opts.AgeIdentities = []string{raw}
		mgr, err := NewManager(fx.encYAML, opts, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !locked {
			if err := mgr.Unlock(context.Background(), config.UnlockInput{Passphrase: fx.passphrase}); err != nil {
				t.Fatal(err)
			}
			if observed.current == nil || observed.current.wiped {
				t.Fatal("successful unlock did not retain the interactive identity")
			}
		}
		if err := mgr.Close(); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(mgr.loadOpts, config.LoadOptions{}) || mgr.encryptedYAML != nil {
			t.Fatal("closed manager retained identity or encrypted config inputs")
		}
		if !locked && !observed.current.wiped {
			t.Fatal("close did not wipe the retained identity")
		}
	}
}

func reloadTestCore(t *testing.T, cfg *config.Config, opts ...ManagerOption) (*Manager, *memoryCore) {
	t.Helper()
	cfg.Clients = map[string]config.ClientConfig{"agent": {TokenHash: config.HashClientToken("gwc_reload_test")}}
	mgr, err := NewUnlocked(cfg, auditlog.New(io.Discard, 20), opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Close() })
	return mgr, mgr.core
}

func TestAWSReloadRetiresHandlerWhilePreservingUnchangedTemplateGrant(t *testing.T) {
	cfg := testConfig()
	cfg.CredentialGroups = map[string][]string{"aws": {"aws:assume read"}}
	cfg.Access = map[string]*config.AccessEntry{"aws": {None: true}}
	cfg.AWS.Templates = map[string]aws.Template{"read": {RoleARN: "arn:aws:iam::123456789012:role/read", SessionPolicy: "{}"}}
	mgr, core := reloadTestCore(t, cfg)
	grant, err := mgr.RequestAccess(context.Background(), RequestAccessInput{Client: "agent", Pairs: []PairInput{
		{Permission: "aws:assume", Target: "read"},
	}})
	if err != nil || len(grant.Tokens) != 1 {
		t.Fatalf("AWS grant: %v", err)
	}
	token := grant.Tokens[0].Token
	old := core.awsCredentials
	if _, ok := core.authorizeAWSTokenFor(old, token, "read"); !ok {
		t.Fatal("original handler could not redeem token")
	}
	next := *cfg
	next.AWS.Templates = map[string]aws.Template{"read": cfg.AWS.Templates["read"], "new": {RoleARN: "arn:aws:iam::123456789012:role/new", SessionPolicy: "{}"}}
	if err := mgr.applyConfig(core, &next, nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := core.authorizeAWSTokenFor(old, token, "read"); ok {
		t.Fatal("retired handler redeemed AWS token")
	}
	if _, ok := core.authorizeAWSTokenFor(core.awsCredentials, token, "read"); !ok {
		t.Fatal("replacement handler lost the unchanged template's token")
	}
}

func TestAWSReloadRevokesGrantWhenSourceIPsOrAgentModeChanges(t *testing.T) {
	cfg := testConfig()
	cfg.CredentialGroups = map[string][]string{
		"aws-auto":   {"aws:assume locked", "aws:assume keep"},
		"aws-manual": {"aws:assume pending"},
	}
	cfg.Access = map[string]*config.AccessEntry{
		"aws-auto":   {None: true},
		"aws-manual": {Principals: []string{"user:alice"}},
	}
	cfg.AWS.Templates = map[string]aws.Template{
		"locked":  {RoleARN: "arn:aws:iam::123456789012:role/locked", SessionPolicy: "{}", SourceIPs: []string{"93.184.216.0/24"}},
		"keep":    {RoleARN: "arn:aws:iam::123456789012:role/keep", SessionPolicy: "{}", SourceIPs: []string{"1.1.1.0/24"}},
		"pending": {RoleARN: "arn:aws:iam::123456789012:role/pending", SessionPolicy: "{}", SourceIPs: []string{"93.184.216.0/24"}},
	}
	mgr, core := reloadTestCore(t, cfg)
	ctx := context.Background()

	res, err := mgr.RequestAccess(ctx, RequestAccessInput{Client: "agent", Pairs: []PairInput{
		{Permission: "aws:assume", Target: "locked"},
		{Permission: "aws:assume", Target: "keep"},
		{Permission: "aws:assume", Target: "pending"},
	}})
	if err != nil || len(res.Tokens) != 2 || res.RequestID == "" {
		t.Fatalf("initial AWS request: %+v, %v", res, err)
	}
	byTarget := map[string]string{}
	for _, tok := range res.Tokens {
		byTarget[tok.AWSTarget] = tok.Token
	}

	// Change source_ips on "locked" and toggle source_ip_from_agent on "pending"; leave "keep" unchanged.
	next := *cfg
	next.AWS.Templates = maps.Clone(cfg.AWS.Templates)
	locked := next.AWS.Templates["locked"]
	locked.SourceIPs = []string{"93.184.216.0/25"}
	next.AWS.Templates["locked"] = locked
	pend := next.AWS.Templates["pending"]
	pend.SourceIPFromAgent = true
	next.AWS.Templates["pending"] = pend

	if err := mgr.applyConfig(core, &next, nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := core.authorizeAWSTokenFor(core.awsCredentials, byTarget["locked"], "locked"); ok {
		t.Fatal("grant survived source_ips change on its template")
	}
	if _, ok := core.authorizeAWSTokenFor(core.awsCredentials, byTarget["keep"], "keep"); !ok {
		t.Fatal("unchanged template grant was revoked by unrelated source_ips change")
	}
	status, err := mgr.AccessStatus(ctx, AccessStatusInput{Client: "agent", SessionKey: res.SessionKey, RequestID: res.RequestID})
	if err != nil || status.Status != RequestExpired {
		t.Fatalf("pending request was not expired on source_ip_from_agent change: %+v, %v", status, err)
	}
}

func TestAWSAgentSourceIPApprovalTermsDigest(t *testing.T) {
	cfg := testConfig()
	cfg.CredentialGroups = map[string][]string{"aws": {"aws:assume role"}}
	cfg.Access = map[string]*config.AccessEntry{"aws": {Principals: []string{"user:alice"}}}
	cfg.AWS.Templates = map[string]aws.Template{
		"role": {
			RoleARN:           "arn:aws:iam::123456789012:role/role",
			SessionPolicy:     "{}",
			SourceIPs:         []string{"93.184.216.0/24"},
			SourceIPFromAgent: true,
		},
	}
	mgr, core := reloadTestCore(t, cfg)
	ctx := context.Background()

	reqA, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Client: "agent",
		Pairs:  []PairInput{{Permission: "aws:assume", Target: "role", SourceIP: "93.184.216.34"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	reqB, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Client: "agent",
		Pairs:  []PairInput{{Permission: "aws:assume", Target: "role", SourceIP: "93.184.216.35"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	viewA, err := mgr.ApprovePageView(ctx, reqA.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	if len(viewA.PairViews) != 1 || !viewA.PairViews[0].AWSIPLocked || !slices.Equal(viewA.PairViews[0].AWSSourceIPs, []string{"93.184.216.0/24"}) || viewA.PairViews[0].AWSSourceIP != "93.184.216.34" {
		t.Fatalf("unexpected ApprovePageView for agent IP: %+v", viewA.PairViews)
	}

	// Same request ID with a different source_ip must produce a different digest.
	core.mu.RLock()
	specsA := core.approvalSpecsLocked(core.pendingByHash[sha256.Sum256([]byte(reqA.RequestID))])
	specsB := core.approvalSpecsLocked(core.pendingByHash[sha256.Sum256([]byte(reqB.RequestID))])
	core.mu.RUnlock()
	if approvalTerms(reqA.RequestID, specsA) == approvalTerms(reqA.RequestID, specsB) {
		t.Fatal("approvalTerms digest did not change when source_ip changed")
	}

	// Submitting wrong terms fails with ErrApprovalTermsChanged; matching terms succeeds and stores the IP on the lease.
	if _, err := mgr.ApproveRequest(WithApprovalTerms(ctx, approvalTerms(reqA.RequestID, specsB)), reqA.RequestID, "alice", nil); !errors.Is(err, ErrApprovalTermsChanged) {
		t.Fatalf("mismatched source_ip terms error = %v, want ErrApprovalTermsChanged", err)
	}
	approved, err := mgr.ApproveRequest(WithApprovalTerms(ctx, viewA.Terms), reqA.RequestID, "alice", nil)
	if err != nil {
		t.Fatalf("approve with matching terms: %v", err)
	}
	core.mu.RLock()
	g := core.sessionsByID[reqA.SessionID].grants[approved.GrantID]
	boundIP := g.awsLease.SourceIP
	core.mu.RUnlock()
	if boundIP != "93.184.216.34" {
		t.Fatalf("approved grant lease SourceIP = %q, want 93.184.216.34", boundIP)
	}
}

func TestAWSAutoApproveRejectsAgentSourceIPWithoutCeiling(t *testing.T) {
	cfg := testConfig()
	cfg.CredentialGroups = map[string][]string{
		"aws-auto":   {"aws:assume agent-only"},
		"aws-manual": {"aws:assume manual-agent"},
	}
	cfg.Access = map[string]*config.AccessEntry{
		"aws-auto":   {None: true},
		"aws-manual": {Principals: []string{"user:alice"}},
	}
	cfg.AWS.Templates = map[string]aws.Template{
		"agent-only":   {RoleARN: "arn:aws:iam::123456789012:role/agent-only", SessionPolicy: "{}", SourceIPFromAgent: true},
		"manual-agent": {RoleARN: "arn:aws:iam::123456789012:role/manual-agent", SessionPolicy: "{}", SourceIPFromAgent: true},
	}
	mgr, core := reloadTestCore(t, cfg)
	ctx := context.Background()

	// Auto-approved request without operator ceiling must be rejected without creating a session.
	if _, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Client: "agent",
		Pairs:  []PairInput{{Permission: "aws:assume", Target: "agent-only", SourceIP: "93.184.216.34"}},
	}); err == nil || !strings.Contains(err.Error(), "source_ips") {
		t.Fatalf("expected clear error rejecting auto-approved agent-only template, got %v", err)
	}
	core.mu.RLock()
	sessions := len(core.sessionsByID)
	core.mu.RUnlock()
	if sessions != 0 {
		t.Fatalf("rejected auto-approve request leaked %d session(s)", sessions)
	}

	// Human-approved request for a source_ip_from_agent template without ceiling must succeed.
	req, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Client: "agent",
		Pairs:  []PairInput{{Permission: "aws:assume", Target: "manual-agent", SourceIP: "93.184.216.34"}},
	})
	if err != nil || req.Status != RequestPending {
		t.Fatalf("human-approved agent-only request failed: %+v, %v", req, err)
	}
	view, err := mgr.ApprovePageView(ctx, req.RequestID)
	if err != nil || len(view.PairViews) != 1 || !view.PairViews[0].AWSIPLocked || len(view.PairViews[0].AWSSourceIPs) != 0 || view.PairViews[0].AWSSourceIP != "93.184.216.34" {
		t.Fatalf("ApprovePageView for human-approved agent-only: %+v, %v", view, err)
	}
}

func TestCloudflareDeferredMintSurvivesTokenRotation(t *testing.T) {
	fake := cffake.New(t, false)
	cfg := testConfig()
	cfg.CredentialGroups = map[string][]string{"cf": {"cloudflare:workers account"}}
	cfg.Access = map[string]*config.AccessEntry{"cf": {None: true}}
	cfg.Cloudflare = &cloudflare.Config{
		AccountID: cffake.AccountID, APIToken: cffake.AdminToken, EgressIPs: []string{"127.0.0.1"},
		Scopes: map[string]cloudflare.Scope{"workers": {PermissionGroups: []string{cffake.WorkersID}}},
	}
	mgr, core := reloadTestCore(t, cfg, WithCloudflareOptions(cloudflare.WithBaseURL(fake.BaseURL()), cloudflare.WithUpstreamCA(fake.CAPEM)))
	ctx := t.Context()
	pair := PairInput{Permission: "cloudflare:workers", Target: "account"}
	var jobs []deferredMint
	var created []*grantState
	grant, err := core.requestAccess(ctx, RequestAccessInput{Client: "agent", Pairs: []PairInput{pair}}, &jobs, &created)
	if err != nil || len(jobs) != 1 || len(grant.Tokens) != 1 {
		t.Fatalf("reserve Cloudflare token: %v, %d deferred jobs", err, len(jobs))
	}
	replacement, err := mgr.RotateToken("agent", "", grant.SessionKey, pair)
	if err != nil {
		t.Fatal(err)
	}
	if failures := core.runDeferredMints(ctx, jobs); len(failures) != 0 {
		t.Fatalf("rotated token's grant was reported as ended: %v", failures)
	}
	auth, err := mgr.AuthorizeToken(ctx, replacement.Token, replacement.Destination)
	if err != nil || auth.SecretValue == "" {
		t.Fatalf("replacement token cannot use the minted Cloudflare credential: %v", err)
	}
}

func TestCloudflareReloadRetiresManagerAndKeepsUnchangedScope(t *testing.T) {
	fake := cffake.New(t, false)
	cfg := testConfig()
	cfg.CredentialGroups = map[string][]string{"cf": {"cloudflare:workers account"}}
	cfg.Access = map[string]*config.AccessEntry{"cf": {None: true}}
	cfg.Cloudflare = &cloudflare.Config{
		AccountID: cffake.AccountID, APIToken: cffake.AdminToken, EgressIPs: []string{"127.0.0.1"},
		Scopes: map[string]cloudflare.Scope{"workers": {PermissionGroups: []string{cffake.WorkersID}}},
	}
	mgr, core := reloadTestCore(t, cfg, WithCloudflareOptions(cloudflare.WithBaseURL(fake.BaseURL()), cloudflare.WithUpstreamCA(fake.CAPEM)))
	ctx := context.Background()
	grant, err := mgr.RequestAccess(ctx, RequestAccessInput{Client: "agent", Pairs: []PairInput{
		{Permission: "cloudflare:workers", Target: "account"},
	}})
	if err != nil || len(grant.Tokens) != 1 {
		t.Fatalf("Cloudflare grant: %v", err)
	}
	before, err := mgr.AuthorizeToken(ctx, grant.Tokens[0].Token, grant.Tokens[0].Destination)
	if err != nil {
		t.Fatal(err)
	}
	core.mu.Lock()
	g := core.sessionsByID[grant.SessionID].grants[grant.GrantID]
	_, job, err := core.issueTokenLocked(core.sessionsByID[grant.SessionID], g, g.pairs[0])
	core.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}

	next := *cfg
	cloud := *cfg.Cloudflare
	next.Cloudflare = &cloud
	cloud.Scopes = map[string]cloudflare.Scope{
		"workers": cfg.Cloudflare.Scopes["workers"],
		"dns":     {PermissionGroups: []string{cffake.DNSWriteID}},
	}
	if err := mgr.applyConfig(core, &next, nil); err != nil {
		t.Fatal(err)
	}
	if core.cf == job.cf {
		t.Fatal("Cloudflare manager was not replaced")
	}
	if failures := core.runDeferredMints(ctx, []deferredMint{job}); len(failures) != 0 {
		t.Fatalf("retired mint removed a surviving pair: %v", failures)
	}
	after, err := mgr.AuthorizeToken(ctx, grant.Tokens[0].Token, grant.Tokens[0].Destination)
	if err != nil || after.SecretValue == before.SecretValue {
		t.Fatalf("replacement manager did not mint an updated upstream credential: %v", err)
	}
	if deletes, _ := fake.Counts(); deletes == 0 {
		t.Fatal("retired manager did not remove the previous upstream credential")
	}
}

func TestReloadRejectsSSHListenerAndGitUpstreamChanges(t *testing.T) {
	cfg := testConfig()
	cfg.SSH.Addr = "127.0.0.1:2222"
	for _, tc := range []struct {
		field string
		edit  func(*config.Config)
	}{
		{"SSH listener", func(next *config.Config) { next.SSH.Addr = "127.0.0.1:2223" }},
		{"SSH listener", func(next *config.Config) { next.SSH.CAKey = "changed" }},
		{"github.ssh_upstream_addr", func(next *config.Config) { next.GitHub.SSHUpstreamAddr = "example.net:22" }},
	} {
		next := *cfg
		tc.edit(&next)
		if err := checkRestartFields(cfg, &next); err == nil || !strings.Contains(err.Error(), tc.field) {
			t.Fatalf("restart-required %s: %v", tc.field, err)
		}
	}
}

func TestDormantGatewayTokenLosesApprovalOnReload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := testConfig()
		cfg.Access["secrets"] = &config.AccessEntry{None: true}
		mgr, core := reloadTestCore(t, cfg, WithGitHubRepoResolver(githubrepo.Resolve))
		ctx := t.Context()
		r, err := mgr.RequestAccess(ctx, RequestAccessInput{Client: "agent", Pairs: []PairInput{
			{Permission: "token:use", Target: "https://api.openai.com", Lifetime: "1m"},
			{Permission: "github:read", Target: "acme/keep", Lifetime: "never"},
		}})
		if err != nil || len(r.Tokens) != 1 {
			t.Fatalf("request: %+v, %v", r, err)
		}
		approveRequest(t, mgr, r.RequestID)
		time.Sleep(time.Minute)
		if _, err := mgr.Capabilities(ctx, "agent", r.SessionKey); err != nil {
			t.Fatal(err)
		}
		next := *cfg
		next.Access = maps.Clone(cfg.Access)
		delete(next.Access, "secrets")
		if err := mgr.applyConfig(core, &next, nil); err != nil {
			t.Fatal(err)
		}
		if err := mgr.applyConfig(core, cfg, nil); err != nil {
			t.Fatal(err)
		}
		reissue, err := mgr.RequestAccess(ctx, RequestAccessInput{Client: "agent", SessionKey: r.SessionKey, Pairs: []PairInput{
			{Permission: "token:use", Target: "https://api.openai.com", Lifetime: "1m"},
		}})
		if err != nil || len(reissue.Tokens) != 1 || reissue.Tokens[0].Token == r.Tokens[0].Token {
			t.Fatalf("reload did not discard old dormant handle: %+v, %v", reissue, err)
		}
	})
}

func TestReloadKeepsDormantTokenForUnchangedHetznerProject(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := testConfig()
		cfg.CredentialGroups["hetzner"] = []string{"hcloud:read *"}
		cfg.Access["hetzner"] = &config.AccessEntry{None: true}
		cfg.Hetzner.Projects = map[string]hetznerpolicy.HetznerProjectConfig{
			"one": {Token: "one"}, "two": {Token: "two"},
		}
		mgr, core := reloadTestCore(t, cfg, WithGitHubRepoResolver(githubrepo.Resolve))
		ctx := t.Context()
		pairs := []PairInput{{Permission: "hcloud:read", Target: "one", Lifetime: "1m"}, {Permission: "hcloud:read", Target: "two", Lifetime: "1m"}}
		r, err := mgr.RequestAccess(ctx, RequestAccessInput{Client: "agent", Pairs: append(slices.Clone(pairs), PairInput{Permission: "github:read", Target: "acme/keep", Lifetime: "never"})})
		if err != nil || len(r.Tokens) != 2 {
			t.Fatalf("request: %+v, %v", r, err)
		}
		approveRequest(t, mgr, r.RequestID)
		time.Sleep(time.Minute)
		next := *cfg
		next.Hetzner.Projects = maps.Clone(cfg.Hetzner.Projects)
		next.Hetzner.Projects["two"] = hetznerpolicy.HetznerProjectConfig{Token: "replacement"}
		if err := mgr.applyConfig(core, &next, nil); err != nil {
			t.Fatal(err)
		}
		out, err := mgr.RequestAccess(ctx, RequestAccessInput{Client: "agent", SessionKey: r.SessionKey, Pairs: pairs})
		if err != nil || len(out.Tokens) != 1 || len(out.ReusedTokens) != 1 || out.ReusedTokens[0].Destination != "/hcloud/one/v1" {
			t.Fatalf("expected to retain only the unchanged project's handle: %+v, %v", out, err)
		}
	})
}

// openAIWithHeader returns cfg with the openai secret's injection header
// replaced, as a real reload of the same change would produce.
func openAIWithHeader(cfg *config.Config, header string) *config.Config {
	next := *cfg
	next.Secrets = maps.Clone(cfg.Secrets)
	sec := next.Secrets["openai"]
	sec.Inject.Header = header
	next.Secrets["openai"] = sec
	return &next
}

// approvedOpenAIToken requests the openai pair, approves it as a human and
// returns its handle from AccessStatus.
func approvedOpenAIToken(t *testing.T, mgr *Manager, sessionKey string) (string, string) {
	t.Helper()
	ctx := t.Context()
	r, err := mgr.RequestAccess(ctx, RequestAccessInput{Client: "agent", SessionKey: sessionKey, Pairs: []PairInput{
		{Permission: "token:use", Target: "https://api.openai.com", Lifetime: "1h"},
	}})
	if err != nil || r.Status != RequestPending {
		t.Fatalf("request: %+v, %v", r, err)
	}
	if sessionKey == "" {
		sessionKey = r.SessionKey
	}
	approveRequest(t, mgr, r.RequestID)
	st, err := mgr.AccessStatus(ctx, AccessStatusInput{Client: "agent", SessionKey: sessionKey, RequestID: r.RequestID})
	if err != nil || st.Status != RequestApproved || len(st.Tokens) != 1 {
		t.Fatalf("access status: %+v, %v", st, err)
	}
	return sessionKey, st.Tokens[0].Token
}

func TestReloadForwardingChangeRequiresFreshHumanApproval(t *testing.T) {
	cfg := testConfig()
	mgr, core := reloadTestCore(t, cfg, WithGitHubRepoResolver(githubrepo.Resolve))
	ctx := t.Context()
	session, oldToken := approvedOpenAIToken(t, mgr, "")
	if _, err := mgr.AuthorizeToken(ctx, oldToken, "https://api.openai.com"); err != nil {
		t.Fatalf("approved handle must authorize: %v", err)
	}

	if err := mgr.applyConfig(core, openAIWithHeader(cfg, "X-Api-Key: {}"), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.AuthorizeToken(ctx, oldToken, "https://api.openai.com"); err == nil {
		t.Fatal("handle must stop authorizing after its injection header changed")
	}
	if err := mgr.applyConfig(core, cfg, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.AuthorizeToken(ctx, oldToken, "https://api.openai.com"); err == nil {
		t.Fatal("restoring the header must not revive the withdrawn handle")
	}

	_, newToken := approvedOpenAIToken(t, mgr, session)
	if newToken == oldToken {
		t.Fatal("reapproval after change and restore must issue a fresh handle")
	}
	if _, err := mgr.AuthorizeToken(ctx, newToken, "https://api.openai.com"); err != nil {
		t.Fatalf("reapproved handle must authorize: %v", err)
	}
	if _, err := mgr.AuthorizeToken(ctx, oldToken, "https://api.openai.com"); err == nil {
		t.Fatal("old handle must stay rejected after reapproval")
	}
}

func TestReloadSecretValueRotationKeepsHandle(t *testing.T) {
	cfg := testConfig()
	mgr, core := reloadTestCore(t, cfg, WithGitHubRepoResolver(githubrepo.Resolve))
	ctx := t.Context()
	_, token := approvedOpenAIToken(t, mgr, "")

	next := *cfg
	next.Secrets = maps.Clone(cfg.Secrets)
	sec := next.Secrets["openai"]
	sec.Value = "sk-rotated"
	next.Secrets["openai"] = sec
	if err := mgr.applyConfig(core, &next, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.AuthorizeToken(ctx, token, "https://api.openai.com"); err != nil {
		t.Fatalf("value rotation must keep the existing handle: %v", err)
	}
}

func TestReloadForwardingChangeExpiresPendingRequest(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*secretpolicy.SecretConfig)
	}{
		{"inject header", func(s *secretpolicy.SecretConfig) { s.Inject.Header = "X-Api-Key: {}" }},
		{"upgrade", func(s *secretpolicy.SecretConfig) { s.Upgrade = true }},
		{"upstream CA", func(s *secretpolicy.SecretConfig) { s.UpstreamCA = "test-upstream-ca" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig()
			mgr, core := reloadTestCore(t, cfg, WithGitHubRepoResolver(githubrepo.Resolve))
			ctx := t.Context()
			r, err := mgr.RequestAccess(ctx, RequestAccessInput{Client: "agent", Pairs: []PairInput{
				{Permission: "token:use", Target: "https://api.openai.com", Lifetime: "1h"},
			}})
			if err != nil || r.Status != RequestPending {
				t.Fatalf("request: %+v, %v", r, err)
			}
			next := *cfg
			next.Secrets = maps.Clone(cfg.Secrets)
			sec := next.Secrets["openai"]
			tc.edit(&sec)
			next.Secrets["openai"] = sec
			if err := mgr.applyConfig(core, &next, nil); err != nil {
				t.Fatal(err)
			}
			st, err := mgr.AccessStatus(ctx, AccessStatusInput{Client: "agent", SessionKey: r.SessionKey, RequestID: r.RequestID})
			if err != nil || st.Status != RequestExpired {
				t.Fatalf("pending request must end when its backing changes: %+v, %v", st, err)
			}
		})
	}
}

func TestAWSReloadCeilingTighteningRevokesLivePendingAndDormant(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := testConfig()
		cfg.CredentialGroups["aws-agent"] = []string{"aws:assume role"}
		cfg.CredentialGroups["aws-pend"] = []string{"aws:assume role"}
		cfg.Access["aws-agent"] = &config.AccessEntry{None: true}
		cfg.Access["aws-pend"] = &config.AccessEntry{Principals: []string{"user:alice"}}
		cfg.AWS.Templates = map[string]aws.Template{
			"role": {
				RoleARN:           "arn:aws:iam::123456789012:role/role",
				SessionPolicy:     "{}",
				SourceIPs:         []string{"93.184.216.0/24"},
				SourceIPFromAgent: true,
			},
			"pend": {
				RoleARN:           "arn:aws:iam::123456789012:role/pend",
				SessionPolicy:     "{}",
				SourceIPs:         []string{"93.184.216.0/24"},
				SourceIPFromAgent: true,
			},
		}
		cfg.CredentialGroups["aws-pend-only"] = []string{"aws:assume pend"}
		cfg.Access["aws-pend-only"] = &config.AccessEntry{Principals: []string{"user:alice"}}

		mgr, core := reloadTestCore(t, cfg)
		ctx := t.Context()

		approveAsAlice := func(reqID string) {
			t.Helper()
			view, err := mgr.ApprovePageView(ctx, reqID)
			if err != nil {
				t.Fatalf("ApprovePageView: %v", err)
			}
			if _, err := mgr.ApproveRequest(WithApprovalTerms(ctx, view.Terms), reqID, "alice", nil); err != nil {
				t.Fatalf("ApproveRequest(alice): %v", err)
			}
		}

		// 1. Live grant (.34, never), short auto grant (.35, 1m -> becomes dormant),
		// and short human-approved grant (.37, 1m -> becomes dormant).
		r1, err := mgr.RequestAccess(ctx, RequestAccessInput{
			Client: "agent",
			Pairs: []PairInput{
				{Permission: "aws:assume", Target: "role", SourceIP: "93.184.216.34", Lifetime: "never"},
			},
		})
		if err != nil || len(r1.Tokens) != 1 {
			t.Fatalf("live grant: %+v, %v", r1, err)
		}
		rDormant, err := mgr.RequestAccess(ctx, RequestAccessInput{
			Client:     "agent",
			SessionKey: r1.SessionKey,
			Pairs:      []PairInput{{Permission: "aws:assume", Target: "role", SourceIP: "93.184.216.35", Lifetime: "1m"}},
		})
		if err != nil || len(rDormant.Tokens) != 1 {
			t.Fatalf("short grant: %+v, %v", rDormant, err)
		}
		rHumanDormant, err := mgr.RequestAccess(ctx, RequestAccessInput{
			Client:     "agent",
			SessionKey: r1.SessionKey,
			Pairs:      []PairInput{{Permission: "aws:assume", Target: "pend", SourceIP: "93.184.216.37", Lifetime: "1m"}},
		})
		if err != nil || rHumanDormant.Status != RequestPending {
			t.Fatalf("short human grant: %+v, %v", rHumanDormant, err)
		}
		approveAsAlice(rHumanDormant.RequestID)
		stHumanDormant, err := mgr.AccessStatus(ctx, AccessStatusInput{Client: "agent", SessionKey: r1.SessionKey, RequestID: rHumanDormant.RequestID})
		if err != nil || len(stHumanDormant.Tokens) != 1 {
			t.Fatalf("short human status: %+v, %v", stHumanDormant, err)
		}
		// Advance clock past 1m so .35 and .37 expire into dormant handles while .34 stays live.
		time.Sleep(time.Minute)
		if _, err := mgr.Capabilities(ctx, "agent", r1.SessionKey); err != nil {
			t.Fatal(err)
		}
		// 2. Pending request (.36) on a template whose ceiling will also tighten.
		rPend, err := mgr.RequestAccess(ctx, RequestAccessInput{
			Client:     "agent",
			SessionKey: r1.SessionKey,
			Pairs:      []PairInput{{Permission: "aws:assume", Target: "pend", SourceIP: "93.184.216.36"}},
		})
		if err != nil || rPend.Status != RequestPending {
			t.Fatalf("pending request: %+v, %v", rPend, err)
		}

		// Tighten both ceilings from /24 to /25 — all four IPs (.34, .35, .36, .37) remain inside /25!
		next := *cfg
		next.AWS.Templates = maps.Clone(cfg.AWS.Templates)
		roleT := next.AWS.Templates["role"]
		roleT.SourceIPs = []string{"93.184.216.0/25"}
		next.AWS.Templates["role"] = roleT
		pendT := next.AWS.Templates["pend"]
		pendT.SourceIPs = []string{"93.184.216.0/25"}
		next.AWS.Templates["pend"] = pendT
		if err := mgr.applyConfig(core, &next, nil); err != nil {
			t.Fatal(err)
		}

		// Live grant (.34) must be revoked.
		if _, ok := core.authorizeAWSTokenFor(core.awsCredentials, r1.Tokens[0].Token, "role"); ok {
			t.Fatal("live grant survived ceiling tightening")
		}
		// Pending request (.36) must become terminal.
		stPend, err := mgr.AccessStatus(ctx, AccessStatusInput{Client: "agent", SessionKey: r1.SessionKey, RequestID: rPend.RequestID})
		if err != nil || stPend.Status != RequestExpired {
			t.Fatalf("pending request survived ceiling tightening: %+v, %v", stPend, err)
		}
		// Auto dormant handle (.35) must be discarded so re-requesting mints a fresh token.
		reissue, err := mgr.RequestAccess(ctx, RequestAccessInput{
			Client:     "agent",
			SessionKey: r1.SessionKey,
			Pairs:      []PairInput{{Permission: "aws:assume", Target: "role", SourceIP: "93.184.216.35", Lifetime: "1m"}},
		})
		if err != nil || len(reissue.Tokens) != 1 || reissue.Tokens[0].Token == rDormant.Tokens[0].Token || len(reissue.ReusedTokens) != 0 {
			t.Fatalf("dormant handle was not discarded on ceiling tightening: %+v, %v", reissue, err)
		}
		// Human dormant handle (.37) must also be discarded so human reapproval mints a fresh token.
		rHumanReapprove, err := mgr.RequestAccess(ctx, RequestAccessInput{
			Client:     "agent",
			SessionKey: r1.SessionKey,
			Pairs:      []PairInput{{Permission: "aws:assume", Target: "pend", SourceIP: "93.184.216.37", Lifetime: "1m"}},
		})
		if err != nil || rHumanReapprove.Status != RequestPending {
			t.Fatalf("human reapproval request: %+v, %v", rHumanReapprove, err)
		}
		approveAsAlice(rHumanReapprove.RequestID)
		stHumanReapprove, err := mgr.AccessStatus(ctx, AccessStatusInput{Client: "agent", SessionKey: r1.SessionKey, RequestID: rHumanReapprove.RequestID})
		if err != nil || len(stHumanReapprove.Tokens) != 1 || stHumanReapprove.Tokens[0].Token == stHumanDormant.Tokens[0].Token || len(stHumanReapprove.ReusedTokens) != 0 {
			t.Fatalf("human reapproval reused discarded dormant handle: %+v, %v", stHumanReapprove, err)
		}
	})
}

func TestAWSReloadPureCIDRReorderPreservesAuthority(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := testConfig()
		cfg.CredentialGroups["aws-auto"] = []string{"aws:assume live", "aws:assume dormant"}
		cfg.CredentialGroups["aws-manual"] = []string{"aws:assume pend"}
		cfg.Access["aws-auto"] = &config.AccessEntry{None: true}
		cfg.Access["aws-manual"] = &config.AccessEntry{Principals: []string{"user:alice"}}
		cidrsA := []string{"93.184.216.0/24", "2606:2800:220::/48"}
		cidrsReordered := []string{"2606:2800:220::/48", "93.184.216.0/24"}
		cfg.AWS.Templates = map[string]aws.Template{
			"live":    {RoleARN: "arn:aws:iam::123456789012:role/live", SessionPolicy: "{}", SourceIPs: cidrsA},
			"dormant": {RoleARN: "arn:aws:iam::123456789012:role/dormant", SessionPolicy: "{}", SourceIPs: cidrsA},
			"pend":    {RoleARN: "arn:aws:iam::123456789012:role/pend", SessionPolicy: "{}", SourceIPs: cidrsA},
		}
		mgr, core := reloadTestCore(t, cfg)
		ctx := t.Context()

		r, err := mgr.RequestAccess(ctx, RequestAccessInput{
			Client: "agent",
			Pairs: []PairInput{
				{Permission: "aws:assume", Target: "live", Lifetime: "never"},
				{Permission: "aws:assume", Target: "dormant", Lifetime: "1m"},
			},
		})
		if err != nil || len(r.Tokens) != 2 {
			t.Fatalf("initial grants: %+v, %v", r, err)
		}
		byTarget := map[string]string{}
		for _, tok := range r.Tokens {
			byTarget[tok.AWSTarget] = tok.Token
		}
		// Let dormant expire while live keeps the session alive.
		time.Sleep(time.Minute)
		if _, err := mgr.Capabilities(ctx, "agent", r.SessionKey); err != nil {
			t.Fatal(err)
		}
		rPend, err := mgr.RequestAccess(ctx, RequestAccessInput{
			Client:     "agent",
			SessionKey: r.SessionKey,
			Pairs:      []PairInput{{Permission: "aws:assume", Target: "pend"}},
		})
		if err != nil || rPend.Status != RequestPending {
			t.Fatalf("pending request: %+v, %v", rPend, err)
		}

		// Reload with the exact same CIDRs in reversed order.
		next := *cfg
		next.AWS.Templates = map[string]aws.Template{
			"live":    {RoleARN: "arn:aws:iam::123456789012:role/live", SessionPolicy: "{}", SourceIPs: cidrsReordered},
			"dormant": {RoleARN: "arn:aws:iam::123456789012:role/dormant", SessionPolicy: "{}", SourceIPs: cidrsReordered},
			"pend":    {RoleARN: "arn:aws:iam::123456789012:role/pend", SessionPolicy: "{}", SourceIPs: cidrsReordered},
		}
		if err := mgr.applyConfig(core, &next, nil); err != nil {
			t.Fatal(err)
		}

		// Live grant, pending request, and dormant handle must all survive intact.
		if _, ok := core.authorizeAWSTokenFor(core.awsCredentials, byTarget["live"], "live"); !ok {
			t.Fatal("live grant was revoked by pure CIDR reordering")
		}
		viewPend, err := mgr.ApprovePageView(ctx, rPend.RequestID)
		if err != nil || viewPend.State != RequestPending {
			t.Fatalf("pending request was cancelled by pure CIDR reordering: %+v, %v", viewPend, err)
		}
		reused, err := mgr.RequestAccess(ctx, RequestAccessInput{
			Client:     "agent",
			SessionKey: r.SessionKey,
			Pairs:      []PairInput{{Permission: "aws:assume", Target: "dormant", Lifetime: "1m"}},
		})
		if err != nil || len(reused.Tokens) != 0 || len(reused.ReusedTokens) != 1 || reused.ReusedTokens[0].AWSTarget != "dormant" {
			t.Fatalf("dormant handle was discarded by pure CIDR reordering: %+v, %v", reused, err)
		}
	})
}
