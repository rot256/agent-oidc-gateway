package credservice

import (
	"bytes"
	"context"
	"errors"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	cffake "github.com/rot256/agent-oidc-gateway/internal/testfixture/cloudflare"
	"io"
	"maps"
	"net"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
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
			if err := mgr.Unlock(context.Background(), config.UnlockInput{Passphrase: secret.New(fx.passphrase)}); err != nil {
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
	mgr, err := newTestManager(t, cfg, auditlog.New(io.Discard, 20), opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Close() })
	return mgr, mgr.core
}

func TestReloadRejectsSSHListenerAndGitUpstreamChanges(t *testing.T) {
	cfg := testConfig()
	cfg.SSH.Addr = "127.0.0.1:2222"
	for _, tc := range []struct {
		field string
		edit  func(*config.Config)
	}{
		{"SSH listener", func(next *config.Config) { next.SSH.Addr = "127.0.0.1:2223" }},
		{"SSH listener", func(next *config.Config) { next.SSH.CAKey = secret.New("changed") }},
		{"github.ssh-upstream-addr", func(next *config.Config) { next.GitHub.SSHUpstreamAddr = "example.net:22" }},
	} {
		next := *cfg
		tc.edit(&next)
		if err := checkRestartFields(cfg, &next); err == nil || !strings.Contains(err.Error(), tc.field) {
			t.Fatalf("restart-required %s: %v", tc.field, err)
		}
	}

	noGit, withGit, rotatedGit := *cfg, *cfg, *cfg
	noGit.GitHub.SSHKey = secret.String{}
	withGit.GitHub.SSHKey = secret.New("key-1")
	rotatedGit.GitHub.SSHKey = secret.New("key-2")
	if err := checkRestartFields(&noGit, &withGit); err == nil || !strings.Contains(err.Error(), "restart") {
		t.Fatalf("disabled->enabled Git SSH: err = %v, want restart error", err)
	}
	if err := checkRestartFields(&withGit, &noGit); err == nil || !strings.Contains(err.Error(), "restart") {
		t.Fatalf("enabled->disabled Git SSH: err = %v, want restart error", err)
	}
	if err := checkRestartFields(&withGit, &rotatedGit); err != nil {
		t.Fatalf("rotating Git SSH key rejected: %v", err)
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
			r, err := mgr.RequestAccess(ctx, RequestAccessInput{Identity: newTestIdentity(t, mgr), Pairs: []PairInput{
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
			st, err := mgr.ApprovePageView(ctx, r.RequestID)
			if err != nil || st.State != RequestExpired {
				t.Fatalf("pending request must end when its backing changes: %+v, %v", st, err)
			}
		})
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
			SourceIPFromAgent: new(true),
		},
	}
	mgr, core := reloadTestCore(t, cfg)
	ctx := t.Context()
	identity := newTestIdentity(t, mgr)

	reqA, err := mgr.RequestAccess(ctx, RequestAccessInput{Identity: identity,
		Pairs: []PairInput{{Permission: "aws:assume", Target: "role", SourceIP: "93.184.216.34"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	identityB := newTestIdentity(t, mgr)
	reqB, err := mgr.RequestAccess(ctx, RequestAccessInput{Identity: identityB,
		Pairs: []PairInput{{Permission: "aws:assume", Target: "role", SourceIP: "93.184.216.35"}},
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
	now := core.now().UTC()
	specsA := core.approvalSpecsLocked(core.pendingByID[reqA.RequestID], core.sessionsByID[reqA.SessionID], now)
	specsB := core.approvalSpecsLocked(core.pendingByID[reqB.RequestID], core.sessionsByID[reqB.SessionID], now)
	core.mu.RUnlock()
	if approvalTerms(reqA.RequestID, specsA) == approvalTerms(reqA.RequestID, specsB) {
		t.Fatal("approvalTerms digest did not change when source_ip changed")
	}

	// Submitting wrong terms fails with ErrApprovalTermsChanged; matching terms succeeds and stores the IP on the lease.
	if _, err := mgr.ApproveRequest(WithApprovalTerms(WithRequestNonce(ctx, viewA.RequestNonce), approvalTerms(reqA.RequestID, specsB)), reqA.RequestID, "alice", nil); !errors.Is(err, ErrApprovalTermsChanged) {
		t.Fatalf("mismatched source_ip terms error = %v, want ErrApprovalTermsChanged", err)
	}
	approved, err := mgr.ApproveRequest(viewApproveCtx(ctx, viewA), reqA.RequestID, "alice", nil)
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

// An approval-free AWS rule is standing access even when its template takes
// the agent's source IP and sets no source-ips: the operator decided.
func TestAWSApprovalFreeWithoutCeilingIsStanding(t *testing.T) {
	cfg := testConfig()
	cfg.CredentialGroups = map[string][]string{"aws-auto": {"aws:assume agent-only"}}
	cfg.Access = map[string]*config.AccessEntry{"aws-auto": {None: true}}
	cfg.AWS.Templates = map[string]aws.Template{
		"agent-only": {RoleARN: "arn:aws:iam::123456789012:role/agent-only", SessionPolicy: "{}"},
	}
	mgr, _ := reloadTestCore(t, cfg)
	identity := newTestIdentity(t, mgr)
	res, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Identity: identity,
		Pairs: []PairInput{{Permission: "aws:assume", Target: "agent-only", SourceIP: "93.184.216.34"}},
	})
	if err != nil || len(res.Outcomes) != 1 || res.Outcomes[0].Outcome != pairEntryStanding.String() {
		t.Fatalf("approval-free AWS without a source_ips limit: %+v, %v", res, err)
	}
	if standing, _ := mgr.Config().StandingRules(""); !slices.Contains(standing, config.RuleSummary{Permission: "aws:assume", Target: "agent-only"}) {
		t.Fatalf("approval-free AWS rule not listed as standing: %+v", standing)
	}
}

func TestAWSReloadRevokesGrantWhenSourceIPsOrAgentModeChanges(t *testing.T) {
	cfg := testConfig()
	cfg.CredentialGroups = map[string][]string{
		"aws-auto": {"aws:assume locked", "aws:assume keep"}, "aws-manual": {"aws:assume pending"},
	}
	cfg.Access = map[string]*config.AccessEntry{
		"aws-auto": {None: true}, "aws-manual": {Principals: []string{"user:alice"}},
	}
	cfg.AWS.Templates = map[string]aws.Template{
		"locked":  {RoleARN: "arn:aws:iam::123456789012:role/locked", SessionPolicy: "{}", SourceIPs: []string{"93.184.216.0/24"}, SourceIPFromAgent: new(false)},
		"keep":    {RoleARN: "arn:aws:iam::123456789012:role/keep", SessionPolicy: "{}", SourceIPs: []string{"1.1.1.0/24"}, SourceIPFromAgent: new(false)},
		"pending": {RoleARN: "arn:aws:iam::123456789012:role/pending", SessionPolicy: "{}", SourceIPs: []string{"93.184.216.0/24"}, SourceIPFromAgent: new(false)},
	}
	mgr, core := reloadTestCore(t, cfg)
	peer, identity := enrollTestPeer(t, mgr)
	ctx := t.Context()
	res, err := mgr.RequestAccess(ctx, RequestAccessInput{Identity: identity, Lifetime: "default", Pairs: []PairInput{
		{Permission: "aws:assume", Target: "locked"},
		{Permission: "aws:assume", Target: "keep"},
		{Permission: "aws:assume", Target: "pending"},
	}})
	if err != nil || len(res.AutoGrantedPairs) != 2 || res.RequestID == "" {
		t.Fatalf("initial AWS request: %+v, %v", res, err)
	}
	lockedPair, keepPair := awsPair("locked"), awsPair("keep")
	lockedUse, err := mgr.Authorize(ctx, identity, lockedPair)
	if err != nil {
		t.Fatal(err)
	}
	keepUse, err := mgr.Authorize(ctx, identity, keepPair)
	if err != nil {
		t.Fatal(err)
	}

	next := *cfg
	next.AWS.Templates = maps.Clone(cfg.AWS.Templates)
	locked := next.AWS.Templates["locked"]
	locked.SourceIPs = []string{"93.184.216.0/25"}
	next.AWS.Templates["locked"] = locked
	pend := next.AWS.Templates["pending"]
	pend.SourceIPFromAgent = new(true)
	next.AWS.Templates["pending"] = pend
	if err := mgr.applyConfig(core, &next, nil); err != nil {
		t.Fatal(err)
	}
	assertPendingRetired(t, mgr, res.RequestID)
	if !isClosed(lockedUse.Done) || isClosed(keepUse.Done) {
		t.Fatal("AWS reload did not retire only the changed grant")
	}
	fresh := admitTestPeer(t, mgr, peer)
	if _, err := mgr.Authorize(ctx, fresh, lockedPair); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("changed AWS grant survived: %v", err)
	}
	after, err := mgr.Authorize(ctx, fresh, keepPair)
	if err != nil || after.GrantID != keepUse.GrantID {
		t.Fatalf("unchanged AWS grant did not survive: %+v, %v", after, err)
	}
}

func awsPair(template string) grants.Pair {
	return grants.Pair{Permission: "aws:assume", Target: grants.Target{Kind: grants.TargetAWS, AWS: aws.Target{Template: template}}}
}

func TestAWSReloadPureCIDRReorderPreservesAuthority(t *testing.T) {
	cfg := testConfig()
	cfg.CredentialGroups["aws-auto"] = []string{"aws:assume live"}
	cfg.CredentialGroups["aws-manual"] = []string{"aws:assume pending"}
	cfg.Access["aws-auto"] = &config.AccessEntry{None: true}
	cfg.Access["aws-manual"] = &config.AccessEntry{Principals: []string{"user:alice"}}
	cfg.AWS.Templates = map[string]aws.Template{
		"live":    {RoleARN: "arn:aws:iam::123456789012:role/live", SessionPolicy: "{}", SourceIPs: []string{"93.184.216.0/24", "2606:2800:220::/48"}, SourceIPFromAgent: new(false)},
		"pending": {RoleARN: "arn:aws:iam::123456789012:role/pending", SessionPolicy: "{}", SourceIPs: []string{"93.184.216.0/24", "2606:2800:220::/48"}, SourceIPFromAgent: new(false)},
	}
	mgr, core := reloadTestCore(t, cfg)
	peer, identity := enrollTestPeer(t, mgr)
	ctx := t.Context()
	req, err := mgr.RequestAccess(ctx, RequestAccessInput{Identity: identity, Pairs: []PairInput{
		{Permission: "aws:assume", Target: "live", Lifetime: "never"},
		{Permission: "aws:assume", Target: "pending"},
	}})
	if err != nil || len(req.AutoGrantedPairs) != 1 || req.Status != RequestPending {
		t.Fatalf("request: %+v, %v", req, err)
	}
	before, err := mgr.Authorize(ctx, identity, awsPair("live"))
	if err != nil {
		t.Fatal(err)
	}
	approval, err := mgr.ApprovePageView(ctx, req.RequestID)
	if err != nil {
		t.Fatal(err)
	}

	next := *cfg
	next.AWS.Templates = maps.Clone(cfg.AWS.Templates)
	for name, template := range next.AWS.Templates {
		template.SourceIPs = []string{"2606:2800:220::/48", "93.184.216.0/24"}
		next.AWS.Templates[name] = template
	}
	if err := mgr.applyConfig(core, &next, nil); err != nil {
		t.Fatal(err)
	}
	after, err := mgr.Authorize(ctx, admitTestPeer(t, mgr, peer), awsPair("live"))
	if err != nil || after.GrantID != before.GrantID || isClosed(before.Done) {
		t.Fatalf("CIDR reorder changed live authority: %+v, %v", after, err)
	}
	view, err := mgr.ApprovePageView(ctx, req.RequestID)
	if err != nil || view.State != RequestPending || view.Terms != approval.Terms {
		t.Fatalf("CIDR reorder changed pending authority: %+v, %v", view, err)
	}
}

func TestAWSReloadUnsetToExplicitTruePreservesAuthority(t *testing.T) {
	cfg := testConfig()
	cfg.CredentialGroups["aws-auto"] = []string{"aws:assume live"}
	cfg.Access["aws-auto"] = &config.AccessEntry{None: true}
	cfg.AWS.Templates = map[string]aws.Template{
		"live": {RoleARN: "arn:aws:iam::123456789012:role/live", SessionPolicy: "{}", SourceIPs: []string{"93.184.216.0/24"}},
	}
	mgr, core := reloadTestCore(t, cfg)
	peer, identity := enrollTestPeer(t, mgr)
	ctx := t.Context()
	req, err := mgr.RequestAccess(ctx, RequestAccessInput{Identity: identity, Pairs: []PairInput{
		{Permission: "aws:assume", Target: "live", SourceIP: "93.184.216.34", Lifetime: "never"},
	}})
	if err != nil || len(req.AutoGrantedPairs) != 1 {
		t.Fatalf("request: %+v, %v", req, err)
	}
	before, err := mgr.Authorize(ctx, identity, awsPair("live"))
	if err != nil {
		t.Fatal(err)
	}

	next := *cfg
	next.AWS.Templates = maps.Clone(cfg.AWS.Templates)
	tmpl := next.AWS.Templates["live"]
	tmpl.SourceIPFromAgent = new(true)
	next.AWS.Templates["live"] = tmpl
	if err := mgr.applyConfig(core, &next, nil); err != nil {
		t.Fatal(err)
	}
	after, err := mgr.Authorize(ctx, admitTestPeer(t, mgr, peer), awsPair("live"))
	if err != nil || after.GrantID != before.GrantID || isClosed(before.Done) {
		t.Fatalf("unset -> explicit true reload revoked live authority: %+v, %v", after, err)
	}
}

func TestCloudflareReloadRetiresManagerAndKeepsUnchangedScope(t *testing.T) {
	fake := cffake.New(t, false)
	cfg := testConfig()
	cfg.CredentialGroups = map[string][]string{"cf": {"cloudflare:workers account"}}
	cfg.Access = map[string]*config.AccessEntry{"cf": {None: true}}
	cfg.Cloudflare = &cloudflare.Config{
		AccountID: cffake.AccountID, APIToken: secret.New(cffake.AdminToken), EgressIPs: []string{"127.0.0.1"},
		Scopes: map[string]cloudflare.Scope{"workers": {PermissionGroups: []string{cffake.WorkersID}}},
	}
	mgr, core := reloadTestCore(t, cfg, WithCloudflareOptions(cloudflare.WithBaseURL(fake.BaseURL()), cloudflare.WithUpstreamCA(fake.CAPEM), cloudflare.WithSweepInterval(10*time.Millisecond)))
	peer, identity := enrollTestPeer(t, mgr)
	ctx := t.Context()
	res, err := mgr.RequestAccess(ctx, RequestAccessInput{Lifetime: "default", Identity: identity, Pairs: []PairInput{
		{Permission: "cloudflare:workers", Target: "account"},
	}})
	if err != nil || !res.GrantedImmediately {
		t.Fatalf("Cloudflare grant: %+v, %v", res, err)
	}
	pair := res.Pairs[0]
	before, err := mgr.Authorize(ctx, identity, pair)
	if err != nil {
		t.Fatal(err)
	}
	oldManager := core.cf
	oldToken, err := oldManager.Token(ctx, before.Ctx, before.GrantID, "workers", "account", before.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}

	next := *core.cfg
	cloud := *cfg.Cloudflare
	next.Cloudflare = &cloud
	cloud.Scopes = map[string]cloudflare.Scope{
		"workers": cfg.Cloudflare.Scopes["workers"],
		"dns":     {PermissionGroups: []string{cffake.DNSWriteID}},
	}
	aborted := next
	invalidIdentity := *next.AgentIdentity
	invalidIdentity.CAKey = ""
	aborted.AgentIdentity = &invalidIdentity
	if err := mgr.applyConfig(core, &aborted, nil); err == nil || core.cf != oldManager {
		t.Fatalf("invalid reload changed the published manager: %v", err)
	}
	orphan := "gateway-" + core.cfg.Instance + "-gr_" + strings.Repeat("1", 64)
	fake.Seed(orphan, "expired")
	deadline := time.Now().Add(2 * time.Second)
	for slices.Contains(fake.Names(), orphan) {
		if time.Now().After(deadline) {
			t.Fatal("aborted reload stopped the old sweep")
		}
		time.Sleep(time.Millisecond)
	}

	if err := mgr.applyConfig(core, &next, nil); err != nil {
		t.Fatal(err)
	}
	if core.cf == oldManager {
		t.Fatal("Cloudflare manager was not replaced")
	}
	if _, err := oldManager.Token(ctx, before.Ctx, before.GrantID, "workers", "account", before.ExpiresAt); err == nil {
		t.Fatal("retired Cloudflare manager still issued credentials")
	}
	after, err := mgr.Authorize(ctx, admitTestPeer(t, mgr, peer), pair)
	if err != nil || after.GrantID != before.GrantID {
		t.Fatalf("unchanged Cloudflare grant did not survive: %+v, %v", after, err)
	}
	if token, err := core.cf.Token(ctx, after.Ctx, after.GrantID, "workers", "account", after.ExpiresAt); err != nil || token == oldToken {
		t.Fatalf("replacement manager did not mint an updated upstream credential: %v", err)
	}
	core.cfHandoff.Wait()
	if deletes, _ := fake.Counts(); deletes < 2 {
		t.Fatal("retired manager did not remove the previous upstream credential")
	}
}

func TestCloudflareReloadTokenLifetimeAppliesToNextMintAndExtension(t *testing.T) {
	fake := cffake.New(t, false)
	start := time.Now().UTC().Truncate(time.Second)
	var offset atomic.Int64
	clock := func() time.Time { return start.Add(time.Duration(offset.Load())) }
	fake.SetClock(clock)

	cfg := testConfig()
	cfg.CredentialGroups = map[string][]string{"cf": {"cloudflare:workers account", "cloudflare:dns *"}}
	cfg.Access = map[string]*config.AccessEntry{"cf": {None: true}}
	cfg.Cloudflare = &cloudflare.Config{
		AccountID: cffake.AccountID, APIToken: secret.New(cffake.AdminToken), EgressIPs: []string{"127.0.0.1"},
		Scopes: map[string]cloudflare.Scope{
			"workers": {PermissionGroups: []string{cffake.WorkersID}},
			"dns":     {PermissionGroups: []string{cffake.DNSWriteID}},
		},
	}
	mgr, core := reloadTestCore(t, cfg,
		WithClock(clock),
		WithCloudflareOptions(
			cloudflare.WithBaseURL(fake.BaseURL()),
			cloudflare.WithUpstreamCA(fake.CAPEM),
			cloudflare.WithClock(clock),
		),
	)
	peer, identity := enrollTestPeer(t, mgr)
	ctx := t.Context()
	res, err := mgr.RequestAccess(ctx, RequestAccessInput{Lifetime: "default", Identity: identity, Pairs: []PairInput{
		{Permission: "cloudflare:workers", Target: "account"},
		{Permission: "cloudflare:dns", Target: "example.com"},
	}})
	if err != nil || !res.GrantedImmediately {
		t.Fatalf("Cloudflare grant: %+v, %v", res, err)
	}
	workersAuth, err := mgr.Authorize(ctx, identity, res.Pairs[0])
	if err != nil {
		t.Fatal(err)
	}
	oldManager := core.cf
	tok1, err := oldManager.Token(ctx, workersAuth.Ctx, workersAuth.GrantID, "workers", "account", start.Add(2*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if s := fake.Snapshot(); len(s) != 1 || !s[0].ExpiresOn.Equal(start.Add(10*time.Minute)) {
		t.Fatalf("initial default cap snapshot = %+v, want expires_on=%v", s, start.Add(10*time.Minute))
	}

	// Aborted reload with a different token_lifetime must not change the active cap.
	aborted := *core.cfg
	abortedCF := *cfg.Cloudflare
	twoMin := cfgval.Duration(2 * time.Minute)
	abortedCF.TokenLifetime = &twoMin
	aborted.Cloudflare = &abortedCF
	invalidIdentity := *aborted.AgentIdentity
	invalidIdentity.CAKey = ""
	aborted.AgentIdentity = &invalidIdentity
	if err := mgr.applyConfig(core, &aborted, nil); err == nil {
		t.Fatal("aborted reload unexpectedly succeeded")
	}
	// A fresh mint after the aborted reload must still use the active 10m cap.
	if _, err := core.cf.Token(ctx, workersAuth.Ctx, "gr_after_abort", "dns", "example.org", start.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if s := fake.Snapshot(); len(s) != 2 || !s[1].ExpiresOn.Equal(start.Add(10*time.Minute)) {
		t.Fatalf("mint after aborted reload = %+v, want expires_on=%v", s, start.Add(10*time.Minute))
	}

	// Reload changing only cloudflare.token_lifetime to 4m keeps the live manager
	// and grant without deleting live tokens, and applies to the next mint and extension.
	next := *core.cfg
	cloud := *cfg.Cloudflare
	fourMin := cfgval.Duration(4 * time.Minute)
	cloud.TokenLifetime = &fourMin
	next.Cloudflare = &cloud
	if err := mgr.applyConfig(core, &next, nil); err != nil {
		t.Fatalf("reload token_lifetime=4m: %v", err)
	}
	if core.cf != oldManager {
		t.Fatal("token_lifetime-only reload needlessly replaced Cloudflare manager")
	}
	if deletes, _ := fake.Counts(); deletes != 0 {
		t.Fatalf("token_lifetime-only reload deleted %d live tokens", deletes)
	}

	// Next mint uses the reloaded 4m cap.
	dnsAuth, err := mgr.Authorize(ctx, admitTestPeer(t, mgr, peer), res.Pairs[1])
	if err != nil {
		t.Fatalf("DNS grant did not survive token_lifetime reload: %v", err)
	}
	if _, err := core.cf.Token(ctx, dnsAuth.Ctx, dnsAuth.GrantID, "dns", "example.com", start.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if s := fake.Snapshot(); len(s) != 3 || !s[2].ExpiresOn.Equal(start.Add(4*time.Minute)) {
		t.Fatalf("next mint after reload = %+v, want expires_on=%v", s, start.Add(4*time.Minute))
	}

	// Next extension of the already-live workers token uses the reloaded 4m cap.
	offset.Store(int64(8 * time.Minute))
	got, err := core.cf.Token(ctx, workersAuth.Ctx, workersAuth.GrantID, "workers", "account", start.Add(2*time.Hour))
	if err != nil || got != tok1 {
		t.Fatalf("extend live token after reload: got=%q want=%q err=%v", got, tok1, err)
	}
	if s := fake.Snapshot(); !s[0].ExpiresOn.Equal(start.Add(12 * time.Minute)) {
		t.Fatalf("extended token expires_on = %v, want %v", s[0].ExpiresOn, start.Add(12*time.Minute))
	}

	// Reload raising token_lifetime to 30m applies on the next extension.
	raised := *core.cfg
	cloud2 := *core.cfg.Cloudflare
	thirtyMin := cfgval.Duration(30 * time.Minute)
	cloud2.TokenLifetime = &thirtyMin
	raised.Cloudflare = &cloud2
	if err := mgr.applyConfig(core, &raised, nil); err != nil {
		t.Fatalf("reload token_lifetime=30m: %v", err)
	}
	offset.Store(int64(10 * time.Minute))
	got, err = core.cf.Token(ctx, workersAuth.Ctx, workersAuth.GrantID, "workers", "account", start.Add(2*time.Hour))
	if err != nil || got != tok1 {
		t.Fatalf("extend live token after raising lifetime: got=%q want=%q err=%v", got, tok1, err)
	}
	if s := fake.Snapshot(); !s[0].ExpiresOn.Equal(start.Add(40 * time.Minute)) {
		t.Fatalf("extended token expires_on = %v, want %v", s[0].ExpiresOn, start.Add(40*time.Minute))
	}
}

func TestReloadForwardingChangeRequiresFreshHumanApproval(t *testing.T) {
	cfg := testConfig()
	mgr, core := reloadTestCore(t, cfg)
	peer, identity := enrollTestPeer(t, mgr)
	ctx := t.Context()
	input := RequestAccessInput{Identity: identity, Pairs: []PairInput{
		{Permission: "token:use", Target: "openai@https://api.openai.com", Lifetime: "never"},
	}}
	req, err := mgr.RequestAccess(ctx, input)
	if err != nil {
		t.Fatal(err)
	}
	approveRequest(t, mgr, req.RequestID)
	use, err := mgr.Authorize(ctx, identity, req.Pairs[0])
	if err != nil {
		t.Fatal(err)
	}
	next := *cfg
	next.Secrets = maps.Clone(cfg.Secrets)
	secret := next.Secrets["openai"]
	secret.Inject.Header = "X-Api-Key: {}"
	next.Secrets["openai"] = secret
	if err := mgr.applyConfig(core, &next, nil); err != nil {
		t.Fatal(err)
	}
	if !isClosed(use.Done) {
		t.Fatal("changed forwarding policy left the existing grant active")
	}
	input.Identity = admitTestPeer(t, mgr, peer)
	if _, err := mgr.Authorize(ctx, input.Identity, req.Pairs[0]); err == nil {
		t.Fatal("existing approval authorized changed forwarding policy")
	}
	request, err := mgr.RequestAccess(ctx, input)
	if err != nil || request.Status != RequestPending {
		t.Fatalf("changed forwarding policy did not require a new approval: %+v, %v", request, err)
	}
	approveRequest(t, mgr, request.RequestID)
	if _, err := mgr.Authorize(ctx, input.Identity, req.Pairs[0]); err != nil {
		t.Fatalf("new approval did not authorize changed forwarding policy: %v", err)
	}
}

func TestReloadFailureLogsEnumAndGatewayMessage(t *testing.T) {
	fx := newLockedTestFixture(t)
	var logBuf bytes.Buffer
	log := auditlog.New(&logBuf, 20)
	mgr, err := NewManager(fx.encYAML, fx.loadOptions(true), log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Close() })
	if err := mgr.Unlock(context.Background(), config.UnlockInput{Passphrase: secret.New(fx.passphrase)}); err != nil {
		t.Fatal(err)
	}

	// 1. Restart-required change preserves the ReloadFailure enum AND the fixed
	// gateway-authored message in both ReloadStatus.Error and the audit log.
	plainStr := string(fx.plainYAML)
	changedIDP := strings.Replace(plainStr, "https://idp.example.com", "https://idp-other.example.com", 1)
	if changedIDP == plainStr {
		t.Fatal("fixture YAML did not contain expected issuer")
	}
	encChanged := fx.encryptYAML(t, []byte(changedIDP))
	if err := mgr.Reload(encChanged); err == nil {
		t.Fatal("expected reload failure on idp change")
	}
	mgr.core.audit.wait()

	snap, err := mgr.StatusSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	const wantIDPMsg = "idp configuration change requires restart"
	if snap.Reload.Error != wantIDPMsg {
		t.Fatalf("Reload.Error = %q, want %q", snap.Reload.Error, wantIDPMsg)
	}
	out := logBuf.String()
	if !strings.Contains(out, `"msg":"config_reload_failed"`) ||
		!strings.Contains(out, `"reason":"restart_required"`) ||
		!strings.Contains(out, `"message":"`+wantIDPMsg+`"`) {
		t.Fatalf("expected restart_required enum and fixed message in log, got:\n%s", out)
	}

	// 2. Non-checkError failures (like raw OS read errors) fall back to
	// ReloadFailure.Message() and never leak raw paths.
	const canaryPath = "/secret/internal/path/config.enc.yaml"
	if err := mgr.ReloadReadResult(nil, errors.New("open "+canaryPath+": permission denied")); err == nil {
		t.Fatal("expected read failure")
	}
	mgr.core.audit.wait()

	snap, err = mgr.StatusSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if snap.Reload.Error != ReloadFailureRead.Message() {
		t.Fatalf("Reload.Error = %q, want %q", snap.Reload.Error, ReloadFailureRead.Message())
	}
	out = logBuf.String()
	if strings.Contains(out, canaryPath) {
		t.Fatalf("audit log leaked raw path %q:\n%s", canaryPath, out)
	}
	if !strings.Contains(out, `"reason":"read_failed"`) ||
		!strings.Contains(out, `"message":"`+ReloadFailureRead.Message()+`"`) {
		t.Fatalf("expected read_failed enum and fallback message in log, got:\n%s", out)
	}
}

func TestReloadRebuildsGitHubRepoResolverOnAPIBaseURLChange(t *testing.T) {
	listenHit := func() (string, *atomic.Int32) {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		var hits atomic.Int32
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				hits.Add(1)
				_ = conn.Close()
			}
		}()
		t.Cleanup(func() { _ = ln.Close() })
		return "https://" + ln.Addr().String(), &hits
	}

	urlA, hitsA := listenHit()
	urlB, hitsB := listenHit()

	cfg := testConfig()
	cfg.GitHub.Token = secret.New("ghp_test_token")
	cfg.GitHub.APIBaseURL = urlA
	mgr, core := reloadTestCore(t, cfg)

	core.mu.RLock()
	resolverA := core.repoResolver
	core.mu.RUnlock()
	_, _ = resolverA(t.Context(), "acme/widgets")
	if hitsA.Load() != 1 || hitsB.Load() != 0 {
		t.Fatalf("before reload hits = (A:%d, B:%d), want (1, 0)", hitsA.Load(), hitsB.Load())
	}

	next := *core.cfg
	next.GitHub.APIBaseURL = urlB
	if err := mgr.applyConfig(core, &next, nil); err != nil {
		t.Fatalf("applyConfig changing only github.api-base-url: %v", err)
	}

	core.mu.RLock()
	resolverB := core.repoResolver
	core.mu.RUnlock()
	_, _ = resolverB(t.Context(), "acme/widgets")
	if hitsA.Load() != 1 || hitsB.Load() != 1 {
		t.Fatalf("after reload hits = (A:%d, B:%d), want (1, 1)", hitsA.Load(), hitsB.Load())
	}

	pair, err := grants.ParsePair("github:contents:read", "acme/widgets", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !pairBackingChanged(pair, cfg, &next) {
		t.Fatal("pairBackingChanged did not flag github.api_base_url change")
	}
}

func TestReloadRevokesGitHubTokenAuthority(t *testing.T) {
	for _, change := range []struct {
		name string
		edit func(*githubpolicy.GitHubConfig)
	}{
		{"token", func(g *githubpolicy.GitHubConfig) { g.Token = secret.New("replacement") }},
		{"API base", func(g *githubpolicy.GitHubConfig) { g.APIBaseURL = "https://api.example.invalid" }},
	} {
		t.Run(change.name, func(t *testing.T) {
			for _, kind := range []string{"grant", "standing"} {
				t.Run(kind, func(t *testing.T) {
					cfg := testConfig()
					cfg.GitHub.Token = secret.New("original")
					cfg.CredentialGroups = map[string][]string{"native": {githubpolicy.PermToken}}
					access := &config.AccessEntry{Principals: []string{"user:approver-1"}}
					if kind == "standing" {
						access = &config.AccessEntry{None: true}
					}
					cfg.Access = map[string]*config.AccessEntry{"native": access}
					mgr, core := reloadTestCore(t, cfg)
					peer, identity := enrollTestPeer(t, mgr)
					ctx := t.Context()
					pair := grants.Pair{Permission: githubpolicy.PermToken}
					if kind == "grant" {
						pending, err := mgr.RequestAccess(ctx, RequestAccessInput{Identity: identity, Pairs: []PairInput{{Permission: pair.Permission}}})
						if err != nil || pending.RequestID == "" {
							t.Fatalf("request GitHub token: %+v, %v", pending, err)
						}
						approveRequest(t, mgr, pending.RequestID)
					}
					use, err := mgr.Authorize(ctx, identity, pair)
					if err != nil {
						t.Fatal(err)
					}
					next := *cfg
					change.edit(&next.GitHub)
					if err := mgr.applyConfig(core, &next, nil); err != nil {
						t.Fatal(err)
					}
					if !isClosed(use.Done) {
						t.Fatal("GitHub token authority did not end after reload")
					}
					fresh := admitTestPeer(t, mgr, peer)
					after, err := mgr.Authorize(ctx, fresh, pair)
					if kind == "grant" {
						if !errors.Is(err, ErrAccessDenied) {
							t.Fatalf("old approval still usable after reload: %+v, %v", after, err)
						}
					} else if err != nil || after.GrantID == use.GrantID {
						t.Fatalf("standing rule did not create a fresh record: %+v, %v", after, err)
					}
				})
			}
		})
	}
}

func TestOnReloadInvokedOnlyWhenConfigPublishes(t *testing.T) {
	cfg := testConfig()
	mgr, core := reloadTestCore(t, cfg)
	var calls atomic.Int32
	mgr.OnReload(func() { calls.Add(1) })

	// Unchanged config is a no-op.
	same := *core.cfg
	if err := mgr.applyConfig(core, &same, nil); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 0 {
		t.Fatalf("OnReload called %d times on no-op reload, want 0", calls.Load())
	}

	// Changing a reloadable field invokes OnReload once.
	next := *core.cfg
	next.GitHub.Token = secret.New("rotated-token")
	if err := mgr.applyConfig(core, &next, nil); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("OnReload called %d times after reload, want 1", calls.Load())
	}
}
