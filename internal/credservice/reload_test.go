package credservice

import (
	"context"
	"io"
	"reflect"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
	cffake "github.com/rot256/agent-oidc-gateway/internal/testfixture/cloudflare"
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
	queuedToken, job, err := core.issueCloudflareTokenLocked(g, g.pairs[0])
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
	after, err := mgr.AuthorizeToken(ctx, queuedToken.Token, queuedToken.Destination)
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
