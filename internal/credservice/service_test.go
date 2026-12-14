package credservice

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"
	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/aes"
	sopsage "github.com/getsops/sops/v3/age"
	sopsconfig "github.com/getsops/sops/v3/config"
	"github.com/getsops/sops/v3/keyservice"
	sopsyaml "github.com/getsops/sops/v3/stores/yaml"
	"github.com/rot256/age-plugin-sym/sym"
	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/enroll"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

func approveCtxWithTerms(ctx context.Context, mgr interface {
	ApprovePageView(context.Context, string) (*ApprovePageView, error)
}, requestID string) context.Context {
	if view, err := mgr.ApprovePageView(ctx, requestID); err == nil {
		return WithApprovalTerms(WithRequestNonce(ctx, view.RequestNonce), view.Terms)
	}
	return ctx
}

func requestNonceCtx(ctx context.Context, mgr interface {
	ApprovePageView(context.Context, string) (*ApprovePageView, error)
}, requestID string) context.Context {
	if view, err := mgr.ApprovePageView(ctx, requestID); err == nil {
		return WithRequestNonce(ctx, view.RequestNonce)
	}
	return ctx
}

func viewApproveCtx(ctx context.Context, view *ApprovePageView) context.Context {
	return WithApprovalTerms(WithRequestNonce(ctx, view.RequestNonce), view.Terms)
}

func approveRequest(t *testing.T, mgr *Manager, requestID string) *ApproveRequestResult {
	t.Helper()
	ctx := approveCtxWithTerms(context.Background(), mgr, requestID)
	res, err := mgr.ApproveRequest(ctx, requestID, "approver-1", nil)
	if err != nil || res.Status != RequestApproved {
		t.Fatalf("ApproveRequest: res=%+v err=%v", res, err)
	}
	return res
}

func testConfig() *config.Config {
	return &config.Config{
		Instance: "gw1",
		StatusPage: config.StatusPageConfig{
			Addr:    "127.0.0.1:8444",
			Cert:    "/tmp/status.crt",
			Key:     "/tmp/status.key",
			BaseURL: "https://ui.example.internal",
		},
		IDP: config.IDPConfig{
			Issuer:   "https://idp.example.com",
			ClientID: "gateway-gw1",
		},
		CredentialGroups: map[string][]string{
			"all-github": {"github:* *"},
			"boxes":      {"ssh:*"},
			"secrets":    {"token:use *"},
			"signing":    {"sign:commit"},
		},
		Access: map[string]*config.AccessEntry{
			config.BuiltinPermSessions: {Principals: []string{"user:approver-1"}},
			config.BuiltinPermRevoke:   {Principals: []string{"user:approver-1"}},
			"all-github":               {Principals: []string{"user:approver-1"}},
			"boxes":                    {Principals: []string{"user:approver-1"}},
			"secrets":                  {Principals: []string{"user:approver-1"}},
			"signing":                  {Principals: []string{"user:approver-1"}},
		},
		Lifetimes: config.LifetimesConfig{
			LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(12 * time.Hour))},
		},
		Boxes: map[string]sshpolicy.BoxConfig{
			"box1": {
				Host:     "box1.example.internal:22",
				HostKey:  "ssh-ed25519 AAAA",
				Accounts: map[string]sshpolicy.BoxAccountConfig{"agent": {Key: secret.New("key")}},
			},
		},
		Secrets: map[string]secretpolicy.SecretConfig{
			"openai": {
				Value:        secret.New("sk-test"),
				Destinations: []string{"https://api.openai.com"},
				Inject:       secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
			},
		},
		LoadedAt: time.Now().UTC(),
	}
}

type testSymEncryptKS struct {
	keyservice.Server
	symRecipient string
	passphrase   string
}

func (s *testSymEncryptKS) Encrypt(ctx context.Context, req *keyservice.EncryptRequest) (*keyservice.EncryptResponse, error) {
	if ak, ok := req.Key.KeyType.(*keyservice.Key_AgeKey); ok && ak.AgeKey.Recipient == s.symRecipient {
		p := sym.NewPassphrase([]byte(s.passphrase))
		defer p.Wipe()
		var buf bytes.Buffer
		aw := armor.NewWriter(&buf)
		w, err := age.Encrypt(aw, sym.NewRecipient(p))
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(req.Plaintext); err != nil {
			return nil, err
		}
		if err := w.Close(); err != nil {
			return nil, err
		}
		if err := aw.Close(); err != nil {
			return nil, err
		}
		return &keyservice.EncryptResponse{Ciphertext: buf.Bytes()}, nil
	}
	return s.Server.Encrypt(ctx, req)
}

// lockedTestFixture is a SOPS config that needs both a file age key and a
// passphrase, so a manager loaded with a passphrase provider starts locked.
type lockedTestFixture struct {
	identityConfig *config.AgentIdentityConfig
	plainYAML      []byte
	encYAML        []byte
	policy         config.LoadPolicy
	fileIDPath     string
	fileRecipient  string
	symRecipient   string
	passphrase     string
}

func newLockedTestFixture(t *testing.T) lockedTestFixture {
	t.Helper()
	fileKey := agekey.NewX25519(t)
	const passphrase = "owner-unlock-passphrase"
	symRecipient := testSymRecipient

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshBlock, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	sshKeyIndent := strings.ReplaceAll(strings.TrimRight(string(pem.EncodeToMemory(sshBlock)), "\n"), "\n", "\n    ")

	plainYAML := []byte(`instance: gw1
listen:
  addr: 127.0.0.1:8443
  cert: /tmp/cert.pem
  key: test-tls-key
status-page:
  addr: 127.0.0.1:8444
  cert: /tmp/status.crt
  key: /tmp/status.key
idp:
  issuer: https://idp.example.com
  client-id: gateway-gw1
clients:
  claude:
    token-hash: "` + config.HashClientToken("gwc_locked_transition_token_0123456789________A") + `"
unlock:
  - "user:approver-1"
credential-groups:
  all-github: ["github:* *"]
access:
  "gateway:sessions": ["user:approver-1"]
  "gateway:revoke": ["user:approver-1"]
  all-github: ["user:approver-1"]
lifetimes:
  idle: 12h
github:
  token: ghp_test
  ssh-key: |
    ` + sshKeyIndent + `
  host-keys: ["ssh-ed25519 AAAA"]
  identity: { name: Owner, email: owner@example.com }
signing:
  key: |
    ` + sshKeyIndent + `
`)

	identityConfig := enrolled.Namespace(t, time.Now())
	plainYAML = append(plainYAML, enrolled.YAML(identityConfig)...)

	store := sopsyaml.NewStore(&sopsconfig.YAMLStoreConfig{})
	branches, err := store.LoadPlainFile(plainYAML)
	if err != nil {
		t.Fatal(err)
	}
	mk1, _ := sopsage.MasterKeyFromRecipient(fileKey.Recipient().String())
	mk2 := &sopsage.MasterKey{Recipient: symRecipient}
	tree := sops.Tree{
		Branches: branches,
		Metadata: sops.Metadata{
			KeyGroups:               []sops.KeyGroup{{mk1}, {mk2}},
			ShamirThreshold:         2,
			UnencryptedCommentRegex: `^\s*bastion-bootstrap\s*$`,
			LastModified:            time.Now().UTC(),
			Version:                 "3.13.3",
		},
	}
	ks := keyservice.NewCustomLocalClient(&testSymEncryptKS{symRecipient: symRecipient, passphrase: passphrase})
	dk, errs := tree.GenerateDataKeyWithKeyServices([]keyservice.KeyServiceClient{ks})
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	cipher := aes.NewCipher()
	mac, err := tree.Encrypt(dk, cipher)
	if err != nil {
		t.Fatal(err)
	}
	tree.Metadata.MessageAuthenticationCode, err = cipher.Encrypt(mac, dk, tree.Metadata.LastModified.Format(time.RFC3339))
	if err != nil {
		t.Fatal(err)
	}
	encYAML, err := store.EmitEncryptedFile(tree)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	fileIDPath := filepath.Join(dir, "file.agekey")
	if err := os.WriteFile(fileIDPath, []byte(fileKey.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	return lockedTestFixture{
		identityConfig: identityConfig,
		plainYAML:      plainYAML,
		encYAML:        encYAML,
		policy: config.LoadPolicy{
			AllowedKeyTypes:    []string{"age"},
			AllowedRecipients:  []string{fileKey.Recipient().String(), symRecipient},
			MinKeyGroups:       2,
			MinShamirThreshold: 2,
		},
		fileIDPath:    fileIDPath,
		fileRecipient: fileKey.Recipient().String(),
		symRecipient:  symRecipient,
		passphrase:    passphrase,
	}
}

func (f lockedTestFixture) encryptYAML(t *testing.T, plainYAML []byte) []byte {
	t.Helper()
	store := sopsyaml.NewStore(&sopsconfig.YAMLStoreConfig{})
	branches, err := store.LoadPlainFile(plainYAML)
	if err != nil {
		t.Fatal(err)
	}
	mk1, _ := sopsage.MasterKeyFromRecipient(f.fileRecipient)
	mk2 := &sopsage.MasterKey{Recipient: f.symRecipient}
	tree := sops.Tree{
		Branches: branches,
		Metadata: sops.Metadata{
			KeyGroups:               []sops.KeyGroup{{mk1}, {mk2}},
			ShamirThreshold:         2,
			UnencryptedCommentRegex: `^\s*bastion-bootstrap\s*$`,
			LastModified:            time.Now().UTC(),
			Version:                 "3.13.3",
		},
	}
	ks := keyservice.NewCustomLocalClient(&testSymEncryptKS{symRecipient: f.symRecipient, passphrase: f.passphrase})
	dk, errs := tree.GenerateDataKeyWithKeyServices([]keyservice.KeyServiceClient{ks})
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	cipher := aes.NewCipher()
	mac, err := tree.Encrypt(dk, cipher)
	if err != nil {
		t.Fatal(err)
	}
	tree.Metadata.MessageAuthenticationCode, err = cipher.Encrypt(mac, dk, tree.Metadata.LastModified.Format(time.RFC3339))
	if err != nil {
		t.Fatal(err)
	}
	encYAML, err := store.EmitEncryptedFile(tree)
	if err != nil {
		t.Fatal(err)
	}
	return encYAML
}

// loadOptions returns load options with the file key, plus the passphrase
// provider when interactive is set.
func (f lockedTestFixture) loadOptions(interactive bool) config.LoadOptions {
	providers := []config.IdentityProvider{config.FileIdentityProvider{Path: f.fileIDPath}}
	if interactive {
		providers = append(providers, config.PassphraseIdentityProvider{})
	}
	return config.LoadOptions{Policy: f.policy, Providers: providers}
}

func TestLockedToReadyTransition(t *testing.T) {
	fx := newLockedTestFixture(t)
	encYAML, passphrase := fx.encYAML, fx.passphrase

	// When NO interactive provider is configured, decryption failure MUST return
	// an error immediately rather than starting locked (§12a).
	if _, err := NewManager(encYAML, fx.loadOptions(false), auditlog.New(&bytes.Buffer{}, 50), WithGitHubRepoResolver(githubrepo.Resolve)); err == nil {
		t.Fatalf("expected startup error when no interactive unlock provider is configured")
	}

	var unlockedCallbackCalled bool
	mgr, err := NewManager(encYAML, fx.loadOptions(true), auditlog.New(&bytes.Buffer{}, 50), WithGitHubRepoResolver(githubrepo.Resolve),
		WithOnUnlock(func(*config.Config) { unlockedCallbackCalled = true }),
	)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Close()

	if !mgr.HasUnlock() {
		t.Fatalf("expected HasUnlock() == true when passphrase provider is configured")
	}

	if !mgr.IsLocked() {
		t.Fatalf("expected manager to start locked")
	}
	if _, err := mgr.Admit(nil); !errors.Is(err, ErrLocked) {
		t.Fatalf("locked admission = %v", err)
	}
	if _, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
		Pairs: []PairInput{{Permission: "github:contents:read", Target: "acme/infra"}},
	}); !errors.Is(err, ErrLocked) {
		t.Fatalf("expected ErrLocked while locked, got %v", err)
	}

	if err := mgr.Unlock(context.Background(), config.UnlockInput{Passphrase: secret.New("wrong-passphrase")}); err == nil {
		t.Fatalf("wrong passphrase unexpectedly unlocked manager")
	}
	if !mgr.IsLocked() {
		t.Fatalf("manager should remain locked after wrong passphrase")
	}

	plan := mgr.UnlockPlan()
	if plan == nil || len(plan.Groups) != 2 || !plan.Groups[0].Satisfied || plan.Groups[1].Satisfied || !plan.AcceptsPassphrase {
		t.Fatalf("unexpected UnlockPlan: %+v", plan)
	}

	if err := mgr.Unlock(context.Background(), config.UnlockInput{Passphrase: secret.New(passphrase)}); err != nil {
		t.Fatalf("Unlock with correct passphrase failed: %v", err)
	}
	if mgr.IsLocked() {
		t.Fatalf("expected manager to be ready after unlock")
	}

	if !unlockedCallbackCalled {
		t.Errorf("expected onUnlock callback to be invoked")
	}
	if mgr.encryptedYAML != nil {
		t.Errorf("expected encryptedYAML to be dropped after unlock")
	}

	req, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, "gwc_locked_transition_token_0123456789________A")
	identity, err := mgr.Admit(req)
	if err != nil {
		t.Fatal(err)
	}
	res, err := mgr.RequestAccess(context.Background(), RequestAccessInput{Identity: identity,
		Pairs: []PairInput{{Permission: "github:contents:read", Target: "acme/infra"}},
	})
	if err != nil {
		t.Fatalf("RequestAccess after unlock failed: %v", err)
	}
	if res.ApproveURL == "" {
		t.Fatalf("expected approve_url after unlock")
	}
}

func TestRestrictedApproverCannotDeclineAndPairLimit(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	cfg := testConfig()
	cfg.CredentialGroups = map[string][]string{
		"github-read":  {"github:contents:read acme/*"},
		"github-write": {"github:contents:write acme/*"},
	}
	cfg.Access = map[string]*config.AccessEntry{
		config.BuiltinPermSessions: {Principals: []string{"user:owner-1"}},
		config.BuiltinPermRevoke:   {Principals: []string{"user:owner-1"}},
		"github-read":              {Principals: []string{"user:owner-1", "user:reviewer-2"}},
		"github-write":             {Principals: []string{"user:owner-1"}},
	}

	mgr, err := newTestManager(t, cfg, auditlog.New(&bytes.Buffer{}, 50), WithGitHubRepoResolver(githubrepo.Resolve), WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	// 1. Restricted approver cannot decline a request containing disallowed pairs.
	identity := newTestIdentity(t, mgr)
	req, err := mgr.RequestAccess(context.Background(), RequestAccessInput{Identity: identity,
		Pairs: []PairInput{
			{Permission: "github:contents:read", Target: "acme/infra"},
			{Permission: "github:contents:write", Target: "acme/infra"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.DeclineRequest(requestNonceCtx(context.Background(), mgr, req.RequestID), req.RequestID, "reviewer-2", nil); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("expected ErrNotAuthorized when restricted approver declines disallowed request, got %v", err)
	}
	st, _ := mgr.ApprovePageView(context.Background(), req.RequestID)
	if st.State != RequestPending {
		t.Fatalf("request state changed after unauthorized decline: %q", st.State)
	}

	// 2. Pair count cap.
	tooMany := make([]PairInput, maxPairsPerRequest+1)
	for i := range tooMany {
		tooMany[i] = PairInput{Permission: "github:contents:read", Target: fmt.Sprintf("acme/repo-%d", i)}
	}
	if _, err := mgr.RequestAccess(context.Background(), RequestAccessInput{Identity: identity, Pairs: tooMany}); !errors.Is(err, ErrTooManyPairs) {
		t.Fatalf("expected ErrTooManyPairs, got %v", err)
	}
}

func TestApprovePageViewReportsPerPairLifetimes(t *testing.T) {
	cfg := testConfig()
	cfg.Lifetimes.Idle = new(config.Lifetime(48 * time.Hour))
	noRefresh := false

	mgr, err := newTestManager(t, cfg, auditlog.New(&bytes.Buffer{}, 50), WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	ctx := context.Background()
	res, err := mgr.RequestAccess(ctx, RequestAccessInput{Identity: newTestIdentity(t, mgr), Pairs: []PairInput{
		{Permission: "github:contents:read", Target: "acme/infra"},
		{Permission: "token:use", Target: "https://api.openai.com", Lifetime: "30d", Refresh: &noRefresh},
	}})
	if err != nil {
		t.Fatal(err)
	}

	view, err := mgr.ApprovePageView(ctx, res.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	if len(view.PairViews) != 2 {
		t.Fatalf("PairViews len = %d, want 2", len(view.PairViews))
	}
	if view.PairViews[0].AccessDuration != 48*time.Hour || !view.PairViews[0].Refresh {
		t.Fatalf("pair 0 = %+v, want 48h refresh=true", view.PairViews[0])
	}
	if view.PairViews[1].AccessDuration != 720*time.Hour || view.PairViews[1].Refresh {
		t.Fatalf("pair 1 = %+v, want 720h refresh=false", view.PairViews[1])
	}

	if _, err := mgr.ApproveRequest(viewApproveCtx(ctx, view), res.RequestID, "approver-1", nil); err != nil {
		t.Fatal(err)
	}
	// ApprovePageView is re-rendered immediately after approval and must still report per-pair durations.
	after, err := mgr.ApprovePageView(ctx, res.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	if len(after.PairViews) != 2 || after.PairViews[1].AccessDuration != 720*time.Hour || after.PairViews[1].Refresh {
		t.Fatalf("post-approval PairViews = %+v, want preserved per-pair specs", after.PairViews)
	}
}

func TestAutoApprovedGrantCannotBeSelfRevokedByPolicyNoneUser(t *testing.T) {
	cfg := testConfig()
	cfg.CredentialGroups["auto-read"] = []string{"github:contents:read acme/infra"}
	cfg.Access["auto-read"] = &config.AccessEntry{None: true}
	cfg.Access[config.BuiltinPermSessions] = &config.AccessEntry{Principals: []string{"user:approver-1", "user:policy:none"}}

	mgr, err := newTestManager(t, cfg, auditlog.New(&bytes.Buffer{}, 50), WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	ctx := context.Background()
	res, err := mgr.RequestAccess(ctx, RequestAccessInput{Lifetime: "default", Identity: newTestIdentity(t, mgr),
		Pairs: []PairInput{{Permission: "github:contents:read", Target: "acme/infra"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.GrantedImmediately || res.GrantID == "" {
		t.Fatalf("expected immediate auto-approved grant, got %+v", res)
	}

	// A user whose username is literally "policy:none" without gateway:revoke
	// must NOT be allowed to self-revoke an auto-approved grant.
	if err := mgr.RevokeGrant(ctx, res.SessionID, res.GrantID, "policy:none", nil); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("RevokeGrant by policy:none = %v, want ErrNotAuthorized", err)
	}

	// An operator with gateway:revoke can still revoke it.
	if err := mgr.RevokeGrant(ctx, res.SessionID, res.GrantID, "approver-1", nil); err != nil {
		t.Fatalf("RevokeGrant by admin = %v, want nil", err)
	}
}

func TestAlreadyGrantedChecksLifetimeAndRefreshAndReportsRealValues(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	mgr, err := newTestManager(t, testConfig(), auditlog.New(&bytes.Buffer{}, 50), WithGitHubRepoResolver(githubrepo.Resolve), WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	identity := newTestIdentity(t, mgr)

	// Grant default lifetime with refresh=false.
	noRefresh := false
	r1, err := mgr.RequestAccess(context.Background(), RequestAccessInput{Identity: identity,
		Pairs:   []PairInput{{Permission: "github:contents:write", Target: "acme/infra"}},
		Refresh: &noRefresh,
	})
	if err != nil {
		t.Fatal(err)
	}
	approveRequest(t, mgr, r1.RequestID)

	// Requesting the SAME pair with refresh=true or lifetime=7d must NOT be AlreadyGranted.
	yesRefresh := true
	rNeedRefresh, err := mgr.RequestAccess(context.Background(), RequestAccessInput{Identity: identity,
		Pairs:   []PairInput{{Permission: "github:contents:write", Target: "acme/infra"}},
		Refresh: &yesRefresh,
	})
	if err != nil || rNeedRefresh.AlreadyGranted || rNeedRefresh.ApproveURL == "" {
		t.Fatalf("expected new approval when requesting refresh=true over refresh=false grant: res=%+v err=%v", rNeedRefresh, err)
	}
	if err := mgr.DeclineRequest(requestNonceCtx(context.Background(), mgr, rNeedRefresh.RequestID), rNeedRefresh.RequestID, "approver-1", nil); err != nil {
		t.Fatal(err)
	}

	rNeed7d, err := mgr.RequestAccess(context.Background(), RequestAccessInput{Identity: identity,
		Pairs:    []PairInput{{Permission: "github:contents:write", Target: "acme/infra"}},
		Lifetime: "7d",
		Refresh:  &noRefresh,
	})
	if err != nil || rNeed7d.AlreadyGranted || rNeed7d.ApproveURL == "" {
		t.Fatalf("expected new approval when requesting 7d over default grant: res=%+v err=%v", rNeed7d, err)
	}
	if err := mgr.DeclineRequest(requestNonceCtx(context.Background(), mgr, rNeed7d.RequestID), rNeed7d.RequestID, "approver-1", nil); err != nil {
		t.Fatal(err)
	}

	// Approve a 3d refresh=true grant, then request default refresh=false:
	// AlreadyGranted must report the ACTUAL covering grant's 3d / refresh=true / lease end.
	r3d, err := mgr.RequestAccess(context.Background(), RequestAccessInput{Identity: identity,
		Pairs:    []PairInput{{Permission: "github:pull-requests:write", Target: "acme/infra"}},
		Lifetime: "3d",
		Refresh:  &yesRefresh,
	})
	if err != nil {
		t.Fatal(err)
	}
	approveRequest(t, mgr, r3d.RequestID)

	covered, err := mgr.RequestAccess(context.Background(), RequestAccessInput{Identity: identity,
		Pairs:    []PairInput{{Permission: "github:pull-requests:write", Target: "acme/infra"}},
		Lifetime: "default",
		Refresh:  &noRefresh,
	})
	if err != nil || !covered.AlreadyGranted {
		t.Fatalf("expected AlreadyGranted=true, got res=%+v err=%v", covered, err)
	}
	if covered.Lifetime != "3d" || !covered.Refresh || !covered.ExpiresAt.Equal(now.Add(72*time.Hour)) {
		t.Fatalf("AlreadyGranted echoed wrong values: lifetime=%q refresh=%v expires=%v", covered.Lifetime, covered.Refresh, covered.ExpiresAt)
	}
}

func TestApprovalNoneImmediateGrantAndMultiApproverEnforcement(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	cfg := testConfig()
	cfg.Secrets["example-api"] = secretpolicy.SecretConfig{
		Value:        secret.New("example-api-secret"),
		Destinations: []string{"https://api.example.com"},
		Inject:       secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
	}
	cfg.CredentialGroups = map[string][]string{
		"github-read":  {"github:contents:read acme/*"},
		"github-write": {"github:contents:write acme/*"},
		"automation":   {"token:use example-api"},
	}
	cfg.Access = map[string]*config.AccessEntry{
		config.BuiltinPermSessions: {Principals: []string{"user:owner-1"}},
		config.BuiltinPermRevoke:   {Principals: []string{"user:owner-1"}},
		"github-read":              {Principals: []string{"user:owner-1", "user:reviewer-2"}},
		"github-write":             {Principals: []string{"user:owner-1"}},
		"automation":               {None: true},
	}

	mgr, err := newTestManager(t, cfg, auditlog.New(&bytes.Buffer{}, 50), WithGitHubRepoResolver(githubrepo.Resolve), WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	identity := newTestIdentity(t, mgr)

	// 1. Built-in ACL checks (no special owner role).
	if !mgr.CanViewSessions("owner-1", nil) || !mgr.CanRevokeAll("owner-1", nil) {
		t.Fatalf("owner-1 should have gateway:sessions and gateway:revoke")
	}
	if !mgr.CanAccessUI("reviewer-2", nil) || mgr.CanViewSessions("reviewer-2", nil) || mgr.CanRevokeAll("reviewer-2", nil) {
		t.Fatalf("reviewer-2 should have UI access only, not gateway:sessions or gateway:revoke")
	}
	if mgr.CanAccessUI("stranger", nil) {
		t.Fatalf("stranger should not have UI access")
	}

	// 2. access: none grants immediately with no ApproveURL and is usable + revocable.
	autoRes, err := mgr.RequestAccess(context.Background(), RequestAccessInput{Lifetime: "default", Identity: identity,
		Pairs: []PairInput{{Permission: "token:use", Target: "example-api@https://api.example.com"}},
	})
	if err != nil {
		t.Fatalf("RequestAccess access:none failed: %v", err)
	}
	if !autoRes.GrantedImmediately || autoRes.Status != RequestApproved || autoRes.ApproveURL != "" {
		t.Fatalf("unexpected access:none result: %+v", autoRes)
	}
	apiPair, _ := grants.ParsePair("token:use", "example-api@https://api.example.com", buildCatalog(cfg))
	if _, err := mgr.Authorize(context.Background(), identity, apiPair); err != nil {
		t.Fatalf("Authorize for access:none grant failed: %v", err)
	}
	// reviewer-2 lacks gateway:revoke and did not approve autoRes -> denied.
	if err := mgr.RevokeGrant(context.Background(), autoRes.SessionID, autoRes.GrantID, "reviewer-2", nil); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("expected ErrNotAuthorized for reviewer-2 revoking auto-granted grant, got %v", err)
	}
	if err := mgr.RevokeGrant(context.Background(), autoRes.SessionID, autoRes.GrantID, "owner-1", nil); err != nil {
		t.Fatalf("RevokeGrant for access:none failed: %v", err)
	}
	// The approval-free rule still gives standing access, without the grant.
	if res, err := mgr.Authorize(context.Background(), identity, apiPair); err != nil || res.GrantID == autoRes.GrantID {
		t.Fatalf("standing access after revoking the auto-granted grant = %+v, %v", res, err)
	}

	// 3. Multi-group request: reviewer-2 can approve github-read, NOT github-write.
	reqRes, err := mgr.RequestAccess(context.Background(), RequestAccessInput{Lifetime: "default", Identity: identity,
		Pairs: []PairInput{
			{Permission: "github:contents:read", Target: "acme/infra"},
			{Permission: "github:contents:write", Target: "acme/infra"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.ApproveRequest(requestNonceCtx(context.Background(), mgr, reqRes.RequestID), reqRes.RequestID, "reviewer-2", nil); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("expected ErrNotAuthorized for reviewer-2 on mixed request, got %v", err)
	}

	// 4. owner-1 CAN approve the mixed request.
	ownerGrant, err := mgr.ApproveRequest(approveCtxWithTerms(context.Background(), mgr, reqRes.RequestID), reqRes.RequestID, "owner-1", nil)
	if err != nil || ownerGrant.Status != RequestApproved {
		t.Fatalf("owner-1 ApproveRequest on mixed request failed: res=%+v err=%v", ownerGrant, err)
	}

	// 5. reviewer-2 CAN approve a github:contents:read-only request end-to-end and self-revoke it
	// without holding gateway:revoke, while still denied revoking owner-1's grant or sessions.
	readReq, err := mgr.RequestAccess(context.Background(), RequestAccessInput{Lifetime: "default", Identity: identity,
		Pairs: []PairInput{{Permission: "github:contents:read", Target: "acme/other"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := mgr.ApproveRequest(approveCtxWithTerms(context.Background(), mgr, readReq.RequestID), readReq.RequestID, "reviewer-2", nil)
	if err != nil || res.Status != RequestApproved {
		t.Fatalf("reviewer-2 ApproveRequest on github:contents:read failed: res=%+v err=%v", res, err)
	}
	if err := mgr.RevokeGrant(context.Background(), reqRes.SessionID, ownerGrant.GrantID, "reviewer-2", nil); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("reviewer-2 must not revoke owner-1's grant: got %v", err)
	}
	if err := mgr.RevokeSession(context.Background(), reqRes.SessionID, "reviewer-2", nil); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("reviewer-2 must not revoke session: got %v", err)
	}
	if _, err := mgr.RevokeAll(context.Background(), "reviewer-2", nil); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("reviewer-2 must not revoke all: got %v", err)
	}
	if err := mgr.RevokeGrant(context.Background(), readReq.SessionID, res.GrantID, "reviewer-2", nil); err != nil {
		t.Fatalf("reviewer-2 self-revoke failed: %v", err)
	}
}

func TestGrantRevokedWhenReloadRemovesApproverGroup(t *testing.T) {
	cfg := testConfig()
	cfg.Access["all-github"] = &config.AccessEntry{Principals: []string{"idp:gh-approvers"}}

	mgr, core := reloadTestCore(t, cfg, WithGitHubRepoResolver(githubrepo.Resolve))
	identity := newTestIdentity(t, mgr)

	ctx := context.Background()
	const issuer = "https://idp.example.com"
	const sub = "sub-mallory-42"

	res, err := mgr.RequestAccess(ctx, RequestAccessInput{Identity: identity,
		Pairs: []PairInput{{Permission: "github:pull-requests:write", Target: "acme/infra", Lifetime: "never"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	actCtx := approveCtxWithTerms(WithActorIdentity(ctx, issuer, sub), mgr, res.RequestID)
	if _, err := mgr.ApproveRequest(actCtx, res.RequestID, "mallory", []string{"gh-approvers"}); err != nil {
		t.Fatalf("ApproveRequest with approver group: %v", err)
	}

	pair, _ := grants.ParsePair("github:pull-requests:write", "acme/infra", nil)
	auth, err := mgr.Authorize(ctx, identity, pair)
	if err != nil {
		t.Fatal(err)
	}
	// Reloading with the group still allowed keeps the grant live.
	same := *core.cfg
	same.Access = maps.Clone(core.cfg.Access)
	same.Access["all-github"] = &config.AccessEntry{Principals: []string{"idp:gh-approvers", "user:other"}}
	if err := mgr.applyConfig(core, &same, nil); err != nil {
		t.Fatal(err)
	}
	if isClosed(auth.Done) {
		t.Fatal("grant revoked even though approver's recorded group is still allowed")
	}
	// Reloading without the approver's recorded group revokes the grant.
	removed := same
	removed.Access = maps.Clone(same.Access)
	removed.Access["all-github"] = &config.AccessEntry{Principals: []string{"user:other"}}
	if err := mgr.applyConfig(core, &removed, nil); err != nil {
		t.Fatal(err)
	}
	if !isClosed(auth.Done) {
		t.Fatal("reload removing approver's recorded group did not revoke the grant")
	}
}

func TestSSHCertificateAndSessionAuthorizationLifecycle(t *testing.T) {
	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caBlock, err := ssh.MarshalPrivateKey(caPriv, "")
	if err != nil {
		t.Fatal(err)
	}
	caPEM := string(pem.EncodeToMemory(caBlock))

	userPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	userSSHPub, err := ssh.NewPublicKey(userPub)
	if err != nil {
		t.Fatal(err)
	}
	userPubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(userSSHPub)))

	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	// Without ssh.ca_key configured, IssueSSHCertificate returns ErrSSHNotConfigured.
	mgrNoSSH, err := newTestManager(t, testConfig(), auditlog.New(&bytes.Buffer{}, 20), WithGitHubRepoResolver(githubrepo.Resolve), WithClock(clock))
	if err != nil {
		t.Fatal(err)
	}
	defer mgrNoSSH.Close()
	noSSH := newTestIdentity(t, mgrNoSSH)
	if _, err := mgrNoSSH.IssueSSHCertificate(context.Background(), noSSH, userPubLine); !errors.Is(err, sshpolicy.ErrSSHNotConfigured) {
		t.Fatalf("expected ErrSSHNotConfigured, got %v", err)
	}

	// With ssh.ca_key configured and ACL granting auto-approval for box1:agent,
	// IssueSSHCertificate issues a valid session-bound cert.
	cfg := testConfig()
	cfg.SSH.CAKey = secret.New(caPEM)
	cfg.Boxes["box1"] = sshpolicy.BoxConfig{
		Host:    "box1.example.internal:22",
		HostKey: "ssh-ed25519 AAAA",
		Accounts: map[string]sshpolicy.BoxAccountConfig{
			"agent": {Key: secret.New("box-key")},
		},
	}
	cfg.CredentialGroups["box1-auto"] = []string{"ssh:box1:agent"}
	cfg.Access["box1-auto"] = &config.AccessEntry{None: true}

	mgr, err := newTestManager(t, cfg, auditlog.New(&bytes.Buffer{}, 20), WithGitHubRepoResolver(githubrepo.Resolve), WithClock(clock))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	identity := newTestIdentity(t, mgr)

	req, err := mgr.RequestAccess(context.Background(), RequestAccessInput{Identity: identity,
		Pairs: []PairInput{{Permission: "ssh:box1:agent", Target: "box1", Lifetime: "never"}},
	})
	if err != nil || !req.GrantedImmediately {
		t.Fatalf("RequestAccess ssh: res=%+v err=%v", req, err)
	}

	certRes, err := mgr.IssueSSHCertificate(context.Background(), identity, userPubLine)
	if err != nil {
		t.Fatalf("IssueSSHCertificate: %v", err)
	}
	if certRes.KeyID != req.SessionID || certRes.Principal != req.SessionID {
		t.Fatalf("cert identity mismatch: keyID=%q principal=%q want %q", certRes.KeyID, certRes.Principal, req.SessionID)
	}
	if certRes.ValidBefore.Sub(certRes.ValidAfter) > sshCertificateTTL {
		t.Fatalf("cert validity %s exceeds the SSH certificate TTL", certRes.ValidBefore.Sub(certRes.ValidAfter))
	}

	// Re-signing a certificate as a public key must be rejected.
	if _, err := mgr.IssueSSHCertificate(context.Background(), identity, certRes.Certificate); !errors.Is(err, sshpolicy.ErrInvalidPublicKey) {
		t.Fatalf("expected ErrInvalidPublicKey for nested cert, got %v", err)
	}

	// AuthorizeSession covers :exec from ssh:box1:agent and closes Done on revoke.
	execPair, _ := grants.ParsePair("ssh:box1:agent:exec", "box1", nil)
	authExec, err := mgr.AuthorizeSession(context.Background(), req.SessionID, execPair)
	if err != nil {
		t.Fatalf("AuthorizeSession exec: %v", err)
	}

	if err := mgr.RevokeGrant(context.Background(), req.SessionID, authExec.GrantID, "approver-1", nil); err != nil {
		t.Fatalf("RevokeGrant: %v", err)
	}
	select {
	case <-authExec.Done:
	default:
		t.Fatalf("expected authExec.Done channel to close on RevokeGrant")
	}

	sessDone, live := mgr.SessionLive(req.SessionID)
	if !live {
		t.Fatalf("expected session to remain live while the SSH certificate is live")
	}
	if err := mgr.RevokeSession(context.Background(), req.SessionID, "approver-1", nil); err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}
	select {
	case <-sessDone:
	default:
		t.Fatalf("expected session Done channel to close on RevokeSession")
	}
	if _, live := mgr.SessionLive(req.SessionID); live {
		t.Fatalf("expected revoked session to report not live")
	}
	if _, err := mgr.IssueSSHCertificate(context.Background(), identity, userPubLine); !errors.Is(err, ErrConfigChanged) {
		t.Fatalf("expected ErrConfigChanged for revoked authority, got %v", err)
	}
}

func TestDeclineAndRequestExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mgr := newTimingManager(t, testConfig())
		defer mgr.Close()
		identity := newTestIdentity(t, mgr)
		declined := timingRequest(t, mgr, identity, "", nil)
		if err := mgr.DeclineRequest(requestNonceCtx(t.Context(), mgr, declined.RequestID), declined.RequestID, "approver-1", nil); err != nil {
			t.Fatal(err)
		}
		view, err := mgr.ApprovePageView(t.Context(), declined.RequestID)
		if err != nil || view.State != RequestDeclined {
			t.Fatalf("declined approval: %+v, %v", view, err)
		}

		expired := timingRequest(t, mgr, identity, "", nil)
		sleepUntil(t, expired.ExpiresAt)
		view, err = mgr.ApprovePageView(t.Context(), expired.RequestID)
		if err != nil || view.State != RequestExpired {
			t.Fatalf("expired approval: %+v, %v", view, err)
		}
	})
}

func TestRevokeGrantSessionAndAll(t *testing.T) {
	mgr := newConcManager(t, concConfig(t))
	first, second := concApprovedSession(t, mgr), concApprovedSession(t, mgr)
	ctx := t.Context()
	snapshot, err := mgr.StatusSnapshot(ctx)
	if err != nil || len(snapshot.Sessions) != 2 {
		t.Fatalf("initial snapshot: %+v, %v", snapshot, err)
	}
	if want := config.ClientSummaries(mgr.Config().Clients); len(want) == 0 || !slices.Equal(snapshot.Clients, want) {
		t.Fatalf("snapshot clients = %+v, want %+v", snapshot.Clients, want)
	}
	if err := mgr.RevokeGrant(ctx, first.id, first.grantID, concApprover, nil); err != nil {
		t.Fatal(err)
	}
	if n := concGrantCount(t, mgr, first.id); n != 2 {
		t.Fatalf("first slot has %d grants after revoking one, want 2", n)
	}
	if err := mgr.RevokeSession(ctx, first.id, concApprover, nil); err != nil {
		t.Fatal(err)
	}
	snapshot, err = mgr.StatusSnapshot(ctx)
	if err != nil || len(snapshot.Sessions) != 1 || snapshot.Sessions[0].ID != second.id {
		t.Fatalf("snapshot after targeted revoke: %+v, %v", snapshot, err)
	}
	if n, err := mgr.RevokeAll(ctx, concApprover, nil); err != nil || n != 1 {
		t.Fatalf("RevokeAll = %d, %v", n, err)
	}
	snapshot, err = mgr.StatusSnapshot(ctx)
	if err != nil || len(snapshot.Sessions) != 0 {
		t.Fatalf("snapshot after RevokeAll: %+v, %v", snapshot, err)
	}
}

func TestSweeperReclaimsExpiredRequestAndEmptySlot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mgr := newTimingManager(t, testConfig(), WithSweeperInterval(time.Minute), WithTerminalGrace(time.Minute))
		defer mgr.Close()
		start := time.Now()
		identity := newTestIdentity(t, mgr)
		req := timingRequest(t, mgr, identity, "", nil)
		sleepUntil(t, req.ExpiresAt)
		if _, live := mgr.SessionLive(req.SessionID); live {
			t.Fatal("expired request kept its slot")
		}
		if st, ok := pendingState(t, mgr, req.RequestID); !ok || st != RequestExpired {
			t.Fatalf("terminal summary missing: %s, %v", st, ok)
		}
		sleepUntil(t, start.Add(requestExpiryDuration+2*time.Minute))
		if _, ok := pendingState(t, mgr, req.RequestID); ok {
			t.Fatal("sweeper retained expired terminal summary")
		}
	})
}

func TestProxyHotPathDoesNotAcquireEnrollmentMutex(t *testing.T) {
	cfg := testConfig()
	const tok = "gwc_proxy_lockfree_token_0123456789___________A"
	cfg.Clients = map[string]config.ClientConfig{
		"agent": {TokenHash: config.HashClientToken(tok)},
	}
	cfg.AgentIdentity = enrolled.Namespace(t, time.Now())
	mgr, err := NewUnlocked(cfg, auditlog.New(&bytes.Buffer{}, 50))
	if err != nil {
		t.Fatalf("NewUnlocked: %v", err)
	}
	defer mgr.Close()

	// IsAgentLocked must not take mgr.mu.
	mgr.mu.Lock()
	locked := mgr.IsAgentLocked()
	mgr.mu.Unlock()
	if locked {
		t.Fatal("IsAgentLocked() = true on unlocked manager")
	}

	req, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, tok)
	// Inside enrollment.Admit's callback, enrollment.mu is held. Calling
	// IsAgentLocked, AuthorizeToken, and AuthorizeHetznerToken must complete
	// without trying to acquire enrollment.mu (which would deadlock).
	if err := mgr.enrollment.Admit(req, func(enroll.Peer) error {
		if mgr.IsAgentLocked() {
			t.Fatal("IsAgentLocked() = true while unlocked")
		}
		if _, err := mgr.AuthorizeToken(t.Context(), "gwb_nonexistent", "https://api.example.com", nil); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("AuthorizeToken err = %v, want ErrInvalidToken", err)
		}
		if _, err := mgr.AuthorizeHetznerToken(t.Context(), "gwh_nonexistent", "staging"); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("AuthorizeHetznerToken err = %v, want ErrInvalidToken", err)
		}
		return nil
	}); err != nil {
		t.Fatalf("enrollment.Admit: %v", err)
	}
}

// Concurrent NewUnlocked calls sharing a *config.Config input must not mutate
// cfg.Generation in place.
func TestNewUnlockedDoesNotMutateSharedConfig(t *testing.T) {
	cfg := testConfig()
	cfg.Generation = 0

	var wg sync.WaitGroup
	errs := make(chan error, 3)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			mgr, err := NewUnlocked(cfg, auditlog.New(nil, 20))
			if err != nil {
				errs <- err
				return
			}
			defer mgr.Close()
			if got := mgr.Config().Generation; got != 1 {
				errs <- fmt.Errorf("manager Config().Generation = %d, want 1", got)
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		if got := cfg.Generation; got != 0 {
			errs <- fmt.Errorf("shared cfg.Generation mutated to %d, want 0", got)
		}
	}()
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if cfg.Generation != 0 {
		t.Fatalf("shared cfg.Generation = %d after NewUnlocked, want 0", cfg.Generation)
	}
}

// Both unattended startup and interactive unlock must deliver the published
// generation-1 config snapshot to WithOnUnlock callbacks.
func TestOnUnlockReceivesPublishedGeneration(t *testing.T) {
	fx := newLockedTestFixture(t)

	t.Run("interactive_unlock", func(t *testing.T) {
		var cbCfg *config.Config
		mgr, err := NewManager(fx.encYAML, fx.loadOptions(true), auditlog.New(&bytes.Buffer{}, 50),
			WithGitHubRepoResolver(githubrepo.Resolve),
			WithOnUnlock(func(cfg *config.Config) { cbCfg = cfg }),
		)
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		defer mgr.Close()
		if err := mgr.Unlock(context.Background(), config.UnlockInput{Passphrase: secret.New(fx.passphrase)}); err != nil {
			t.Fatalf("Unlock: %v", err)
		}
		if cbCfg == nil || cbCfg.Generation != 1 {
			t.Fatalf("interactive onUnlock cfg.Generation = %v, want 1", cbCfg)
		}
		if mgr.Config().Generation != 1 {
			t.Fatalf("mgr.Config().Generation = %d, want 1", mgr.Config().Generation)
		}
	})

	t.Run("unattended_startup", func(t *testing.T) {
		opts := fx.loadOptions(true)
		opts.Passphrase = fx.passphrase
		var cbCfg *config.Config
		mgr, err := NewManager(fx.encYAML, opts, auditlog.New(&bytes.Buffer{}, 50),
			WithGitHubRepoResolver(githubrepo.Resolve),
			WithOnUnlock(func(cfg *config.Config) { cbCfg = cfg }),
		)
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		defer mgr.Close()
		if cbCfg == nil || cbCfg.Generation != 1 {
			t.Fatalf("unattended onUnlock cfg.Generation = %v, want 1", cbCfg)
		}
		if mgr.Config().Generation != 1 {
			t.Fatalf("mgr.Config().Generation = %d, want 1", mgr.Config().Generation)
		}
	})
}

type closeContextBlockingWriter struct {
	startedOnce sync.Once
	started     chan struct{}
	release     chan struct{}
}

func (w *closeContextBlockingWriter) Write(p []byte) (int, error) {
	w.startedOnce.Do(func() { close(w.started) })
	<-w.release
	return len(p), nil
}

// CloseContext must bound audit draining to the caller's context deadline and
// return an incomplete-delivery error when the deadline expires.
func TestManagerCloseContextHonorsDeadline(t *testing.T) {
	w := &closeContextBlockingWriter{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	defer close(w.release)

	mgr, err := NewUnlocked(testConfig(), auditlog.New(w, 20))
	if err != nil {
		t.Fatalf("NewUnlocked: %v", err)
	}
	mgr.audit.enqueue(deferredAudit{level: auditInfo, event: "config_reloaded"})
	mgr.audit.drainAsync()
	select {
	case <-w.started:
	case <-time.After(2 * time.Second):
		t.Fatal("audit drainer did not enter writer")
	}

	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	closeErr := mgr.CloseContext(ctx)
	elapsed := time.Since(start)
	if closeErr == nil || !strings.Contains(closeErr.Error(), "audit delivery incomplete") {
		t.Fatalf("CloseContext err = %v, want audit delivery incomplete", closeErr)
	}
	if elapsed > 600*time.Millisecond {
		t.Fatalf("CloseContext took %v with a 100ms context, want <= 600ms", elapsed)
	}
}
