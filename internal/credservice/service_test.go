package credservice

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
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
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

func approveRequest(t *testing.T, mgr *Manager, requestID string) *ApproveRequestResult {
	t.Helper()
	res, err := mgr.ApproveRequest(context.Background(), requestID, "approver-1", nil)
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
			Access:        config.Duration(12 * time.Hour),
			RefreshWindow: config.Duration(24 * time.Hour),
			SessionIdle:   config.Duration(60 * time.Minute),
		},
		Boxes: map[string]sshpolicy.BoxConfig{
			"box1": {
				Host:     "box1.example.internal:22",
				HostKey:  "ssh-ed25519 AAAA",
				Accounts: map[string]sshpolicy.BoxAccountConfig{"agent": {Key: "key"}},
			},
		},
		Secrets: map[string]secretpolicy.SecretConfig{
			"openai": {
				Value:        "sk-test",
				Destinations: []string{"https://api.openai.com"},
				Inject:       secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
			},
		},
		LoadedAt: time.Now().UTC(),
	}
}

func TestSessionKeyFormatGrantsLifecycleAndRefresh(t *testing.T) {
	var nowMu sync.Mutex
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	getNow := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		nowMu.Lock()
		now = now.Add(d)
		nowMu.Unlock()
	}

	var logBuf bytes.Buffer
	log := auditlog.New(&logBuf, 50)

	mgr, err := NewUnlocked(testConfig(), log, WithGitHubRepoResolver(githubrepo.Resolve), WithClock(getNow))
	if err != nil {
		t.Fatalf("NewUnlocked: %v", err)
	}
	defer mgr.Close()

	// 1. First RequestAccess creates a session and returns a gws_ 256-bit key + approve_url.
	reqRes, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
		Pairs: []PairInput{
			{Permission: "github:write", Target: "acme/infra"},
			{Permission: "github:read", Target: "acme/infra"},
		},
	})
	if err != nil {
		t.Fatalf("RequestAccess: %v", err)
	}
	if !strings.HasPrefix(reqRes.SessionKey, "gws_") {
		t.Fatalf("expected gws_ prefix on session key, got %q", reqRes.SessionKey)
	}
	rawKey, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(reqRes.SessionKey, "gws_"))
	if err != nil || len(rawKey) != 32 {
		t.Fatalf("expected 32 random bytes (256 bits) in session key, got len=%d err=%v", len(rawKey), err)
	}
	if len(reqRes.SessionID) != 64 || len(reqRes.RequestID) != 64 {
		t.Fatalf("expected 256-bit hex IDs (64 chars), got session=%q request=%q", reqRes.SessionID, reqRes.RequestID)
	}
	if reqRes.ApproveURL != "https://ui.example.internal/approve/"+reqRes.RequestID {
		t.Fatalf("approve_url = %q", reqRes.ApproveURL)
	}
	if reqRes.Status != RequestPending {
		t.Fatalf("status = %q, want pending", reqRes.Status)
	}
	if strings.Contains(logBuf.String(), reqRes.SessionKey) {
		t.Fatalf("session key leaked into audit log!")
	}

	// Verify ApprovePageView includes PrivateRead and pairs.
	view, err := mgr.ApprovePageView(context.Background(), reqRes.RequestID)
	if err != nil || !view.PrivateRead || len(view.Pairs) != 2 {
		t.Fatalf("ApprovePageView = %+v err=%v", view, err)
	}

	// 2. Long-poll AccessStatus wakes up immediately upon owner approval.
	go func() {
		time.Sleep(15 * time.Millisecond)
		approveRequest(t, mgr, reqRes.RequestID)
	}()
	st, err := mgr.AccessStatus(context.Background(), AccessStatusInput{
		SessionKey:  reqRes.SessionKey,
		RequestID:   reqRes.RequestID,
		WaitSeconds: 5,
	})
	if err != nil {
		t.Fatalf("AccessStatus: %v", err)
	}
	if st.Status != RequestApproved {
		t.Fatalf("status = %q, want approved", st.Status)
	}

	// 3. Re-requesting an already-covered pair requires no approval and does not echo session key.
	dupRes, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
		SessionKey: reqRes.SessionKey,
		Pairs:      []PairInput{{Permission: "github:write", Target: "acme/infra@agent/abc/branch"}},
	})
	if err != nil {
		t.Fatalf("RequestAccess duplicate: %v", err)
	}
	if !dupRes.AlreadyGranted || dupRes.SessionKey != "" {
		t.Errorf("unexpected duplicate result: %+v", dupRes)
	}

	// 4. Authorize checks grant + updates LastUsedAt.
	pair, _ := grants.ParsePair("github:write", "acme/infra", nil)
	if _, err := mgr.Authorize(context.Background(), "", reqRes.SessionKey, pair); err != nil {
		t.Fatalf("Authorize failed: %v", err)
	}

	// 5. Advance 13 hours (past 12h access expiry AND past 60m idle timeout, inside 24h refresh window).
	advance(13 * time.Hour)

	// Concurrent RefreshAccess calls all succeed cleanly.
	var wg sync.WaitGroup
	errs := make(chan error, 10)
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := mgr.RefreshAccess(context.Background(), "", reqRes.SessionKey)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent RefreshAccess error: %v", err)
		}
	}

	// 6. Refresh repeats indefinitely across cycles while refreshable (§5.3).
	for i := 2; i <= 4; i++ {
		advance(13 * time.Hour)
		res, err := mgr.RefreshAccess(context.Background(), "", reqRes.SessionKey)
		if err != nil {
			t.Fatalf("refresh cycle %d failed: %v", i, err)
		}
		if res.RefreshedCount != 1 {
			t.Fatalf("cycle %d: RefreshedCount = %d, want 1", i, res.RefreshedCount)
		}
	}

	// 7. ReleaseAccess drops all grants; after session_idle (60m), session key expires.
	if err := mgr.ReleaseAccess(context.Background(), "", reqRes.SessionKey); err != nil {
		t.Fatalf("ReleaseAccess: %v", err)
	}
	if _, err := mgr.Authorize(context.Background(), "", reqRes.SessionKey, pair); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("expected ErrAccessDenied after ReleaseAccess, got %v", err)
	}
	advance(61 * time.Minute)
	if _, err := mgr.Authorize(context.Background(), "", reqRes.SessionKey, pair); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("expected ErrInvalidSession after idle timeout, got %v", err)
	}
}

func TestDeclineAndRequestExpiry(t *testing.T) {
	var nowMu sync.Mutex
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	getNow := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	mgr, err := NewUnlocked(testConfig(), auditlog.New(&bytes.Buffer{}, 50), WithGitHubRepoResolver(githubrepo.Resolve), WithClock(getNow))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	// Decline case: long-poll wakes with "declined".
	r1, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
		Pairs: []PairInput{{Permission: "github:merge", Target: "acme/infra#41"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(15 * time.Millisecond)
		_ = mgr.DeclineRequest(context.Background(), r1.RequestID, "approver-1", nil)
	}()
	st, err := mgr.AccessStatus(context.Background(), AccessStatusInput{
		SessionKey:  r1.SessionKey,
		RequestID:   r1.RequestID,
		WaitSeconds: 5,
	})
	if err != nil || st.Status != RequestDeclined {
		t.Fatalf("expected declined, got st=%+v err=%v", st, err)
	}

	// 15-minute expiry case: advancing clock expires request.
	r2, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
		SessionKey: r1.SessionKey,
		Pairs:      []PairInput{{Permission: "github:pr", Target: "acme/infra"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	nowMu.Lock()
	now = now.Add(16 * time.Minute)
	nowMu.Unlock()

	st2, err := mgr.AccessStatus(context.Background(), AccessStatusInput{
		SessionKey: r1.SessionKey,
		RequestID:  r2.RequestID,
	})
	if err != nil || st2.Status != RequestExpired {
		t.Fatalf("expected expired after 15m, got st=%+v err=%v", st2, err)
	}
}

func TestRevokeGrantSessionAndAll(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

	mgr, err := NewUnlocked(testConfig(), auditlog.New(&bytes.Buffer{}, 50), WithGitHubRepoResolver(githubrepo.Resolve), WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("NewUnlocked: %v", err)
	}
	defer mgr.Close()

	r1, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
		Pairs: []PairInput{{Permission: "github:read", Target: "acme/infra"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	approveRequest(t, mgr, r1.RequestID)

	r2, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
		Pairs: []PairInput{{Permission: "github:pr", Target: "acme/infra"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	approveRequest(t, mgr, r2.RequestID)

	snap, err := mgr.StatusSnapshot(context.Background())
	if err != nil || len(snap.Sessions) != 2 {
		t.Fatalf("expected 2 sessions in snapshot, got %d err=%v", len(snap.Sessions), err)
	}

	s0 := snap.Sessions[0]
	if err := mgr.RevokeGrant(context.Background(), s0.ID, s0.Grants[0].ID, "approver-1", nil); err != nil {
		t.Fatalf("RevokeGrant: %v", err)
	}
	snap, _ = mgr.StatusSnapshot(context.Background())
	for _, sv := range snap.Sessions {
		if sv.ID == s0.ID && len(sv.Grants) != 0 {
			t.Fatalf("expected 0 grants remaining in session %s", s0.ID)
		}
	}

	if err := mgr.RevokeSession(context.Background(), s0.ID, "approver-1", nil); err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}
	snap, _ = mgr.StatusSnapshot(context.Background())
	if len(snap.Sessions) != 1 {
		t.Fatalf("expected 1 session after RevokeSession, got %d", len(snap.Sessions))
	}

	if n, err := mgr.RevokeAll(context.Background(), "approver-1", nil); err != nil || n != 1 {
		t.Fatalf("RevokeAll returned (%d, %v), want (1, nil)", n, err)
	}
	snap, _ = mgr.StatusSnapshot(context.Background())
	if len(snap.Sessions) != 0 {
		t.Fatalf("expected 0 sessions after RevokeAll, got %d", len(snap.Sessions))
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
	encYAML    []byte
	policy     config.LoadPolicy
	fileIDPath string
	passphrase string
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
status_page:
  addr: 127.0.0.1:8444
  cert: /tmp/status.crt
  key: /tmp/status.key
idp:
  issuer: https://idp.example.com
  client_id: gateway-gw1
clients:
  claude:
    token_hash: "` + config.HashClientToken("gwc_locked_transition_token_0123456789") + `"
unlock:
  - "user:approver-1"
credential_groups:
  all-github: ["github:* *"]
access:
  "gateway:sessions": ["user:approver-1"]
  "gateway:revoke": ["user:approver-1"]
  all-github: ["user:approver-1"]
lifetimes:
  access: 12h
  refresh_window: 24h
  session_idle: 60m
github:
  token: ghp_test
  ssh_key: |
    ` + sshKeyIndent + `
  host_keys: ["ssh-ed25519 AAAA"]
  identity: { name: Owner, email: owner@example.com }
  push: { force_own_prefix: false, deny_github_dir: true }
signing:
  key: |
    ` + sshKeyIndent + `
limits:
  mirror_disk: 50GiB
`)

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
			KeyGroups:       []sops.KeyGroup{{mk1}, {mk2}},
			ShamirThreshold: 2,
			LastModified:    time.Now().UTC(),
			Version:         "3.13.3",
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
		encYAML: encYAML,
		policy: config.LoadPolicy{
			AllowedKeyTypes:    []string{"age"},
			AllowedRecipients:  []string{fileKey.Recipient().String(), symRecipient},
			MinKeyGroups:       2,
			MinShamirThreshold: 2,
		},
		fileIDPath: fileIDPath,
		passphrase: passphrase,
	}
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
	// While locked, AuthenticateClient must return ErrLocked and never trust unencrypted bootstrap YAML.
	if _, err := mgr.AuthenticateClient("gwc_locked_transition_token_0123456789"); !errors.Is(err, ErrLocked) {
		t.Fatalf("AuthenticateClient while locked = %v, want ErrLocked", err)
	}
	if _, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
		Pairs: []PairInput{{Permission: "github:read", Target: "acme/infra"}},
	}); !errors.Is(err, ErrLocked) {
		t.Fatalf("expected ErrLocked while locked, got %v", err)
	}

	if err := mgr.Unlock(context.Background(), config.UnlockInput{Passphrase: "wrong-passphrase"}); err == nil {
		t.Fatalf("wrong passphrase unexpectedly unlocked manager")
	}
	if !mgr.IsLocked() {
		t.Fatalf("manager should remain locked after wrong passphrase")
	}

	plan := mgr.UnlockPlan()
	if plan == nil || len(plan.Groups) != 2 || !plan.Groups[0].Satisfied || plan.Groups[1].Satisfied || !plan.AcceptsPassphrase {
		t.Fatalf("unexpected UnlockPlan: %+v", plan)
	}

	if err := mgr.Unlock(context.Background(), config.UnlockInput{Passphrase: passphrase}); err != nil {
		t.Fatalf("Unlock with correct passphrase failed: %v", err)
	}
	if mgr.IsLocked() {
		t.Fatalf("expected manager to be ready after unlock")
	}
	if name, err := mgr.AuthenticateClient("gwc_locked_transition_token_0123456789"); err != nil || name != "claude" {
		t.Fatalf("AuthenticateClient after unlock = (%q, %v), want (\"claude\", nil)", name, err)
	}
	if !unlockedCallbackCalled {
		t.Errorf("expected onUnlock callback to be invoked")
	}
	if mgr.encryptedYAML != nil {
		t.Errorf("expected encryptedYAML to be dropped after unlock")
	}

	res, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
		Pairs: []PairInput{{Permission: "github:read", Target: "acme/infra"}},
	})
	if err != nil {
		t.Fatalf("RequestAccess after unlock failed: %v", err)
	}
	if res.ApproveURL == "" {
		t.Fatalf("expected approve_url after unlock")
	}
}

func TestDefaultGrantNoAutoRefresh(t *testing.T) {
	var nowMu sync.Mutex
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	getNow := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	mgr, err := NewUnlocked(testConfig(), auditlog.New(&bytes.Buffer{}, 50), WithGitHubRepoResolver(githubrepo.Resolve), WithClock(getNow))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	noRefresh := false
	r, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
		Pairs:   []PairInput{{Permission: "github:read", Target: "acme/infra"}},
		Refresh: &noRefresh,
	})
	if err != nil {
		t.Fatal(err)
	}
	approveRequest(t, mgr, r.RequestID)

	// Advance to 1 minute before expiry (inside autoRefreshLeeway).
	nowMu.Lock()
	now = now.Add(11*time.Hour + 59*time.Minute)
	nowMu.Unlock()

	pair, _ := grants.ParsePair("github:read", "acme/infra", nil)
	res, err := mgr.Authorize(context.Background(), "", r.SessionKey, pair)
	if err != nil {
		t.Fatalf("Authorize before expiry failed: %v", err)
	}
	// Default grant with refresh=false must NOT extend its expiry on Authorize.
	origExp := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	if !res.ExpiresAt.Equal(origExp) {
		t.Fatalf("default grant expiry changed to %v, want %v", res.ExpiresAt, origExp)
	}

	// Once past 12h, grant is no longer live and RefreshAccess refuses it.
	nowMu.Lock()
	now = now.Add(2 * time.Minute)
	nowMu.Unlock()
	if _, err := mgr.Authorize(context.Background(), "", r.SessionKey, pair); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("expected ErrAccessDenied after expiry, got %v", err)
	}
	if _, err := mgr.RefreshAccess(context.Background(), "", r.SessionKey); !errors.Is(err, ErrGrantNotRefreshable) {
		t.Fatalf("expected ErrGrantNotRefreshable for refresh=false grant, got %v", err)
	}
}

func TestLeaseBackgroundRenewalAndPolicyRecheckEndsGrant(t *testing.T) {
	cfg := testConfig()
	cfg.CredentialGroups = map[string][]string{
		"github-write": {"github:write acme/*"},
	}
	cfg.Access = map[string]*config.AccessEntry{
		config.BuiltinPermSessions: {Principals: []string{"user:owner-1"}},
		config.BuiltinPermRevoke:   {Principals: []string{"user:owner-1"}},
		"github-write":             {Principals: []string{"user:owner-1", "user:reviewer-2"}},
	}
	// Short access duration so the background lease renewal timer fires promptly in the test.
	cfg.Lifetimes.Access = config.Duration(40 * time.Millisecond)

	mgr, err := NewUnlocked(cfg, auditlog.New(&bytes.Buffer{}, 50), WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	noRefresh := false
	r, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
		Pairs:    []PairInput{{Permission: "github:write", Target: "acme/infra"}},
		Lifetime: "3d",
		Refresh:  &noRefresh,
	})
	if err != nil {
		t.Fatal(err)
	}
	comp, err := mgr.ApproveRequest(context.Background(), r.RequestID, "reviewer-2", nil)
	if err != nil {
		t.Fatal(err)
	}
	initialExp := comp.ExpiresAt

	// Wait for background lease renewal to advance expiresAt past initialExp.
	pair, _ := grants.ParsePair("github:write", "acme/infra", nil)
	deadline := time.Now().Add(2 * time.Second)
	renewed := false
	for time.Now().Before(deadline) {
		authRes, authErr := mgr.Authorize(context.Background(), "", r.SessionKey, pair)
		if authErr == nil && authRes.ExpiresAt.After(initialExp) {
			renewed = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !renewed {
		t.Fatalf("expected background 3d lease renewal timer to extend grant expiry")
	}

	// Now remove reviewer-2 from the active policy; the next background lease
	// renewal MUST re-check the approver and end the grant.
	core, _ := mgr.getCore()
	core.mu.Lock()
	core.cfg.Access["github-write"] = &config.AccessEntry{Principals: []string{"user:owner-1"}}
	core.mu.Unlock()

	deadline = time.Now().Add(2 * time.Second)
	var authErr error
	for time.Now().Before(deadline) {
		_, authErr = mgr.Authorize(context.Background(), "", r.SessionKey, pair)
		if errors.Is(authErr, ErrAccessDenied) {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !errors.Is(authErr, ErrAccessDenied) {
		t.Fatalf("expected grant to be ended by background renewal re-check, got %v", authErr)
	}

	// Re-requesting the pair must NOT claim AlreadyGranted once removed.
	r2, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
		SessionKey: r.SessionKey,
		Pairs:      []PairInput{{Permission: "github:write", Target: "acme/infra"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if r2.AlreadyGranted {
		t.Fatalf("revoked grant must not be counted as held / AlreadyGranted")
	}
}

func TestRefreshAccessRechecksApproverPolicyAndRemovesGrant(t *testing.T) {
	var nowMu sync.Mutex
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	getNow := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	cfg := testConfig()
	cfg.CredentialGroups = map[string][]string{
		"github-read": {"github:read acme/*"},
	}
	cfg.Access = map[string]*config.AccessEntry{
		config.BuiltinPermSessions: {Principals: []string{"user:owner-1"}},
		config.BuiltinPermRevoke:   {Principals: []string{"user:owner-1"}},
		"github-read":              {Principals: []string{"user:owner-1", "user:reviewer-2"}},
	}

	mgr, err := NewUnlocked(cfg, auditlog.New(&bytes.Buffer{}, 50), WithGitHubRepoResolver(githubrepo.Resolve), WithClock(getNow))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	r, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
		Pairs: []PairInput{{Permission: "github:read", Target: "acme/infra"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.ApproveRequest(context.Background(), r.RequestID, "reviewer-2", nil); err != nil {
		t.Fatal(err)
	}

	// First refresh succeeds while reviewer-2 is still allowed.
	nowMu.Lock()
	now = now.Add(6 * time.Hour)
	nowMu.Unlock()
	if _, err := mgr.RefreshAccess(context.Background(), "", r.SessionKey); err != nil {
		t.Fatalf("RefreshAccess while allowed: %v", err)
	}

	// Remove reviewer-2 from the policy; RefreshAccess MUST revoke the grant and fail.
	core, _ := mgr.getCore()
	core.mu.Lock()
	core.cfg.Access["github-read"] = &config.AccessEntry{Principals: []string{"user:owner-1"}}
	core.mu.Unlock()

	if _, err := mgr.RefreshAccess(context.Background(), "", r.SessionKey); !errors.Is(err, ErrGrantNotRefreshable) {
		t.Fatalf("RefreshAccess after policy removal = %v, want ErrGrantNotRefreshable", err)
	}

	// Grant is completely gone (Authorize denied and not in StatusSnapshot).
	pair, _ := grants.ParsePair("github:read", "acme/infra", nil)
	if _, err := mgr.Authorize(context.Background(), "", r.SessionKey, pair); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("Authorize after policy-revoked refresh = %v, want ErrAccessDenied", err)
	}
	snap, _ := mgr.StatusSnapshot(context.Background())
	for _, sv := range snap.Sessions {
		if sv.ID == r.SessionID && len(sv.Grants) != 0 {
			t.Fatalf("expected 0 grants remaining after policy-revoked refresh, got %d", len(sv.Grants))
		}
	}
}

func TestAlreadyGrantedChecksLifetimeAndRefreshAndReportsRealValues(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	mgr, err := NewUnlocked(testConfig(), auditlog.New(&bytes.Buffer{}, 50), WithGitHubRepoResolver(githubrepo.Resolve), WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	// Grant default lifetime with refresh=false.
	noRefresh := false
	r1, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
		Pairs:   []PairInput{{Permission: "github:write", Target: "acme/infra"}},
		Refresh: &noRefresh,
	})
	if err != nil {
		t.Fatal(err)
	}
	approveRequest(t, mgr, r1.RequestID)

	// Requesting the SAME pair with refresh=true or lifetime=7d must NOT be AlreadyGranted.
	yesRefresh := true
	rNeedRefresh, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
		SessionKey: r1.SessionKey,
		Pairs:      []PairInput{{Permission: "github:write", Target: "acme/infra"}},
		Refresh:    &yesRefresh,
	})
	if err != nil || rNeedRefresh.AlreadyGranted || rNeedRefresh.ApproveURL == "" {
		t.Fatalf("expected new approval when requesting refresh=true over refresh=false grant: res=%+v err=%v", rNeedRefresh, err)
	}

	rNeed7d, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
		SessionKey: r1.SessionKey,
		Pairs:      []PairInput{{Permission: "github:write", Target: "acme/infra"}},
		Lifetime:   "7d",
		Refresh:    &noRefresh,
	})
	if err != nil || rNeed7d.AlreadyGranted || rNeed7d.ApproveURL == "" {
		t.Fatalf("expected new approval when requesting 7d over default grant: res=%+v err=%v", rNeed7d, err)
	}

	// Approve a 3d refresh=true grant, then request default refresh=false:
	// AlreadyGranted must report the ACTUAL covering grant's 3d / refresh=true / lease end.
	r3d, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
		SessionKey: r1.SessionKey,
		Pairs:      []PairInput{{Permission: "github:pr", Target: "acme/infra"}},
		Lifetime:   "3d",
		Refresh:    &yesRefresh,
	})
	if err != nil {
		t.Fatal(err)
	}
	approveRequest(t, mgr, r3d.RequestID)

	covered, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
		SessionKey: r1.SessionKey,
		Pairs:      []PairInput{{Permission: "github:pr", Target: "acme/infra"}},
		Lifetime:   "default",
		Refresh:    &noRefresh,
	})
	if err != nil || !covered.AlreadyGranted {
		t.Fatalf("expected AlreadyGranted=true, got res=%+v err=%v", covered, err)
	}
	if covered.Lifetime != "3d" || !covered.Refresh || !covered.ExpiresAt.Equal(now.Add(72*time.Hour)) {
		t.Fatalf("AlreadyGranted echoed wrong values: lifetime=%q refresh=%v expires=%v", covered.Lifetime, covered.Refresh, covered.ExpiresAt)
	}
}

func TestSweeperReclaimsExpiredAndIdleState(t *testing.T) {
	var nowMu sync.Mutex
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	getNow := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	mgr, err := NewUnlocked(testConfig(), auditlog.New(&bytes.Buffer{}, 50), WithGitHubRepoResolver(githubrepo.Resolve),
		WithClock(getNow),
		WithSweeperInterval(15*time.Millisecond),
		WithTerminalGrace(1*time.Minute),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	if _, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
		Pairs: []PairInput{{Permission: "github:read", Target: "acme/infra"}},
	}); err != nil {
		t.Fatal(err)
	}

	// Advance past request expiry (15m) + terminal grace (1m) + session idle (60m).
	nowMu.Lock()
	now = now.Add(2 * time.Hour)
	nowMu.Unlock()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		core, _ := mgr.getCore()
		core.mu.Lock()
		nSess := len(core.sessionsByID)
		nPend := len(core.pendingByHash)
		core.mu.Unlock()
		if nSess == 0 && nPend == 0 {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("sweeper failed to reclaim expired pending request and idle session")
}

func TestApprovalNoneImmediateGrantAndMultiApproverEnforcement(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	cfg := testConfig()
	cfg.Secrets["example-api"] = secretpolicy.SecretConfig{
		Value:        "example-api-secret",
		Destinations: []string{"https://api.example.com"},
		Inject:       secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
	}
	cfg.CredentialGroups = map[string][]string{
		"github-read":  {"github:read acme/*"},
		"github-write": {"github:write acme/*"},
		"automation":   {"token:use example-api"},
	}
	cfg.Access = map[string]*config.AccessEntry{
		config.BuiltinPermSessions: {Principals: []string{"user:owner-1"}},
		config.BuiltinPermRevoke:   {Principals: []string{"user:owner-1"}},
		"github-read":              {Principals: []string{"user:owner-1", "user:reviewer-2"}},
		"github-write":             {Principals: []string{"user:owner-1"}},
		"automation":               {None: true},
	}

	mgr, err := NewUnlocked(cfg, auditlog.New(&bytes.Buffer{}, 50), WithGitHubRepoResolver(githubrepo.Resolve), WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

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
	autoRes, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
		Pairs: []PairInput{{Permission: "token:use", Target: "example-api@https://api.example.com"}},
	})
	if err != nil {
		t.Fatalf("RequestAccess access:none failed: %v", err)
	}
	if !autoRes.GrantedImmediately || autoRes.Status != RequestApproved || autoRes.ApproveURL != "" {
		t.Fatalf("unexpected access:none result: %+v", autoRes)
	}
	apiPair, _ := grants.ParsePair("token:use", "example-api@https://api.example.com", buildCatalog(cfg))
	if _, err := mgr.Authorize(context.Background(), "", autoRes.SessionKey, apiPair); err != nil {
		t.Fatalf("Authorize for access:none grant failed: %v", err)
	}
	// reviewer-2 lacks gateway:revoke and did not approve autoRes -> denied.
	if err := mgr.RevokeGrant(context.Background(), autoRes.SessionID, autoRes.GrantID, "reviewer-2", nil); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("expected ErrNotAuthorized for reviewer-2 revoking auto-granted grant, got %v", err)
	}
	if err := mgr.RevokeGrant(context.Background(), autoRes.SessionID, autoRes.GrantID, "owner-1", nil); err != nil {
		t.Fatalf("RevokeGrant for access:none failed: %v", err)
	}
	if _, err := mgr.Authorize(context.Background(), "", autoRes.SessionKey, apiPair); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("expected ErrAccessDenied after revoking auto-granted grant, got %v", err)
	}

	// 3. Multi-group request: reviewer-2 can approve github-read, NOT github-write.
	reqRes, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
		SessionKey: autoRes.SessionKey,
		Pairs: []PairInput{
			{Permission: "github:read", Target: "acme/infra"},
			{Permission: "github:write", Target: "acme/infra"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.ApproveRequest(context.Background(), reqRes.RequestID, "reviewer-2", nil); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("expected ErrNotAuthorized for reviewer-2 on mixed request, got %v", err)
	}

	// 4. owner-1 CAN approve the mixed request.
	ownerGrant, err := mgr.ApproveRequest(context.Background(), reqRes.RequestID, "owner-1", nil)
	if err != nil || ownerGrant.Status != RequestApproved {
		t.Fatalf("owner-1 ApproveRequest on mixed request failed: res=%+v err=%v", ownerGrant, err)
	}

	// 5. reviewer-2 CAN approve a github:read-only request end-to-end and self-revoke it
	// without holding gateway:revoke, while still denied revoking owner-1's grant or sessions.
	readReq, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
		SessionKey: autoRes.SessionKey,
		Pairs:      []PairInput{{Permission: "github:read", Target: "acme/other"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := mgr.ApproveRequest(context.Background(), readReq.RequestID, "reviewer-2", nil)
	if err != nil || res.Status != RequestApproved {
		t.Fatalf("reviewer-2 ApproveRequest on github:read failed: res=%+v err=%v", res, err)
	}
	if err := mgr.RevokeGrant(context.Background(), autoRes.SessionID, ownerGrant.GrantID, "reviewer-2", nil); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("reviewer-2 must not revoke owner-1's grant: got %v", err)
	}
	if err := mgr.RevokeSession(context.Background(), autoRes.SessionID, "reviewer-2", nil); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("reviewer-2 must not revoke session: got %v", err)
	}
	if _, err := mgr.RevokeAll(context.Background(), "reviewer-2", nil); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("reviewer-2 must not revoke all: got %v", err)
	}
	if err := mgr.RevokeGrant(context.Background(), autoRes.SessionID, res.GrantID, "reviewer-2", nil); err != nil {
		t.Fatalf("reviewer-2 self-revoke failed: %v", err)
	}
}

func TestCrossSessionIsolationGroupApproverAndPollCap(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	cfg := testConfig()
	cfg.CredentialGroups = map[string][]string{
		"github-read": {"github:read acme/*"},
		"github-pr":   {"github:pr acme/*"},
	}
	cfg.Access = map[string]*config.AccessEntry{
		config.BuiltinPermSessions: {Principals: []string{"user:owner-1"}},
		config.BuiltinPermRevoke:   {Principals: []string{"user:owner-1"}},
		"github-read":              {Principals: []string{"idp:ops"}},
		"github-pr":                {Principals: []string{"user:owner-1"}},
	}
	mgr, err := NewUnlocked(cfg, auditlog.New(&bytes.Buffer{}, 50), WithGitHubRepoResolver(githubrepo.Resolve), WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	// Unknown request ID is rejected.
	if _, err := mgr.ApproveRequest(context.Background(), "nonexistent-request", "owner-1", nil); !errors.Is(err, ErrRequestNotFound) {
		t.Fatalf("expected ErrRequestNotFound for unknown request, got %v", err)
	}

	// Create two sessions.
	rA, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
		Pairs: []PairInput{{Permission: "github:read", Target: "acme/infra"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	rB, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
		Pairs: []PairInput{{Permission: "github:pr", Target: "acme/infra"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Cross-session AccessStatus must return ErrRequestNotFound.
	if _, err := mgr.AccessStatus(context.Background(), AccessStatusInput{
		SessionKey: rB.SessionKey,
		RequestID:  rA.RequestID,
	}); !errors.Is(err, ErrRequestNotFound) {
		t.Fatalf("expected ErrRequestNotFound for cross-session AccessStatus, got %v", err)
	}

	// Group-only approver with groups=["ops"] can approve github:read, not github:pr.
	if _, err := mgr.ApproveRequest(context.Background(), rB.RequestID, "ops-user-1", []string{"ops"}); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("expected ErrNotAuthorized for ops group member on github:pr, got %v", err)
	}
	resA, err := mgr.ApproveRequest(context.Background(), rA.RequestID, "ops-user-1", []string{"ops"})
	if err != nil || resA.Status != RequestApproved {
		t.Fatalf("ops group member ApproveRequest on github:read failed: res=%+v err=%v", resA, err)
	}
	// Approving an already-approved request returns ErrRequestNotPending.
	if _, err := mgr.ApproveRequest(context.Background(), rA.RequestID, "ops-user-1", []string{"ops"}); !errors.Is(err, ErrRequestNotPending) {
		t.Fatalf("expected ErrRequestNotPending on duplicate approval, got %v", err)
	}

	// Concurrent AccessStatus poll cap per session (maxPollsPerSession = 2).
	rC, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
		SessionKey: rB.SessionKey,
		Pairs:      []PairInput{{Permission: "github:issue", Target: "acme/infra"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	pollCtx, cancelPolls := context.WithCancel(context.Background())
	defer cancelPolls()
	for range maxPollsPerSession {
		go func() {
			_, _ = mgr.AccessStatus(pollCtx, AccessStatusInput{
				SessionKey:  rB.SessionKey,
				RequestID:   rC.RequestID,
				WaitSeconds: 5,
			})
		}()
	}
	// Wait for the background pollers to register before issuing the overflow poll.
	core, _ := mgr.getCore()
	waitDeadline := time.Now().Add(time.Second)
	for time.Now().Before(waitDeadline) {
		core.mu.Lock()
		active := 0
		if sess := core.sessionsByID[rB.SessionID]; sess != nil {
			active = sess.activePolls
		}
		core.mu.Unlock()
		if active == maxPollsPerSession {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := mgr.AccessStatus(context.Background(), AccessStatusInput{
		SessionKey:  rB.SessionKey,
		RequestID:   rC.RequestID,
		WaitSeconds: 1,
	}); !errors.Is(err, ErrTooManyPolls) {
		t.Fatalf("expected ErrTooManyPolls when exceeding per-session poll cap, got %v", err)
	}
}

func TestSecretCredentialLifetimeAndRefreshDefaults(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	cfg := testConfig()
	noRefresh := false
	cfg.Secrets["shortkey"] = secretpolicy.SecretConfig{
		Value:        "sk-short",
		Destinations: []string{"https://short.example"},
		Inject:       secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
		Lifetime:     config.Duration(1 * time.Hour),
		Refresh:      &noRefresh,
	}

	mgr, err := NewUnlocked(cfg, auditlog.New(&bytes.Buffer{}, 50), WithGitHubRepoResolver(githubrepo.Resolve), WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	// Omit both Lifetime and Refresh -> secret's 1h, refresh=false defaults MUST apply!
	r, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
		Pairs: []PairInput{{Permission: "token:use", Target: "shortkey@https://short.example"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if r.Refresh {
		t.Fatalf("expected Refresh=false from secret default, got true")
	}
	approveRequest(t, mgr, r.RequestID)

	snap, err := mgr.StatusSnapshot(context.Background())
	if err != nil || len(snap.Sessions) != 1 || len(snap.Sessions[0].Grants) != 1 {
		t.Fatalf("unexpected snapshot: %+v err=%v", snap, err)
	}
	g := snap.Sessions[0].Grants[0]
	if g.Refreshable {
		t.Fatalf("grant unexpectedly refreshable; secret configured refresh=false")
	}
	if !g.ExpiresAt.Equal(now.Add(1 * time.Hour)) {
		t.Fatalf("grant expiresAt = %v, want %v (1h secret default)", g.ExpiresAt, now.Add(1*time.Hour))
	}

	// Mixed request: shortkey (1h, no refresh) + github:read (12h, refreshable) -> 2 grants preserving each default!
	rMix, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
		Pairs: []PairInput{
			{Permission: "token:use", Target: "shortkey@https://short.example"},
			{Permission: "github:read", Target: "acme/infra"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	approveRequest(t, mgr, rMix.RequestID)
	snap, _ = mgr.StatusSnapshot(context.Background())
	var mixGrants []GrantView
	for _, sv := range snap.Sessions {
		if sv.ID == rMix.SessionID {
			mixGrants = sv.Grants
		}
	}
	if len(mixGrants) != 2 {
		t.Fatalf("expected 2 grants for mixed-default request, got %d", len(mixGrants))
	}
}

func TestRestrictedApproverCannotDeclineAndPairLimit(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	cfg := testConfig()
	cfg.CredentialGroups = map[string][]string{
		"github-read":  {"github:read acme/*"},
		"github-write": {"github:write acme/*"},
	}
	cfg.Access = map[string]*config.AccessEntry{
		config.BuiltinPermSessions: {Principals: []string{"user:owner-1"}},
		config.BuiltinPermRevoke:   {Principals: []string{"user:owner-1"}},
		"github-read":              {Principals: []string{"user:owner-1", "user:reviewer-2"}},
		"github-write":             {Principals: []string{"user:owner-1"}},
	}

	mgr, err := NewUnlocked(cfg, auditlog.New(&bytes.Buffer{}, 50), WithGitHubRepoResolver(githubrepo.Resolve), WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	// 1. Restricted approver cannot decline a request containing disallowed pairs.
	req, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
		Pairs: []PairInput{
			{Permission: "github:read", Target: "acme/infra"},
			{Permission: "github:write", Target: "acme/infra"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.DeclineRequest(context.Background(), req.RequestID, "reviewer-2", nil); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("expected ErrNotAuthorized when restricted approver declines disallowed request, got %v", err)
	}
	st, _ := mgr.AccessStatus(context.Background(), AccessStatusInput{SessionKey: req.SessionKey, RequestID: req.RequestID})
	if st.Status != RequestPending {
		t.Fatalf("request state changed after unauthorized decline: %q", st.Status)
	}

	// 2. Pair count cap.
	tooMany := make([]PairInput, maxPairsPerRequest+1)
	for i := range tooMany {
		tooMany[i] = PairInput{Permission: "github:read", Target: fmt.Sprintf("acme/repo-%d", i)}
	}
	if _, err := mgr.RequestAccess(context.Background(), RequestAccessInput{Pairs: tooMany}); !errors.Is(err, ErrTooManyPairs) {
		t.Fatalf("expected ErrTooManyPairs, got %v", err)
	}
}

func TestPerSessionPollConcurrencyDoesNotStarveOtherSessions(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	mgr, err := NewUnlocked(testConfig(), auditlog.New(&bytes.Buffer{}, 20), WithGitHubRepoResolver(githubrepo.Resolve), WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Spin up 36 independent sessions each holding maxPollsPerSession concurrent long-polls.
	var wg sync.WaitGroup
	for i := 0; i < 36; i++ {
		r, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
			Pairs: []PairInput{{Permission: "github:read", Target: "acme/infra"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		for j := 0; j < maxPollsPerSession; j++ {
			wg.Add(1)
			go func(sk, reqID string) {
				defer wg.Done()
				_, _ = mgr.AccessStatus(ctx, AccessStatusInput{
					SessionKey:  sk,
					RequestID:   reqID,
					WaitSeconds: 60,
				})
			}(r.SessionKey, r.RequestID)
		}
	}
	time.Sleep(50 * time.Millisecond)

	// A separate victim session must still be able to long-poll without ErrTooManyPolls.
	victim, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
		Pairs: []PairInput{{Permission: "github:read", Target: "acme/infra"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	pollCtx, pollCancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer pollCancel()
	_, pollErr := mgr.AccessStatus(pollCtx, AccessStatusInput{
		SessionKey:  victim.SessionKey,
		RequestID:   victim.RequestID,
		WaitSeconds: 30,
	})
	if errors.Is(pollErr, ErrTooManyPolls) {
		t.Fatalf("unrelated sessions starved victim's long-poll with ErrTooManyPolls")
	}
	if !errors.Is(pollErr, context.DeadlineExceeded) {
		t.Fatalf("expected victim long-poll to wait until context deadline, got %v", pollErr)
	}

	cancel()
	wg.Wait()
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
	mgrNoSSH, err := NewUnlocked(testConfig(), auditlog.New(&bytes.Buffer{}, 20), WithGitHubRepoResolver(githubrepo.Resolve), WithClock(clock))
	if err != nil {
		t.Fatal(err)
	}
	defer mgrNoSSH.Close()
	r0, err := mgrNoSSH.RequestAccess(context.Background(), RequestAccessInput{
		Pairs: []PairInput{{Permission: "github:read", Target: "acme/infra"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgrNoSSH.IssueSSHCertificate(context.Background(), "", r0.SessionKey, userPubLine); !errors.Is(err, sshpolicy.ErrSSHNotConfigured) {
		t.Fatalf("expected ErrSSHNotConfigured, got %v", err)
	}

	// With ssh.ca_key configured and ACL granting auto-approval for box1:agent,
	// IssueSSHCertificate issues a valid session-bound cert.
	cfg := testConfig()
	cfg.SSH.CAKey = caPEM
	cfg.Lifetimes.SessionIdle = config.Duration(45 * time.Minute)
	cfg.Boxes["box1"] = sshpolicy.BoxConfig{
		Host:    "box1.example.internal:22",
		HostKey: "ssh-ed25519 AAAA",
		Accounts: map[string]sshpolicy.BoxAccountConfig{
			"agent": {Key: "box-key"},
		},
	}
	cfg.CredentialGroups["box1-auto"] = []string{"ssh:box1:agent"}
	cfg.Access["box1-auto"] = &config.AccessEntry{None: true}

	mgr, err := NewUnlocked(cfg, auditlog.New(&bytes.Buffer{}, 20), WithGitHubRepoResolver(githubrepo.Resolve), WithClock(clock))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	req, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
		Pairs: []PairInput{{Permission: "ssh:box1:agent", Target: "box1"}},
	})
	if err != nil || !req.GrantedImmediately {
		t.Fatalf("RequestAccess ssh: res=%+v err=%v", req, err)
	}

	certRes, err := mgr.IssueSSHCertificate(context.Background(), "", req.SessionKey, userPubLine)
	if err != nil {
		t.Fatalf("IssueSSHCertificate: %v", err)
	}
	if certRes.KeyID != req.SessionID || certRes.Principal != req.SessionID {
		t.Fatalf("cert identity mismatch: keyID=%q principal=%q want %q", certRes.KeyID, certRes.Principal, req.SessionID)
	}
	if certRes.ValidBefore.Sub(certRes.ValidAfter) > 45*time.Minute {
		t.Fatalf("cert validity %s exceeds session idle timeout 45m", certRes.ValidBefore.Sub(certRes.ValidAfter))
	}

	// Re-signing a certificate as a public key must be rejected.
	if _, err := mgr.IssueSSHCertificate(context.Background(), "", req.SessionKey, certRes.Certificate); !errors.Is(err, sshpolicy.ErrInvalidPublicKey) {
		t.Fatalf("expected ErrInvalidPublicKey for nested cert, got %v", err)
	}

	// AuthorizeSession covers :exec and :sftp from ssh:box1:agent and closes Done on revoke.
	execPair, _ := grants.ParsePair("ssh:box1:agent:exec", "box1", nil)
	authExec, err := mgr.AuthorizeSession(context.Background(), req.SessionID, execPair)
	if err != nil {
		t.Fatalf("AuthorizeSession exec: %v", err)
	}
	sftpPair, _ := grants.ParsePair("ssh:box1:agent:sftp", "box1", nil)
	if _, err := mgr.AuthorizeSession(context.Background(), req.SessionID, sftpPair); err != nil {
		t.Fatalf("AuthorizeSession sftp: %v", err)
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
		t.Fatalf("expected session to remain live until revoked or idle")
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
	if _, err := mgr.IssueSSHCertificate(context.Background(), "", req.SessionKey, userPubLine); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("expected ErrInvalidSession for revoked session, got %v", err)
	}
}

func TestSessionBoundToCreatingClient(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	mgr, err := NewUnlocked(testConfig(), auditlog.New(&bytes.Buffer{}, 20), WithGitHubRepoResolver(githubrepo.Resolve), WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	req, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
		Client: "claude",
		Pairs:  []PairInput{{Permission: "github:read", Target: "acme/infra"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	approveRequest(t, mgr, req.RequestID)

	pair, _ := grants.ParsePair("github:read", "acme/infra", nil)
	if _, err := mgr.Authorize(context.Background(), "claude", req.SessionKey, pair); err != nil {
		t.Fatalf("creating client Authorize failed: %v", err)
	}
	if _, err := mgr.Authorize(context.Background(), "codex", req.SessionKey, pair); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("other client Authorize = %v, want ErrInvalidSession", err)
	}
	if _, err := mgr.Capabilities(context.Background(), "codex", req.SessionKey); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("other client Capabilities = %v, want ErrInvalidSession", err)
	}
	if _, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
		Client:     "codex",
		SessionKey: req.SessionKey,
		Pairs:      []PairInput{{Permission: "github:pr", Target: "acme/infra"}},
	}); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("other client RequestAccess = %v, want ErrInvalidSession", err)
	}
	if _, err := mgr.AccessStatus(context.Background(), AccessStatusInput{
		Client:     "codex",
		SessionKey: req.SessionKey,
		RequestID:  req.RequestID,
	}); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("other client AccessStatus = %v, want ErrInvalidSession", err)
	}
	if _, err := mgr.RefreshAccess(context.Background(), "codex", req.SessionKey); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("other client RefreshAccess = %v, want ErrInvalidSession", err)
	}
	if err := mgr.ReleaseAccess(context.Background(), "codex", req.SessionKey); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("other client ReleaseAccess = %v, want ErrInvalidSession", err)
	}
}

func TestRefreshRecheckUsesLatestRecordedLoginGroups(t *testing.T) {
	var mu sync.Mutex
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	cfg := testConfig()
	cfg.Access["all-github"] = &config.AccessEntry{Principals: []string{"idp:gh-approvers"}}

	mgr, err := NewUnlocked(cfg, auditlog.New(&bytes.Buffer{}, 50), WithGitHubRepoResolver(githubrepo.Resolve), WithClock(clock))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	ctx := context.Background()
	const issuer = "https://idp.example.com"
	const sub = "sub-mallory-42"

	// Initial login records mallory as a member of gh-approvers under (issuer, sub).
	mgr.RecordUserIdentity(issuer, sub, "mallory", []string{"gh-approvers"})

	res, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Pairs: []PairInput{{Permission: "github:write", Target: "acme/infra"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	actCtx := WithActorIdentity(ctx, issuer, sub)
	if _, err := mgr.ApproveRequest(actCtx, res.RequestID, "mallory", []string{"gh-approvers"}); err != nil {
		t.Fatalf("ApproveRequest with recorded group: %v", err)
	}

	// While still recorded in gh-approvers, refresh succeeds.
	mu.Lock()
	now = now.Add(13 * time.Hour)
	mu.Unlock()
	if _, err := mgr.RefreshAccess(ctx, "", res.SessionKey); err != nil {
		t.Fatalf("RefreshAccess before group removal: %v", err)
	}

	// Recording a different issuer with the same sub must NOT affect (issuer, sub).
	mgr.RecordUserIdentity("https://other-idp.example.com", sub, "mallory", nil)
	mu.Lock()
	now = now.Add(13 * time.Hour)
	mu.Unlock()
	if _, err := mgr.RefreshAccess(ctx, "", res.SessionKey); err != nil {
		t.Fatalf("RefreshAccess after unrelated issuer update: %v", err)
	}

	// Next login from the same issuer reports mallory is no longer in gh-approvers.
	mgr.RecordUserIdentity(issuer, sub, "mallory", nil)

	// Refresh immediately revokes the grant instead of consulting any stale copy on the grant.
	mu.Lock()
	now = now.Add(13 * time.Hour)
	mu.Unlock()
	if _, err := mgr.RefreshAccess(ctx, "", res.SessionKey); !errors.Is(err, ErrGrantNotRefreshable) {
		t.Fatalf("RefreshAccess after group removal = %v, want ErrGrantNotRefreshable", err)
	}
	pair, _ := grants.ParsePair("github:write", "acme/infra", nil)
	if _, err := mgr.Authorize(ctx, "", res.SessionKey, pair); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("Authorize after policy revocation = %v, want ErrAccessDenied", err)
	}
}

func TestApprovePageViewReportsPerPairLifetimes(t *testing.T) {
	cfg := testConfig()
	cfg.Lifetimes.Access = config.Duration(48 * time.Hour)
	sec := cfg.Secrets["openai"]
	sec.Lifetime = config.Duration(720 * time.Hour)
	noRefresh := false
	sec.Refresh = &noRefresh
	cfg.Secrets["openai"] = sec

	mgr, err := NewUnlocked(cfg, auditlog.New(&bytes.Buffer{}, 50), WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	ctx := context.Background()
	res, err := mgr.RequestAccess(ctx, RequestAccessInput{Pairs: []PairInput{
		{Permission: "github:read", Target: "acme/infra"},
		{Permission: "token:use", Target: "https://api.openai.com"},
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

	if _, err := mgr.ApproveRequest(ctx, res.RequestID, "approver-1", nil); err != nil {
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
	cfg.CredentialGroups["auto-read"] = []string{"github:read acme/infra"}
	cfg.Access["auto-read"] = &config.AccessEntry{None: true}
	cfg.Access[config.BuiltinPermSessions] = &config.AccessEntry{Principals: []string{"user:approver-1", "user:policy:none"}}

	mgr, err := NewUnlocked(cfg, auditlog.New(&bytes.Buffer{}, 50), WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	ctx := context.Background()
	res, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Pairs: []PairInput{{Permission: "github:read", Target: "acme/infra"}},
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
