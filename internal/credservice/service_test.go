package credservice

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"
	"filippo.io/age/plugin"
	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/aes"
	sopsage "github.com/getsops/sops/v3/age"
	sopsconfig "github.com/getsops/sops/v3/config"
	"github.com/getsops/sops/v3/keyservice"
	sopsyaml "github.com/getsops/sops/v3/stores/yaml"
	"github.com/rot256/age-plugin-sym/sym"
	"golang.org/x/crypto/ssh"

	"github.com/go-jose/go-jose/v4"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/idp"
)

type stubOIDC struct {
	mu                 sync.Mutex
	lastState          string
	lastChalleng       string
	lastRedirect       string
	exchangeSub        string
	exchangeGroups     []string
	exchangeErr        error
	refreshDelay       time.Duration
	refreshErr         error
	refreshStarted     chan struct{}
	refreshRelease     chan struct{}
	introspectStarted  chan struct{}
	introspectRelease  chan struct{}
	failIntrospectNext int
	refreshCalls       atomic.Int64
	usedRefresh        map[string]bool
	lastRefreshSent    string
	now                func() time.Time
}

func newStubOIDC(now func() time.Time) *stubOIDC {
	return &stubOIDC{
		exchangeSub: "approver-1",
		usedRefresh: make(map[string]bool),
		now:         now,
	}
}

func (s *stubOIDC) Mode() string                            { return idp.ModeAuthorizationServer }
func (s *stubOIDC) CheckCapabilities(context.Context) error { return nil }

func (s *stubOIDC) StartApproval(_ context.Context, in idp.ApprovalStartInput) (string, error) {
	s.mu.Lock()
	s.lastState = in.State
	s.lastChalleng = in.CodeChallenge
	s.lastRedirect = in.RedirectURI
	s.mu.Unlock()
	return "https://idp.example.com/authorize?client_id=gateway-gw1&request_uri=" + url.QueryEscape("urn:ietf:params:oauth:request_uri:test-par"), nil
}

func (s *stubOIDC) CompleteApproval(_ context.Context, in idp.ApprovalCompleteInput) (*idp.ApprovalGrant, error) {
	s.mu.Lock()
	expectedChallenge := s.lastChalleng
	sub := s.exchangeSub
	groups := append([]string(nil), s.exchangeGroups...)
	exErr := s.exchangeErr
	s.mu.Unlock()

	if exErr != nil {
		return nil, exErr
	}

	sum := sha256.Sum256([]byte(in.CodeVerifier))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != expectedChallenge {
		return nil, errors.New("pkce mismatch")
	}

	now := s.now()
	return &idp.ApprovalGrant{
		Sub:            sub,
		Groups:         groups,
		AccessToken:    "at-initial",
		RefreshToken:   "rt-initial",
		ExpiresAt:      now.Add(12 * time.Hour),
		ProviderBacked: true,
	}, nil
}

func (s *stubOIDC) Introspect(_ context.Context, accessToken string, expectedScopes []string) (*idp.IntrospectionResult, error) {
	if accessToken == "" {
		return nil, idp.ErrIntrospectionFailed
	}
	s.mu.Lock()
	iStart := s.introspectStarted
	iRel := s.introspectRelease
	s.mu.Unlock()
	if iStart != nil {
		select {
		case iStart <- struct{}{}:
		default:
		}
	}
	if iRel != nil {
		<-iRel
	}
	s.mu.Lock()
	if s.failIntrospectNext > 0 {
		s.failIntrospectNext--
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: transient upstream 503", idp.ErrIntrospectionFailed)
	}
	sub := s.exchangeSub
	s.mu.Unlock()
	return &idp.IntrospectionResult{
		Active:    true,
		ClientID:  "gateway-gw1",
		Audiences: []string{"https://gateway.example.internal"},
		Sub:       sub,
		Scopes:    expectedScopes,
		ExpiresAt: s.now().Add(12 * time.Hour),
	}, nil
}

func (s *stubOIDC) RefreshTokenOnly(ctx context.Context, refreshToken string, expectedScopes []string) (*idp.TokenResponse, error) {
	s.mu.Lock()
	started := s.refreshStarted
	release := s.refreshRelease
	delay := s.refreshDelay
	rErr := s.refreshErr
	s.mu.Unlock()

	if started != nil {
		select {
		case started <- struct{}{}:
		default:
		}
	}
	if release != nil {
		select {
		case <-release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if rErr != nil {
		return nil, rErr
	}
	s.mu.Lock()
	if s.usedRefresh[refreshToken] {
		s.mu.Unlock()
		return nil, errors.New("refresh token reused")
	}
	s.usedRefresh[refreshToken] = true
	s.lastRefreshSent = refreshToken
	n := s.refreshCalls.Add(1)
	s.mu.Unlock()

	return &idp.TokenResponse{
		AccessToken:  fmt.Sprintf("at-rot-%d", n),
		RefreshToken: fmt.Sprintf("rt-rot-%d", n),
		TokenType:    "Bearer",
		ExpiresIn:    43200,
		Scope:        strings.Join(expectedScopes, " "),
	}, nil
}

func (s *stubOIDC) InvalidateToken(string) {}

func approveViaPAR(t *testing.T, mgr *Manager, oidc *stubOIDC, requestID string) {
	t.Helper()
	authURL, err := mgr.StartApproval(context.Background(), requestID, "https://ui.example.internal/callback", "approver-1", nil)
	if err != nil {
		t.Fatalf("StartApproval: %v", err)
	}
	if !strings.Contains(authURL, "request_uri=") {
		t.Fatalf("unexpected authorize URL: %q", authURL)
	}
	oidc.mu.Lock()
	state := oidc.lastState
	oidc.mu.Unlock()
	res, err := mgr.CompleteApproval(context.Background(), state, "code-ok", "", "")
	if err != nil || res.Status != RequestApproved {
		t.Fatalf("CompleteApproval: res=%+v err=%v", res, err)
	}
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
			Mode:         config.IDPModeAuthorizationServer,
			Issuer:       "https://idp.example.com",
			API:          "https://gateway.example.internal",
			ClientID:     "gateway-gw1",
			ClientSecret: "client-secret",
			ApproverSub:  "approver-1",
		},
		Lifetimes: config.LifetimesConfig{
			Access:        config.Duration(12 * time.Hour),
			RefreshWindow: config.Duration(24 * time.Hour),
			SessionIdle:   config.Duration(60 * time.Minute),
		},
		Boxes: map[string]config.BoxConfig{
			"box1": {
				Host:     "box1.example.internal:22",
				HostKey:  "ssh-ed25519 AAAA",
				Accounts: map[string]config.BoxAccountConfig{"agent": {Key: "key"}},
			},
		},
		Secrets: map[string]config.SecretConfig{
			"openai": {
				Value:        "sk-test",
				Destinations: []string{"https://api.openai.com"},
				Inject:       config.InjectConfig{Header: "Authorization", Format: "Bearer {}"},
				Profile:      "inference",
			},
		},
		LoadedAt: time.Now().UTC(),
	}
}

func TestSessionKeyFormatGrantsLifecycleAndSingleFlightRefresh(t *testing.T) {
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
	oidc := newStubOIDC(getNow)
	oidc.refreshDelay = 30 * time.Millisecond

	mgr, err := NewUnlocked(testConfig(), oidc, log, WithClock(getNow))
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

	// 2. Long-poll AccessStatus wakes up immediately upon owner approval via PAR + callback.
	go func() {
		time.Sleep(15 * time.Millisecond)
		approveViaPAR(t, mgr, oidc, reqRes.RequestID)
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
	if _, err := mgr.Authorize(context.Background(), reqRes.SessionKey, pair); err != nil {
		t.Fatalf("Authorize failed: %v", err)
	}

	// 5. Advance 13 hours (past 12h access expiry AND past 60m idle timeout, inside 24h refresh window).
	advance(13 * time.Hour)

	// 10 concurrent RefreshAccess calls -> single-flight ensures only 1 upstream RefreshToken call.
	var wg sync.WaitGroup
	errs := make(chan error, 10)
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := mgr.RefreshAccess(context.Background(), reqRes.SessionKey)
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
	if got := oidc.refreshCalls.Load(); got != 1 {
		t.Fatalf("expected 1 upstream RefreshToken call due to single-flight, got %d", got)
	}

	// 6. Refresh repeats indefinitely across cycles while gateway:refresh is held (§5.3).
	for i := 2; i <= 4; i++ {
		advance(13 * time.Hour)
		if _, err := mgr.RefreshAccess(context.Background(), reqRes.SessionKey); err != nil {
			t.Fatalf("refresh cycle %d failed: %v", i, err)
		}
		if got := oidc.refreshCalls.Load(); got != int64(i) {
			t.Fatalf("cycle %d: expected %d refresh calls, got %d", i, i, got)
		}
	}

	// 7. ReleaseAccess drops all grants; after session_idle (60m), session key expires.
	if err := mgr.ReleaseAccess(context.Background(), reqRes.SessionKey); err != nil {
		t.Fatalf("ReleaseAccess: %v", err)
	}
	if _, err := mgr.Authorize(context.Background(), reqRes.SessionKey, pair); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("expected ErrAccessDenied after ReleaseAccess, got %v", err)
	}
	advance(61 * time.Minute)
	if _, err := mgr.Authorize(context.Background(), reqRes.SessionKey, pair); !errors.Is(err, ErrInvalidSession) {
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
	oidc := newStubOIDC(getNow)
	mgr, err := NewUnlocked(testConfig(), oidc, auditlog.New(&bytes.Buffer{}, 50), WithClock(getNow))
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
	oidc := newStubOIDC(func() time.Time { return now })

	mgr, err := NewUnlocked(testConfig(), oidc, auditlog.New(&bytes.Buffer{}, 50), WithClock(func() time.Time { return now }))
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
	approveViaPAR(t, mgr, oidc, r1.RequestID)

	r2, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
		Pairs: []PairInput{{Permission: "github:pr", Target: "acme/infra"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	approveViaPAR(t, mgr, oidc, r2.RequestID)

	snap, err := mgr.StatusSnapshot(context.Background())
	if err != nil || len(snap.Sessions) != 2 {
		t.Fatalf("expected 2 sessions in snapshot, got %d err=%v", len(snap.Sessions), err)
	}

	s0 := snap.Sessions[0]
	if err := mgr.RevokeGrant(context.Background(), s0.ID, s0.Grants[0].ID, "owner"); err != nil {
		t.Fatalf("RevokeGrant: %v", err)
	}
	snap, _ = mgr.StatusSnapshot(context.Background())
	for _, sv := range snap.Sessions {
		if sv.ID == s0.ID && len(sv.Grants) != 0 {
			t.Fatalf("expected 0 grants remaining in session %s", s0.ID)
		}
	}

	if err := mgr.RevokeSession(context.Background(), s0.ID, "owner"); err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}
	snap, _ = mgr.StatusSnapshot(context.Background())
	if len(snap.Sessions) != 1 {
		t.Fatalf("expected 1 session after RevokeSession, got %d", len(snap.Sessions))
	}

	if n := mgr.RevokeAll(context.Background(), "owner"); n != 1 {
		t.Fatalf("RevokeAll returned %d, want 1", n)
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

func TestLockedToReadyTransition(t *testing.T) {
	fileKey, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	const passphrase = "owner-unlock-passphrase"
	symRecipient := plugin.EncodeRecipient(sym.PluginName, []byte(sym.RecipientData))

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
  mode: authorization-server
  issuer: https://idp.example.com
  api: https://gateway.example.internal
  client_id: gateway-gw1
  client_secret: test-secret
  approver_sub: approver-1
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

	// When NO interactive provider is configured, decryption failure MUST return
	// an error immediately rather than starting locked (§12a).
	if _, err := NewManager(encYAML, config.LoadOptions{
		Policy: config.LoadPolicy{
			AllowedKeyTypes:    []string{"age"},
			AllowedRecipients:  []string{fileKey.Recipient().String(), symRecipient},
			MinKeyGroups:       2,
			MinShamirThreshold: 2,
		},
		Providers: []config.IdentityProvider{
			config.FileIdentityProvider{Path: fileIDPath},
		},
	}, auditlog.New(&bytes.Buffer{}, 50)); err == nil {
		t.Fatalf("expected startup error when no interactive unlock provider is configured")
	}

	oidc := newStubOIDC(time.Now)
	var unlockedCallbackCalled bool
	mgr, err := NewManager(encYAML, config.LoadOptions{
		Policy: config.LoadPolicy{
			AllowedKeyTypes:    []string{"age"},
			AllowedRecipients:  []string{fileKey.Recipient().String(), symRecipient},
			MinKeyGroups:       2,
			MinShamirThreshold: 2,
		},
		Providers: []config.IdentityProvider{
			config.FileIdentityProvider{Path: fileIDPath},
			config.PassphraseIdentityProvider{},
		},
	}, auditlog.New(&bytes.Buffer{}, 50),
		WithOIDCFactory(func(*config.Config) (OIDCClient, error) { return oidc, nil }),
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
	oidc := newStubOIDC(getNow)
	mgr, err := NewUnlocked(testConfig(), oidc, auditlog.New(&bytes.Buffer{}, 50), WithClock(getNow))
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
	approveViaPAR(t, mgr, oidc, r.RequestID)

	// Advance to 1 minute before expiry (inside autoRefreshLeeway).
	nowMu.Lock()
	now = now.Add(11*time.Hour + 59*time.Minute)
	nowMu.Unlock()

	pair, _ := grants.ParsePair("github:read", "acme/infra", nil)
	if _, err := mgr.Authorize(context.Background(), r.SessionKey, pair); err != nil {
		t.Fatalf("Authorize before expiry failed: %v", err)
	}
	if got := oidc.refreshCalls.Load(); got != 0 {
		t.Fatalf("default grant with refresh=false triggered %d upstream refresh call(s), want 0", got)
	}

	// Once past 12h, grant is no longer live and RefreshAccess refuses it.
	nowMu.Lock()
	now = now.Add(2 * time.Minute)
	nowMu.Unlock()
	if _, err := mgr.Authorize(context.Background(), r.SessionKey, pair); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("expected ErrAccessDenied after expiry, got %v", err)
	}
	if _, err := mgr.RefreshAccess(context.Background(), r.SessionKey); !errors.Is(err, ErrGrantNotRefreshable) {
		t.Fatalf("expected ErrGrantNotRefreshable for refresh=false grant, got %v", err)
	}
}

func TestLeaseBackgroundRefreshAndFailureMarksDead(t *testing.T) {
	var nowMu sync.Mutex
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	getNow := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	cfg := testConfig()
	// Short access duration so the background lease renewal timer fires promptly in the test.
	cfg.Lifetimes.Access = config.Duration(40 * time.Millisecond)

	oidc := newStubOIDC(getNow)
	mgr, err := NewUnlocked(cfg, oidc, auditlog.New(&bytes.Buffer{}, 50), WithClock(getNow))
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
	approveViaPAR(t, mgr, oidc, r.RequestID)

	// Background timer fires immediately (40ms < autoRefreshLeeway 2m) and renews.
	deadline := time.Now().Add(2 * time.Second)
	for oidc.refreshCalls.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if oidc.refreshCalls.Load() < 1 {
		t.Fatalf("expected background 3d lease renewal timer to fire")
	}

	// Now force an authoritative invalid_grant rejection and confirm the grant
	// becomes dead (not live, not counted as held, Authorize denied).
	oidc.mu.Lock()
	oidc.refreshErr = fmt.Errorf("%w: revoked upstream", idp.ErrInvalidGrant)
	oidc.mu.Unlock()

	pair, _ := grants.ParsePair("github:write", "acme/infra", nil)
	deadline = time.Now().Add(2 * time.Second)
	var authErr error
	for time.Now().Before(deadline) {
		_, authErr = mgr.Authorize(context.Background(), r.SessionKey, pair)
		if errors.Is(authErr, ErrAccessDenied) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !errors.Is(authErr, ErrAccessDenied) {
		t.Fatalf("expected dead 3d lease grant to fail Authorize with ErrAccessDenied, got %v", authErr)
	}

	// Re-requesting the pair must NOT claim AlreadyGranted once renewal failed.
	r2, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
		SessionKey: r.SessionKey,
		Pairs:      []PairInput{{Permission: "github:write", Target: "acme/infra"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if r2.AlreadyGranted {
		t.Fatalf("dead lease grant must not be counted as held / AlreadyGranted")
	}
}

func TestRefreshMidFlightCancelAndTransientIntrospectPreservesRotatedToken(t *testing.T) {
	var nowMu sync.Mutex
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	getNow := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	oidc := newStubOIDC(getNow)
	oidc.refreshStarted = make(chan struct{}, 1)
	oidc.refreshRelease = make(chan struct{})

	mgr, err := NewUnlocked(testConfig(), oidc, auditlog.New(&bytes.Buffer{}, 50), WithClock(getNow))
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
	approveViaPAR(t, mgr, oidc, r.RequestID)

	// Start a refresh whose caller cancels mid-flight, AND make the follow-up
	// introspection fail transiently once.
	oidc.mu.Lock()
	oidc.failIntrospectNext = 1
	oidc.mu.Unlock()

	callCtx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		_, err := mgr.RefreshAccess(callCtx, r.SessionKey)
		errCh <- err
	}()

	<-oidc.refreshStarted
	cancel()
	if err := <-errCh; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled for disconnected caller, got %v", err)
	}

	// Release upstream refresh so it finishes under detached context and rotates rt-initial -> rt-rot-1.
	close(oidc.refreshRelease)
	oidc.mu.Lock()
	oidc.refreshRelease = nil
	oidc.refreshStarted = nil
	oidc.mu.Unlock()

	// Wait for the background flight to complete (introspection fails once, but rt-rot-1 MUST be saved).
	deadline := time.Now().Add(2 * time.Second)
	for oidc.refreshCalls.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	// Give executeRefreshFlight a moment to finish post-introspect cleanup.
	time.Sleep(30 * time.Millisecond)

	// Now a second RefreshAccess MUST use rt-rot-1 (NOT reuse rt-initial!) and succeed.
	res, err := mgr.RefreshAccess(context.Background(), r.SessionKey)
	if err != nil {
		t.Fatalf("subsequent RefreshAccess after cancel + transient introspect failure failed: %v", err)
	}
	if res.RefreshedCount != 1 {
		t.Fatalf("RefreshedCount = %d, want 1", res.RefreshedCount)
	}
	oidc.mu.Lock()
	lastSent := oidc.lastRefreshSent
	oidc.mu.Unlock()
	if lastSent != "rt-rot-1" {
		t.Fatalf("second refresh sent %q, want rotated token rt-rot-1", lastSent)
	}
}

func TestAlreadyGrantedChecksLifetimeAndRefreshAndReportsRealValues(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	oidc := newStubOIDC(func() time.Time { return now })
	mgr, err := NewUnlocked(testConfig(), oidc, auditlog.New(&bytes.Buffer{}, 50), WithClock(func() time.Time { return now }))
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
	approveViaPAR(t, mgr, oidc, r1.RequestID)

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
	approveViaPAR(t, mgr, oidc, r3d.RequestID)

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
	oidc := newStubOIDC(getNow)
	mgr, err := NewUnlocked(testConfig(), oidc, auditlog.New(&bytes.Buffer{}, 50),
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
		nPend := len(core.pendingByID)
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
	cfg.UI = config.UIConfig{Owners: []string{"owner-1"}}
	cfg.Approvals = map[string]*config.ApprovalPolicy{
		"github:read": {Subjects: []string{"owner-1", "reviewer-2"}},
	}
	cfg.Secrets["example-api"] = config.SecretConfig{
		Value:        "example-api-secret",
		Destinations: []string{"https://api.example.com"},
		Inject:       config.InjectConfig{Header: "Authorization", Format: "Bearer {}"},
		Approval:     &config.ApprovalPolicy{None: true},
	}

	oidc := newStubOIDC(func() time.Time { return now })
	oidc.exchangeSub = "reviewer-2"

	mgr, err := NewUnlocked(cfg, oidc, auditlog.New(&bytes.Buffer{}, 50), WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	// 1. Role checks.
	if mgr.UserRole("owner-1", nil) != RoleOwner {
		t.Fatalf("owner-1 should have RoleOwner")
	}
	if mgr.UserRole("reviewer-2", nil) != RoleApprover {
		t.Fatalf("reviewer-2 should have RoleApprover")
	}
	if mgr.UserRole("stranger", nil) != RoleNone {
		t.Fatalf("stranger should have RoleNone")
	}

	// 2. approval: none grants immediately with no ApproveURL and is usable + revocable.
	autoRes, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
		Pairs: []PairInput{{Permission: "token:use", Target: "example-api@https://api.example.com"}},
	})
	if err != nil {
		t.Fatalf("RequestAccess approval:none failed: %v", err)
	}
	if !autoRes.GrantedImmediately || autoRes.Status != RequestApproved || autoRes.ApproveURL != "" {
		t.Fatalf("unexpected approval:none result: %+v", autoRes)
	}
	apiPair, _ := grants.ParsePair("token:use", "example-api@https://api.example.com", buildCatalog(cfg))
	if _, err := mgr.Authorize(context.Background(), autoRes.SessionKey, apiPair); err != nil {
		t.Fatalf("Authorize for approval:none grant failed: %v", err)
	}
	if err := mgr.RevokeGrant(context.Background(), autoRes.SessionID, autoRes.GrantID, "owner-1"); err != nil {
		t.Fatalf("RevokeGrant for approval:none failed: %v", err)
	}
	if _, err := mgr.Authorize(context.Background(), autoRes.SessionKey, apiPair); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("expected ErrAccessDenied after revoking auto-granted grant, got %v", err)
	}

	// 3. Multi-pair request: reviewer-2 can approve github:read, NOT github:write.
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
	if _, err := mgr.StartApproval(context.Background(), reqRes.RequestID, "https://ui.example.internal/callback", "reviewer-2", nil); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("expected ErrNotAuthorized for reviewer-2 on mixed request, got %v", err)
	}

	// 4. Even if owner-1 starts PAR, if Pocket ID returns a token for reviewer-2
	// on /callback, CompleteApproval MUST re-check server-side and reject!
	if _, err := mgr.StartApproval(context.Background(), reqRes.RequestID, "https://ui.example.internal/callback", "owner-1", nil); err != nil {
		t.Fatalf("owner-1 StartApproval failed: %v", err)
	}
	oidc.mu.Lock()
	state := oidc.lastState
	oidc.mu.Unlock()
	if _, err := mgr.CompleteApproval(context.Background(), state, "code-ok", "", ""); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("expected server-side ErrNotAuthorized on callback for reviewer-2, got %v", err)
	}

	// 5. reviewer-2 CAN approve a github:read-only request end-to-end.
	readReq, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
		SessionKey: autoRes.SessionKey,
		Pairs:      []PairInput{{Permission: "github:read", Target: "acme/infra"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.StartApproval(context.Background(), readReq.RequestID, "https://ui.example.internal/callback", "reviewer-2", nil); err != nil {
		t.Fatalf("reviewer-2 StartApproval on github:read failed: %v", err)
	}
	oidc.mu.Lock()
	readState := oidc.lastState
	oidc.mu.Unlock()
	res, err := mgr.CompleteApproval(context.Background(), readState, "code-ok", "", "")
	if err != nil || res.Status != RequestApproved {
		t.Fatalf("reviewer-2 CompleteApproval on github:read failed: res=%+v err=%v", res, err)
	}
}

func TestCallbackEdgeCasesAndCrossSessionIsolation(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	oidc := newStubOIDC(func() time.Time { return now })
	mgr, err := NewUnlocked(testConfig(), oidc, auditlog.New(&bytes.Buffer{}, 50), WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	// Unknown state is rejected.
	if _, err := mgr.CompleteApproval(context.Background(), "nonexistent-state", "code", "", ""); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("expected ErrInvalidState for unknown state, got %v", err)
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

	// OAuth error callback declines request cleanly, and replaying state returns ErrInvalidState.
	if _, err := mgr.StartApproval(context.Background(), rA.RequestID, "https://ui.example.internal/callback", "approver-1", nil); err != nil {
		t.Fatal(err)
	}
	oidc.mu.Lock()
	stA := oidc.lastState
	oidc.mu.Unlock()
	resA, err := mgr.CompleteApproval(context.Background(), stA, "", "access_denied", "user cancelled")
	if err != nil || resA.Status != RequestDeclined {
		t.Fatalf("expected RequestDeclined on OAuth error callback, got res=%+v err=%v", resA, err)
	}
	if _, err := mgr.CompleteApproval(context.Background(), stA, "code", "", ""); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("expected ErrInvalidState on state replay, got %v", err)
	}

	// Introspection failure on callback expires request with ErrUpstreamError.
	if _, err := mgr.StartApproval(context.Background(), rB.RequestID, "https://ui.example.internal/callback", "approver-1", nil); err != nil {
		t.Fatal(err)
	}
	oidc.mu.Lock()
	stB := oidc.lastState
	oidc.exchangeErr = fmt.Errorf("%w: token inactive", idp.ErrIntrospectionFailed)
	oidc.mu.Unlock()
	resB, err := mgr.CompleteApproval(context.Background(), stB, "code", "", "")
	if !errors.Is(err, ErrUpstreamError) || resB == nil || resB.Reason != "introspection_failed" {
		t.Fatalf("expected ErrUpstreamError + introspection_failed, got res=%+v err=%v", resB, err)
	}
	oidc.mu.Lock()
	oidc.exchangeErr = nil
	oidc.mu.Unlock()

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

func TestProductionClient_OwnerFallbackAndGroupOnlyApprover(t *testing.T) {
	// Real local OIDC HTTP server with discovery, JWKS, PAR, token, and
	// introspection returning ONLY sub (no groups), matching Pocket ID v2.19.3.
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: edPriv}, (&jose.SignerOptions{}).WithType("JWT").WithHeader(jose.HeaderKey("kid"), "k1"))
	if err != nil {
		t.Fatal(err)
	}
	var (
		mu        sync.Mutex
		nextSub   = "owner-default"
		lastState string
		lastNonce string
		lastScope string
		srvURL    string
	)
	signID := func(sub, nonce string) string {
		now := time.Now().UTC()
		payload, _ := json.Marshal(map[string]any{
			"iss":       srvURL,
			"sub":       sub,
			"aud":       "gateway-gw1",
			"nonce":     nonce,
			"iat":       now.Unix(),
			"exp":       now.Add(10 * time.Minute).Unix(),
			"auth_time": now.Unix(),
		})
		obj, err := signer.Sign(payload)
		if err != nil {
			t.Fatal(err)
		}
		tok, err := obj.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                                srvURL,
				"authorization_endpoint":                srvURL + "/oidc/authorize",
				"token_endpoint":                        srvURL + "/oidc/token",
				"jwks_uri":                              srvURL + "/oidc/jwks",
				"pushed_authorization_request_endpoint": srvURL + "/oidc/par",
				"introspection_endpoint":                srvURL + "/oidc/introspect",
				"code_challenge_methods_supported":      []string{"S256"},
			})
		case "/oidc/jwks":
			_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{
				Keys: []jose.JSONWebKey{{Key: edPub, KeyID: "k1", Algorithm: string(jose.EdDSA), Use: "sig"}},
			})
		case "/oidc/par":
			mu.Lock()
			lastState = r.Form.Get("state")
			lastNonce = r.Form.Get("nonce")
			lastScope = r.Form.Get("scope")
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"request_uri": "urn:ietf:params:oauth:request_uri:prod-par",
				"expires_in":  60,
			})
		case "/oidc/token":
			mu.Lock()
			sc := lastScope
			nc := lastNonce
			sub := nextSub
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "at-prod-1",
				"refresh_token": "rt-prod-1",
				"id_token":      signID(sub, nc),
				"token_type":    "Bearer",
				"expires_in":    3600,
				"scope":         sc,
			})
		case "/oidc/introspect":
			mu.Lock()
			sub := nextSub
			sc := lastScope
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"active":    true,
				"client_id": "gateway-gw1",
				"aud":       "https://gateway.example.internal",
				"sub":       sub,
				"scope":     sc,
				"exp":       time.Now().Add(time.Hour).Unix(),
			})
		default:
			http.NotFound(w, r)
		}
	}))
	srvURL = srv.URL
	defer srv.Close()

	// Case A: No explicit approval lists at all — default owner MUST pass
	// real idp.ApprovalProvider introspection via defaultAllowApprover.
	cfgOwnerOnly := testConfig()
	cfgOwnerOnly.IDP.Issuer = srv.URL
	cfgOwnerOnly.IDP.ApproverSub = "owner-default"
	cfgOwnerOnly.UI = config.UIConfig{}
	cfgOwnerOnly.Approvals = nil

	realClientA, err := idp.NewApprovalProvider(idp.Config{
		Mode:              idp.ModeAuthorizationServer,
		Issuer:            cfgOwnerOnly.IDP.Issuer,
		API:               cfgOwnerOnly.IDP.API,
		ClientID:          cfgOwnerOnly.IDP.ClientID,
		ClientSecret:      cfgOwnerOnly.IDP.ClientSecret,
		ApproverSub:       cfgOwnerOnly.IDP.ApproverSub,
		AllowApprover:     defaultAllowApprover(cfgOwnerOnly),
		HTTPClient:        srv.Client(),
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	mgrA, err := NewUnlocked(cfgOwnerOnly, realClientA, auditlog.New(&bytes.Buffer{}, 50))
	if err != nil {
		t.Fatal(err)
	}
	defer mgrA.Close()

	reqA, err := mgrA.RequestAccess(context.Background(), RequestAccessInput{
		Pairs: []PairInput{{Permission: "github:read", Target: "acme/infra"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgrA.StartApproval(context.Background(), reqA.RequestID, "https://ui.example.internal/callback", "owner-default", nil); err != nil {
		t.Fatalf("owner StartApproval: %v", err)
	}
	mu.Lock()
	stA := lastState
	mu.Unlock()
	resA, err := mgrA.CompleteApproval(context.Background(), stA, "code-a", "", "")
	if err != nil || resA.Status != RequestApproved {
		t.Fatalf("default owner CompleteApproval with real client failed: res=%+v err=%v", resA, err)
	}

	// Case B: Group-only approver (sub not listed in ui.owners or any subjects list),
	// introspection omits groups, UI login provided groups=["ops"].
	cfgGroup := testConfig()
	cfgGroup.IDP.Issuer = srv.URL
	cfgGroup.UI = config.UIConfig{Owners: []string{"owner-default"}}
	cfgGroup.Approvals = map[string]*config.ApprovalPolicy{
		"github:read": {Group: "ops"},
	}
	realClientB, err := idp.NewApprovalProvider(idp.Config{
		Mode:              idp.ModeAuthorizationServer,
		Issuer:            cfgGroup.IDP.Issuer,
		API:               cfgGroup.IDP.API,
		ClientID:          cfgGroup.IDP.ClientID,
		ClientSecret:      cfgGroup.IDP.ClientSecret,
		ApproverSub:       cfgGroup.IDP.ApproverSub,
		AllowApprover:     defaultAllowApprover(cfgGroup),
		HTTPClient:        srv.Client(),
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	mgrB, err := NewUnlocked(cfgGroup, realClientB, auditlog.New(&bytes.Buffer{}, 50))
	if err != nil {
		t.Fatal(err)
	}
	defer mgrB.Close()

	reqB, err := mgrB.RequestAccess(context.Background(), RequestAccessInput{
		Pairs: []PairInput{{Permission: "github:read", Target: "acme/infra"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	// If provider returns a DIFFERENT sub than the UI user who clicked Approve -> rejected!
	if _, err := mgrB.StartApproval(context.Background(), reqB.RequestID, "https://ui.example.internal/callback", "ops-user-1", []string{"ops"}); err != nil {
		t.Fatalf("group approver StartApproval: %v", err)
	}
	mu.Lock()
	stMismatch := lastState
	nextSub = "other-user-2"
	mu.Unlock()
	if _, err := mgrB.CompleteApproval(context.Background(), stMismatch, "code-mismatch", "", ""); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("expected ErrNotAuthorized when callback sub != UI actor sub, got %v", err)
	}

	// When provider returns matching sub "ops-user-1" (with NO groups in introspection),
	// CompleteApproval uses UI login's verified groups=["ops"] and succeeds!
	if _, err := mgrB.StartApproval(context.Background(), reqB.RequestID, "https://ui.example.internal/callback", "ops-user-1", []string{"ops"}); err != nil {
		t.Fatalf("group approver StartApproval retry: %v", err)
	}
	mu.Lock()
	stOK := lastState
	nextSub = "ops-user-1"
	mu.Unlock()
	resB, err := mgrB.CompleteApproval(context.Background(), stOK, "code-ok", "", "")
	if err != nil || resB.Status != RequestApproved {
		t.Fatalf("group-only approver CompleteApproval failed: res=%+v err=%v", resB, err)
	}
	pairRead, _ := grants.ParsePair("github:read", "acme/infra", nil)
	if _, err := mgrB.Authorize(context.Background(), reqB.SessionKey, pairRead); err != nil {
		t.Fatalf("Authorize after group-only approval failed: %v", err)
	}
}

func TestSecretCredentialLifetimeAndRefreshDefaults(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	cfg := testConfig()
	noRefresh := false
	cfg.Secrets["shortkey"] = config.SecretConfig{
		Value:        "sk-short",
		Destinations: []string{"https://short.example"},
		Inject:       config.InjectConfig{Header: "Authorization", Format: "Bearer {}"},
		Lifetime:     config.Duration(1 * time.Hour),
		Refresh:      &noRefresh,
	}

	oidc := newStubOIDC(func() time.Time { return now })
	mgr, err := NewUnlocked(cfg, oidc, auditlog.New(&bytes.Buffer{}, 50), WithClock(func() time.Time { return now }))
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
	approveViaPAR(t, mgr, oidc, r.RequestID)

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
	approveViaPAR(t, mgr, oidc, rMix.RequestID)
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

func TestRestrictedApproverCannotDeclineAndAuthorizeRevokeRace(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	cfg := testConfig()
	cfg.UI = config.UIConfig{Owners: []string{"owner-1"}}
	cfg.Approvals = map[string]*config.ApprovalPolicy{
		"github:read": {Subjects: []string{"owner-1", "reviewer-2"}},
	}

	oidc := newStubOIDC(func() time.Time { return now })
	oidc.exchangeSub = "owner-1"
	mgr, err := NewUnlocked(cfg, oidc, auditlog.New(&bytes.Buffer{}, 50), WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	// 1. Restricted approver cannot decline a request containing disallowed pairs (#7).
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

	// Approve as owner-1 so we can test Authorize revocation race (#9).
	if _, err := mgr.StartApproval(context.Background(), req.RequestID, "https://ui.example.internal/callback", "owner-1", nil); err != nil {
		t.Fatal(err)
	}
	oidc.mu.Lock()
	state := oidc.lastState
	oidc.mu.Unlock()
	comp, err := mgr.CompleteApproval(context.Background(), state, "code-ok", "", "")
	if err != nil {
		t.Fatal(err)
	}

	// 2. Revoking grant while Introspect is in flight MUST make Authorize return ErrAccessDenied (#9).
	oidc.mu.Lock()
	oidc.introspectStarted = make(chan struct{}, 1)
	oidc.introspectRelease = make(chan struct{})
	oidc.mu.Unlock()

	pairRead, _ := grants.ParsePair("github:read", "acme/infra", nil)
	authErrCh := make(chan error, 1)
	go func() {
		_, err := mgr.Authorize(context.Background(), req.SessionKey, pairRead)
		authErrCh <- err
	}()

	<-oidc.introspectStarted
	if err := mgr.RevokeGrant(context.Background(), req.SessionID, comp.GrantID, "owner-1"); err != nil {
		t.Fatalf("RevokeGrant during in-flight Introspect: %v", err)
	}
	close(oidc.introspectRelease)

	if err := <-authErrCh; !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("Authorize returned %v for grant revoked during introspection, want ErrAccessDenied", err)
	}
}

func TestLeaseTransientFailureRetriesAndRecovers(t *testing.T) {
	var nowMu sync.Mutex
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	getNow := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	cfg := testConfig()
	cfg.Lifetimes.Access = config.Duration(60 * time.Millisecond)

	oidc := newStubOIDC(getNow)
	// First introspection after refresh fails transiently (503, NOT ErrInvalidGrant).
	oidc.failIntrospectNext = 1

	mgr, err := NewUnlocked(cfg, oidc, auditlog.New(&bytes.Buffer{}, 50), WithClock(getNow))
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
	approveViaPAR(t, mgr, oidc, r.RequestID)

	// Wait for scheduled renewal to hit the transient introspection error, then
	// retry verification cleanly without killing the grant!
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		oidc.mu.Lock()
		rem := oidc.failIntrospectNext
		oidc.mu.Unlock()
		if rem == 0 && oidc.refreshCalls.Load() >= 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	// Give the retry timer a moment to verify the pending rotated token and make the grant live again.
	pair, _ := grants.ParsePair("github:write", "acme/infra", nil)
	deadline = time.Now().Add(2 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		_, lastErr = mgr.Authorize(context.Background(), r.SessionKey, pair)
		if lastErr == nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if lastErr != nil {
		t.Fatalf("3d lease grant did not recover after transient introspection failure: %v", lastErr)
	}
}

func TestPairLimitAndOAuthErrorDescriptionRedacted(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	var logBuf bytes.Buffer
	log := auditlog.New(&logBuf, 50)
	oidc := newStubOIDC(func() time.Time { return now })
	mgr, err := NewUnlocked(testConfig(), oidc, log, WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	// 1. Pair count cap (#11).
	tooMany := make([]PairInput, maxPairsPerRequest+1)
	for i := range tooMany {
		tooMany[i] = PairInput{Permission: "github:read", Target: fmt.Sprintf("acme/repo-%d", i)}
	}
	if _, err := mgr.RequestAccess(context.Background(), RequestAccessInput{Pairs: tooMany}); !errors.Is(err, ErrTooManyPairs) {
		t.Fatalf("expected ErrTooManyPairs, got %v", err)
	}

	// 2. Provider error_description must NEVER reach access_status or audit log (#15).
	r, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
		Pairs: []PairInput{{Permission: "github:read", Target: "acme/infra"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.StartApproval(context.Background(), r.RequestID, "https://ui.example.internal/callback", "approver-1", nil); err != nil {
		t.Fatal(err)
	}
	oidc.mu.Lock()
	st := oidc.lastState
	oidc.mu.Unlock()

	res, err := mgr.CompleteApproval(context.Background(), st, "", "server_error", "secret-provider-diagnostic-payload")
	if err != nil || res.Status != RequestDeclined {
		t.Fatalf("CompleteApproval error callback: res=%+v err=%v", res, err)
	}
	if res.Reason != "approval_failed" {
		t.Fatalf("expected fixed reason 'approval_failed', got %q", res.Reason)
	}
	if strings.Contains(res.Reason, "secret-provider-diagnostic-payload") || strings.Contains(logBuf.String(), "secret-provider-diagnostic-payload") {
		t.Fatalf("provider error_description leaked into reason or audit log")
	}
}

func TestPerSessionPollConcurrencyDoesNotStarveOtherSessions(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	mgr, err := NewUnlocked(testConfig(), newStubOIDC(func() time.Time { return now }), auditlog.New(&bytes.Buffer{}, 20), WithClock(func() time.Time { return now }))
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
