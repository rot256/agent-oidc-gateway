package credservice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

func tokenTestConfig() *config.Config {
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
			ClientID: "gateway-gw1-ui",
		},
		CredentialGroups: map[string][]string{
			"example-secrets": {"token:use example-api"},
			"auto-secrets":    {"token:use auto-api"},
		},
		Access: map[string]*config.AccessEntry{
			config.BuiltinPermSessions: {Principals: []string{"user:approver-1"}},
			config.BuiltinPermRevoke:   {Principals: []string{"user:approver-1"}},
			"example-secrets":          {Principals: []string{"user:approver-1"}},
			"auto-secrets":             {None: true},
		},
		Lifetimes: config.LifetimesConfig{
			Access:      config.Duration(12 * time.Hour),
			SessionIdle: config.Duration(60 * time.Minute),
		},
		Secrets: map[string]secretpolicy.SecretConfig{
			"example-api": {
				Value:        "sk-real-example-secret",
				Destinations: []string{"https://api.example.com", "https://alt.example.com"},
				Inject:       secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
			},
			"auto-api": {
				Value:        "sk-auto-secret",
				Destinations: []string{"https://auto.example.com"},
				Inject:       secretpolicy.InjectConfig{Header: "X-Api-Key: {}"},
				Upgrade:      true,
			},
		},
		LoadedAt: time.Now().UTC(),
	}
}

func TestTokenLifecycle_ApproveAuthorizeExpireRevokeAndSessionEnd(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	var logBuf bytes.Buffer
	log := auditlog.New(&logBuf, 100)

	mgr, err := NewUnlocked(tokenTestConfig(), log, WithClock(clock))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	ctx := context.Background()

	// 1. Session A requests token:use for example-api@https://api.example.com.
	reqA, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Pairs: []PairInput{{Permission: "token:use", Target: "example-api@https://api.example.com"}},
	})
	if err != nil {
		t.Fatalf("RequestAccess A: %v", err)
	}
	if len(reqA.Tokens) != 0 {
		t.Fatalf("pending request must not issue tokens before approval")
	}

	// Unauthorized user is rejected by ACL.
	if _, err := mgr.ApproveRequest(ctx, reqA.RequestID, "stranger", nil); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("ApproveRequest by stranger = %v, want ErrNotAuthorized", err)
	}

	// Authorized approver approves A.
	if _, err := mgr.ApproveRequest(approveCtxWithTerms(ctx, mgr, reqA.RequestID), reqA.RequestID, "approver-1", nil); err != nil {
		t.Fatalf("ApproveRequest A: %v", err)
	}

	// 2. Session B requests same pair and gets its own token.
	reqB, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Pairs: []PairInput{{Permission: "token:use", Target: "example-api@https://api.example.com"}},
	})
	if err != nil {
		t.Fatalf("RequestAccess B: %v", err)
	}
	// Session B cannot read Session A's pending request to steal A's token.
	if _, err := mgr.AccessStatus(ctx, AccessStatusInput{SessionKey: reqB.SessionKey, RequestID: reqA.RequestID}); !errors.Is(err, ErrRequestNotFound) {
		t.Fatalf("Session B AccessStatus on A's request = %v, want ErrRequestNotFound", err)
	}
	if _, err := mgr.ApproveRequest(approveCtxWithTerms(ctx, mgr, reqB.RequestID), reqB.RequestID, "approver-1", nil); err != nil {
		t.Fatalf("ApproveRequest B: %v", err)
	}

	// 3. Session A retrieves its token ONCE via AccessStatus.
	stA, err := mgr.AccessStatus(ctx, AccessStatusInput{SessionKey: reqA.SessionKey, RequestID: reqA.RequestID})
	if err != nil {
		t.Fatalf("AccessStatus A: %v", err)
	}
	if stA.Status != RequestApproved || len(stA.Tokens) != 1 {
		t.Fatalf("AccessStatus A = status=%s tokens=%d, want approved + 1 token", stA.Status, len(stA.Tokens))
	}
	tokA := stA.Tokens[0]
	if tokA.Secret != "example-api" || tokA.Destination != "https://api.example.com" {
		t.Fatalf("unexpected token metadata: %+v", tokA)
	}
	if !strings.HasPrefix(tokA.Token, "gwt_") {
		t.Fatalf("token missing gwt_ prefix: %q", tokA.Token)
	}
	rawBits, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(tokA.Token, "gwt_"))
	if err != nil || len(rawBits) != 32 {
		t.Fatalf("token must carry 256 random bits, decoded len=%d err=%v", len(rawBits), err)
	}

	// Second AccessStatus call must NOT re-emit the token.
	stA2, err := mgr.AccessStatus(ctx, AccessStatusInput{SessionKey: reqA.SessionKey, RequestID: reqA.RequestID})
	if err != nil {
		t.Fatalf("AccessStatus A second call: %v", err)
	}
	if len(stA2.Tokens) != 0 {
		t.Fatalf("expected token to be returned once, got %d on second call", len(stA2.Tokens))
	}

	// Retrieve Session B's token.
	stB, err := mgr.AccessStatus(ctx, AccessStatusInput{SessionKey: reqB.SessionKey, RequestID: reqB.RequestID})
	if err != nil || len(stB.Tokens) != 1 {
		t.Fatalf("AccessStatus B: err=%v tokens=%d", err, len(stB.Tokens))
	}
	tokB := stB.Tokens[0]

	// Verify only SHA-256 hash is stored in memoryCore.
	hashA := sha256.Sum256([]byte(tokA.Token))
	mgr.mu.RLock()
	recA, exists := mgr.core.tokensByHash[hashA]
	mgr.mu.RUnlock()
	if !exists || recA.sessionID != reqA.SessionID || recA.key.pair.Target.Secret != "example-api" || recA.destination != "https://api.example.com" {
		t.Fatalf("unexpected token record: exists=%v rec=%+v", exists, recA)
	}

	// 4. AuthorizeToken succeeds for exact destination.
	authA, err := mgr.AuthorizeToken(ctx, tokA.Token, "https://api.example.com")
	if err != nil {
		t.Fatalf("AuthorizeToken A: %v", err)
	}
	if authA.SecretValue != "sk-real-example-secret" || authA.SessionID != reqA.SessionID || authA.SecretName != "example-api" {
		t.Fatalf("unexpected authA: %+v", authA)
	}
	if authA.Upgrade || authA.Ctx == nil || authA.Done == nil || authA.ExpiresAt.IsZero() {
		t.Fatalf("unexpected authA upgrade/lifecycle fields: upgrade=%v ctx=%v done=%v expires=%v", authA.Upgrade, authA.Ctx != nil, authA.Done != nil, authA.ExpiresAt)
	}

	// 5. Wrong destination returns ErrDestinationMismatch with metadata and EMPTY secret value.
	mismatch, err := mgr.AuthorizeToken(ctx, tokA.Token, "https://alt.example.com")
	if !errors.Is(err, ErrDestinationMismatch) {
		t.Fatalf("wrong destination err = %v, want ErrDestinationMismatch", err)
	}
	if mismatch == nil || mismatch.SecretValue != "" || mismatch.SessionID != reqA.SessionID || mismatch.Destination != "https://api.example.com" {
		t.Fatalf("unexpected mismatch metadata: %+v", mismatch)
	}

	// 6. Ending Session A invalidates tokA even while Session B still has a live grant for the same secret+dest.
	if err := mgr.ReleaseAccess(ctx, "", reqA.SessionKey); err != nil {
		t.Fatalf("ReleaseAccess A: %v", err)
	}
	if _, err := mgr.AuthorizeToken(ctx, tokA.Token, "https://api.example.com"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("tokA after ReleaseAccess A = %v, want ErrInvalidToken", err)
	}
	if _, err := mgr.AuthorizeToken(ctx, tokB.Token, "https://api.example.com"); err != nil {
		t.Fatalf("tokB should still work after Session A released: %v", err)
	}

	// 7. Advancing clock past grant expiry refuses tokB.
	now = now.Add(13 * time.Hour)
	if _, err := mgr.AuthorizeToken(ctx, tokB.Token, "https://api.example.com"); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("expired tokB = %v, want ErrAccessDenied", err)
	}

	// 8. Access-list `none` (approval-free) returns token immediately and stops working on RevokeGrant.
	now = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	autoReq, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Pairs: []PairInput{{Permission: "token:use", Target: "auto-api@https://auto.example.com"}},
	})
	if err != nil {
		t.Fatalf("auto RequestAccess: %v", err)
	}
	if !autoReq.GrantedImmediately || len(autoReq.Tokens) != 1 {
		t.Fatalf("auto RequestAccess expected 1 immediate token, got %+v", autoReq)
	}
	autoTok := autoReq.Tokens[0].Token
	autoAuth, err := mgr.AuthorizeToken(ctx, autoTok, "https://auto.example.com")
	if err != nil {
		t.Fatalf("AuthorizeToken auto: %v", err)
	}
	if !autoAuth.Upgrade || autoAuth.Ctx == nil || autoAuth.Done == nil {
		t.Fatalf("expected autoAuth Upgrade=true and non-nil Ctx/Done, got %+v", autoAuth)
	}
	if err := mgr.RevokeGrant(ctx, autoReq.SessionID, autoReq.GrantID, "approver-1", nil); err != nil {
		t.Fatalf("RevokeGrant auto: %v", err)
	}
	select {
	case <-autoAuth.Ctx.Done():
	default:
		t.Fatalf("expected autoAuth.Ctx to cancel immediately on RevokeGrant")
	}
	select {
	case <-autoAuth.Done:
	default:
		t.Fatalf("expected autoAuth.Done to close immediately on RevokeGrant")
	}
	if _, err := mgr.AuthorizeToken(ctx, autoTok, "https://auto.example.com"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("revoked autoTok = %v, want ErrInvalidToken", err)
	}

	// 9. Neither plaintext tokens nor real secrets appear in audit log.
	logText := logBuf.String()
	for _, secret := range []string{tokA.Token, tokB.Token, autoTok, "sk-real-example-secret", "sk-auto-secret"} {
		if strings.Contains(logText, secret) {
			t.Fatalf("secret/token %q leaked in audit log:\n%s", secret, logText)
		}
	}
}
