package pocketid

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

func TestUILoginClient_PKCEAndIDTokenVerification(t *testing.T) {
	signingKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wrongKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	pubJWK := jose.JSONWebKey{
		Key:       &signingKey.PublicKey,
		KeyID:     "k1",
		Algorithm: string(jose.ES256),
		Use:       "sig",
	}

	now := time.Date(2026, 12, 4, 16, 0, 0, 0, time.UTC)
	const (
		clientID    = "gateway-finbox-ui"
		approverSub = "approver-user-1"
		redirectURI = "https://finbox.tailnet.ts.net/login/callback"
		nonce       = "nonce-xyz-123"
	)

	verifier, challenge, err := GeneratePKCE()
	if err != nil {
		t.Fatal(err)
	}

	var nextIDToken string
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc(jwksPath, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{pubJWK}})
	})
	mux.HandleFunc(tokenPath, func(w http.ResponseWriter, r *http.Request) {
		if _, _, hasBasic := r.BasicAuth(); hasBasic {
			http.Error(w, `{"error":"invalid_client","error_description":"public client must not send basic auth"}`, http.StatusBadRequest)
			return
		}
		_ = r.ParseForm()
		if r.Form.Get("grant_type") != "authorization_code" ||
			r.Form.Get("client_id") != clientID ||
			r.Form.Get("redirect_uri") != redirectURI {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != challenge {
			http.Error(w, `{"error":"invalid_grant","error_description":"pkce mismatch"}`, http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"id_token": nextIDToken})
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	signToken := func(key *ecdsa.PrivateKey, claims map[string]any) string {
		signer, err := jose.NewSigner(
			jose.SigningKey{Algorithm: jose.ES256, Key: key},
			(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"),
		)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := jwt.Signed(signer).Claims(claims).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	uiClient, err := NewUILoginClient(UILoginConfig{
		Issuer:            srv.URL,
		ClientID:          clientID,
		ApproverSub:       approverSub,
		HTTPClient:        srv.Client(),
		AllowInsecureHTTP: true,
		Now:               func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewUILoginClient: %v", err)
	}

	// Verify authorize URL requests openid groups, PKCE S256, state, and nonce.
	authURL := uiClient.LoginAuthorizeURL(redirectURI, "st-1", nonce, challenge)
	parsedURL, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	q := parsedURL.Query()
	if q.Get("scope") != "openid groups" || q.Get("code_challenge_method") != "S256" ||
		q.Get("code_challenge") != challenge || q.Get("state") != "st-1" || q.Get("nonce") != nonce {
		t.Fatalf("unexpected login authorize URL query: %v", q)
	}

	// 1. Valid ID token with groups succeeds and preserves groups claim.
	nextIDToken = signToken(signingKey, map[string]any{
		"iss":    srv.URL,
		"sub":    approverSub,
		"groups": []string{"gateway-ui", "ops"},
		"aud":    clientID,
		"nonce":  nonce,
		"iat":    now.Unix(),
		"exp":    now.Add(time.Hour).Unix(),
	})
	user, err := uiClient.ExchangeAndVerifyUser(context.Background(), "code-1", redirectURI, verifier, nonce)
	if err != nil || user.Sub != approverSub || len(user.Groups) != 2 || user.Groups[1] != "ops" {
		t.Fatalf("valid ExchangeAndVerifyUser failed: user=%+v err=%v", user, err)
	}

	// 2. Wrong PKCE verifier fails.
	if _, err := uiClient.ExchangeAndVerifyIDToken(context.Background(), "code-1", redirectURI, "wrong-verifier", nonce); !errors.Is(err, ErrIDTokenInvalid) {
		t.Fatalf("expected ErrIDTokenInvalid on PKCE mismatch, got %v", err)
	}

	// 3. Invalid ID token claim/signature cases must all be rejected.
	badTokens := []struct {
		name  string
		token string
	}{
		{"wrong_signature_key", signToken(wrongKey, map[string]any{
			"iss": srv.URL, "sub": approverSub, "aud": clientID, "nonce": nonce, "exp": now.Add(time.Hour).Unix(),
		})},
		{"wrong_issuer", signToken(signingKey, map[string]any{
			"iss": "https://evil.example", "sub": approverSub, "aud": clientID, "nonce": nonce, "exp": now.Add(time.Hour).Unix(),
		})},
		{"wrong_aud", signToken(signingKey, map[string]any{
			"iss": srv.URL, "sub": approverSub, "aud": "other-client", "nonce": nonce, "exp": now.Add(time.Hour).Unix(),
		})},
		{"wrong_nonce", signToken(signingKey, map[string]any{
			"iss": srv.URL, "sub": approverSub, "aud": clientID, "nonce": "different-nonce", "exp": now.Add(time.Hour).Unix(),
		})},
		{"expired", signToken(signingKey, map[string]any{
			"iss": srv.URL, "sub": approverSub, "aud": clientID, "nonce": nonce, "exp": now.Add(-5 * time.Minute).Unix(),
		})},
		{"wrong_sub", signToken(signingKey, map[string]any{
			"iss": srv.URL, "sub": "other-user", "aud": clientID, "nonce": nonce, "exp": now.Add(time.Hour).Unix(),
		})},
	}

	for _, tc := range badTokens {
		t.Run(tc.name, func(t *testing.T) {
			nextIDToken = tc.token
			if _, err := uiClient.ExchangeAndVerifyIDToken(context.Background(), "code-1", redirectURI, verifier, nonce); !errors.Is(err, ErrIDTokenInvalid) {
				t.Fatalf("case %s: expected ErrIDTokenInvalid, got %v", tc.name, err)
			}
		})
	}
}
