package pocketid

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	jwksPath     = "/.well-known/jwks.json"
	jwksCacheTTL = 10 * time.Minute
	clockLeeway  = 30 * time.Second
)

// ErrIDTokenInvalid indicates an ID token failed signature or claim validation (§10b).
var ErrIDTokenInvalid = errors.New("pocketid: invalid id token")

// Allowed asymmetric JWS algorithms for ID token verification (never "none" or HS*).
var allowedIDTokenAlgs = []jose.SignatureAlgorithm{
	jose.RS256, jose.RS384, jose.RS512,
	jose.ES256, jose.ES384, jose.ES512,
	jose.EdDSA,
}

// UIUser holds the verified Pocket ID subject and optional group claims from a
// UI login ID token (§10b).
type UIUser struct {
	Sub    string
	Groups []string
}

// UILoginConfig configures the public Pocket ID OIDC client (`gateway-<instance>-ui`)
// used for owner UI login, including while the SOPS config is locked (§10b).
type UILoginConfig struct {
	Issuer      string
	ClientID    string
	ApproverSub string
	// AllowAnySubject defers subject authorization to the caller (e.g. statuspage
	// checking owner and configured approver roles against the loaded config).
	AllowAnySubject   bool
	HTTPClient        *http.Client
	AllowInsecureHTTP bool
	Now               func() time.Time
}

// UILoginClient handles public OIDC authorization-code + PKCE S256 login and
// ID-token signature/claim verification with github.com/go-jose/go-jose/v4 (§10b).
type UILoginClient struct {
	issuer          string
	authorizeURL    string
	tokenURL        string
	jwksURL         string
	clientID        string
	approverSub     string
	allowAnySubject bool
	httpClient      *http.Client
	now             func() time.Time

	jwksMu        sync.RWMutex
	jwks          jose.JSONWebKeySet
	jwksFetchedAt time.Time
}

// NewUILoginClient creates a public Pocket ID UI login client.
func NewUILoginClient(cfg UILoginConfig) (*UILoginClient, error) {
	rawIssuer := strings.TrimRight(strings.TrimSpace(cfg.Issuer), "/")
	u, err := url.Parse(rawIssuer)
	if err != nil {
		return nil, fmt.Errorf("pocketid ui login: invalid issuer URL: %w", err)
	}
	if u.Host == "" || (u.Scheme != "https" && !(cfg.AllowInsecureHTTP && u.Scheme == "http")) {
		return nil, fmt.Errorf("pocketid ui login: issuer must be https://host (got %q)", cfg.Issuer)
	}
	if strings.TrimSpace(cfg.ClientID) == "" {
		return nil, errors.New("pocketid ui login: client_id is required")
	}
	if strings.TrimSpace(cfg.ApproverSub) == "" && !cfg.AllowAnySubject {
		return nil, errors.New("pocketid ui login: approver_sub is required")
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	base := u.Scheme + "://" + u.Host + strings.TrimRight(u.Path, "/")
	return &UILoginClient{
		issuer:          base,
		authorizeURL:    base + authorizePath,
		tokenURL:        base + tokenPath,
		jwksURL:         base + jwksPath,
		clientID:        strings.TrimSpace(cfg.ClientID),
		approverSub:     strings.TrimSpace(cfg.ApproverSub),
		allowAnySubject: cfg.AllowAnySubject,
		httpClient:      cloneWithNoRedirects(cfg.HTTPClient),
		now:             nowFn,
	}, nil
}

// LoginAuthorizeURL builds the Pocket ID authorize URL for public PKCE S256
// UI login requesting scopes `openid groups` so Pocket ID emits the `groups`
// claim needed for group-based approver roles (§10b).
func (c *UILoginClient) LoginAuthorizeURL(redirectURI, state, nonce, codeChallenge string) string {
	q := url.Values{
		"client_id":             {c.clientID},
		"response_type":         {"code"},
		"redirect_uri":          {redirectURI},
		"scope":                 {"openid groups"},
		"code_challenge":        {codeChallenge},
		"code_challenge_method": {"S256"},
		"state":                 {state},
		"nonce":                 {nonce},
	}
	return c.authorizeURL + "?" + q.Encode()
}

type uiTokenResponse struct {
	IDToken string `json:"id_token"`
}

type idTokenClaims struct {
	Issuer    string           `json:"iss"`
	Subject   string           `json:"sub"`
	Groups    []string         `json:"groups"`
	Audience  jwt.Audience     `json:"aud"`
	AZP       string           `json:"azp"`
	Nonce     string           `json:"nonce"`
	Expiry    *jwt.NumericDate `json:"exp"`
	NotBefore *jwt.NumericDate `json:"nbf"`
	IssuedAt  *jwt.NumericDate `json:"iat"`
}

// ExchangeAndVerifyIDToken exchanges the login callback authorization code
// using the public client ID and PKCE verifier, returning the verified subject.
func (c *UILoginClient) ExchangeAndVerifyIDToken(ctx context.Context, code, redirectURI, codeVerifier, expectedNonce string) (string, error) {
	user, err := c.ExchangeAndVerifyUser(ctx, code, redirectURI, codeVerifier, expectedNonce)
	if err != nil {
		return "", err
	}
	return user.Sub, nil
}

// ExchangeAndVerifyUser exchanges the login callback authorization code using
// the public client ID and PKCE verifier, verifies the returned ID token
// against Pocket ID's JWKS, and returns the verified UIUser (§10b).
func (c *UILoginClient) ExchangeAndVerifyUser(ctx context.Context, code, redirectURI, codeVerifier, expectedNonce string) (UIUser, error) {
	if strings.TrimSpace(code) == "" {
		return UIUser{}, fmt.Errorf("%w: missing authorization code", ErrIDTokenInvalid)
	}
	if strings.TrimSpace(redirectURI) == "" || strings.TrimSpace(codeVerifier) == "" || strings.TrimSpace(expectedNonce) == "" {
		return UIUser{}, fmt.Errorf("%w: missing pkce or nonce parameters", ErrIDTokenInvalid)
	}

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {c.clientID},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {codeVerifier},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return UIUser{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return UIUser{}, fmt.Errorf("ui login token exchange: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes+1))
	if err != nil {
		return UIUser{}, fmt.Errorf("read ui login token response: %w", err)
	}
	if len(body) > maxResponseBodyBytes {
		return UIUser{}, errors.New("pocketid ui login: token response exceeded size limit")
	}
	if resp.StatusCode != http.StatusOK {
		return UIUser{}, fmt.Errorf("%w: token endpoint status %d: %s", ErrIDTokenInvalid, resp.StatusCode, parseOAuthError(body))
	}

	var tok uiTokenResponse
	if err := json.Unmarshal(body, &tok); err != nil {
		return UIUser{}, fmt.Errorf("%w: decode token response: %v", ErrIDTokenInvalid, err)
	}
	if tok.IDToken == "" {
		return UIUser{}, fmt.Errorf("%w: response missing id_token", ErrIDTokenInvalid)
	}
	return c.VerifyIDTokenUser(ctx, tok.IDToken, expectedNonce)
}

// VerifyIDToken verifies a raw JWS ID token and returns the verified subject.
func (c *UILoginClient) VerifyIDToken(ctx context.Context, rawIDToken, expectedNonce string) (string, error) {
	user, err := c.VerifyIDTokenUser(ctx, rawIDToken, expectedNonce)
	if err != nil {
		return "", err
	}
	return user.Sub, nil
}

// VerifyIDTokenUser verifies a raw JWS ID token against Pocket ID's JWKS and
// enforces iss, aud, nonce, exp, and subject policy (§10b).
func (c *UILoginClient) VerifyIDTokenUser(ctx context.Context, rawIDToken, expectedNonce string) (UIUser, error) {
	parsed, err := jwt.ParseSigned(rawIDToken, allowedIDTokenAlgs)
	if err != nil {
		return UIUser{}, fmt.Errorf("%w: parse jwt: %v", ErrIDTokenInvalid, err)
	}
	if len(parsed.Headers) != 1 {
		return UIUser{}, fmt.Errorf("%w: expected single JWS signature", ErrIDTokenInvalid)
	}
	kid := parsed.Headers[0].KeyID

	keys, err := c.lookupKeys(ctx, kid, false)
	if err != nil {
		return UIUser{}, fmt.Errorf("%w: fetch jwks: %v", ErrIDTokenInvalid, err)
	}
	claims, verified := verifyWithKeys(parsed, keys)
	if !verified {
		// Retry once with a fresh JWKS fetch in case Pocket ID rotated keys.
		keys, err = c.lookupKeys(ctx, kid, true)
		if err != nil {
			return UIUser{}, fmt.Errorf("%w: refresh jwks: %v", ErrIDTokenInvalid, err)
		}
		claims, verified = verifyWithKeys(parsed, keys)
		if !verified {
			return UIUser{}, fmt.Errorf("%w: signature verification failed", ErrIDTokenInvalid)
		}
	}

	now := c.now().UTC()
	if claims.Issuer != c.issuer {
		return UIUser{}, fmt.Errorf("%w: issuer mismatch (got %q)", ErrIDTokenInvalid, claims.Issuer)
	}
	if !slices.Contains(claims.Audience, c.clientID) {
		return UIUser{}, fmt.Errorf("%w: audience mismatch (got %v)", ErrIDTokenInvalid, []string(claims.Audience))
	}
	if len(claims.Audience) > 1 && claims.AZP != c.clientID {
		return UIUser{}, fmt.Errorf("%w: azp mismatch for multi-audience token", ErrIDTokenInvalid)
	}
	if claims.AZP != "" && claims.AZP != c.clientID {
		return UIUser{}, fmt.Errorf("%w: azp mismatch (got %q)", ErrIDTokenInvalid, claims.AZP)
	}
	if subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(expectedNonce)) != 1 {
		return UIUser{}, fmt.Errorf("%w: nonce mismatch", ErrIDTokenInvalid)
	}
	if claims.Expiry == nil || !claims.Expiry.Time().After(now.Add(-clockLeeway)) {
		return UIUser{}, fmt.Errorf("%w: token expired", ErrIDTokenInvalid)
	}
	if claims.NotBefore != nil && claims.NotBefore.Time().After(now.Add(clockLeeway)) {
		return UIUser{}, fmt.Errorf("%w: token not yet valid", ErrIDTokenInvalid)
	}
	if strings.TrimSpace(claims.Subject) == "" {
		return UIUser{}, fmt.Errorf("%w: empty subject", ErrIDTokenInvalid)
	}
	if !c.allowAnySubject && claims.Subject != c.approverSub {
		return UIUser{}, fmt.Errorf("%w: subject is not configured approver", ErrIDTokenInvalid)
	}
	return UIUser{
		Sub:    claims.Subject,
		Groups: append([]string(nil), claims.Groups...),
	}, nil
}

func verifyWithKeys(tok *jwt.JSONWebToken, keys []jose.JSONWebKey) (idTokenClaims, bool) {
	for _, k := range keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		var claims idTokenClaims
		if err := tok.Claims(k.Public(), &claims); err == nil {
			return claims, true
		}
	}
	return idTokenClaims{}, false
}

func (c *UILoginClient) lookupKeys(ctx context.Context, kid string, forceRefresh bool) ([]jose.JSONWebKey, error) {
	now := c.now()
	if !forceRefresh {
		c.jwksMu.RLock()
		fresh := len(c.jwks.Keys) > 0 && now.Sub(c.jwksFetchedAt) < jwksCacheTTL
		jwks := c.jwks
		c.jwksMu.RUnlock()
		if fresh {
			if matched := filterKeys(jwks, kid); len(matched) > 0 {
				return matched, nil
			}
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.jwksURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxResponseBodyBytes {
		return nil, errors.New("jwks response exceeded size limit")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks endpoint returned status %d", resp.StatusCode)
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, fmt.Errorf("decode jwks: %w", err)
	}

	c.jwksMu.Lock()
	c.jwks = set
	c.jwksFetchedAt = now
	c.jwksMu.Unlock()

	return filterKeys(set, kid), nil
}

func filterKeys(set jose.JSONWebKeySet, kid string) []jose.JSONWebKey {
	if kid != "" {
		if matched := set.Key(kid); len(matched) > 0 {
			return matched
		}
	}
	return set.Keys
}
