package idp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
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
	"unicode"
	"unicode/utf8"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

const (
	// DefaultGroupsClaim is the default ID-token claim name for group membership.
	DefaultGroupsClaim = "groups"
	// DefaultUsernameClaim is the default ID-token claim name for user identity.
	DefaultUsernameClaim = "sub"

	jwksCacheTTL = 10 * time.Minute
	clockLeeway  = 30 * time.Second
)

var (
	// ErrInvalidIssuerURL indicates the configured OIDC issuer URL is missing,
	// malformed, or does not satisfy the https://host[/path] requirement.
	ErrInvalidIssuerURL = errors.New("idp: invalid issuer URL")
	// ErrDiscoveryFailed indicates OIDC discovery failed or lacks required capabilities.
	ErrDiscoveryFailed = errors.New("idp: discovery failed")
	// ErrRedirectBlocked indicates the provider attempted an HTTP redirect, which is forbidden.
	ErrRedirectBlocked = errors.New("idp: redirects are forbidden")
	// ErrIDTokenInvalid indicates an ID token failed signature or claim validation.
	ErrIDTokenInvalid = errors.New("idp: invalid id token")
)

// Allowed asymmetric JWS algorithms for ID token verification (never "none" or HMAC).
var allowedIDTokenAlgs = []jose.SignatureAlgorithm{
	jose.RS256,
	jose.ES256,
	jose.ES384,
	jose.EdDSA,
}

// User holds the verified OIDC identity and optional group claims from an ID token (§5.6, §10b).
type User struct {
	Sub      string
	Username string
	// DisplayName is a human-readable name for the UI, from the
	// preferred_username or name claim. It is never used for authorization.
	DisplayName string
	Groups      []string
}

// Config configures the OIDC login client (§5.6, §10b).
type Config struct {
	Issuer              string
	ClientID            string
	ClientSecret        secret.String // optional; public PKCE client when empty
	GroupsClaim         string        // optional; defaults to "groups"
	GroupsScope         string        // optional; defaults to "groups" when supported
	UsernameClaim       string        // optional; defaults to "sub"
	UsernameClaimUnique bool          // required true when UsernameClaim is not "sub"
	HTTPClient          *http.Client
	Now                 func() time.Time
}

// Client implements generic OIDC login via discovery, authorization code + PKCE
// S256 + state + nonce, and asymmetric ID-token verification (§5.6, §10b).
type Client struct {
	disc          *discoverer
	clientID      string
	clientSecret  secret.String
	groupsClaim   string
	groupsScope   string
	usernameClaim string
	httpClient    *http.Client
	now           func() time.Time

	jwksMu        sync.RWMutex
	jwks          jose.JSONWebKeySet
	jwksFetchedAt time.Time
}

// NewClient constructs a validated generic OIDC login client.
func NewClient(cfg Config) (*Client, error) {
	disc, err := newDiscoverer(cfg.Issuer, cfg.HTTPClient, cfg.Now)
	if err != nil {
		return nil, err
	}
	clientID := strings.TrimSpace(cfg.ClientID)
	if clientID == "" {
		return nil, errors.New("idp: client_id is required")
	}
	groupsClaim := strings.TrimSpace(cfg.GroupsClaim)
	if groupsClaim == "" {
		groupsClaim = DefaultGroupsClaim
	}
	usernameClaim := strings.TrimSpace(cfg.UsernameClaim)
	if usernameClaim == "" {
		usernameClaim = DefaultUsernameClaim
	}
	if usernameClaim != DefaultUsernameClaim && !cfg.UsernameClaimUnique {
		return nil, fmt.Errorf("idp: username_claim %q requires username_claim_unique: true", usernameClaim)
	}
	return &Client{
		disc:          disc,
		clientID:      clientID,
		clientSecret:  cfg.ClientSecret,
		groupsClaim:   groupsClaim,
		groupsScope:   strings.TrimSpace(cfg.GroupsScope),
		usernameClaim: usernameClaim,
		httpClient:    disc.httpClient,
		now:           disc.now,
	}, nil
}

// Issuer returns the configured OIDC issuer identifier verbatim.
func (c *Client) Issuer() string {
	return c.disc.issuer
}

// CheckCapabilities fetches OIDC discovery metadata at startup and refuses to
// proceed unless required endpoints, jwks_uri, and PKCE S256 are advertised.
func (c *Client) CheckCapabilities(ctx context.Context) error {
	_, err := c.disc.discover(ctx)
	return err
}

// GeneratePKCE produces a 256-bit random code_verifier and its RFC 7636 S256 code_challenge.
func GeneratePKCE() (verifier, challenge string, err error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", "", fmt.Errorf("generate pkce verifier: %w", err)
	}
	verifier = base64.RawURLEncoding.EncodeToString(raw[:])
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	clear(raw[:])
	return verifier, challenge, nil
}

// LoginAuthorizeURL builds the authorization URL via OIDC discovery with PKCE
// S256, state, and nonce (§5.6, §10b).
func (c *Client) LoginAuthorizeURL(ctx context.Context, redirectURI, state, nonce, codeChallenge string) (string, error) {
	meta, err := c.disc.discover(ctx)
	if err != nil {
		return "", err
	}
	q := url.Values{
		"client_id":             {c.clientID},
		"response_type":         {"code"},
		"redirect_uri":          {redirectURI},
		"scope":                 {resolveLoginScope(meta, c.groupsScope, c.usernameClaim)},
		"code_challenge":        {codeChallenge},
		"code_challenge_method": {"S256"},
		"state":                 {state},
		"nonce":                 {nonce},
	}
	return appendQuery(meta.AuthorizationEndpoint, q), nil
}

type tokenResponse struct {
	IDToken secret.String `json:"id_token"`
}

// ExchangeAndVerifyUser exchanges the login callback authorization code at the
// discovered token_endpoint with the PKCE verifier (and client secret when
// configured), verifies the ID token against the discovered jwks_uri, and
// returns the verified User.
func (c *Client) ExchangeAndVerifyUser(ctx context.Context, code, redirectURI, codeVerifier, expectedNonce string) (User, error) {
	if strings.TrimSpace(code) == "" {
		return User{}, fmt.Errorf("%w: missing authorization code", ErrIDTokenInvalid)
	}
	if strings.TrimSpace(redirectURI) == "" || strings.TrimSpace(codeVerifier) == "" || strings.TrimSpace(expectedNonce) == "" {
		return User{}, fmt.Errorf("%w: missing pkce or nonce parameters", ErrIDTokenInvalid)
	}

	meta, err := c.disc.discover(ctx)
	if err != nil {
		return User{}, err
	}

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {c.clientID},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {codeVerifier},
	}
	body, status, err := postForm(ctx, c.httpClient, meta.TokenEndpoint, c.clientID, c.clientSecret.Reveal(), form)
	if err != nil {
		return User{}, fmt.Errorf("login token exchange: %w", err)
	}
	if status != http.StatusOK {
		return User{}, fmt.Errorf("%w: token endpoint status %d: %s", ErrIDTokenInvalid, status, parseOAuthError(body))
	}

	var tok tokenResponse
	if err := json.Unmarshal(body, &tok); err != nil {
		return User{}, fmt.Errorf("%w: decode token response: %v", ErrIDTokenInvalid, err)
	}
	if tok.IDToken.IsEmpty() {
		return User{}, fmt.Errorf("%w: response missing id_token", ErrIDTokenInvalid)
	}
	return c.VerifyIDTokenUser(ctx, tok.IDToken.Reveal(), expectedNonce)
}

type standardIDTokenClaims struct {
	Issuer    string           `json:"iss"`
	Subject   string           `json:"sub"`
	Audience  jwt.Audience     `json:"aud"`
	AZP       string           `json:"azp"`
	Nonce     string           `json:"nonce"`
	Expiry    *jwt.NumericDate `json:"exp"`
	NotBefore *jwt.NumericDate `json:"nbf"`
	IssuedAt  *jwt.NumericDate `json:"iat"`
}

// VerifyIDTokenUser verifies a raw JWS ID token against the discovered JWKS,
// enforcing asymmetric algorithms (RS256, ES256, ES384, EdDSA), iss, aud, exp,
// iat, nbf, nonce, and configured username/groups claims.
func (c *Client) VerifyIDTokenUser(ctx context.Context, rawIDToken, expectedNonce string) (User, error) {
	if strings.TrimSpace(expectedNonce) == "" {
		return User{}, fmt.Errorf("%w: expected nonce is required", ErrIDTokenInvalid)
	}
	parsed, err := jwt.ParseSigned(rawIDToken, allowedIDTokenAlgs)
	if err != nil {
		return User{}, fmt.Errorf("%w: parse jwt: %v", ErrIDTokenInvalid, err)
	}
	if len(parsed.Headers) != 1 {
		return User{}, fmt.Errorf("%w: expected single JWS signature", ErrIDTokenInvalid)
	}
	hdr := parsed.Headers[0]
	kid := hdr.KeyID

	keys, err := c.lookupKeys(ctx, kid, false)
	if err != nil {
		return User{}, fmt.Errorf("%w: fetch jwks: %v", ErrIDTokenInvalid, err)
	}
	stdClaims, rawClaims, verified := verifyWithKeys(parsed, hdr.Algorithm, keys)
	if !verified {
		keys, err = c.lookupKeys(ctx, kid, true)
		if err != nil {
			return User{}, fmt.Errorf("%w: refresh jwks: %v", ErrIDTokenInvalid, err)
		}
		stdClaims, rawClaims, verified = verifyWithKeys(parsed, hdr.Algorithm, keys)
		if !verified {
			return User{}, fmt.Errorf("%w: signature verification failed", ErrIDTokenInvalid)
		}
	}

	now := c.now().UTC()
	if stdClaims.Issuer != c.disc.issuer {
		return User{}, fmt.Errorf("%w: issuer mismatch (got %q)", ErrIDTokenInvalid, stdClaims.Issuer)
	}
	if !slices.Contains(stdClaims.Audience, c.clientID) {
		return User{}, fmt.Errorf("%w: audience mismatch (got %v)", ErrIDTokenInvalid, []string(stdClaims.Audience))
	}
	if len(stdClaims.Audience) > 1 && stdClaims.AZP != c.clientID {
		return User{}, fmt.Errorf("%w: azp mismatch for multi-audience token", ErrIDTokenInvalid)
	}
	if stdClaims.AZP != "" && stdClaims.AZP != c.clientID {
		return User{}, fmt.Errorf("%w: azp mismatch (got %q)", ErrIDTokenInvalid, stdClaims.AZP)
	}
	if subtle.ConstantTimeCompare([]byte(stdClaims.Nonce), []byte(expectedNonce)) != 1 {
		return User{}, fmt.Errorf("%w: nonce mismatch", ErrIDTokenInvalid)
	}
	if stdClaims.IssuedAt == nil || int64(*stdClaims.IssuedAt) <= 0 {
		return User{}, fmt.Errorf("%w: missing iat", ErrIDTokenInvalid)
	}
	iatTime := stdClaims.IssuedAt.Time().UTC()
	if iatTime.After(now.Add(clockLeeway)) {
		return User{}, fmt.Errorf("%w: iat in future", ErrIDTokenInvalid)
	}
	if stdClaims.Expiry == nil || int64(*stdClaims.Expiry) <= 0 {
		return User{}, fmt.Errorf("%w: missing exp", ErrIDTokenInvalid)
	}
	expTime := stdClaims.Expiry.Time().UTC()
	if !expTime.After(now.Add(-clockLeeway)) {
		return User{}, fmt.Errorf("%w: token expired", ErrIDTokenInvalid)
	}
	if !expTime.After(iatTime) {
		return User{}, fmt.Errorf("%w: exp is not after iat", ErrIDTokenInvalid)
	}
	if stdClaims.NotBefore != nil && stdClaims.NotBefore.Time().After(now.Add(clockLeeway)) {
		return User{}, fmt.Errorf("%w: token not yet valid", ErrIDTokenInvalid)
	}
	sub := stdClaims.Subject
	if sub == "" {
		return User{}, fmt.Errorf("%w: empty subject", ErrIDTokenInvalid)
	}

	username := sub
	if c.usernameClaim != DefaultUsernameClaim {
		rawVal, ok := rawClaims[c.usernameClaim]
		if !ok {
			return User{}, fmt.Errorf("%w: missing username claim %q", ErrIDTokenInvalid, c.usernameClaim)
		}
		s, ok := rawVal.(string)
		if !ok || s == "" {
			return User{}, fmt.Errorf("%w: invalid username claim %q", ErrIDTokenInvalid, c.usernameClaim)
		}
		username = s
	}

	return User{
		Sub:         sub,
		Username:    username,
		DisplayName: displayNameClaim(rawClaims),
		Groups:      extractGroupsClaim(rawClaims, c.groupsClaim),
	}, nil
}

const maxDisplayNameRunes = 64

// displayNameClaim returns the first usable preferred_username or name claim,
// or "" when neither is a short printable string.
func displayNameClaim(claims map[string]any) string {
	for _, key := range []string{"preferred_username", "name"} {
		s, _ := claims[key].(string)
		s = strings.TrimSpace(s)
		if s == "" || utf8.RuneCountInString(s) > maxDisplayNameRunes || strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
			continue
		}
		return s
	}
	return ""
}

func verifyWithKeys(tok *jwt.JSONWebToken, alg string, keys []jose.JSONWebKey) (standardIDTokenClaims, map[string]any, bool) {
	for _, k := range keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if k.Algorithm != "" && k.Algorithm != alg {
			continue
		}
		pub := k.Public()
		if _, isSym := pub.Key.([]byte); isSym || pub.Key == nil {
			continue
		}
		var std standardIDTokenClaims
		var raw map[string]any
		if err := tok.Claims(pub, &std, &raw); err == nil {
			return std, raw, true
		}
	}
	return standardIDTokenClaims{}, nil, false
}

func extractGroupsClaim(raw map[string]any, claimName string) []string {
	if raw == nil || claimName == "" {
		return nil
	}
	val, exists := raw[claimName]
	if !exists || val == nil {
		return nil
	}
	items, ok := val.([]any)
	if !ok {
		return []string{}
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		if s, ok := item.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}

func (c *Client) lookupKeys(ctx context.Context, kid string, forceRefresh bool) ([]jose.JSONWebKey, error) {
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

	meta, err := c.disc.discover(ctx)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, meta.JWKSURI, nil)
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

func cloneWithNoRedirects(base *http.Client) *http.Client {
	if base == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.TLSClientConfig = tlsutil.OutboundClientConfig()
		return &http.Client{
			Transport: tr,
			Timeout:   30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return ErrRedirectBlocked
			},
		}
	}
	cp := *base
	cp.CheckRedirect = func(*http.Request, []*http.Request) error {
		return ErrRedirectBlocked
	}
	if cp.Timeout == 0 {
		cp.Timeout = 30 * time.Second
	}
	return &cp
}

func postForm(ctx context.Context, client *http.Client, endpoint, basicUser, basicPass string, form url.Values) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, 0, err
	}
	if basicUser != "" && basicPass != "" {
		req.SetBasicAuth(basicUser, basicPass)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes+1))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if len(body) > maxResponseBodyBytes {
		return nil, resp.StatusCode, errors.New("idp: response body exceeded limit")
	}
	return body, resp.StatusCode, nil
}

type oauthErrorResponse struct {
	Error string `json:"error"`
}

func parseOAuthError(body []byte) string {
	var e oauthErrorResponse
	if err := json.Unmarshal(body, &e); err == nil && isSafeOAuthErrorCode(e.Error) {
		return e.Error
	}
	return "provider_error"
}

func isSafeOAuthErrorCode(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}
