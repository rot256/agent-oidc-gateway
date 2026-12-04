package idp

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// PARResponse holds the response from a provider's PAR endpoint (RFC 9126).
type PARResponse struct {
	RequestURI string `json:"request_uri"`
	ExpiresIn  int    `json:"expires_in"`
}

type cacheKey struct {
	tokenHash [32]byte
	scopes    string
}

type cacheEntry struct {
	result     IntrospectionResult
	validUntil time.Time
}

// AuthorizationServerProvider implements ApprovalProvider in
// "authorization-server" mode using OIDC discovery, fresh ID-token
// verification, PAR (when advertised), resource indicators, RFC 7662 token
// introspection, and refresh tokens (§5.2, §5.3, §5.6).
type AuthorizationServerProvider struct {
	disc          *discoverer
	verifier      *idTokenVerifier
	api           string
	clientID      string
	clientSecret  string
	approverSub   string
	groupsClaim   string
	maxAuthAge    time.Duration
	requireACR    []string
	allowApprover func(sub string, groups []string) bool
	cacheTTL      time.Duration
	httpClient    *http.Client
	now           func() time.Time

	cacheMu sync.RWMutex
	cache   map[cacheKey]cacheEntry
}

// NewAuthorizationServerProvider constructs a validated authorization-server ApprovalProvider.
func NewAuthorizationServerProvider(cfg Config) (*AuthorizationServerProvider, error) {
	disc, err := newDiscoverer(cfg.Issuer, cfg.AllowInsecureHTTP, cfg.HTTPClient, cfg.Now)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.API) == "" {
		return nil, errors.New("idp: api audience is required in authorization-server mode")
	}
	if strings.TrimSpace(cfg.ClientID) == "" || strings.TrimSpace(cfg.ClientSecret) == "" {
		return nil, errors.New("idp: client_id and client_secret are required in authorization-server mode")
	}
	if strings.TrimSpace(cfg.ApproverSub) == "" && cfg.AllowApprover == nil {
		return nil, errors.New("idp: approver_sub is required")
	}

	ttl := cfg.IntrospectCacheTTL
	if ttl == 0 {
		ttl = defaultIntrospectTTL
	}
	gc := strings.TrimSpace(cfg.GroupsClaim)
	if gc == "" {
		gc = DefaultGroupsClaim
	}
	maxAge := cfg.MaxAuthAge
	if maxAge <= 0 {
		maxAge = DefaultMaxAuthAge
	}
	clientID := strings.TrimSpace(cfg.ClientID)

	return &AuthorizationServerProvider{
		disc:          disc,
		verifier:      newIDTokenVerifier(disc, clientID, gc, cfg.RequireAMR, cfg.RequireACR),
		api:           strings.TrimSpace(cfg.API),
		clientID:      clientID,
		clientSecret:  cfg.ClientSecret,
		approverSub:   strings.TrimSpace(cfg.ApproverSub),
		groupsClaim:   gc,
		maxAuthAge:    maxAge,
		requireACR:    cleanStringList(cfg.RequireACR),
		allowApprover: cfg.AllowApprover,
		cacheTTL:      ttl,
		httpClient:    disc.httpClient,
		now:           disc.now,
		cache:         make(map[cacheKey]cacheEntry),
	}, nil
}

func (c *AuthorizationServerProvider) Mode() string { return ModeAuthorizationServer }

// CheckCapabilities fetches OIDC discovery metadata at startup and refuses to
// proceed unless required endpoints, PKCE S256, and introspection_endpoint are advertised.
func (c *AuthorizationServerProvider) CheckCapabilities(ctx context.Context) error {
	meta, err := c.disc.discover(ctx)
	if err != nil {
		return err
	}
	if strings.TrimSpace(meta.IntrospectionEndpoint) == "" {
		return fmt.Errorf("%w: authorization-server mode requires introspection_endpoint", ErrDiscoveryFailed)
	}
	return nil
}

// StartApproval initiates an approval round trip carrying openid + requested
// gateway scopes, resource indicator, prompt=consent (+ login when supported),
// max_age=0, nonce, PKCE S256, state, and optional acr_values. It uses PAR
// whenever pushed_authorization_request_endpoint is advertised (§5.2 step 5).
func (c *AuthorizationServerProvider) StartApproval(ctx context.Context, in ApprovalStartInput) (string, error) {
	cleanScopes, err := validateRequestedScopes(in.Scopes)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(in.RedirectURI) == "" {
		return "", errors.New("idp: redirect_uri is required")
	}
	if strings.TrimSpace(in.State) == "" {
		return "", errors.New("idp: state is required")
	}
	if strings.TrimSpace(in.Nonce) == "" {
		return "", errors.New("idp: nonce is required")
	}
	if strings.TrimSpace(in.CodeChallenge) == "" {
		return "", errors.New("idp: code_challenge is required")
	}

	meta, err := c.disc.discover(ctx)
	if err != nil {
		return "", err
	}

	promptVal := "consent"
	if supportsPromptLogin(meta) {
		promptVal = "login consent"
	}

	form := url.Values{
		"client_id":             {c.clientID},
		"response_type":         {"code"},
		"redirect_uri":          {in.RedirectURI},
		"resource":              {c.api},
		"scope":                 {"openid " + strings.Join(cleanScopes, " ")},
		"prompt":                {promptVal},
		"max_age":               {"0"},
		"nonce":                 {in.Nonce},
		"code_challenge":        {in.CodeChallenge},
		"code_challenge_method": {"S256"},
		"state":                 {in.State},
	}
	if len(c.requireACR) > 0 {
		form.Set("acr_values", strings.Join(c.requireACR, " "))
	}

	return pushOrDirectAuthorizeURL(ctx, c.httpClient, meta, c.clientID, c.clientSecret, form)
}

// CompleteApproval exchanges an authorization code with the client secret and
// PKCE verifier, verifies the returned ID token (asymmetric signature, iss,
// aud, exp, iat, nonce, fresh auth_time, and optional amr/acr), introspects the
// access token with all §5.2 step 6 checks, binds sub across both tokens, and
// returns a provider-backed ApprovalGrant.
func (c *AuthorizationServerProvider) CompleteApproval(ctx context.Context, in ApprovalCompleteInput) (*ApprovalGrant, error) {
	if strings.TrimSpace(in.Code) == "" {
		return nil, errors.New("idp: authorization code is required")
	}
	if strings.TrimSpace(in.RedirectURI) == "" {
		return nil, errors.New("idp: redirect_uri is required")
	}
	if strings.TrimSpace(in.CodeVerifier) == "" {
		return nil, errors.New("idp: code_verifier is required")
	}
	if strings.TrimSpace(in.ExpectedNonce) == "" {
		return nil, fmt.Errorf("%w: expected nonce is required", ErrIDTokenInvalid)
	}
	if _, err := validateRequestedScopes(in.ExpectedScopes); err != nil {
		return nil, err
	}

	meta, err := c.disc.discover(ctx)
	if err != nil {
		return nil, err
	}

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {in.Code},
		"redirect_uri":  {in.RedirectURI},
		"code_verifier": {in.CodeVerifier},
		"client_id":     {c.clientID},
	}

	body, status, err := postForm(ctx, c.httpClient, meta.TokenEndpoint, c.clientID, c.clientSecret, form)
	if err != nil {
		return nil, fmt.Errorf("exchange authorization code: %w", err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("exchange authorization code failed with status %d: %s", status, parseOAuthError(body))
	}

	var tok TokenResponse
	if err := json.Unmarshal(body, &tok); err != nil {
		return nil, fmt.Errorf("decode token response: %w", err)
	}
	if tok.AccessToken == "" {
		return nil, errors.New("idp: token response missing access_token")
	}
	if tok.IDToken == "" {
		return nil, fmt.Errorf("%w: token response missing id_token", ErrIDTokenInvalid)
	}

	verifiedID, err := c.verifier.verify(ctx, tok.IDToken, in.ExpectedNonce, idTokenVerifyOptions{
		RequireFreshAuth: true,
		MaxAuthAge:       c.maxAuthAge,
		AuthStartedAt:    in.AuthStartedAt,
	})
	if err != nil {
		return nil, err
	}

	info, err := c.Introspect(ctx, tok.AccessToken, in.ExpectedScopes)
	if err != nil {
		return nil, err
	}
	if info.Sub != verifiedID.Sub {
		c.InvalidateToken(tok.AccessToken)
		return nil, fmt.Errorf("%w: %w: access token subject does not match id_token subject", ErrIntrospectionFailed, ErrInvalidGrant)
	}

	groups := info.Groups
	if verifiedID.Groups != nil {
		groups = verifiedID.Groups
	}
	return &ApprovalGrant{
		Sub:            info.Sub,
		Groups:         append([]string(nil), groups...),
		AccessToken:    tok.AccessToken,
		RefreshToken:   tok.RefreshToken,
		ExpiresAt:      info.ExpiresAt,
		ProviderBacked: true,
	}, nil
}

type rawIntrospectionResponse struct {
	Active   bool          `json:"active"`
	ClientID string        `json:"client_id"`
	Aud      audienceField `json:"aud"`
	Sub      string        `json:"sub"`
	Scope    string        `json:"scope"`
	Exp      int64         `json:"exp"`
}

// audienceField handles RFC 7662 `aud` encoded either as a JSON string or []string.
type audienceField []string

func (a *audienceField) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		*a = nil
		return nil
	}
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		if single != "" {
			*a = []string{single}
		}
		return nil
	}
	var many []string
	if err := json.Unmarshal(data, &many); err != nil {
		return err
	}
	*a = many
	return nil
}

// Introspect verifies accessToken at the discovered introspection endpoint and
// enforces active, client_id, aud, approver policy, exact scope equality, and
// future exp (§5.2 step 6). Fails closed on any error or mismatch.
func (c *AuthorizationServerProvider) Introspect(ctx context.Context, accessToken string, expectedScopes []string) (*IntrospectionResult, error) {
	if accessToken == "" {
		return nil, fmt.Errorf("%w: empty access token", ErrIntrospectionFailed)
	}
	cleanExpected, err := validateRequestedScopes(expectedScopes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrIntrospectionFailed, err)
	}

	now := c.now()
	key := cacheKey{
		tokenHash: sha256.Sum256([]byte(accessToken)),
		scopes:    strings.Join(cleanExpected, " "),
	}
	if c.cacheTTL > 0 {
		c.cacheMu.RLock()
		entry, ok := c.cache[key]
		c.cacheMu.RUnlock()
		if ok && now.Before(entry.validUntil) && now.Before(entry.result.ExpiresAt) {
			cp := entry.result
			cp.Scopes = append([]string(nil), entry.result.Scopes...)
			cp.Audiences = append([]string(nil), entry.result.Audiences...)
			cp.Groups = append([]string(nil), entry.result.Groups...)
			return &cp, nil
		}
	}

	meta, err := c.disc.discover(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrIntrospectionFailed, err)
	}
	if strings.TrimSpace(meta.IntrospectionEndpoint) == "" {
		return nil, fmt.Errorf("%w: missing introspection_endpoint", ErrIntrospectionFailed)
	}

	form := url.Values{
		"token":           {accessToken},
		"token_type_hint": {"access_token"},
	}
	body, status, err := postForm(ctx, c.httpClient, meta.IntrospectionEndpoint, c.clientID, c.clientSecret, form)
	if err != nil {
		return nil, fmt.Errorf("%w: request error: %v", ErrIntrospectionFailed, err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("%w: status %d", ErrIntrospectionFailed, status)
	}

	var raw rawIntrospectionResponse
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("%w: decode response: %v", ErrIntrospectionFailed, err)
	}
	var rawMap map[string]any
	_ = json.Unmarshal(body, &rawMap)
	groups := extractGroupsClaim(rawMap, c.groupsClaim)

	if !raw.Active {
		return nil, fmt.Errorf("%w: %w: token is inactive", ErrIntrospectionFailed, ErrInvalidGrant)
	}
	if raw.ClientID != c.clientID {
		return nil, fmt.Errorf("%w: %w: client_id mismatch", ErrIntrospectionFailed, ErrInvalidGrant)
	}
	if len(raw.Aud) != 1 || raw.Aud[0] != c.api {
		return nil, fmt.Errorf("%w: %w: aud mismatch", ErrIntrospectionFailed, ErrInvalidGrant)
	}
	if c.allowApprover != nil {
		if !c.allowApprover(raw.Sub, groups) {
			return nil, fmt.Errorf("%w: %w: sub not authorized", ErrIntrospectionFailed, ErrInvalidGrant)
		}
	} else if raw.Sub != c.approverSub {
		return nil, fmt.Errorf("%w: %w: sub mismatch", ErrIntrospectionFailed, ErrInvalidGrant)
	}
	expTime := time.Unix(raw.Exp, 0).UTC()
	if raw.Exp <= 0 || !expTime.After(now) {
		return nil, fmt.Errorf("%w: %w: token expired", ErrIntrospectionFailed, ErrInvalidGrant)
	}

	gotScopes := normalizeScopeString(raw.Scope)
	if !scopesMatchRequested(gotScopes, cleanExpected) {
		return nil, fmt.Errorf("%w: %w: scope mismatch", ErrIntrospectionFailed, ErrInvalidGrant)
	}

	result := IntrospectionResult{
		Active:    true,
		ClientID:  raw.ClientID,
		Audiences: append([]string(nil), raw.Aud...),
		Sub:       raw.Sub,
		Groups:    groups,
		Scopes:    gotScopes,
		ExpiresAt: expTime,
	}

	if c.cacheTTL > 0 {
		validUntil := now.Add(c.cacheTTL)
		if expTime.Before(validUntil) {
			validUntil = expTime
		}
		c.cacheMu.Lock()
		c.cache[key] = cacheEntry{result: result, validUntil: validUntil}
		c.cacheMu.Unlock()
	}

	return &result, nil
}

// scopesMatchRequested checks exact equality against the requested gateway
// scopes, permitting only the gateway's own "openid" scope (requested to obtain
// the approval ID token) when the provider echoes it into the access token.
func scopesMatchRequested(got, cleanExpected []string) bool {
	if slices.Equal(got, cleanExpected) {
		return true
	}
	withOpenID := make([]string, 0, len(cleanExpected)+1)
	withOpenID = append(withOpenID, cleanExpected...)
	withOpenID = append(withOpenID, "openid")
	slices.Sort(withOpenID)
	return slices.Equal(got, withOpenID)
}

// InvalidateToken removes any cached positive introspection entries for accessToken.
func (c *AuthorizationServerProvider) InvalidateToken(accessToken string) {
	if accessToken == "" {
		return
	}
	h := sha256.Sum256([]byte(accessToken))
	c.cacheMu.Lock()
	for k := range c.cache {
		if k.tokenHash == h {
			delete(c.cache, k)
		}
	}
	c.cacheMu.Unlock()
}

// RefreshTokenOnly exchanges a refresh token for a rotated access/refresh token
// pair without calling Introspect yet (§5.3).
func (c *AuthorizationServerProvider) RefreshTokenOnly(ctx context.Context, refreshToken string, expectedScopes []string) (*TokenResponse, error) {
	if refreshToken == "" {
		return nil, errors.New("idp: empty refresh token")
	}
	if _, err := validateRequestedScopes(expectedScopes); err != nil {
		return nil, err
	}

	meta, err := c.disc.discover(ctx)
	if err != nil {
		return nil, err
	}

	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
		"client_id":     {c.clientID},
	}

	body, status, err := postForm(ctx, c.httpClient, meta.TokenEndpoint, c.clientID, c.clientSecret, form)
	if err != nil {
		return nil, fmt.Errorf("refresh token request: %w", err)
	}
	if status != http.StatusOK {
		code := parseOAuthError(body)
		if status == http.StatusBadRequest && (code == "invalid_grant" || code == "unauthorized_client") {
			return nil, fmt.Errorf("%w: %s", ErrInvalidGrant, code)
		}
		return nil, fmt.Errorf("refresh token failed with status %d: %s", status, code)
	}

	var tok TokenResponse
	if err := json.Unmarshal(body, &tok); err != nil {
		return nil, fmt.Errorf("decode refresh token response: %w", err)
	}
	if tok.AccessToken == "" {
		return nil, errors.New("idp: refresh response missing access_token")
	}
	return &tok, nil
}
