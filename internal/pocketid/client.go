package pocketid

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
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

	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

const (
	parPath        = "/api/oidc/par"
	authorizePath  = "/authorize"
	tokenPath      = "/api/oidc/token"
	introspectPath = "/api/oidc/introspect"

	defaultIntrospectTTL = 5 * time.Second
	maxResponseBodyBytes = 1 << 20 // 1 MiB
)

var (
	// ErrIntrospectionFailed indicates a token failed introspection checks (§5.2 step 6).
	ErrIntrospectionFailed = errors.New("pocketid: token introspection failed")
	// ErrInvalidGrant indicates an authoritative OAuth rejection (inactive/expired
	// token, claim mismatch, or invalid_grant) rather than a transient upstream failure.
	ErrInvalidGrant = errors.New("pocketid: invalid grant")
	// ErrRedirectBlocked indicates Pocket ID attempted an HTTP redirect, which is forbidden.
	ErrRedirectBlocked = errors.New("pocketid: redirects are forbidden")
)

var forbiddenScopes = map[string]struct{}{
	"openid":         {},
	"profile":        {},
	"email":          {},
	"groups":         {},
	"offline_access": {},
}

// Config configures the Pocket ID HTTP client (§5.5).
type Config struct {
	Issuer       string
	API          string
	ClientID     string
	ClientSecret string
	ApproverSub  string
	// AllowApprover optionally overrides the single ApproverSub check so any
	// configured owner or approver can pass introspection before per-pair
	// policy verification (§6a). When nil, sub must equal ApproverSub.
	AllowApprover      func(sub string, groups []string) bool
	IntrospectCacheTTL time.Duration
	// HTTPClient is optional; when nil, a client with outbound PQ-preferring TLS
	// and redirect refusal is constructed.
	HTTPClient *http.Client
	// AllowInsecureHTTP is intended only for httptest servers in unit tests.
	AllowInsecureHTTP bool
	// Now overrides time.Now for deterministic tests.
	Now func() time.Time
}

// PARInput configures a pushed authorization request (RFC 9126, §5.2 step 5).
type PARInput struct {
	RedirectURI   string
	Scopes        []string
	State         string
	CodeChallenge string
}

// PARResponse holds the response from Pocket ID's PAR endpoint.
type PARResponse struct {
	RequestURI string `json:"request_uri"`
	ExpiresIn  int    `json:"expires_in"`
}

// ExchangeCodeInput configures an authorization code exchange with PKCE (§5.2 step 6).
type ExchangeCodeInput struct {
	Code           string
	RedirectURI    string
	CodeVerifier   string
	ExpectedScopes []string
}

// TokenResponse holds an OAuth 2.0 token response from the token endpoint.
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	Scope        string `json:"scope"`
}

// IntrospectionResult holds the verified claims of an active token (§5.2 step 6).
type IntrospectionResult struct {
	Active    bool
	ClientID  string
	Audiences []string
	Sub       string
	Groups    []string
	Scopes    []string
	ExpiresAt time.Time
}

type cacheKey struct {
	tokenHash [32]byte
	scopes    string
}

type cacheEntry struct {
	result     IntrospectionResult
	validUntil time.Time
}

// Client talks to Pocket ID's PAR, token, and introspection endpoints by hand
// without golang.org/x/oauth2 (§5.2, §5.3).
type Client struct {
	issuerURL     *url.URL
	parURL        string
	authorizeURL  string
	tokenURL      string
	introspectURL string
	api           string
	clientID      string
	clientSecret  string
	approverSub   string
	allowApprover func(sub string, groups []string) bool
	cacheTTL      time.Duration
	httpClient    *http.Client
	now           func() time.Time

	cacheMu sync.RWMutex
	cache   map[cacheKey]cacheEntry
}

// NewClient constructs a validated Pocket ID client.
func NewClient(cfg Config) (*Client, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(cfg.Issuer), "/"))
	if err != nil {
		return nil, fmt.Errorf("pocketid: invalid issuer URL: %w", err)
	}
	if u.Host == "" || (u.Scheme != "https" && !(cfg.AllowInsecureHTTP && u.Scheme == "http")) {
		return nil, fmt.Errorf("pocketid: issuer must be https://host (got %q)", cfg.Issuer)
	}
	if strings.TrimSpace(cfg.API) == "" {
		return nil, errors.New("pocketid: api audience is required")
	}
	if strings.TrimSpace(cfg.ClientID) == "" || strings.TrimSpace(cfg.ClientSecret) == "" {
		return nil, errors.New("pocketid: client_id and client_secret are required")
	}
	if strings.TrimSpace(cfg.ApproverSub) == "" && cfg.AllowApprover == nil {
		return nil, errors.New("pocketid: approver_sub is required")
	}

	httpClient := cloneWithNoRedirects(cfg.HTTPClient)
	ttl := cfg.IntrospectCacheTTL
	if ttl == 0 {
		ttl = defaultIntrospectTTL
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	base := u.Scheme + "://" + u.Host + strings.TrimRight(u.Path, "/")
	return &Client{
		issuerURL:     u,
		parURL:        base + parPath,
		authorizeURL:  base + authorizePath,
		tokenURL:      base + tokenPath,
		introspectURL: base + introspectPath,
		api:           strings.TrimSpace(cfg.API),
		clientID:      cfg.ClientID,
		clientSecret:  cfg.ClientSecret,
		approverSub:   cfg.ApproverSub,
		allowApprover: cfg.AllowApprover,
		cacheTTL:      ttl,
		httpClient:    httpClient,
		now:           nowFn,
		cache:         make(map[cacheKey]cacheEntry),
	}, nil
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

func validateRequestedScopes(scopes []string) ([]string, error) {
	if len(scopes) == 0 {
		return nil, errors.New("pocketid: at least one scope is required")
	}
	seen := make(map[string]struct{}, len(scopes))
	out := make([]string, 0, len(scopes))
	for _, s := range scopes {
		if s == "" || strings.ContainsAny(s, " \t\r\n") {
			return nil, fmt.Errorf("pocketid: invalid scope %q", s)
		}
		if _, bad := forbiddenScopes[s]; bad {
			return nil, fmt.Errorf("pocketid: forbidden scope %q", s)
		}
		if _, dup := seen[s]; !dup {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return out, nil
}

// PushAuthorizationRequest creates a pushed authorization request (RFC 9126) at
// Pocket ID by hand: fixed URL, HTTP Basic client auth, client_id in the form
// body, resource=<api>, requested gateway scopes only, prompt=consent, max_age=0,
// PKCE S256, and state, refusing any redirects (§5.2 step 5).
func (c *Client) PushAuthorizationRequest(ctx context.Context, in PARInput) (*PARResponse, error) {
	cleanScopes, err := validateRequestedScopes(in.Scopes)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(in.RedirectURI) == "" {
		return nil, errors.New("pocketid: redirect_uri is required")
	}
	if strings.TrimSpace(in.State) == "" {
		return nil, errors.New("pocketid: state is required")
	}
	if strings.TrimSpace(in.CodeChallenge) == "" {
		return nil, errors.New("pocketid: code_challenge is required")
	}

	form := url.Values{
		"client_id":             {c.clientID},
		"response_type":         {"code"},
		"redirect_uri":          {in.RedirectURI},
		"resource":              {c.api},
		"scope":                 {strings.Join(cleanScopes, " ")},
		"prompt":                {"consent"},
		"max_age":               {"0"},
		"code_challenge":        {in.CodeChallenge},
		"code_challenge_method": {"S256"},
		"state":                 {in.State},
	}

	body, status, err := c.postForm(ctx, c.parURL, form)
	if err != nil {
		return nil, fmt.Errorf("pushed authorization request: %w", err)
	}
	if status != http.StatusCreated && status != http.StatusOK {
		return nil, fmt.Errorf("pushed authorization request failed with status %d: %s", status, parseOAuthError(body))
	}

	var resp PARResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("decode PAR response: %w", err)
	}
	if strings.TrimSpace(resp.RequestURI) == "" {
		return nil, errors.New("pocketid: PAR response missing request_uri")
	}
	return &resp, nil
}

// AuthorizeURL builds the browser redirect URL to Pocket ID's authorize
// endpoint carrying client_id and the PAR request_uri (§5.2 step 5).
func (c *Client) AuthorizeURL(requestURI string) string {
	q := url.Values{
		"client_id":   {c.clientID},
		"request_uri": {requestURI},
	}
	return c.authorizeURL + "?" + q.Encode()
}

// ExchangeCode exchanges an authorization code with the client secret and PKCE
// code_verifier, then introspects the resulting access token against all §5.2
// step 6 checks before returning.
func (c *Client) ExchangeCode(ctx context.Context, in ExchangeCodeInput) (*TokenResponse, *IntrospectionResult, error) {
	if strings.TrimSpace(in.Code) == "" {
		return nil, nil, errors.New("pocketid: authorization code is required")
	}
	if strings.TrimSpace(in.RedirectURI) == "" {
		return nil, nil, errors.New("pocketid: redirect_uri is required")
	}
	if strings.TrimSpace(in.CodeVerifier) == "" {
		return nil, nil, errors.New("pocketid: code_verifier is required")
	}
	if _, err := validateRequestedScopes(in.ExpectedScopes); err != nil {
		return nil, nil, err
	}

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {in.Code},
		"redirect_uri":  {in.RedirectURI},
		"code_verifier": {in.CodeVerifier},
		"client_id":     {c.clientID},
	}

	body, status, err := c.postForm(ctx, c.tokenURL, form)
	if err != nil {
		return nil, nil, fmt.Errorf("exchange authorization code: %w", err)
	}
	if status != http.StatusOK {
		return nil, nil, fmt.Errorf("exchange authorization code failed with status %d: %s", status, parseOAuthError(body))
	}

	var tok TokenResponse
	if err := json.Unmarshal(body, &tok); err != nil {
		return nil, nil, fmt.Errorf("decode token response: %w", err)
	}
	if tok.AccessToken == "" {
		return nil, nil, errors.New("pocketid: token response missing access_token")
	}

	info, err := c.Introspect(ctx, tok.AccessToken, in.ExpectedScopes)
	if err != nil {
		return nil, nil, err
	}
	return &tok, info, nil
}

type oauthErrorResponse struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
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

type rawIntrospectionResponse struct {
	Active   bool          `json:"active"`
	ClientID string        `json:"client_id"`
	Aud      audienceField `json:"aud"`
	Sub      string        `json:"sub"`
	Groups   []string      `json:"groups"`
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

// Introspect verifies accessToken at Pocket ID and enforces every check in §5.2
// step 6: active, client_id, aud, sub, exact scope equality, and future exp.
// Fails closed on any error or mismatch; caches positive results briefly.
func (c *Client) Introspect(ctx context.Context, accessToken string, expectedScopes []string) (*IntrospectionResult, error) {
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

	form := url.Values{
		"token":           {accessToken},
		"token_type_hint": {"access_token"},
	}
	body, status, err := c.postForm(ctx, c.introspectURL, form)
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
		if !c.allowApprover(raw.Sub, raw.Groups) {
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
	if !slices.Equal(gotScopes, cleanExpected) {
		return nil, fmt.Errorf("%w: %w: scope mismatch", ErrIntrospectionFailed, ErrInvalidGrant)
	}

	result := IntrospectionResult{
		Active:    true,
		ClientID:  raw.ClientID,
		Audiences: append([]string(nil), raw.Aud...),
		Sub:       raw.Sub,
		Groups:    append([]string(nil), raw.Groups...),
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

// InvalidateToken removes any cached positive introspection entries for accessToken.
func (c *Client) InvalidateToken(accessToken string) {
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
// pair without calling Introspect yet, so callers can persist rotated single-use
// refresh tokens atomically before verifying the new access token (§5.3).
func (c *Client) RefreshTokenOnly(ctx context.Context, refreshToken string, expectedScopes []string) (*TokenResponse, error) {
	if refreshToken == "" {
		return nil, errors.New("pocketid: empty refresh token")
	}
	if _, err := validateRequestedScopes(expectedScopes); err != nil {
		return nil, err
	}

	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
		"client_id":     {c.clientID},
	}

	body, status, err := c.postForm(ctx, c.tokenURL, form)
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
		return nil, errors.New("pocketid: refresh response missing access_token")
	}
	return &tok, nil
}

// RefreshToken exchanges a refresh token for a rotated access/refresh token pair
// and verifies the new access token via Introspect (§5.3).
func (c *Client) RefreshToken(ctx context.Context, refreshToken string, expectedScopes []string) (*TokenResponse, *IntrospectionResult, error) {
	tok, err := c.RefreshTokenOnly(ctx, refreshToken, expectedScopes)
	if err != nil {
		return nil, nil, err
	}
	info, err := c.Introspect(ctx, tok.AccessToken, expectedScopes)
	if err != nil {
		return nil, nil, err
	}
	return tok, info, nil
}

func (c *Client) postForm(ctx context.Context, endpoint string, form url.Values) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, 0, err
	}
	req.SetBasicAuth(c.clientID, c.clientSecret)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()

	limited := io.LimitReader(resp.Body, maxResponseBodyBytes+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if len(body) > maxResponseBodyBytes {
		return nil, resp.StatusCode, errors.New("pocketid: response body exceeded limit")
	}
	return body, resp.StatusCode, nil
}

func normalizeScopeString(raw string) []string {
	fields := strings.Fields(raw)
	seen := make(map[string]struct{}, len(fields))
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if _, ok := seen[f]; !ok {
			seen[f] = struct{}{}
			out = append(out, f)
		}
	}
	slices.Sort(out)
	return out
}
