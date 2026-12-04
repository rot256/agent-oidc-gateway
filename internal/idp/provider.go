package idp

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
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

const (
	// ModeAuthorizationServer uses OIDC discovery, fresh ID-token verification,
	// PAR (when advertised), resource indicators, RFC 7662 token introspection,
	// and refresh tokens (for example Pocket ID, Keycloak, or Okta custom AS).
	ModeAuthorizationServer = "authorization-server"
	// ModeLogin uses a fresh OIDC login (max_age=0, prompt=login when supported,
	// verified ID token with fresh auth_time) and holds grant state inside the
	// gateway with no provider token.
	ModeLogin = "login"

	// DefaultGroupsClaim is the default ID-token claim name for group membership.
	DefaultGroupsClaim = "groups"
	// DefaultMaxAuthAge is the maximum age allowed for auth_time on every approval.
	DefaultMaxAuthAge = 60 * time.Second

	defaultIntrospectTTL = 5 * time.Second
	maxResponseBodyBytes = 1 << 20 // 1 MiB
)

var (
	// ErrDiscoveryFailed indicates OIDC discovery metadata could not be fetched or lacks required capabilities.
	ErrDiscoveryFailed = errors.New("idp: discovery failed")
	// ErrIntrospectionFailed indicates a token failed introspection checks (§5.2 step 6).
	ErrIntrospectionFailed = errors.New("idp: token introspection failed")
	// ErrInvalidGrant indicates an authoritative OAuth rejection (inactive/expired
	// token, claim mismatch, or invalid_grant) rather than a transient upstream failure.
	ErrInvalidGrant = errors.New("idp: invalid grant")
	// ErrRedirectBlocked indicates the provider attempted an HTTP redirect, which is forbidden.
	ErrRedirectBlocked = errors.New("idp: redirects are forbidden")
	// ErrIDTokenInvalid indicates an ID token failed signature or claim validation.
	ErrIDTokenInvalid = errors.New("idp: invalid id token")
	// ErrStaleAuthTime indicates an approval ID token lacks a fresh auth_time claim.
	ErrStaleAuthTime = errors.New("idp: stale or missing auth_time")
	// ErrAuthContextRejected indicates an ID token's amr or acr did not satisfy policy.
	ErrAuthContextRejected = errors.New("idp: authentication context rejected")
)

var forbiddenScopes = map[string]struct{}{
	"openid":         {},
	"profile":        {},
	"email":          {},
	"groups":         {},
	"offline_access": {},
}

// Config configures an approval provider in either authorization-server or login mode (§5.6).
type Config struct {
	Mode         string // "authorization-server" (default) or "login"
	Issuer       string
	API          string // required in authorization-server mode; unused in login mode
	ClientID     string
	ClientSecret string // required in authorization-server mode; optional in login mode
	ApproverSub  string
	GroupsClaim  string // optional; defaults to "groups"
	GroupsScope  string // optional; defaults to "groups" when supported
	// MaxAuthAge bounds how old auth_time may be on every approval (default 60s).
	MaxAuthAge time.Duration
	// RequireAMR lists authentication method references that must all appear in
	// the ID token's amr claim when non-empty.
	RequireAMR []string
	// RequireACR lists accepted authentication context class references. When
	// non-empty, acr_values is sent on authorization requests and the ID token's
	// acr claim must equal one of these values.
	RequireACR []string
	// AllowApprover optionally overrides the single ApproverSub check so any
	// configured owner or approver can pass provider verification before
	// per-pair policy checks (§6a). When nil, sub must equal ApproverSub.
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

// ApprovalStartInput carries parameters to begin a browser approval round trip.
type ApprovalStartInput struct {
	RedirectURI   string
	Scopes        []string // gateway permission scopes (used in authorization-server mode)
	State         string
	Nonce         string // required in both modes for ID-token replay binding
	CodeChallenge string
}

// ApprovalCompleteInput carries parameters from the OAuth/OIDC callback.
type ApprovalCompleteInput struct {
	Code           string
	RedirectURI    string
	CodeVerifier   string
	ExpectedScopes []string // used in authorization-server mode
	ExpectedNonce  string   // required in both modes
	// AuthStartedAt records when the gateway started this approval request. When
	// non-zero, auth_time must not predate AuthStartedAt beyond clock skew.
	AuthStartedAt time.Time
}

// ApprovalGrant is the verified result of completing an approval callback.
type ApprovalGrant struct {
	Sub            string
	Groups         []string // nil if claim absent; non-nil slice if present
	AccessToken    string   // non-empty in authorization-server mode; empty in login mode
	RefreshToken   string   // non-empty in authorization-server mode; empty in login mode
	ExpiresAt      time.Time
	ProviderBacked bool // true for authorization-server, false for login (gateway-managed)
}

// TokenResponse holds an OAuth 2.0 token response from the token endpoint.
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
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

// ApprovalProvider abstracts the identity provider step after clicking Approve (§5.6).
// Two implementations exist: AuthorizationServerProvider ("authorization-server")
// and LoginProvider ("login").
type ApprovalProvider interface {
	Mode() string
	CheckCapabilities(ctx context.Context) error
	StartApproval(ctx context.Context, in ApprovalStartInput) (authorizeURL string, err error)
	CompleteApproval(ctx context.Context, in ApprovalCompleteInput) (*ApprovalGrant, error)
	Introspect(ctx context.Context, accessToken string, expectedScopes []string) (*IntrospectionResult, error)
	RefreshTokenOnly(ctx context.Context, refreshToken string, expectedScopes []string) (*TokenResponse, error)
	InvalidateToken(accessToken string)
}

// NewApprovalProvider constructs the ApprovalProvider selected by cfg.Mode.
func NewApprovalProvider(cfg Config) (ApprovalProvider, error) {
	mode := strings.TrimSpace(cfg.Mode)
	if mode == "" {
		mode = ModeAuthorizationServer
	}
	switch mode {
	case ModeAuthorizationServer:
		return NewAuthorizationServerProvider(cfg)
	case ModeLogin:
		return NewLoginProvider(cfg)
	default:
		return nil, fmt.Errorf("idp: unsupported mode %q (allowed: %s, %s)", mode, ModeAuthorizationServer, ModeLogin)
	}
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

func cleanStringList(in []string) []string {
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

func validateRequestedScopes(scopes []string) ([]string, error) {
	if len(scopes) == 0 {
		return nil, errors.New("idp: at least one scope is required")
	}
	seen := make(map[string]struct{}, len(scopes))
	out := make([]string, 0, len(scopes))
	for _, s := range scopes {
		if s == "" || strings.ContainsAny(s, " \t\r\n") {
			return nil, fmt.Errorf("idp: invalid scope %q", s)
		}
		if _, bad := forbiddenScopes[s]; bad {
			return nil, fmt.Errorf("idp: forbidden scope %q", s)
		}
		if _, dup := seen[s]; !dup {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return out, nil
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

	limited := io.LimitReader(resp.Body, maxResponseBodyBytes+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if len(body) > maxResponseBodyBytes {
		return nil, resp.StatusCode, errors.New("idp: response body exceeded limit")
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
