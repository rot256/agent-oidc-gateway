package idp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// LoginProvider implements ApprovalProvider in "login" mode (§5.6).
// Each approval is a fresh OIDC login (authorization code + PKCE S256 + state
// + nonce + max_age=0, plus prompt=login where supported, and PAR when
// advertised) whose ID token is verified for asymmetric signature, iss, aud,
// exp, iat, nonce, fresh auth_time, and optional amr/acr. The gateway holds
// the grant itself with no provider token.
type LoginProvider struct {
	disc          *discoverer
	verifier      *idTokenVerifier
	clientID      string
	clientSecret  string
	approverSub   string
	groupsScope   string
	maxAuthAge    time.Duration
	requireACR    []string
	allowApprover func(sub string, groups []string) bool
	httpClient    *http.Client
}

// NewLoginProvider constructs a validated login-mode ApprovalProvider.
func NewLoginProvider(cfg Config) (*LoginProvider, error) {
	disc, err := newDiscoverer(cfg.Issuer, cfg.AllowInsecureHTTP, cfg.HTTPClient, cfg.Now)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.ClientID) == "" {
		return nil, errors.New("idp: client_id is required in login mode")
	}
	if strings.TrimSpace(cfg.ApproverSub) == "" && cfg.AllowApprover == nil {
		return nil, errors.New("idp: approver_sub is required")
	}
	maxAge := cfg.MaxAuthAge
	if maxAge <= 0 {
		maxAge = DefaultMaxAuthAge
	}
	clientID := strings.TrimSpace(cfg.ClientID)
	return &LoginProvider{
		disc:          disc,
		verifier:      newIDTokenVerifier(disc, clientID, cfg.GroupsClaim, cfg.RequireAMR, cfg.RequireACR),
		clientID:      clientID,
		clientSecret:  cfg.ClientSecret,
		approverSub:   strings.TrimSpace(cfg.ApproverSub),
		groupsScope:   strings.TrimSpace(cfg.GroupsScope),
		maxAuthAge:    maxAge,
		requireACR:    cleanStringList(cfg.RequireACR),
		allowApprover: cfg.AllowApprover,
		httpClient:    disc.httpClient,
	}, nil
}

func (p *LoginProvider) Mode() string { return ModeLogin }

// CheckCapabilities fetches OIDC discovery metadata at startup and verifies
// required endpoints, jwks_uri, and PKCE S256 support.
func (p *LoginProvider) CheckCapabilities(ctx context.Context) error {
	_, err := p.disc.discover(ctx)
	return err
}

// StartApproval starts a fresh-login OIDC flow using the discovered endpoints
// with PKCE S256, state, nonce, max_age=0, prompt=login where supported,
// optional acr_values, and PAR whenever advertised (§5.6).
func (p *LoginProvider) StartApproval(ctx context.Context, in ApprovalStartInput) (string, error) {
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

	meta, err := p.disc.discover(ctx)
	if err != nil {
		return "", err
	}

	form := url.Values{
		"client_id":             {p.clientID},
		"response_type":         {"code"},
		"redirect_uri":          {in.RedirectURI},
		"scope":                 {resolveOIDCLoginScope(meta, p.groupsScope)},
		"code_challenge":        {in.CodeChallenge},
		"code_challenge_method": {"S256"},
		"state":                 {in.State},
		"nonce":                 {in.Nonce},
		"max_age":               {"0"},
	}
	if supportsPromptLogin(meta) {
		form.Set("prompt", "login")
	}
	if len(p.requireACR) > 0 {
		form.Set("acr_values", strings.Join(p.requireACR, " "))
	}

	return pushOrDirectAuthorizeURL(ctx, p.httpClient, meta, p.clientID, p.clientSecret, form)
}

// CompleteApproval exchanges the callback code at the discovered token_endpoint,
// verifies the ID token (asymmetric signature, iss, aud, exp, iat, nbf, nonce,
// fresh auth_time, optional amr/acr, and approver admissibility), and returns a
// gateway-managed ApprovalGrant with no provider token (§5.6).
func (p *LoginProvider) CompleteApproval(ctx context.Context, in ApprovalCompleteInput) (*ApprovalGrant, error) {
	if strings.TrimSpace(in.Code) == "" {
		return nil, fmt.Errorf("%w: missing authorization code", ErrIDTokenInvalid)
	}
	if strings.TrimSpace(in.RedirectURI) == "" || strings.TrimSpace(in.CodeVerifier) == "" || strings.TrimSpace(in.ExpectedNonce) == "" {
		return nil, fmt.Errorf("%w: missing pkce or nonce parameters", ErrIDTokenInvalid)
	}

	meta, err := p.disc.discover(ctx)
	if err != nil {
		return nil, err
	}

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {in.Code},
		"redirect_uri":  {in.RedirectURI},
		"code_verifier": {in.CodeVerifier},
		"client_id":     {p.clientID},
	}

	body, status, err := postForm(ctx, p.httpClient, meta.TokenEndpoint, p.clientID, p.clientSecret, form)
	if err != nil {
		return nil, fmt.Errorf("exchange authorization code: %w", err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("%w: token endpoint status %d: %s", ErrIDTokenInvalid, status, parseOAuthError(body))
	}

	var tok TokenResponse
	if err := json.Unmarshal(body, &tok); err != nil {
		return nil, fmt.Errorf("%w: decode token response: %v", ErrIDTokenInvalid, err)
	}
	if tok.IDToken == "" {
		return nil, fmt.Errorf("%w: response missing id_token", ErrIDTokenInvalid)
	}

	verified, err := p.verifier.verify(ctx, tok.IDToken, in.ExpectedNonce, idTokenVerifyOptions{
		RequireFreshAuth: true,
		MaxAuthAge:       p.maxAuthAge,
		AuthStartedAt:    in.AuthStartedAt,
	})
	if err != nil {
		return nil, err
	}
	if p.allowApprover != nil {
		if !p.allowApprover(verified.Sub, verified.Groups) {
			return nil, fmt.Errorf("%w: %w: sub not authorized", ErrIDTokenInvalid, ErrInvalidGrant)
		}
	} else if verified.Sub != p.approverSub {
		return nil, fmt.Errorf("%w: %w: sub mismatch", ErrIDTokenInvalid, ErrInvalidGrant)
	}

	return &ApprovalGrant{
		Sub:            verified.Sub,
		Groups:         verified.Groups,
		ProviderBacked: false,
	}, nil
}

func (p *LoginProvider) Introspect(context.Context, string, []string) (*IntrospectionResult, error) {
	return nil, errors.New("idp: introspection is not used in login mode")
}

func (p *LoginProvider) RefreshTokenOnly(context.Context, string, []string) (*TokenResponse, error) {
	return nil, errors.New("idp: provider refresh is not used in login mode")
}

func (p *LoginProvider) InvalidateToken(string) {}
