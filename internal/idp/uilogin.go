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

// UIUser holds the verified OIDC subject and optional group claims from a UI
// login ID token (§10b).
type UIUser struct {
	Sub    string
	Groups []string
}

// UILoginConfig configures the public OIDC client (`gateway-<instance>-ui`)
// used for owner/approver UI login, including while the SOPS config is locked (§10b).
type UILoginConfig struct {
	Issuer      string
	ClientID    string
	ApproverSub string
	GroupsClaim string   // optional; defaults to "groups"
	GroupsScope string   // optional; defaults to "groups" when supported
	RequireAMR  []string // optional; required amr methods
	RequireACR  []string // optional; accepted acr values (sent as acr_values)
	// AllowAnySubject defers subject authorization to the caller (e.g. statuspage
	// checking owner and configured approver roles against the loaded config).
	AllowAnySubject   bool
	HTTPClient        *http.Client
	AllowInsecureHTTP bool
	Now               func() time.Time
}

// UILoginClient handles public OIDC authorization-code + PKCE S256 login and
// ID-token signature/claim verification using OIDC discovery (§10b).
type UILoginClient struct {
	disc            *discoverer
	verifier        *idTokenVerifier
	clientID        string
	approverSub     string
	groupsScope     string
	requireACR      []string
	allowAnySubject bool
	httpClient      *http.Client
}

// NewUILoginClient creates a public OIDC UI login client.
func NewUILoginClient(cfg UILoginConfig) (*UILoginClient, error) {
	disc, err := newDiscoverer(cfg.Issuer, cfg.AllowInsecureHTTP, cfg.HTTPClient, cfg.Now)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.ClientID) == "" {
		return nil, errors.New("idp ui login: client_id is required")
	}
	if strings.TrimSpace(cfg.ApproverSub) == "" && !cfg.AllowAnySubject {
		return nil, errors.New("idp ui login: approver_sub is required")
	}
	clientID := strings.TrimSpace(cfg.ClientID)
	return &UILoginClient{
		disc:            disc,
		verifier:        newIDTokenVerifier(disc, clientID, cfg.GroupsClaim, cfg.RequireAMR, cfg.RequireACR),
		clientID:        clientID,
		approverSub:     strings.TrimSpace(cfg.ApproverSub),
		groupsScope:     strings.TrimSpace(cfg.GroupsScope),
		requireACR:      cleanStringList(cfg.RequireACR),
		allowAnySubject: cfg.AllowAnySubject,
		httpClient:      disc.httpClient,
	}, nil
}

// CheckCapabilities fetches OIDC discovery metadata at startup and refuses to
// start if required endpoints, jwks_uri, or PKCE S256 support are missing.
func (c *UILoginClient) CheckCapabilities(ctx context.Context) error {
	_, err := c.disc.discover(ctx)
	return err
}

// LoginAuthorizeURL builds the authorize URL via OIDC discovery for public
// PKCE S256 UI login (§10b).
func (c *UILoginClient) LoginAuthorizeURL(ctx context.Context, redirectURI, state, nonce, codeChallenge string) (string, error) {
	meta, err := c.disc.discover(ctx)
	if err != nil {
		return "", err
	}
	q := url.Values{
		"client_id":             {c.clientID},
		"response_type":         {"code"},
		"redirect_uri":          {redirectURI},
		"scope":                 {resolveOIDCLoginScope(meta, c.groupsScope)},
		"code_challenge":        {codeChallenge},
		"code_challenge_method": {"S256"},
		"state":                 {state},
		"nonce":                 {nonce},
	}
	if len(c.requireACR) > 0 {
		q.Set("acr_values", strings.Join(c.requireACR, " "))
	}
	return appendQuery(meta.AuthorizationEndpoint, q), nil
}

type uiTokenResponse struct {
	IDToken string `json:"id_token"`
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
// the public client ID and PKCE verifier at the discovered token_endpoint,
// verifies the returned ID token against the discovered jwks_uri, and returns
// the verified UIUser (§10b).
func (c *UILoginClient) ExchangeAndVerifyUser(ctx context.Context, code, redirectURI, codeVerifier, expectedNonce string) (UIUser, error) {
	if strings.TrimSpace(code) == "" {
		return UIUser{}, fmt.Errorf("%w: missing authorization code", ErrIDTokenInvalid)
	}
	if strings.TrimSpace(redirectURI) == "" || strings.TrimSpace(codeVerifier) == "" || strings.TrimSpace(expectedNonce) == "" {
		return UIUser{}, fmt.Errorf("%w: missing pkce or nonce parameters", ErrIDTokenInvalid)
	}

	meta, err := c.disc.discover(ctx)
	if err != nil {
		return UIUser{}, err
	}

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {c.clientID},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {codeVerifier},
	}
	body, status, err := postForm(ctx, c.httpClient, meta.TokenEndpoint, "", "", form)
	if err != nil {
		return UIUser{}, fmt.Errorf("ui login token exchange: %w", err)
	}
	if status != http.StatusOK {
		return UIUser{}, fmt.Errorf("%w: token endpoint status %d: %s", ErrIDTokenInvalid, status, parseOAuthError(body))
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

// VerifyIDTokenUser verifies a raw JWS ID token against the discovered JWKS
// and enforces asymmetric alg, iss, aud, nonce, exp, iat, nbf, optional amr/acr,
// and subject policy (§10b).
func (c *UILoginClient) VerifyIDTokenUser(ctx context.Context, rawIDToken, expectedNonce string) (UIUser, error) {
	verified, err := c.verifier.verify(ctx, rawIDToken, expectedNonce, idTokenVerifyOptions{})
	if err != nil {
		return UIUser{}, err
	}
	if !c.allowAnySubject && verified.Sub != c.approverSub {
		return UIUser{}, fmt.Errorf("%w: subject is not configured approver", ErrIDTokenInvalid)
	}
	return UIUser{
		Sub:    verified.Sub,
		Groups: verified.Groups,
	}, nil
}
