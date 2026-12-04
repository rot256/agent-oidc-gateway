package idp

import (
	"context"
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
)

const (
	discoveryWellKnownPath = "/.well-known/openid-configuration"
	discoveryCacheTTL      = 10 * time.Minute
)

// DiscoveryMetadata holds the OpenID Connect Discovery 1.0 / RFC 8414 metadata
// fields used by the gateway. All provider endpoints come from discovery rather
// than hardcoded paths (§5.6).
type DiscoveryMetadata struct {
	Issuer                             string   `json:"issuer"`
	AuthorizationEndpoint              string   `json:"authorization_endpoint"`
	TokenEndpoint                      string   `json:"token_endpoint"`
	JWKSURI                            string   `json:"jwks_uri"`
	PushedAuthorizationRequestEndpoint string   `json:"pushed_authorization_request_endpoint"`
	IntrospectionEndpoint              string   `json:"introspection_endpoint"`
	CodeChallengeMethodsSupported      []string `json:"code_challenge_methods_supported"`
	ScopesSupported                    []string `json:"scopes_supported"`
	PromptValuesSupported              []string `json:"prompt_values_supported"`
}

type discoverer struct {
	issuer            string
	allowInsecureHTTP bool
	httpClient        *http.Client
	now               func() time.Time

	mu        sync.RWMutex
	cached    DiscoveryMetadata
	fetchedAt time.Time
}

func newDiscoverer(issuer string, allowInsecureHTTP bool, httpClient *http.Client, now func() time.Time) (*discoverer, error) {
	norm, err := normalizeIssuerURL(issuer, allowInsecureHTTP)
	if err != nil {
		return nil, err
	}
	if now == nil {
		now = time.Now
	}
	return &discoverer{
		issuer:            norm,
		allowInsecureHTTP: allowInsecureHTTP,
		httpClient:        cloneWithNoRedirects(httpClient),
		now:               now,
	}, nil
}

func normalizeIssuerURL(raw string, allowInsecureHTTP bool) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("idp: invalid issuer URL: %w", err)
	}
	if u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "https" && !(allowInsecureHTTP && u.Scheme == "http")) {
		return "", fmt.Errorf("idp: issuer must be https://host[/path] (got %q)", raw)
	}
	return u.Scheme + "://" + u.Host + strings.TrimRight(u.Path, "/"), nil
}

func (d *discoverer) validateEndpointURL(name, raw string, required bool) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		if required {
			return fmt.Errorf("%w: missing %s", ErrDiscoveryFailed, name)
		}
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && !(d.allowInsecureHTTP && u.Scheme == "http")) {
		return fmt.Errorf("%w: invalid %s %q", ErrDiscoveryFailed, name, raw)
	}
	return nil
}

func (d *discoverer) discover(ctx context.Context) (DiscoveryMetadata, error) {
	now := d.now()
	d.mu.RLock()
	if d.cached.Issuer != "" && now.Sub(d.fetchedAt) < discoveryCacheTTL {
		meta := d.cached
		d.mu.RUnlock()
		return meta, nil
	}
	d.mu.RUnlock()

	docURL := d.issuer + discoveryWellKnownPath
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, docURL, nil)
	if err != nil {
		return DiscoveryMetadata{}, fmt.Errorf("%w: %v", ErrDiscoveryFailed, err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := d.httpClient.Do(req)
	if err != nil {
		if errors.Is(err, ErrRedirectBlocked) {
			return DiscoveryMetadata{}, err
		}
		return DiscoveryMetadata{}, fmt.Errorf("%w: request error: %v", ErrDiscoveryFailed, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes+1))
	if err != nil {
		return DiscoveryMetadata{}, fmt.Errorf("%w: read body: %v", ErrDiscoveryFailed, err)
	}
	if len(body) > maxResponseBodyBytes {
		return DiscoveryMetadata{}, fmt.Errorf("%w: response exceeded size limit", ErrDiscoveryFailed)
	}
	if resp.StatusCode != http.StatusOK {
		return DiscoveryMetadata{}, fmt.Errorf("%w: status %d", ErrDiscoveryFailed, resp.StatusCode)
	}

	var meta DiscoveryMetadata
	if err := json.Unmarshal(body, &meta); err != nil {
		return DiscoveryMetadata{}, fmt.Errorf("%w: decode metadata: %v", ErrDiscoveryFailed, err)
	}
	if strings.TrimRight(strings.TrimSpace(meta.Issuer), "/") != d.issuer {
		return DiscoveryMetadata{}, fmt.Errorf("%w: issuer mismatch (got %q)", ErrDiscoveryFailed, meta.Issuer)
	}
	if err := d.validateEndpointURL("authorization_endpoint", meta.AuthorizationEndpoint, true); err != nil {
		return DiscoveryMetadata{}, err
	}
	if err := d.validateEndpointURL("token_endpoint", meta.TokenEndpoint, true); err != nil {
		return DiscoveryMetadata{}, err
	}
	if err := d.validateEndpointURL("jwks_uri", meta.JWKSURI, true); err != nil {
		return DiscoveryMetadata{}, err
	}
	if !slices.Contains(meta.CodeChallengeMethodsSupported, "S256") {
		return DiscoveryMetadata{}, fmt.Errorf("%w: provider does not advertise PKCE S256 in code_challenge_methods_supported", ErrDiscoveryFailed)
	}
	if err := d.validateEndpointURL("pushed_authorization_request_endpoint", meta.PushedAuthorizationRequestEndpoint, false); err != nil {
		return DiscoveryMetadata{}, err
	}
	if err := d.validateEndpointURL("introspection_endpoint", meta.IntrospectionEndpoint, false); err != nil {
		return DiscoveryMetadata{}, err
	}

	d.mu.Lock()
	d.cached = meta
	d.fetchedAt = now
	d.mu.Unlock()
	return meta, nil
}

func supportsPromptLogin(meta DiscoveryMetadata) bool {
	if len(meta.PromptValuesSupported) == 0 {
		return true
	}
	return slices.Contains(meta.PromptValuesSupported, "login")
}

func resolveOIDCLoginScope(meta DiscoveryMetadata, groupsScope string) string {
	gs := strings.TrimSpace(groupsScope)
	if gs != "" {
		return "openid " + gs
	}
	if len(meta.ScopesSupported) > 0 && !slices.Contains(meta.ScopesSupported, "groups") {
		return "openid"
	}
	return "openid groups"
}

func appendQuery(endpoint string, q url.Values) string {
	sep := "?"
	if strings.Contains(endpoint, "?") {
		sep = "&"
	}
	return endpoint + sep + q.Encode()
}

func pushOrDirectAuthorizeURL(
	ctx context.Context,
	httpClient *http.Client,
	meta DiscoveryMetadata,
	clientID, clientSecret string,
	form url.Values,
) (string, error) {
	parEndpoint := strings.TrimSpace(meta.PushedAuthorizationRequestEndpoint)
	if parEndpoint == "" {
		return appendQuery(meta.AuthorizationEndpoint, form), nil
	}

	body, status, err := postForm(ctx, httpClient, parEndpoint, clientID, clientSecret, form)
	if err != nil {
		return "", fmt.Errorf("pushed authorization request: %w", err)
	}
	if status != http.StatusCreated && status != http.StatusOK {
		return "", fmt.Errorf("pushed authorization request failed with status %d: %s", status, parseOAuthError(body))
	}

	var resp PARResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return "", fmt.Errorf("decode PAR response: %w", err)
	}
	if strings.TrimSpace(resp.RequestURI) == "" {
		return "", errors.New("idp: PAR response missing request_uri")
	}

	return appendQuery(meta.AuthorizationEndpoint, url.Values{
		"client_id":   {clientID},
		"request_uri": {resp.RequestURI},
	}), nil
}
