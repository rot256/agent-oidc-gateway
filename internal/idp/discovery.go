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
	maxResponseBodyBytes   = 1 << 20 // 1 MiB
)

// DiscoveryMetadata holds the OpenID Connect Discovery 1.0 metadata fields
// required by the gateway (§5.6). All endpoints come from discovery rather than
// hardcoded provider paths.
type DiscoveryMetadata struct {
	Issuer                        string   `json:"issuer"`
	AuthorizationEndpoint         string   `json:"authorization_endpoint"`
	TokenEndpoint                 string   `json:"token_endpoint"`
	JWKSURI                       string   `json:"jwks_uri"`
	CodeChallengeMethodsSupported []string `json:"code_challenge_methods_supported"`
	ScopesSupported               []string `json:"scopes_supported"`
}

type discoverer struct {
	issuer            string
	discoveryURL      string
	allowInsecureHTTP bool
	httpClient        *http.Client
	now               func() time.Time

	mu        sync.RWMutex
	cached    DiscoveryMetadata
	fetchedAt time.Time
}

func newDiscoverer(issuer string, allowInsecureHTTP bool, httpClient *http.Client, now func() time.Time) (*discoverer, error) {
	exactIssuer, discURL, err := validateIssuerURL(issuer, allowInsecureHTTP)
	if err != nil {
		return nil, err
	}
	if now == nil {
		now = time.Now
	}
	return &discoverer{
		issuer:            exactIssuer,
		discoveryURL:      discURL,
		allowInsecureHTTP: allowInsecureHTTP,
		httpClient:        cloneWithNoRedirects(httpClient),
		now:               now,
	}, nil
}

func validateIssuerURL(raw string, allowInsecureHTTP bool) (issuer string, discoveryURL string, err error) {
	if raw == "" {
		return "", "", errors.New("idp: issuer URL is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", "", fmt.Errorf("idp: invalid issuer URL: %w", err)
	}
	if u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Scheme != "https" && !(allowInsecureHTTP && u.Scheme == "http")) {
		return "", "", fmt.Errorf("idp: issuer must be https://host[/path] (got %q)", raw)
	}
	discURL := strings.TrimRight(raw, "/") + discoveryWellKnownPath
	return raw, discURL, nil
}

func (d *discoverer) validateEndpointURL(name, raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fmt.Errorf("%w: missing %s", ErrDiscoveryFailed, name)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil ||
		(u.Scheme != "https" && !(d.allowInsecureHTTP && u.Scheme == "http")) {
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

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.discoveryURL, nil)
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
	if meta.Issuer != d.issuer {
		return DiscoveryMetadata{}, fmt.Errorf("%w: issuer mismatch (got %q)", ErrDiscoveryFailed, meta.Issuer)
	}
	if err := d.validateEndpointURL("authorization_endpoint", meta.AuthorizationEndpoint); err != nil {
		return DiscoveryMetadata{}, err
	}
	if err := d.validateEndpointURL("token_endpoint", meta.TokenEndpoint); err != nil {
		return DiscoveryMetadata{}, err
	}
	if err := d.validateEndpointURL("jwks_uri", meta.JWKSURI); err != nil {
		return DiscoveryMetadata{}, err
	}
	if !slices.Contains(meta.CodeChallengeMethodsSupported, "S256") {
		return DiscoveryMetadata{}, fmt.Errorf("%w: provider does not advertise PKCE S256 in code_challenge_methods_supported", ErrDiscoveryFailed)
	}

	d.mu.Lock()
	d.cached = meta
	d.fetchedAt = now
	d.mu.Unlock()
	return meta, nil
}

// scopeForUsernameClaim returns the OIDC Core §5.4 scope needed for the
// provider to include the configured username claim in the ID token.
func scopeForUsernameClaim(claim string) string {
	switch strings.TrimSpace(claim) {
	case "email":
		return "email"
	case "preferred_username", "name", "nickname", "family_name", "given_name":
		return "profile"
	default:
		return ""
	}
}

func resolveLoginScope(meta DiscoveryMetadata, groupsScope, usernameClaim string) string {
	scopes := []string{"openid"}
	add := func(s string) {
		for _, tok := range strings.Fields(s) {
			if !slices.Contains(scopes, tok) {
				scopes = append(scopes, tok)
			}
		}
	}
	if us := scopeForUsernameClaim(usernameClaim); us != "" {
		if len(meta.ScopesSupported) == 0 || slices.Contains(meta.ScopesSupported, us) {
			add(us)
		}
	}
	if gs := strings.TrimSpace(groupsScope); gs != "" {
		add(gs)
	} else if len(meta.ScopesSupported) == 0 || slices.Contains(meta.ScopesSupported, "groups") {
		add("groups")
	}
	return strings.Join(scopes, " ")
}

func appendQuery(endpoint string, q url.Values) string {
	sep := "?"
	if strings.Contains(endpoint, "?") {
		sep = "&"
	}
	return endpoint + sep + q.Encode()
}
