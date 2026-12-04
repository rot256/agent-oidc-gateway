package idp

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	jwksCacheTTL      = 10 * time.Minute
	clockLeeway       = 30 * time.Second
	authTimeClockSkew = 5 * time.Second
)

// Allowed asymmetric JWS algorithms for ID token verification (never "none" or HMAC).
var allowedIDTokenAlgs = []jose.SignatureAlgorithm{
	jose.RS256,
	jose.ES256,
	jose.ES384,
	jose.EdDSA,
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
	AuthTime  *jwt.NumericDate `json:"auth_time"`
}

type idTokenVerifyOptions struct {
	RequireFreshAuth bool
	MaxAuthAge       time.Duration
	AuthStartedAt    time.Time
}

type idTokenVerifier struct {
	disc        *discoverer
	clientID    string
	groupsClaim string
	requireAMR  []string
	requireACR  []string
	httpClient  *http.Client
	now         func() time.Time

	jwksMu        sync.RWMutex
	jwks          jose.JSONWebKeySet
	jwksFetchedAt time.Time
}

func newIDTokenVerifier(disc *discoverer, clientID, groupsClaim string, requireAMR, requireACR []string) *idTokenVerifier {
	gc := strings.TrimSpace(groupsClaim)
	if gc == "" {
		gc = DefaultGroupsClaim
	}
	return &idTokenVerifier{
		disc:        disc,
		clientID:    clientID,
		groupsClaim: gc,
		requireAMR:  cleanStringList(requireAMR),
		requireACR:  cleanStringList(requireACR),
		httpClient:  disc.httpClient,
		now:         disc.now,
	}
}

type verifiedIDToken struct {
	Sub      string
	Groups   []string // nil when claim is absent; non-nil empty slice when explicitly []
	AuthTime time.Time
	ACR      string
	AMR      []string
}

func (v *idTokenVerifier) verify(ctx context.Context, rawIDToken, expectedNonce string, opts idTokenVerifyOptions) (verifiedIDToken, error) {
	if strings.TrimSpace(expectedNonce) == "" {
		return verifiedIDToken{}, fmt.Errorf("%w: expected nonce is required", ErrIDTokenInvalid)
	}
	parsed, err := jwt.ParseSigned(rawIDToken, allowedIDTokenAlgs)
	if err != nil {
		return verifiedIDToken{}, fmt.Errorf("%w: parse jwt: %v", ErrIDTokenInvalid, err)
	}
	if len(parsed.Headers) != 1 {
		return verifiedIDToken{}, fmt.Errorf("%w: expected single JWS signature", ErrIDTokenInvalid)
	}
	hdr := parsed.Headers[0]
	kid := hdr.KeyID

	keys, err := v.lookupKeys(ctx, kid, false)
	if err != nil {
		return verifiedIDToken{}, fmt.Errorf("%w: fetch jwks: %v", ErrIDTokenInvalid, err)
	}
	stdClaims, rawClaims, verified := verifyWithKeys(parsed, hdr.Algorithm, keys)
	if !verified {
		// Retry once with a fresh JWKS fetch in case the provider rotated keys.
		keys, err = v.lookupKeys(ctx, kid, true)
		if err != nil {
			return verifiedIDToken{}, fmt.Errorf("%w: refresh jwks: %v", ErrIDTokenInvalid, err)
		}
		stdClaims, rawClaims, verified = verifyWithKeys(parsed, hdr.Algorithm, keys)
		if !verified {
			return verifiedIDToken{}, fmt.Errorf("%w: signature verification failed", ErrIDTokenInvalid)
		}
	}

	now := v.now().UTC()
	if strings.TrimRight(stdClaims.Issuer, "/") != v.disc.issuer {
		return verifiedIDToken{}, fmt.Errorf("%w: issuer mismatch (got %q)", ErrIDTokenInvalid, stdClaims.Issuer)
	}
	if !slices.Contains(stdClaims.Audience, v.clientID) {
		return verifiedIDToken{}, fmt.Errorf("%w: audience mismatch (got %v)", ErrIDTokenInvalid, []string(stdClaims.Audience))
	}
	if len(stdClaims.Audience) > 1 && stdClaims.AZP != v.clientID {
		return verifiedIDToken{}, fmt.Errorf("%w: azp mismatch for multi-audience token", ErrIDTokenInvalid)
	}
	if stdClaims.AZP != "" && stdClaims.AZP != v.clientID {
		return verifiedIDToken{}, fmt.Errorf("%w: azp mismatch (got %q)", ErrIDTokenInvalid, stdClaims.AZP)
	}
	if subtle.ConstantTimeCompare([]byte(stdClaims.Nonce), []byte(expectedNonce)) != 1 {
		return verifiedIDToken{}, fmt.Errorf("%w: nonce mismatch", ErrIDTokenInvalid)
	}
	if stdClaims.IssuedAt == nil || int64(*stdClaims.IssuedAt) <= 0 {
		return verifiedIDToken{}, fmt.Errorf("%w: missing iat", ErrIDTokenInvalid)
	}
	iatTime := stdClaims.IssuedAt.Time().UTC()
	if iatTime.After(now.Add(clockLeeway)) {
		return verifiedIDToken{}, fmt.Errorf("%w: iat in future", ErrIDTokenInvalid)
	}
	if stdClaims.Expiry == nil || int64(*stdClaims.Expiry) <= 0 {
		return verifiedIDToken{}, fmt.Errorf("%w: missing exp", ErrIDTokenInvalid)
	}
	expTime := stdClaims.Expiry.Time().UTC()
	if !expTime.After(now.Add(-clockLeeway)) {
		return verifiedIDToken{}, fmt.Errorf("%w: token expired", ErrIDTokenInvalid)
	}
	if !expTime.After(iatTime) {
		return verifiedIDToken{}, fmt.Errorf("%w: exp is not after iat", ErrIDTokenInvalid)
	}
	if stdClaims.NotBefore != nil && stdClaims.NotBefore.Time().After(now.Add(clockLeeway)) {
		return verifiedIDToken{}, fmt.Errorf("%w: token not yet valid", ErrIDTokenInvalid)
	}
	if strings.TrimSpace(stdClaims.Subject) == "" {
		return verifiedIDToken{}, fmt.Errorf("%w: empty subject", ErrIDTokenInvalid)
	}

	acr := extractStringClaim(rawClaims, "acr")
	if len(v.requireACR) > 0 {
		if acr == "" || !slices.Contains(v.requireACR, acr) {
			return verifiedIDToken{}, fmt.Errorf("%w: %w: acr %q does not match required values", ErrIDTokenInvalid, ErrAuthContextRejected, acr)
		}
	}

	amr, amrValid := extractStringSliceClaim(rawClaims, "amr")
	if len(v.requireAMR) > 0 {
		if !amrValid || len(amr) == 0 {
			return verifiedIDToken{}, fmt.Errorf("%w: %w: missing amr claim", ErrIDTokenInvalid, ErrAuthContextRejected)
		}
		for _, req := range v.requireAMR {
			if !slices.Contains(amr, req) {
				return verifiedIDToken{}, fmt.Errorf("%w: %w: amr missing required method %q", ErrIDTokenInvalid, ErrAuthContextRejected, req)
			}
		}
	}

	var authTime time.Time
	if stdClaims.AuthTime != nil && int64(*stdClaims.AuthTime) > 0 {
		authTime = stdClaims.AuthTime.Time().UTC()
	}
	if opts.RequireFreshAuth {
		maxAuthAge := opts.MaxAuthAge
		if maxAuthAge <= 0 {
			maxAuthAge = DefaultMaxAuthAge
		}
		if stdClaims.AuthTime == nil || authTime.IsZero() {
			return verifiedIDToken{}, fmt.Errorf("%w: %w: missing auth_time", ErrIDTokenInvalid, ErrStaleAuthTime)
		}
		if authTime.After(now.Add(clockLeeway)) {
			return verifiedIDToken{}, fmt.Errorf("%w: %w: auth_time in future", ErrIDTokenInvalid, ErrStaleAuthTime)
		}
		if now.Sub(authTime) > maxAuthAge {
			return verifiedIDToken{}, fmt.Errorf("%w: %w: auth_time older than %s", ErrIDTokenInvalid, ErrStaleAuthTime, maxAuthAge)
		}
		if !opts.AuthStartedAt.IsZero() && authTime.Before(opts.AuthStartedAt.UTC().Add(-authTimeClockSkew)) {
			return verifiedIDToken{}, fmt.Errorf("%w: %w: auth_time predates approval request", ErrIDTokenInvalid, ErrStaleAuthTime)
		}
	}

	return verifiedIDToken{
		Sub:      stdClaims.Subject,
		Groups:   extractGroupsClaim(rawClaims, v.groupsClaim),
		AuthTime: authTime,
		ACR:      acr,
		AMR:      amr,
	}, nil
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
		// Never verify with symmetric (HMAC / oct) key material.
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

func extractStringClaim(raw map[string]any, claimName string) string {
	if raw == nil || claimName == "" {
		return ""
	}
	val, exists := raw[claimName]
	if !exists || val == nil {
		return ""
	}
	s, ok := val.(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(s)
}

func extractStringSliceClaim(raw map[string]any, claimName string) ([]string, bool) {
	if raw == nil || claimName == "" {
		return nil, false
	}
	val, exists := raw[claimName]
	if !exists || val == nil {
		return nil, false
	}
	items, ok := val.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		s, ok := item.(string)
		if !ok {
			return nil, false
		}
		if s != "" {
			out = append(out, s)
		}
	}
	return out, true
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

func (v *idTokenVerifier) lookupKeys(ctx context.Context, kid string, forceRefresh bool) ([]jose.JSONWebKey, error) {
	now := v.now()
	if !forceRefresh {
		v.jwksMu.RLock()
		fresh := len(v.jwks.Keys) > 0 && now.Sub(v.jwksFetchedAt) < jwksCacheTTL
		jwks := v.jwks
		v.jwksMu.RUnlock()
		if fresh {
			if matched := filterKeys(jwks, kid); len(matched) > 0 {
				return matched, nil
			}
		}
	}

	meta, err := v.disc.discover(ctx)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(meta.JWKSURI) == "" {
		return nil, fmt.Errorf("%w: missing jwks_uri", ErrDiscoveryFailed)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, meta.JWKSURI, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := v.httpClient.Do(req)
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

	v.jwksMu.Lock()
	v.jwks = set
	v.jwksFetchedAt = now
	v.jwksMu.Unlock()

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
