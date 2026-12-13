package gwclient

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/strictjson"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

const (
	// RouteTokenize is the mTLS-authenticated route for storing and deleting
	// agent-supplied in-memory secrets.
	RouteTokenize = "/gw/v1/tokenize"

	maxTokenizeResponseBytes = 16 << 10
)

// TokenizeResult holds the gateway-issued reference for a stored secret and
// the grants the storing agent got on it.
type TokenizeResult struct {
	Ref            string    `json:"ref"`
	RedeemGrant    string    `json:"redeem_grant"`
	DeleteGrant    string    `json:"delete_grant"`
	GrantsExpireAt time.Time `json:"grants_expire_at,omitzero"`
}

// StoredGrant is one live grant on a stored secret. GrantID is set only for
// the caller's own grants.
type StoredGrant struct {
	Agent      string    `json:"agent"`
	GrantID    string    `json:"grant_id,omitempty"`
	Permission string    `json:"permission"`
	Creator    bool      `json:"creator,omitzero"`
	Refresh    bool      `json:"refresh,omitzero"`
	ExpiresAt  time.Time `json:"expires_at,omitzero"`
	Deadline   time.Time `json:"deadline,omitzero"`
}

// StoredSecret describes a stored secret without its value. Description
// is supplied by the agent that stored it and only displayed.
type StoredSecret struct {
	Ref         string        `json:"ref"`
	StoredBy    string        `json:"stored_by"`
	Description string        `json:"description,omitempty"`
	CreatedAt   time.Time     `json:"created_at"`
	LastUsedAt  time.Time     `json:"last_used_at,omitzero"`
	Size        int           `json:"size"`
	Grants      []StoredGrant `json:"grants,omitempty"`
}

// ParseStoredReference validates a full "gwref:stored/<id>" reference and
// returns its "<id>" part.
func ParseStoredReference(input string) (string, error) {
	return secretpolicy.ParseStoredRef(input)
}

// Tokenize stores value in gateway memory with an optional display-only
// description and returns its gwref:stored/<id> reference. The request uses
// a single-use HTTP/1.1 connection without retries.
func (s *GatewaySession) Tokenize(ctx context.Context, value, description string) (TokenizeResult, error) {
	if err := s.requireInitialized(); err != nil {
		return TokenizeResult{}, err
	}
	if len(value) == 0 {
		return TokenizeResult{}, safeError("secret must not be empty")
	}
	if len(value) > secretpolicy.MaxStoredValueBytes {
		return TokenizeResult{}, safeError("secret exceeds 64 KiB limit")
	}
	if !utf8.ValidString(value) || strings.ContainsRune(value, 0) {
		return TokenizeResult{}, safeError("secret must be valid UTF-8 without NUL bytes")
	}
	if err := secretpolicy.ValidateDescription(description); err != nil {
		return TokenizeResult{}, safeWrap("invalid description: "+err.Error(), err)
	}

	payload, err := strictjson.Marshal(struct {
		Value       string `json:"value"`
		Description string `json:"description,omitempty"`
	}{
		Value:       value,
		Description: description,
	})
	if err != nil {
		return TokenizeResult{}, errors.New("could not encode secret request")
	}

	client, err := newSessionMTLSClient(
		s.Endpoint,
		&s.generation().ClientTLSCert,
		s.nowFn,
		tlsutil.PinnedHTTPClientOptions{
			RequestTimeout: defaultControlTimeout,
		},
	)
	if err != nil {
		return TokenizeResult{}, errors.New("could not prepare tokenize request")
	}
	defer client.CloseIdleConnections()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.Endpoint.Origin.Canonical+RouteTokenize, bytes.NewReader(payload))
	if err != nil {
		return TokenizeResult{}, errors.New("could not prepare tokenize request")
	}
	req.GetBody = nil
	req.Close = true
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")

	resp, err := s.doRequest(client, req)
	if err != nil {
		return TokenizeResult{}, fmt.Errorf("tokenize request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenizeResponseBytes+1))
	if err != nil {
		return TokenizeResult{}, errors.New("could not read gateway response")
	}
	if len(body) > maxTokenizeResponseBytes {
		return TokenizeResult{}, errResponseTooLarge
	}
	if resp.StatusCode != http.StatusOK {
		return TokenizeResult{}, parseRemoteAPIError(resp, body)
	}

	var out TokenizeResult
	if err := strictjson.Unmarshal(body, &out); err != nil {
		return TokenizeResult{}, errors.New("gateway returned an invalid tokenize response")
	}
	if _, err := secretpolicy.ParseStoredRef(out.Ref); err != nil {
		return TokenizeResult{}, errors.New("gateway returned an invalid secret reference")
	}
	return out, nil
}

// ListTokenized lists the stored secrets this identity stored or holds a
// grant on, without values.
func (s *GatewaySession) ListTokenized(ctx context.Context) ([]StoredSecret, error) {
	if err := s.requireInitialized(); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.Endpoint.Origin.Canonical+RouteTokenize, nil)
	if err != nil {
		return nil, errors.New("could not build list request")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := s.doRequest(s.HTTPClient, req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxControlResponseBytes+1))
	if err != nil {
		return nil, errors.New("could not read gateway response")
	}
	if len(body) > maxControlResponseBytes {
		return nil, errResponseTooLarge
	}
	if resp.StatusCode != http.StatusOK {
		return nil, parseRemoteAPIError(resp, body)
	}
	var out struct {
		Secrets []StoredSecret `json:"secrets"`
	}
	if err := strictjson.Unmarshal(body, &out); err != nil {
		return nil, errors.New("gateway returned an invalid stored secret list")
	}
	for _, sec := range out.Secrets {
		if _, err := secretpolicy.ParseStoredRef(sec.Ref); err != nil {
			return nil, errors.New("gateway returned an invalid secret reference")
		}
	}
	return out.Secrets, nil
}

// DeleteTokenized deletes one stored secret under this identity's
// token:delete grant on it.
func (s *GatewaySession) DeleteTokenized(ctx context.Context, ref string) error {
	if err := s.requireInitialized(); err != nil {
		return err
	}
	id, err := ParseStoredReference(ref)
	if err != nil {
		return safeError("invalid secret reference")
	}
	targetURL, err := s.buildPathURL(RouteTokenize+"/"+id, nil)
	if err != nil {
		return err
	}
	return s.deleteTokenizedURL(ctx, targetURL)
}

// DeleteAllTokenized deletes every stored secret this identity holds a
// token:delete grant on.
func (s *GatewaySession) DeleteAllTokenized(ctx context.Context) error {
	if err := s.requireInitialized(); err != nil {
		return err
	}
	return s.deleteTokenizedURL(ctx, s.Endpoint.Origin.Canonical+RouteTokenize)
}

func (s *GatewaySession) deleteTokenizedURL(ctx context.Context, targetURL string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, targetURL, nil)
	if err != nil {
		return errors.New("could not build delete request")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := s.doRequest(s.HTTPClient, req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxControlResponseBytes+1))
	if err != nil {
		return errors.New("could not read gateway response")
	}
	if len(body) > maxControlResponseBytes {
		return errResponseTooLarge
	}
	if resp.StatusCode == http.StatusNoContent {
		return nil
	}
	return parseRemoteAPIError(resp, body)
}
