package gwclient

import (
	"bytes"
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

const (
	// RouteTokenize is the mTLS-authenticated route for storing and deleting
	// agent-supplied in-memory secrets.
	RouteTokenize = "/gw/v1/tokenize"

	maxTokenizeResponseBytes = 16 << 10
)

// TokenizeResult holds the gateway-issued reference for a stored secret.
type TokenizeResult struct {
	Ref       string    `json:"ref"`
	ExpiresAt time.Time `json:"expires_at"`
}

// ParseOwnReference validates a full "gwref:own/<name>-<id>" reference or bare
// "<name>-<id>" identifier and returns the bare "<name>-<id>" part.
func ParseOwnReference(input string) (string, error) {
	ref := strings.TrimPrefix(input, secretpolicy.OwnRefPrefix)
	if err := secretpolicy.ValidateOwnTokenRef(ref); err != nil {
		return "", err
	}
	return ref, nil
}

// Tokenize stores value in gateway memory bound to the current identity and
// returns its gwref:own/<name>-<id> reference. The request uses a single-use
// HTTP/1.1 connection without retries.
func (s *GatewaySession) Tokenize(ctx context.Context, name, value string) (TokenizeResult, error) {
	if err := s.requireInitialized(); err != nil {
		return TokenizeResult{}, err
	}
	if name != "" {
		if err := secretpolicy.ValidateOwnTokenName(name); err != nil {
			return TokenizeResult{}, errors.New("invalid name")
		}
	}
	if len(value) == 0 {
		return TokenizeResult{}, errors.New("secret must not be empty")
	}
	if len(value) > secretpolicy.MaxOwnTokenValueBytes {
		return TokenizeResult{}, errors.New("secret exceeds 64 KiB limit")
	}
	if !utf8.ValidString(value) || strings.ContainsRune(value, 0) {
		return TokenizeResult{}, errors.New("secret must be valid UTF-8 without NUL bytes")
	}

	payload, err := json.Marshal(struct {
		Name  string `json:"name,omitempty"`
		Value string `json:"value"`
	}{
		Name:  name,
		Value: value,
	})
	if err != nil {
		return TokenizeResult{}, errors.New("could not encode secret request")
	}

	client, err := tlsutil.NewPinnedGatewayHTTPClient(
		s.Endpoint.Origin, s.Endpoint.ServerPins, s.Endpoint.ProxyDialer,
		tlsutil.PinnedHTTPClientOptions{
			ClientCert:     &s.generation().ClientTLSCert,
			Now:            s.nowFn,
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

	resp, err := doGatewayRequest(client, req)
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
	if err := jsonv2.Unmarshal(body, &out); err != nil {
		return TokenizeResult{}, errors.New("gateway returned an invalid tokenize response")
	}
	id, ok := strings.CutPrefix(out.Ref, secretpolicy.OwnRefPrefix)
	if !ok || secretpolicy.ValidateOwnTokenRef(id) != nil {
		return TokenizeResult{}, errors.New("gateway returned an invalid secret reference")
	}
	return out, nil
}

// DeleteTokenized removes one agent-tokenized secret from gateway memory.
func (s *GatewaySession) DeleteTokenized(ctx context.Context, ref string) error {
	if err := s.requireInitialized(); err != nil {
		return err
	}
	id, err := ParseOwnReference(ref)
	if err != nil {
		return errors.New("invalid secret reference")
	}
	targetURL, err := s.buildPathURL(RouteTokenize+"/"+id, nil)
	if err != nil {
		return err
	}
	return s.deleteTokenizedURL(ctx, targetURL)
}

// DeleteAllTokenized removes all agent-tokenized secrets held for this identity.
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
	resp, err := doGatewayRequest(s.HTTPClient, req)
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
