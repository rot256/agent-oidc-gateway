package gwclient

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/buildinfo"
	"github.com/rot256/agent-oidc-gateway/internal/enrollproto"
	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
	"github.com/rot256/agent-oidc-gateway/internal/strictjson"
)

func postEnroll(ctx context.Context, client *http.Client, origin, bearerToken string, reqBody enrollproto.EnrollRequest) (enrollproto.EnrollResponse, error) {
	var resp enrollproto.EnrollResponse
	if err := doJSONPost(ctx, client, origin+enrollproto.RouteEnroll, bearerToken, reqBody, &resp); err != nil {
		return enrollproto.EnrollResponse{}, err
	}
	return resp, nil
}

func postEnrollCheck(ctx context.Context, client *http.Client, origin, bearerToken string, reqBody enrollproto.CheckRequest) (enrollproto.CheckResponse, error) {
	var resp enrollproto.CheckResponse
	if err := doJSONPost(ctx, client, origin+enrollproto.RouteEnrollCheck, bearerToken, reqBody, &resp); err != nil {
		return enrollproto.CheckResponse{}, err
	}
	return resp, nil
}

func postRenew(ctx context.Context, client *http.Client, origin string) (enrollproto.RenewResponse, error) {
	var resp enrollproto.RenewResponse
	if err := doJSONPost(ctx, client, origin+enrollproto.RouteRenew, "", enrollproto.RenewRequest{}, &resp); err != nil {
		return enrollproto.RenewResponse{}, err
	}
	return resp, nil
}

func doJSONPost(ctx context.Context, client *http.Client, urlStr, bearerToken string, reqBody any, dst any) error {
	return doJSONRequest(ctx, client, http.MethodPost, urlStr, bearerToken, reqBody, maxControlResponseBytes, dst)
}

const maxParsedRetryAfterSeconds = 365 * 24 * 3600

// ErrInvalidResponse indicates a malformed or non-UTF-8 gateway JSON response.
var ErrInvalidResponse = errors.New("malformed gateway JSON response")

var errResponseTooLarge = errors.New("gateway response exceeds maximum size")

type rawJSONBody []byte

// TransportError classifies a local HTTP transport or serialization failure
// when talking to the gateway so agent diagnostics never print raw Go
// url/net/TLS error strings.
type TransportError struct {
	message string
	cause   error
}

func (e *TransportError) Error() string { return e.message }
func (e *TransportError) Unwrap() error { return e.cause }

func wrapTransportError(fallback string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) {
		return err
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return &TransportError{message: "gateway request timed out", cause: err}
	}
	if isServerCertError(err) {
		return &TransportError{message: "gateway server certificate verification failed", cause: err}
	}
	if msg, ok := proxyConfigErrorMessage(err); ok {
		return &TransportError{message: msg, cause: err}
	}
	return &TransportError{message: fallback, cause: err}
}

func readBoundedGatewayResponse(resp *http.Response, maxBytes int64) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, wrapTransportError("could not read gateway response", err)
	}
	if int64(len(raw)) > maxBytes {
		return nil, errResponseTooLarge
	}
	if resp.StatusCode != http.StatusOK {
		return nil, parseRemoteAPIError(resp, raw)
	}
	return raw, nil
}

func doJSONRequest(ctx context.Context, client *http.Client, method, urlStr, bearerToken string, reqBody any, maxBytes int64, dst any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		switch v := reqBody.(type) {
		case rawJSONBody:
			bodyReader = bytes.NewReader(v)
		default:
			payload, err := strictjson.Marshal(reqBody)
			if err != nil {
				var synErr *jsontext.SyntacticError
				if errors.As(err, &synErr) {
					return fmt.Errorf("%w: %w", ErrInvalidUTF8, err)
				}
				return wrapTransportError("could not encode gateway request", err)
			}
			bodyReader = bytes.NewReader(payload)
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, urlStr, bodyReader)
	if err != nil {
		return wrapTransportError("could not build gateway request", err)
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if bearerToken != "" {
		// Never log request headers or credentials injected here.
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}

	resp, err := doGatewayRequest(client, req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	raw, err := readBoundedGatewayResponse(resp, maxBytes)
	if err != nil {
		return err
	}

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return ErrInvalidResponse
	}
	// Do not pass RejectUnknownMembers on server responses so additive fields
	// in newer gateway releases remain forward-compatible with installed gw
	// binaries.
	if err := strictjson.Unmarshal(trimmed, dst); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidResponse, err)
	}
	return nil
}

func doTextGet(ctx context.Context, client *http.Client, urlStr string, maxBytes int64) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
	if err != nil {
		return "", wrapTransportError("could not build gateway request", err)
	}
	req.Header.Set("Accept", "text/markdown, application/json;q=0.9")

	resp, err := doGatewayRequest(client, req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	raw, err := readBoundedGatewayResponse(resp, maxBytes)
	if err != nil {
		return "", err
	}
	if !utf8.Valid(raw) {
		return "", errors.New("gateway documentation response is not valid UTF-8")
	}
	return string(raw), nil
}

func doGatewayRequest(client *http.Client, req *http.Request) (*http.Response, error) {
	req.Header.Set("User-Agent", "gw/"+buildinfo.Version)
	resp, err := client.Do(req)
	if err != nil {
		return nil, wrapTransportError("could not reach gateway", err)
	}
	return resp, nil
}

func parseRemoteAPIError(resp *http.Response, body []byte) *RemoteAPIError {
	apiErr := &RemoteAPIError{Status: resp.StatusCode}
	if resp.StatusCode == http.StatusUpgradeRequired {
		apiErr.minGWVersion = buildinfo.Semver(resp.Header.Get(gwcompat.MinimumHeader))
		return apiErr
	}
	if trimmed := strings.TrimSpace(resp.Header.Get("Retry-After")); trimmed != "" {
		n, err := strconv.Atoi(trimmed)
		switch {
		case err == nil && n > 0:
			if n > maxParsedRetryAfterSeconds {
				n = maxParsedRetryAfterSeconds
			}
			apiErr.RetryAfter = n
		case errors.Is(err, strconv.ErrRange) && !strings.HasPrefix(trimmed, "-"):
			apiErr.RetryAfter = maxParsedRetryAfterSeconds
		}
	}
	var env apiErrorEnvelope
	if strictjson.Unmarshal(body, &env) == nil {
		if env.Error.Code != "" {
			apiErr.Code = env.Error.Code
		}
		if len(env.Error.Pairs) > 0 {
			apiErr.Pairs = env.Error.Pairs
		}
		if len(env.Error.Need) > 0 {
			apiErr.Need = sanitizeGrantNeeds(env.Error.Need)
		}
		if apiErr.Code == "aws_target_required" || apiErr.Code == "aws_policy_too_large" {
			_ = strictjson.Unmarshal(env.Error.AWSCandidates, &apiErr.awsCandidates)
			apiErr.awsOmittedCandidates = max(0, env.Error.AWSOmittedCandidates)
		}
	}
	return apiErr
}
