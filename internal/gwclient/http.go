package gwclient

import (
	"bytes"
	"context"
	"encoding/json"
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

var errResponseTooLarge = errors.New("gateway response exceeds maximum size")

type rawJSONBody []byte

func readBoundedGatewayResponse(ctx context.Context, client *http.Client, resp *http.Response, maxBytes int64) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read gateway response: %w", err)
	}
	if int64(len(raw)) > maxBytes {
		return nil, errResponseTooLarge
	}
	if resp.StatusCode != http.StatusOK {
		return nil, confirmLockedAPIError(ctx, client, parseRemoteAPIError(resp, raw))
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
			payload, err := json.Marshal(reqBody)
			if err != nil {
				return fmt.Errorf("encode request: %w", err)
			}
			bodyReader = bytes.NewReader(payload)
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, urlStr, bodyReader)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}

	resp, err := doGatewayRequest(client, req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	raw, err := readBoundedGatewayResponse(ctx, client, resp, maxBytes)
	if err != nil {
		return err
	}

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return errors.New("malformed gateway JSON response")
	}
	// Do not call dec.DisallowUnknownFields() on server responses so additive
	// fields in newer gateway releases remain forward-compatible with installed
	// gw binaries.
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(dst); err != nil {
		return errors.New("malformed gateway JSON response")
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("gateway response contains unexpected trailing data")
	}
	return nil
}

func doTextGet(ctx context.Context, client *http.Client, urlStr string, maxBytes int64) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
	if err != nil {
		return "", fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Accept", "text/markdown, application/json;q=0.9")

	resp, err := doGatewayRequest(client, req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	raw, err := readBoundedGatewayResponse(ctx, client, resp, maxBytes)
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
		var remote *RemoteAPIError
		if errors.As(err, &remote) && remote.confirmedLocked {
			return nil, remote
		}
		return nil, err
	}
	return resp, nil
}

func confirmLockedAPIError(ctx context.Context, client *http.Client, apiErr *RemoteAPIError) *RemoteAPIError {
	if apiErr == nil || apiErr.confirmedLocked || apiErr.Status != http.StatusServiceUnavailable || apiErr.Code != "locked" {
		return apiErr
	}
	if ctx == nil || ctx.Err() != nil || client == nil {
		return apiErr
	}
	rt, ok := client.Transport.(*lockedStateRoundTripper)
	if !ok {
		return apiErr
	}
	if state, err := probeGatewayState(ctx, rt.endpoint, rt.nowFn); err == nil && state == GatewayStateLocked {
		apiErr.confirmedLocked = true
	}
	return apiErr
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
	if json.Unmarshal(body, &env) == nil {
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
			_ = json.Unmarshal(env.Error.AWSCandidates, &apiErr.awsCandidates)
			apiErr.awsOmittedCandidates = max(0, env.Error.AWSOmittedCandidates)
		}
	}
	return apiErr
}
