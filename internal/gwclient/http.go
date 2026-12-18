package gwclient

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/buildinfo"
	"github.com/rot256/agent-oidc-gateway/internal/enrollproto"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
	"github.com/rot256/agent-oidc-gateway/internal/strictjson"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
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

func postRenew(ctx context.Context, client *http.Client, origin string, csr []byte) (enrollproto.RenewResponse, error) {
	var resp enrollproto.RenewResponse
	if err := doJSONPost(ctx, client, origin+enrollproto.RouteRenew, "", enrollproto.RenewRequest{CSR: string(csr)}, &resp); err != nil {
		return enrollproto.RenewResponse{}, err
	}
	return resp, nil
}

func doJSONPost(ctx context.Context, client *http.Client, urlStr, bearerToken string, reqBody any, dst any) error {
	return doJSONRequest(ctx, client, http.MethodPost, urlStr, bearerToken, reqBody, maxControlResponseBytes, dst)
}

const maxParsedRetryAfterSeconds = 365 * 24 * 3600

// ErrInvalidResponse indicates a malformed or non-UTF-8 Baxter JSON response.
var ErrInvalidResponse = errors.New("malformed Baxter JSON response")

var errResponseTooLarge = errors.New("response from Baxter exceeds the size limit")

type rawJSONBody []byte

// TransportError classifies a local HTTP transport or serialization failure
// when talking to Baxter so agent diagnostics never print raw Go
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
		return &TransportError{message: "Baxter request timed out", cause: err}
	}
	if isServerCertError(err) {
		return &TransportError{message: "Baxter server certificate verification failed", cause: err}
	}
	if msg, ok := proxyConfigErrorMessage(err); ok {
		return &TransportError{message: msg, cause: err}
	}
	if alert, ok := tlsutil.PeerAlert(err); ok {
		// Baxter answered, and refused the connection.
		if tlsutil.IsClientCertificateAlert(alert) {
			return &TransportError{
				message: "Baxter no longer accepts this workspace's enrollment (" + alert.Error() + "); run \"bx init\" to enroll again",
				cause:   fmt.Errorf("%w: %w", ErrEnrollmentRejected, err),
			}
		}
		return &TransportError{message: "Baxter refused the TLS connection (" + alert.Error() + ")", cause: err}
	}
	return &TransportError{message: fallback, cause: err}
}

// ErrEnrollmentRejected marks a Baxter instance that refuses the workspace's client
// certificate during the TLS handshake, as after its client CA was rotated.
var ErrEnrollmentRejected = errors.New("the workspace's client certificate was rejected by Baxter")

func readBoundedGatewayResponse(resp *http.Response, maxBytes int64) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, wrapTransportError("could not read Baxter response", err)
	}
	if int64(len(raw)) > maxBytes {
		return nil, errResponseTooLarge
	}
	if resp.StatusCode != http.StatusOK {
		return nil, parseRemoteAPIError(resp, raw)
	}
	return raw, nil
}

func validateRequestUTF8(in any) error {
	if in == nil {
		return nil
	}
	return validateUTF8Value(reflect.ValueOf(in))
}

func validateUTF8Value(v reflect.Value) error {
	if !v.IsValid() {
		return nil
	}
	if v.CanInterface() {
		if raw, ok := v.Interface().(json.RawMessage); ok {
			if !utf8.Valid(raw) {
				return ErrInvalidUTF8
			}
			return nil
		}
	}
	switch v.Kind() {
	case reflect.String:
		if !utf8.ValidString(v.String()) {
			return ErrInvalidUTF8
		}
	case reflect.Pointer, reflect.Interface:
		if !v.IsNil() {
			return validateUTF8Value(v.Elem())
		}
	case reflect.Struct:
		t := v.Type()
		for i := range v.NumField() {
			f := t.Field(i)
			if (!f.IsExported() && !f.Anonymous) || f.Tag.Get("json") == "-" {
				continue
			}
			if err := validateUTF8Value(v.Field(i)); err != nil {
				return err
			}
		}
	case reflect.Slice, reflect.Array:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return nil
		}
		for i := range v.Len() {
			if err := validateUTF8Value(v.Index(i)); err != nil {
				return err
			}
		}
	case reflect.Map:
		iter := v.MapRange()
		for iter.Next() {
			if err := validateUTF8Value(iter.Key()); err != nil {
				return err
			}
			if err := validateUTF8Value(iter.Value()); err != nil {
				return err
			}
		}
	}
	return nil
}

func marshalStrictRequest(in any) ([]byte, error) {
	if err := validateRequestUTF8(in); err != nil {
		return nil, err
	}
	payload, err := strictjson.Marshal(in)
	if err != nil {
		var synErr *jsontext.SyntacticError
		if errors.As(err, &synErr) {
			return nil, fmt.Errorf("%w: %w", ErrInvalidJSON, err)
		}
		return nil, err
	}
	return payload, nil
}

func (s *GatewaySession) doRequest(client *http.Client, req *http.Request) (*http.Response, error) {
	resp, err := doGatewayRequest(client, req)
	if err != nil {
		return nil, err
	}
	s.observeResponse(resp)
	return resp, nil
}

func (s *GatewaySession) doJSONRequest(ctx context.Context, client *http.Client, method, urlStr string, reqBody any, maxBytes int64, dst any) error {
	return doJSONRequestWithObserver(ctx, client, method, urlStr, "", reqBody, maxBytes, dst, s.observeResponse)
}

func (s *GatewaySession) doTextGet(ctx context.Context, client *http.Client, urlStr string, maxBytes int64) (string, error) {
	return doTextGetWithObserver(ctx, client, urlStr, maxBytes, s.observeResponse)
}

func doJSONRequest(ctx context.Context, client *http.Client, method, urlStr, bearerToken string, reqBody any, maxBytes int64, dst any) error {
	return doJSONRequestWithObserver(ctx, client, method, urlStr, bearerToken, reqBody, maxBytes, dst, nil)
}

func doJSONRequestWithObserver(ctx context.Context, client *http.Client, method, urlStr, bearerToken string, reqBody any, maxBytes int64, dst any, observe func(*http.Response)) error {
	var bodyReader io.Reader
	if reqBody != nil {
		switch v := reqBody.(type) {
		case rawJSONBody:
			bodyReader = bytes.NewReader(v)
		default:
			payload, err := marshalStrictRequest(reqBody)
			if err != nil {
				if errors.Is(err, ErrInvalidUTF8) || errors.Is(err, ErrInvalidJSON) {
					return err
				}
				return wrapTransportError("could not encode Baxter request", err)
			}
			bodyReader = bytes.NewReader(payload)
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, urlStr, bodyReader)
	if err != nil {
		return wrapTransportError("could not build Baxter request", err)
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
	if observe != nil {
		observe(resp)
	}

	raw, err := readBoundedGatewayResponse(resp, maxBytes)
	if err != nil {
		return err
	}

	trimmed := strictjson.TrimWhitespace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return ErrInvalidResponse
	}
	// Do not pass RejectUnknownMembers on server responses so additive fields
	// in newer Baxter releases remain forward-compatible with installed gw
	// binaries.
	if err := strictjson.Unmarshal(trimmed, dst); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidResponse, err)
	}
	return nil
}

func doTextGet(ctx context.Context, client *http.Client, urlStr string, maxBytes int64) (string, error) {
	return doTextGetWithObserver(ctx, client, urlStr, maxBytes, nil)
}

func doTextGetWithObserver(ctx context.Context, client *http.Client, urlStr string, maxBytes int64, observe func(*http.Response)) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
	if err != nil {
		return "", wrapTransportError("could not build Baxter request", err)
	}
	req.Header.Set("Accept", "text/markdown, application/json;q=0.9")

	resp, err := doGatewayRequest(client, req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if observe != nil {
		observe(resp)
	}

	raw, err := readBoundedGatewayResponse(resp, maxBytes)
	if err != nil {
		return "", err
	}
	if !utf8.Valid(raw) {
		return "", errors.New("the documentation response from Baxter is not valid UTF-8")
	}
	return string(raw), nil
}

func doGatewayRequest(client *http.Client, req *http.Request) (*http.Response, error) {
	req.Header.Set("User-Agent", BinaryName+"/"+buildinfo.Version)
	resp, err := client.Do(req)
	if err != nil {
		return nil, wrapTransportError("could not reach Baxter", err)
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
			apiErr.Code, _ = errcode.Parse(env.Error.Code)
			apiErr.RawCode = env.Error.Code
		}
		if len(env.Error.Pairs) > 0 {
			apiErr.Pairs = make([]PairIssue, len(env.Error.Pairs))
			for i, wp := range env.Error.Pairs {
				parsed, _ := errcode.Parse(wp.Code)
				apiErr.Pairs[i] = PairIssue{
					Index:       wp.Index,
					Code:        parsed,
					RawCode:     wp.Code,
					Message:     wp.Message,
					Usage:       wp.Usage,
					Suggestion:  wp.Suggestion,
					Alternative: wp.Alternative,
					Capability:  wp.Capability,
					Pair:        wp.Pair,
				}
			}
		}
		if len(env.Error.Need) > 0 {
			apiErr.Need = sanitizeGrantNeeds(env.Error.Need)
		}
		if apiErr.Status == http.StatusForbidden && apiErr.Code == errcode.PermissionDenied && len(env.Error.Pairs) == 0 {
			apiErr.policyMessage = boundedPolicyMessage(env.Error.Message)
		}
		if apiErr.Status == http.StatusBadRequest && apiErr.Code == errcode.InvalidTarget {
			apiErr.targetMessage = boundedPolicyMessage(env.Error.Message)
		}
		if apiErr.Status == http.StatusBadRequest && apiErr.Code == errcode.ProjectNotFound {
			apiErr.ProjectTitle = env.Error.ProjectTitle
			apiErr.ItemURL = SanitizeDisplayText(env.Error.ItemURL)
		}
		if _, _, known := safeRemoteErrorInfo(apiErr.Status, apiErr.Code); known && slices.Contains(gatewayReasonCodes, apiErr.Code) {
			apiErr.reasonMessage = boundedPolicyMessage(env.Error.Message)
		}
		if apiErr.Code == errcode.AWSTargetRequired || apiErr.Code == errcode.AWSPolicyTooLarge {
			_ = strictjson.Unmarshal(env.Error.AWSCandidates, &apiErr.awsCandidates)
			apiErr.awsOmittedCandidates = max(0, env.Error.AWSOmittedCandidates)
		}
	}
	return apiErr
}

// maxPolicyMessage bounds Baxter explanation gw prints for a refusal.
const maxPolicyMessage = 512

// boundedPolicyMessage returns Baxter's refusal explanation sanitized
// for display (so every sink of Error is safe) and cut at maxPolicyMessage
// bytes on a rune boundary.
func boundedPolicyMessage(msg string) string {
	msg = SanitizeDisplayText(strings.TrimSpace(msg))
	if len(msg) <= maxPolicyMessage {
		return msg
	}
	cut := maxPolicyMessage
	for cut > 0 && !utf8.RuneStart(msg[cut]) {
		cut--
	}
	return msg[:cut]
}
