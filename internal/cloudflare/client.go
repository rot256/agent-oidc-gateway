package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

// DefaultAPIBaseURL is the Cloudflare v4 API.
const DefaultAPIBaseURL = "https://api.cloudflare.com/client/v4"

const maxResponseBytes = 4 << 20

// client is a minimal Cloudflare v4 API client for the calls the gateway
// makes with the minting token.
type client struct {
	base      string
	accountID string
	token     secret.String
	http      *http.Client
}

// APIError is a non-success Cloudflare API response. It keeps only the HTTP
// status and Cloudflare's numeric error codes: Cloudflare's own text is
// dropped, so it can reach neither agents nor the log.
type APIError struct {
	Status    int
	Codes     []int
	Malformed bool // a 2xx response whose body was not valid JSON
}

func (e *APIError) Error() string { return "cloudflare API: " + e.summary() }

// localError is an error whose text the gateway wrote itself.
type localError struct{ msg string }

func (e *localError) Error() string { return e.msg }

func localErrorf(format string, args ...any) error {
	return &localError{msg: fmt.Sprintf(format, args...)}
}

// errSummary is the loggable form of an API call failure: status and codes,
// a gateway-written message, or the class of a transport failure. It never
// carries text that came from the network.
func errSummary(err error) string {
	var (
		apiErr *APIError
		local  *localError
		netErr net.Error
	)
	switch {
	case err == nil:
		return ""
	case errors.As(err, &apiErr):
		return apiErr.summary()
	case errors.As(err, &local):
		return local.msg
	case errors.Is(err, errZoneNotFound):
		return "zone not found"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.As(err, &netErr) && netErr.Timeout():
		return "network timeout"
	case errors.As(err, &netErr):
		return "network error"
	}
	return "request failed"
}

// summary is the locally written form of the error: status and codes only.
func (e *APIError) summary() string {
	if e.Malformed {
		return fmt.Sprintf("HTTP %d, malformed response", e.Status)
	}
	if len(e.Codes) == 0 {
		return fmt.Sprintf("HTTP %d", e.Status)
	}
	codes := make([]string, len(e.Codes))
	for i, c := range e.Codes {
		codes[i] = strconv.Itoa(c)
	}
	return fmt.Sprintf("HTTP %d, code %s", e.Status, strings.Join(codes, ", "))
}

func isNotFound(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.Status == http.StatusNotFound
}

// isTransient reports whether retrying the call may succeed: transport
// errors, rate limiting and server errors.
func isTransient(err error) bool {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr.Status == http.StatusTooManyRequests || apiErr.Status >= 500
	}
	return err != nil
}

type resultInfo struct {
	Page       int `json:"page"`
	PerPage    int `json:"per_page"`
	Count      int `json:"count"`
	TotalCount int `json:"total_count"`
	TotalPages int `json:"total_pages"`
}

type envelope struct {
	Success bool `json:"success"`
	Errors  []struct {
		Code int `json:"code"`
	} `json:"errors"`
	Result     json.RawMessage `json:"result"`
	ResultInfo *resultInfo     `json:"result_info,omitempty"`
}

func (c *client) do(ctx context.Context, method, path string, query url.Values, body, out any) error {
	_, err := c.doAsPage(ctx, c.token.Reveal(), method, path, query, body, out)
	return err
}

func (c *client) doPage(ctx context.Context, method, path string, query url.Values, body, out any) (*resultInfo, error) {
	return c.doAsPage(ctx, c.token.Reveal(), method, path, query, body, out)
}

// doAs makes the call with bearer instead of the minting token.
func (c *client) doAs(ctx context.Context, bearer, method, path string, query url.Values, body, out any) error {
	_, err := c.doAsPage(ctx, bearer, method, path, query, body, out)
	return err
}

func (c *client) doAsPage(ctx context.Context, bearer, method, path string, query url.Values, body, out any) (*resultInfo, error) {
	u := c.base + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return nil, err
	}
	// Never log request headers or credentials injected here.
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		// Drop the URL from transport errors; it carries nothing secret but
		// keeps messages short and stable.
		var uerr *url.Error
		if errors.As(err, &uerr) {
			err = uerr.Err
		}
		return nil, fmt.Errorf("cloudflare API %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("cloudflare API %s %s: read response: %w", method, path, errors.New(errSummary(err)))
	}
	var env envelope
	jsonErr := json.Unmarshal(raw, &env)
	if resp.StatusCode/100 != 2 || jsonErr != nil || !env.Success {
		apiErr := &APIError{Status: resp.StatusCode, Malformed: resp.StatusCode/100 == 2 && jsonErr != nil}
		for _, e := range env.Errors {
			apiErr.Codes = append(apiErr.Codes, e.Code)
		}
		return nil, apiErr
	}
	if out != nil {
		if err := json.Unmarshal(env.Result, out); err != nil {
			return nil, localErrorf("cloudflare API %s %s: malformed result", method, path)
		}
	}
	return env.ResultInfo, nil
}

// tokenPolicy is one entry of a token's `policies`.
type tokenPolicy struct {
	Effect           string            `json:"effect"`
	PermissionGroups []permissionRef   `json:"permission_groups"`
	Resources        map[string]string `json:"resources"`
}

type permissionRef struct {
	ID string `json:"id"`
}

// tokenCondition limits where a token may be used from. Cloudflare's OpenAPI
// schema (iam_condition), cloudflare-go v7, and terraform-provider-cloudflare
// v5 spell the key `request_ip`.
type tokenCondition struct {
	RequestIP ipCondition `json:"request_ip"`
}

type ipCondition struct {
	In []string `json:"in"`
}

// tokenRequest is the body of a token create or update.
type tokenRequest struct {
	Name      string          `json:"name"`
	Policies  []tokenPolicy   `json:"policies"`
	Condition *tokenCondition `json:"condition,omitempty"`
	NotBefore string          `json:"not_before,omitempty"`
	ExpiresOn string          `json:"expires_on,omitempty"`
}

type tokenInfo struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Status    string          `json:"status"`
	Value     secret.String   `json:"value,omitempty"`
	Condition *tokenCondition `json:"condition,omitempty"`
}

func formatTime(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}

func (c *client) tokensPath() string {
	return "/accounts/" + url.PathEscape(c.accountID) + "/tokens"
}

func (c *client) createToken(ctx context.Context, req tokenRequest) (tokenInfo, error) {
	var out tokenInfo
	if err := c.do(ctx, http.MethodPost, c.tokensPath(), nil, req, &out); err != nil {
		return tokenInfo{}, err
	}
	if out.ID == "" || out.Value.IsEmpty() {
		return tokenInfo{}, localErrorf("cloudflare API: create token response has no id or value")
	}
	return out, nil
}

func (c *client) updateToken(ctx context.Context, id string, req tokenRequest) error {
	return c.do(ctx, http.MethodPut, c.tokensPath()+"/"+url.PathEscape(id), nil, req, nil)
}

// verifyToken asks Cloudflare which token bearer is, authenticating with
// bearer itself. The endpoint is exempt from IP filtering.
func (c *client) verifyToken(ctx context.Context, bearer string) (tokenInfo, error) {
	var out tokenInfo
	err := c.doAs(ctx, bearer, http.MethodGet, c.tokensPath()+"/verify", nil, nil, &out)
	return out, err
}

func (c *client) deleteToken(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, c.tokensPath()+"/"+url.PathEscape(id), nil, nil, nil)
}

const listPageSize = 50

// listTokens returns every account token, including recently expired ones.
// It pages until a page comes back short or empty and never relies on
// result_info, which may be missing.
func (c *client) listTokens(ctx context.Context) ([]tokenInfo, error) {
	var all []tokenInfo
	for page := 1; page <= 1000; page++ {
		q := url.Values{
			"page":            {strconv.Itoa(page)},
			"per_page":        {strconv.Itoa(listPageSize)},
			"include_expired": {"true"},
		}
		var batch []tokenInfo
		if err := c.do(ctx, http.MethodGet, c.tokensPath(), q, nil, &batch); err != nil {
			return nil, err
		}
		all = append(all, batch...)
		if len(batch) < listPageSize {
			break
		}
	}
	return all, nil
}

type permissionGroup struct {
	ID     string   `json:"id"`
	Name   string   `json:"name"`
	Scopes []string `json:"scopes"`
}

func (c *client) permissionGroups(ctx context.Context) ([]permissionGroup, error) {
	path := c.tokensPath() + "/permission_groups"
	var all []permissionGroup
	seen := make(map[string]struct{})
	var q url.Values
	var expectedPages, expectedTotal, perPage int
	for page := 1; page <= 1000; page++ {
		var batch []permissionGroup
		info, err := c.doPage(ctx, http.MethodGet, path, q, nil, &batch)
		if err != nil {
			return nil, err
		}
		added := 0
		for _, g := range batch {
			if g.ID != "" {
				if _, dup := seen[g.ID]; dup {
					continue
				}
				seen[g.ID] = struct{}{}
			}
			all = append(all, g)
			added++
		}
		if info == nil {
			if page > 1 {
				return nil, localErrorf("cloudflare API GET %s: missing result_info on page %d", path, page)
			}
			return all, nil
		}
		if info.TotalPages > 0 {
			expectedPages = info.TotalPages
		}
		if info.TotalCount > 0 {
			expectedTotal = info.TotalCount
		}
		if info.PerPage > 0 {
			perPage = info.PerPage
		}
		if expectedPages == 0 && expectedTotal == 0 {
			if page > 1 {
				return nil, localErrorf("cloudflare API GET %s: incomplete pagination metadata on page %d", path, page)
			}
			return all, nil
		}
		more := false
		switch {
		case expectedPages > 0:
			more = page < expectedPages
		case expectedTotal > 0:
			more = len(all) < expectedTotal
		}
		if !more {
			if expectedTotal > 0 && len(all) < expectedTotal {
				return nil, localErrorf("cloudflare API GET %s: incomplete paginated result (%d of %d)", path, len(all), expectedTotal)
			}
			return all, nil
		}
		if len(batch) == 0 || added == 0 {
			return nil, localErrorf("cloudflare API GET %s: pagination did not advance at page %d", path, page)
		}
		q = url.Values{"page": {strconv.Itoa(page + 1)}}
		if perPage > 0 {
			q.Set("per_page", strconv.Itoa(perPage))
		}
	}
	return nil, localErrorf("cloudflare API GET %s: exceeded page limit", path)
}

// errZoneNotFound means the account has no zone with that exact name.
var errZoneNotFound = errors.New("zone not found")

// zoneID resolves a zone name in the account to its ID. It needs exactly one
// exact match owned by the account, with a well-formed ID.
func (c *client) zoneID(ctx context.Context, name string) (string, error) {
	q := url.Values{"name": {name}, "account.id": {c.accountID}}
	var zones []struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		Account struct {
			ID string `json:"id"`
		} `json:"account"`
	}
	if err := c.do(ctx, http.MethodGet, "/zones", q, nil, &zones); err != nil {
		return "", err
	}
	var ids []string
	for _, z := range zones {
		if !strings.EqualFold(z.Name, name) {
			continue
		}
		if z.Account.ID != "" && z.Account.ID != c.accountID {
			continue
		}
		ids = append(ids, z.ID)
	}
	switch {
	case len(ids) == 0:
		return "", errZoneNotFound
	case len(ids) > 1:
		return "", &localError{msg: "zone lookup matched multiple zones"}
	case !reHexID.MatchString(ids[0]):
		return "", &localError{msg: "zone lookup returned a malformed ID"}
	}
	return ids[0], nil
}
