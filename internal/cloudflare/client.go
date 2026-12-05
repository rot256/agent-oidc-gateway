package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// DefaultAPIBaseURL is the Cloudflare v4 API.
const DefaultAPIBaseURL = "https://api.cloudflare.com/client/v4"

const maxResponseBytes = 4 << 20

// client is a minimal Cloudflare v4 API client for the calls the gateway
// makes with the minting token.
type client struct {
	base      string
	accountID string
	token     string
	http      *http.Client
}

// APIError is a non-success Cloudflare API response. Its Messages are
// Cloudflare's own text: log them (scrubbed), never show them to agents.
type APIError struct {
	Status   int
	Codes    []int
	Messages []string
}

func (e *APIError) Error() string {
	if len(e.Messages) == 0 {
		return fmt.Sprintf("cloudflare API returned HTTP %d", e.Status)
	}
	return fmt.Sprintf("cloudflare API returned HTTP %d: %s", e.Status, strings.Join(e.Messages, "; "))
}

// summary is the locally written form of the error: status and codes only.
func (e *APIError) summary() string {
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

type envelope struct {
	Success bool `json:"success"`
	Errors  []struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
	Result     json.RawMessage `json:"result"`
	ResultInfo *struct {
		Page       int `json:"page"`
		PerPage    int `json:"per_page"`
		Count      int `json:"count"`
		TotalCount int `json:"total_count"`
	} `json:"result_info"`
}

func (c *client) do(ctx context.Context, method, path string, query url.Values, body, out any) (*envelope, error) {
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
	req.Header.Set("Authorization", "Bearer "+c.token)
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
		return nil, fmt.Errorf("cloudflare API %s %s: read response: %w", method, path, err)
	}
	var env envelope
	jsonErr := json.Unmarshal(raw, &env)
	if resp.StatusCode/100 != 2 || jsonErr != nil || !env.Success {
		apiErr := &APIError{Status: resp.StatusCode}
		for _, e := range env.Errors {
			apiErr.Codes = append(apiErr.Codes, e.Code)
			apiErr.Messages = append(apiErr.Messages, fmt.Sprintf("%d %s", e.Code, e.Message))
		}
		if resp.StatusCode/100 == 2 && jsonErr != nil {
			apiErr.Messages = append(apiErr.Messages, "malformed response body")
		}
		return nil, apiErr
	}
	if out != nil {
		if err := json.Unmarshal(env.Result, out); err != nil {
			return nil, fmt.Errorf("cloudflare API %s %s: decode result: %w", method, path, err)
		}
	}
	return &env, nil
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

// tokenCondition limits where a token may be used from. The API reference
// for account tokens spells the key `request_ip`.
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
	Value     string          `json:"value,omitempty"`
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
	if _, err := c.do(ctx, http.MethodPost, c.tokensPath(), nil, req, &out); err != nil {
		return tokenInfo{}, err
	}
	if out.ID == "" || out.Value == "" {
		return tokenInfo{}, errors.New("cloudflare API: create token response has no id or value")
	}
	return out, nil
}

func (c *client) updateToken(ctx context.Context, id string, req tokenRequest) error {
	_, err := c.do(ctx, http.MethodPut, c.tokensPath()+"/"+url.PathEscape(id), nil, req, nil)
	return err
}

func (c *client) getToken(ctx context.Context, id string) (tokenInfo, error) {
	var out tokenInfo
	_, err := c.do(ctx, http.MethodGet, c.tokensPath()+"/"+url.PathEscape(id), nil, nil, &out)
	return out, err
}

func (c *client) deleteToken(ctx context.Context, id string) error {
	_, err := c.do(ctx, http.MethodDelete, c.tokensPath()+"/"+url.PathEscape(id), nil, nil, nil)
	return err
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
		if _, err := c.do(ctx, http.MethodGet, c.tokensPath(), q, nil, &batch); err != nil {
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
	var out []permissionGroup
	if _, err := c.do(ctx, http.MethodGet, c.tokensPath()+"/permission_groups", nil, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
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
	if _, err := c.do(ctx, http.MethodGet, "/zones", q, nil, &zones); err != nil {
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
		return "", fmt.Errorf("zone %q matched %d zones", name, len(ids))
	case !reHexID.MatchString(ids[0]):
		return "", fmt.Errorf("zone %q has a malformed ID", name)
	}
	return ids[0], nil
}
