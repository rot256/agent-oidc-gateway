package gwclient

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/errcode"
)

const (
	// RouteIntents is the mTLS-authenticated intent creation and listing route.
	RouteIntents = "/gw/v1/intents"
	// MaxIntentBytes bounds the UTF-8 byte length of an intent document.
	MaxIntentBytes = 16 << 10
)

// CreateIntentInput is the JSON body sent to POST /gw/v1/intents.
type CreateIntentInput struct {
	Text     string `json:"text"`
	Lifetime string `json:"lifetime,omitempty"`
	Refresh  *bool  `json:"refresh,omitzero"`
}

// CreateIntentResult is the JSON response returned by POST /gw/v1/intents.
type CreateIntentResult struct {
	IntentID    string       `json:"intent_id"`
	RequestID   string       `json:"request_id"`
	PendingID   string       `json:"pending_id"`
	ApprovalURL string       `json:"approval_url"`
	Status      RequestState `json:"status"`
	Lifetime    string       `json:"lifetime"`
	MaxLifetime string       `json:"max_lifetime,omitempty"`
	Refresh     bool         `json:"refresh"`
	ExpiresAt   time.Time    `json:"expires_at"`
}

// IntentView describes one active or pending intent returned by GET /gw/v1/intents.
type IntentView struct {
	ID              string       `json:"id"`
	RequestID       string       `json:"request_id,omitempty"`
	Status          RequestState `json:"status"`
	Text            string       `json:"text"`
	Lifetime        string       `json:"lifetime"`
	MaxLifetime     string       `json:"max_lifetime,omitempty"`
	Refresh         bool         `json:"refresh"`
	Deadline        time.Time    `json:"deadline,omitzero"`
	LastUsedAt      time.Time    `json:"last_used_at,omitzero"`
	ApprovedBy      string       `json:"approved_by,omitempty"`
	CreatedAt       time.Time    `json:"created_at"`
	ApprovedAt      time.Time    `json:"approved_at,omitzero"`
	ExpiresAt       time.Time    `json:"expires_at"`
	CachedDecisions int          `json:"cached_decisions"`
}

// ListIntentsResult is the JSON response returned by GET /gw/v1/intents.
type ListIntentsResult struct {
	Intents []IntentView `json:"intents"`
}

// DeleteIntentResult is the JSON response returned by DELETE /gw/v1/intents/{id}.
type DeleteIntentResult struct {
	ID     string             `json:"id"`
	Status IntentDeleteStatus `json:"status"`
}

// CreateIntent submits POST /gw/v1/intents over pinned mTLS.
func (s *GatewaySession) CreateIntent(ctx context.Context, in CreateIntentInput) (CreateIntentResult, error) {
	if err := s.requireInitialized(); err != nil {
		return CreateIntentResult{}, err
	}
	if !utf8.ValidString(in.Text) {
		return CreateIntentResult{}, ErrInvalidUTF8
	}
	if len(in.Text) > MaxIntentBytes {
		return CreateIntentResult{}, fmt.Errorf("intent text exceeds %d-byte limit", MaxIntentBytes)
	}
	if strings.TrimSpace(in.Text) == "" {
		return CreateIntentResult{}, fmt.Errorf("intent text must not be empty")
	}
	var out CreateIntentResult
	if err := s.doJSONRequest(ctx, s.HTTPClient, http.MethodPost, s.Endpoint.Origin.Canonical+RouteIntents, in, maxAuthenticatedResponseBytes, &out); err != nil {
		return CreateIntentResult{}, err
	}
	return out, nil
}

// ListIntents calls GET /gw/v1/intents over pinned mTLS.
func (s *GatewaySession) ListIntents(ctx context.Context) (ListIntentsResult, error) {
	if err := s.requireInitialized(); err != nil {
		return ListIntentsResult{}, err
	}
	var out ListIntentsResult
	if err := s.doJSONRequest(ctx, s.HTTPClient, http.MethodGet, s.Endpoint.Origin.Canonical+RouteIntents, nil, maxAuthenticatedResponseBytes, &out); err != nil {
		return ListIntentsResult{}, err
	}
	return out, nil
}

// DeleteIntent calls DELETE /gw/v1/intents/{id} over pinned mTLS.
func (s *GatewaySession) DeleteIntent(ctx context.Context, intentID string) (DeleteIntentResult, error) {
	if err := s.requireInitialized(); err != nil {
		return DeleteIntentResult{}, err
	}
	intentID = strings.TrimSpace(intentID)
	if intentID == "" || strings.Contains(intentID, "/") {
		return DeleteIntentResult{}, &RemoteAPIError{Status: http.StatusNotFound, Code: errcode.IntentNotFound}
	}
	var out DeleteIntentResult
	targetURL := s.Endpoint.Origin.Canonical + RouteIntents + "/" + url.PathEscape(intentID)
	if err := s.doJSONRequest(ctx, s.HTTPClient, http.MethodDelete, targetURL, nil, maxAuthenticatedResponseBytes, &out); err != nil {
		return DeleteIntentResult{}, err
	}
	return out, nil
}
