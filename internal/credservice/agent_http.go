package credservice

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/docs"
	"github.com/rot256/agent-oidc-gateway/internal/enroll"
	"github.com/rot256/agent-oidc-gateway/internal/enrollproto"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/ghproxy/wire"
	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
	"github.com/rot256/agent-oidc-gateway/internal/requestid"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/strictjson"
)

const (
	routeCapabilities    = "/gw/v1/capabilities"
	routeDocs            = "/gw/v1/docs/"
	routeRequests        = "/gw/v1/requests"
	routePendingRequests = "/gw/v1/requests/pending"
	routeRelease         = "/gw/v1/release"
	routeSSHCert         = "/gw/v1/ssh/cert"
	maxControlBody       = 256 << 10
)

type apiProblem struct {
	Code              errcode.Code          `json:"code"`
	Message           string                `json:"message"`
	Pairs             []PairIssue           `json:"pairs,omitempty"`
	Need              []GrantNeed           `json:"need,omitempty"`
	Candidates        []awsCredentialsInput `json:"candidates,omitempty"`
	OmittedCandidates int                   `json:"omitted_candidates,omitzero"`
	ProjectTitle      string                `json:"project_title,omitzero"`
	ItemURL           string                `json:"item_url,omitzero"`
}

type requestOptions struct {
	Lifetime       string `json:"lifetime,omitzero"`
	Refresh        *bool  `json:"refresh,omitzero"`
	SourceIP       string `json:"source_ip,omitzero"`
	MaxRedemptions *int   `json:"max_redemptions,omitzero"`
}

type requestBody struct {
	Pairs    []PairInput        `json:"pairs,omitempty"`
	Intent   *CreateIntentInput `json:"intent,omitzero"`
	Defaults requestOptions     `json:"defaults,omitzero"`
}

type submission struct {
	Status            RequestState        `json:"status"`
	Pairs             []RequestPairResult `json:"pairs"`
	RequestID         string              `json:"request_id,omitempty"`
	PendingID         string              `json:"pending_id,omitempty"`
	IntentID          string              `json:"intent_id,omitempty"`
	IntentLifetime    string              `json:"intent_lifetime,omitempty"`
	IntentMaxLifetime string              `json:"intent_max_lifetime,omitempty"`
	IntentRefresh     *bool               `json:"intent_refresh,omitzero"`
	ApprovalURL       string              `json:"approval_url,omitempty"`
	// ExpiresAt is when the pending request expires undecided; set only
	// while the request is pending.
	ExpiresAt time.Time `json:"expires_at,omitzero"`
}

type sshCertRequest struct {
	PublicKey string `json:"public_key"`
}

type sshCertResponse struct {
	Certificate string    `json:"certificate"`
	ValidAfter  time.Time `json:"valid_after"`
	ValidBefore time.Time `json:"valid_before"`
}

// AgentHandler serves only Baxter's agent control routes.
func (m *Manager) AgentHandler(operations ...map[string]AgentOperation) http.Handler {
	providers := make(map[string]AgentOperation)
	for _, routes := range operations {
		for path, op := range routes {
			providers[path] = op
		}
	}
	enrollment := m.enrollment.Handler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		path := r.URL.Path
		r = gwcompat.Mark(r)
		route, method := "", http.MethodGet
		switch {
		case path == enroll.RouteEnroll || path == enroll.RouteEnrollCheck || path == enroll.RouteRenew:
			if !m.httpProducers.begin() {
				writeControlError(w, http.StatusServiceUnavailable, errcode.ShuttingDown, "Baxter is shutting down.", nil)
				return
			}
			defer m.httpProducers.end()
			enrollment.ServeHTTP(w, r)
			return
		case path == routeCapabilities:
			route = routeCapabilities
		case path == routeLogs:
			route = routeLogs
		case path == routeRequests:
			route = routeRequests
			switch r.Method {
			case http.MethodPost:
				method = http.MethodPost
			case http.MethodDelete:
				method = http.MethodDelete
			}
		case path == routeIntents:
			route = routeIntents
			if r.Method == http.MethodPost {
				method = http.MethodPost
			}
		case strings.HasPrefix(path, routeIntents+"/"):
			route, method = routeIntents+"/{id}", http.MethodDelete
		case strings.HasPrefix(path, routePendingRequests+"/"):
			route = routePendingRequests + "/{id}"
		case strings.HasPrefix(path, routeRequests+"/"):
			route = routeRequests + "/{id}"
		case strings.HasPrefix(path, routeDocs):
			route = routeDocs + "{topic}"
		case path == routeRelease:
			route, method = routeRelease, http.MethodPost
		case path == routeRawRedeem:
			route, method = routeRawRedeem, http.MethodPost
		case path == routeTokenize:
			route = routeTokenize
			switch r.Method {
			case http.MethodDelete, http.MethodGet:
				method = r.Method
			default:
				method = http.MethodPost
			}
		case strings.HasPrefix(path, routeTokenize+"/"):
			route, method = routeTokenize+"/{ref}", http.MethodDelete
		case path == routeBearers:
			route, method = routeBearers, http.MethodPost
		case strings.HasPrefix(path, routeBearers+"/"):
			route = routeBearers + "/{id}"
			if r.Method == http.MethodDelete {
				method = http.MethodDelete
			}
		case path == routeAWSCredentials:
			route, method = routeAWSCredentials, http.MethodPost
		case path == sshpolicy.RouteSignCommit || path == sshpolicy.RouteSignTag:
			route, method = path, http.MethodPost
		case path == routeSSHCert:
			route, method = routeSSHCert, http.MethodPost
		case providers[path] != nil:
			route, method = path, http.MethodPost
		default:
			writeControlError(w, http.StatusNotFound, errcode.NotFound, "Route not found.", nil)
			return
		}
		if r.Method != method {
			allow := method
			if route == routeRequests {
				allow = "GET, POST, DELETE"
			} else if route == routeIntents {
				allow = "GET, POST"
			} else if route == routeBearers+"/{id}" {
				allow = "GET, DELETE"
			} else if route == routeTokenize {
				allow = "GET, POST, DELETE"
			}
			w.Header().Set("Allow", allow)
			writeControlError(w, http.StatusMethodNotAllowed, errcode.MethodNotAllowed, "Use a method listed in the Allow header.", nil)
			return
		}
		if !m.httpProducers.begin() {
			writeOperationError(w, ErrClosed)
			return
		}
		producerDone := false
		defer func() {
			if !producerDone {
				m.httpProducers.end()
			}
		}()
		start := time.Now()
		wantFence := (route == routeRequests || route == routeIntents || route == routeSSHCert || route == routeTokenize) && r.Method == http.MethodPost
		countSubmission := (route == routeRequests || route == routeIntents) && r.Method == http.MethodPost
		identity, fence, err := m.admit(r, wantFence, countSubmission)
		// Every agent call is one operation: the grants it is authorized
		// under stay held until it has answered.
		opCtx, endOperation := WithOperation(r.Context())
		defer endOperation()
		r = r.WithContext(opCtx)
		if fence != nil {
			defer identity.core.dropRequestFence(identity.ID(), fence, countSubmission)
		}
		status := http.StatusOK
		if err != nil {
			status = writeOperationError(w, err)
		} else {
			if !identity.enrollmentExpiresAt.IsZero() {
				w.Header().Set(enrollproto.EnrollmentExpiresHeader, identity.enrollmentExpiresAt.UTC().Format(time.RFC3339Nano))
			}
			if op := providers[route]; op != nil && r.URL.RawQuery == "" {
				status = op(w, r, identity)
			} else if op != nil {
				status = writeControlError(w, http.StatusBadRequest, errcode.InvalidQuery, "Do not send query parameters to this route.", nil)
			} else {
				status = m.serveControl(w, r, identity, route, fence)
			}
		}
		// The GitHub relay records the terminal upstream outcome itself.
		// Authentication and routing refusals still use the control audit.
		if route == wire.Route && err == nil && r.URL.RawQuery == "" {
			return
		}
		args := []any{"method", r.Method, "route", route, "principal_id", identity.ID(),
			"status", status, "duration_ms", time.Since(start).Milliseconds()}
		if !hasVerifiedClientCert(r) {
			args = append(args, auditlog.Unauthenticated())
		}
		hasAudit := m.audit.enqueue(deferredAudit{level: auditInfo, event: "agent_control", args: args})
		producerDone = true
		m.httpProducers.end()
		if hasAudit {
			m.audit.drain()
		}
	})
}

// hasVerifiedClientCert reports whether r came with a client certificate that
// the TLS handshake verified against Baxter's agent CA.
func hasVerifiedClientCert(r *http.Request) bool {
	return r.TLS != nil && len(r.TLS.PeerCertificates) > 0 && len(r.TLS.VerifiedChains) > 0
}

func (m *Manager) serveControl(w http.ResponseWriter, r *http.Request, identity Identity, route string, fence *requestFence) int {
	c := identity.core
	query, err := url.ParseQuery(r.URL.RawQuery)
	badQuery := func() int {
		return writeControlError(w, http.StatusBadRequest, errcode.InvalidQuery, "Query parameters do not match this route. See /gw/v1/docs/requests.", nil)
	}
	if err != nil {
		return badQuery()
	}
	keys := []string(nil)
	if route == routeRequests+"/{id}" {
		keys = []string{"wait"}
	} else if route == routePendingRequests+"/{id}" {
		keys = []string{"generation", "wait"}
	} else if route == routeRequests && r.Method == http.MethodGet {
		keys = []string{"cursor", "limit"}
	} else if route == routeBearers+"/{id}" && r.Method == http.MethodGet {
		keys = []string{"audience", "include"}
	}
	for key, values := range query {
		if !slices.Contains(keys, key) || len(values) != 1 || values[0] == "" {
			return badQuery()
		}
	}

	switch route {
	case routeIntents:
		if r.Method == http.MethodPost {
			return c.serveCreateIntent(w, r, identity, fence)
		}
		return c.serveListIntents(w, r, identity)
	case routeIntents + "/{id}":
		return c.serveDeleteIntent(w, r, identity)
	case routeRawRedeem:
		return c.serveRawRedeem(w, r, identity)
	case routeTokenize:
		switch r.Method {
		case http.MethodDelete:
			return c.serveDeleteAllTokenize(w, r, identity)
		case http.MethodGet:
			return c.serveListTokenize(w, r, identity)
		}
		return c.serveTokenize(w, r, identity, fence)
	case routeTokenize + "/{ref}":
		return c.serveDeleteTokenize(w, r, identity)
	case routeBearers:
		return c.serveIssueBearer(w, r, identity)
	case routeBearers + "/{id}":
		if r.Method == http.MethodGet {
			include := query.Get("include")
			if include != "" && include != "value" {
				return badQuery()
			}
			return c.serveBearerStatus(w, r, identity, query.Get("audience"), include == "value")
		}
		return c.serveDeleteBearer(w, r, identity)
	case routeAWSCredentials:
		return c.serveAWSCredentials(w, r, identity)
	case sshpolicy.RouteSignCommit, sshpolicy.RouteSignTag:
		return c.serveSign(w, r, identity, route == sshpolicy.RouteSignTag)
	case routeLogs:
		return c.serveLogs(w, r, identity)
	case routeCapabilities:
		res, err := c.Capabilities(r.Context(), identity)
		if err != nil {
			return writeOperationError(w, err)
		}
		return jsonResponse(w, http.StatusOK, res)
	case routeDocs + "{topic}":
		topic := strings.TrimPrefix(r.URL.Path, routeDocs)
		body, ok := docs.Topic(topic)
		if !ok {
			return writeControlError(w, http.StatusNotFound, errcode.TopicNotFound, "Topic not found. See /gw/v1/docs/overview.", nil)
		}
		if gwcompat.Check(r.Context()) != nil {
			return gwcompat.Reject(w)
		}
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		_, _ = w.Write(body)
		return http.StatusOK
	case routeRequests:
		if r.Method == http.MethodDelete {
			res, err := c.clearPending(r.Context(), identity)
			if err != nil {
				return writeOperationError(w, err)
			}
			return jsonResponse(w, http.StatusOK, res)
		}
		if r.Method == http.MethodPost {
			var in requestBody
			if status := readBoundedControlJSON(w, r, &in, maxControlBody, true); status != 0 {
				return status
			}
			ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
			defer cancel()
			res, err := c.requestAccess(ctx, RequestAccessInput{
				Identity: identity, Pairs: in.Pairs, Intent: in.Intent, Lifetime: in.Defaults.Lifetime, Refresh: in.Defaults.Refresh,
				SourceIP: in.Defaults.SourceIP, MaxRedemptions: in.Defaults.MaxRedemptions, public: true,
			}, fence)
			if err != nil {
				return writeOperationError(w, err)
			}
			sub := submission{
				Status: res.Status, Pairs: res.Outcomes, RequestID: res.RequestID, PendingID: res.PendingID, IntentID: res.IntentID, ApprovalURL: res.ApproveURL,
			}
			if res.IntentID != "" {
				sub.IntentLifetime = res.IntentLifetime
				sub.IntentMaxLifetime = res.IntentMaxLifetime
				refresh := res.IntentRefresh
				sub.IntentRefresh = &refresh
			}
			if res.Status == RequestPending {
				sub.ExpiresAt = res.ExpiresAt.UTC()
			}
			return jsonResponse(w, http.StatusOK, sub)
		}
		limit := maxRequestPage
		if value := query.Get("limit"); value != "" {
			limit, err = strconv.Atoi(value)
			if err != nil || limit < 1 || limit > maxRequestPage {
				return badQuery()
			}
		}
		res, err := c.listRequests(r.Context(), identity, limit, query.Get("cursor"))
		if err != nil {
			return writeOperationError(w, err)
		}
		return jsonResponse(w, http.StatusOK, res)
	case routePendingRequests + "/{id}":
		id := strings.TrimPrefix(r.URL.Path, routePendingRequests+"/")
		if !requestid.Valid(id) {
			return writeOperationError(w, ErrRequestNotFound)
		}
		generation := query.Get("generation")
		if !validHandle(generation) {
			return badQuery()
		}
		var wait time.Duration
		if value := query.Get("wait"); value != "" {
			sec, err := strconv.Atoi(value)
			if err != nil || sec < 0 || sec > int(maxRequestWait/time.Second) {
				return badQuery()
			}
			wait = time.Duration(sec) * time.Second
		}
		if wait > 0 {
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(wait + 10*time.Second))
		}
		res, err := c.pendingStatus(r.Context(), identity, id, generation, wait)
		if err != nil {
			return writeOperationError(w, err)
		}
		return jsonResponse(w, http.StatusOK, res)
	case routeRequests + "/{id}":
		id := strings.TrimPrefix(r.URL.Path, routeRequests+"/")
		if !requestid.Valid(id) {
			return writeOperationError(w, ErrRequestNotFound)
		}
		var wait time.Duration
		if value := query.Get("wait"); value != "" {
			sec, err := strconv.Atoi(value)
			if err != nil || sec < 0 || sec > int(maxRequestWait/time.Second) {
				return badQuery()
			}
			wait = time.Duration(sec) * time.Second
		}
		if wait > 0 {
			// Only the long-poll route needs more than the listener's ordinary
			// write deadline. Leave time to send the response after waiting.
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(wait + 10*time.Second))
		}
		res, err := c.requestStatus(r.Context(), identity, id, wait)
		if err != nil {
			return writeOperationError(w, err)
		}
		return jsonResponse(w, http.StatusOK, res)
	case routeRelease:
		var in releaseInput
		if status := readControlJSON(w, r, &in); status != 0 {
			return status
		}
		res, err := c.release(r.Context(), identity, in)
		if err != nil {
			return writeOperationError(w, err)
		}
		return jsonResponse(w, http.StatusOK, res)
	case routeSSHCert:
		var in sshCertRequest
		if status := readControlJSON(w, r, &in); status != 0 {
			return status
		}
		res, err := c.issueSSHCertificate(r.Context(), identity, in.PublicKey, fence)
		if err != nil {
			return writeOperationError(w, err)
		}
		return jsonResponse(w, http.StatusOK, sshCertResponse{
			Certificate: res.Certificate,
			ValidAfter:  res.ValidAfter,
			ValidBefore: res.ValidBefore,
		})
	}
	panic("unregistered control route")
}

func readControlJSON(w http.ResponseWriter, r *http.Request, out any) int {
	return readBoundedControlJSON(w, r, out, maxControlBody, false)
}

func readBoundedControlJSON(w http.ResponseWriter, r *http.Request, out any, maxBytes int64, rejectNull bool) int {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBytes))
	defer clear(raw[:cap(raw)])
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return writeControlError(w, http.StatusRequestEntityTooLarge, errcode.BodyTooLarge, "Request body exceeds "+strconv.FormatInt(maxBytes>>10, 10)+" KiB.", nil)
	}
	trimmed := strictjson.TrimWhitespace(raw)
	if err != nil || len(trimmed) == 0 || trimmed[0] != '{' ||
		strictjson.Unmarshal(trimmed, out, jsonv2.RejectUnknownMembers(true)) != nil {
		return writeControlError(w, http.StatusBadRequest, errcode.InvalidJSON, "Send one JSON object with the fields documented for this route.", nil)
	}
	if rejectNull && hasExplicitJSONNull(trimmed) {
		return writeControlError(w, http.StatusBadRequest, errcode.InvalidJSON, "Omit unused optional fields instead of sending null.", nil)
	}
	return 0
}

// Scan the validated envelope for null tokens, not the text of string values.
// A null limit or pin must never turn into an omitted limit or pin.
func hasExplicitJSONNull(raw []byte) bool {
	if !bytes.Contains(raw, []byte("null")) {
		return false
	}
	d := jsontext.NewDecoder(bytes.NewReader(raw))
	for {
		token, err := d.ReadToken()
		if err != nil {
			return false
		}
		if token.Kind() == jsontext.KindNull {
			return true
		}
	}
}

func jsonResponse(w http.ResponseWriter, status int, value any) int {
	body, err := strictjson.Marshal(value)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, errcode.Body(errcode.InternalError, "Baxter could not encode this response.")+"\n")
		return http.StatusInternalServerError
	}
	body = append(body, '\n')
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
	return status
}

func writeControlError(w http.ResponseWriter, status int, code errcode.Code, message string, pairs []PairIssue) int {
	return writeControlProblem(w, status, apiProblem{Code: code, Message: message, Pairs: pairs})
}

func writeControlProblem(w http.ResponseWriter, status int, problem apiProblem) int {
	if problem.Code.String() != "" {
		w.Header().Set(wire.ErrorHeader, problem.Code.String())
	}
	return jsonResponse(w, status, struct {
		Error apiProblem `json:"error"`
	}{problem})
}

func writeOperationError(w http.ResponseWriter, err error) int {
	var auth *enroll.APIError
	var batch *batchError
	var intentErr *intentValidationError
	var repoChanged *RepositoryIdentityChangedError
	var autoRL *AutoDecideRateLimitError
	switch {
	case errors.Is(err, gwcompat.ErrUpgradeRequired):
		return gwcompat.Reject(w)
	case errors.As(err, &intentErr):
		return writeControlError(w, intentErr.status, intentErr.code, intentErr.message, nil)
	case errors.As(err, &auth):
		if auth.RetryAfter > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(auth.RetryAfter))
		}
		return writeControlError(w, auth.Status, auth.Code, auth.Message, nil)
	case errors.As(err, &batch):
		// The batch's status is its most actionable refusal: invalid
		// input, then an upstream rate limit (retry after its wait), then
		// an unavailable upstream, then policy.
		status, code := http.StatusForbidden, errcode.PermissionDenied
		for _, issue := range batch.issues {
			switch issue.Code {
			case errcode.RateLimited:
				if status != http.StatusBadRequest {
					status, code = http.StatusTooManyRequests, errcode.RateLimited
				}
			case errcode.UpstreamUnavailable:
				if status != http.StatusBadRequest && status != http.StatusTooManyRequests {
					status, code = http.StatusBadGateway, errcode.UpstreamUnavailable
				}
			case errcode.UpstreamForbidden:
				if status == http.StatusForbidden {
					code = errcode.UpstreamForbidden
				}
			case errcode.PermissionDenied, errcode.NoBatchApprover:
			default:
				status, code = http.StatusBadRequest, errcode.InvalidPairs
			}
		}
		if status == http.StatusTooManyRequests && batch.retryAfter > 0 {
			w.Header().Set("Retry-After", strconv.FormatInt(int64((batch.retryAfter+time.Second-1)/time.Second), 10))
		}
		slices.SortStableFunc(batch.issues, func(a, b PairIssue) int { return cmp.Compare(a.Index, b.Index) })
		return writeControlError(w, status, code, batch.Error(), batch.issues)
	case errors.Is(err, ErrLocked):
		return writeControlError(w, http.StatusServiceUnavailable, errcode.Locked, "Baxter is locked.", nil)
	case errors.Is(err, ErrStoreFenced):
		return writeControlError(w, http.StatusServiceUnavailable, errcode.StoreFenced, "The namespace store is fenced pending operator verification.", nil)
	case errors.Is(err, ErrClosed):
		return writeControlError(w, http.StatusServiceUnavailable, errcode.ShuttingDown, "Baxter is shutting down.", nil)
	case errors.Is(err, errCertificateValidity):
		return writeControlError(w, http.StatusUnauthorized, errcode.CertificateExpired, "The client certificate is outside its validity period.", nil)
	case errors.Is(err, ErrInvalidSession):
		return writeControlError(w, http.StatusForbidden, errcode.IdentityInactive, "This identity no longer has access.", nil)
	case errors.Is(err, errPendingGone):
		return writeControlError(w, http.StatusGone, errcode.PendingRequestGone, "This pending request is no longer available. Run \"bx wait\" to check the latest request.", nil)
	case errors.Is(err, ErrRequestNotFound):
		return writeControlError(w, http.StatusNotFound, errcode.RequestNotFound, "Request not found.", nil)
	case errors.Is(err, ErrGrantNotFound):
		return writeControlError(w, http.StatusNotFound, errcode.GrantNotFound, "No live grant matches that ID.", nil)
	case errors.As(err, &repoChanged) && repoChanged.Pending:
		return writeControlError(w, http.StatusConflict, errcode.PendingRepoChanged,
			"A GitHub repository's identity changed since the pending request named it. Clear the pending request with \"bx clear\", then run \"bx add\" again.", nil)
	case errors.As(err, &repoChanged):
		return writeControlError(w, http.StatusConflict, errcode.RepositoryIdentityChanged,
			"A GitHub repository's identity changed since it was bound to a live grant. Release the matching grants with \"bx rm\", then run \"bx add\" again.", nil)
	case errors.Is(err, errOperationFenced), errors.Is(err, ErrConfigChanged):
		return writeControlError(w, http.StatusConflict, errcode.AccessChanged, "Access changed during the request. Check capabilities and try again.", nil)
	case errors.Is(err, errPollLimit):
		return writeControlError(w, http.StatusTooManyRequests, errcode.LimitReached, "Two status calls are already waiting for this identity. Wait for one to finish.", nil)
	case errors.Is(err, errLogsReadLimit):
		return writeControlError(w, http.StatusTooManyRequests, errcode.LimitReached, "This identity is already reading Baxter log. Wait for that transfer to finish.", nil)
	case errors.Is(err, errSubmissionLimit):
		return writeControlError(w, http.StatusTooManyRequests, errcode.LimitReached, "This identity already has four submissions in progress. Try again when one finishes.", nil)
	case errors.As(err, &autoRL):
		w.Header().Set("Retry-After", strconv.Itoa(autoRL.RetryAfterSeconds()))
		return writeControlError(w, http.StatusTooManyRequests, errcode.LimitReached, autoRL.Error(), nil)
	case errors.Is(err, ErrStandingLimit):
		return writeControlError(w, http.StatusTooManyRequests, errcode.LimitReached, "Standing access limit reached: all 512 of this identity's standing access records are in use by running operations or bearers. Try again when one ends.", nil)
	case errors.Is(err, errLiveGrantLimit):
		return writeControlError(w, http.StatusTooManyRequests, errcode.LimitReached, "This identity has too many live grants. Release unused grants and try again.", nil)
	case errors.Is(err, ErrActiveIdentityLimit):
		return writeControlError(w, http.StatusTooManyRequests, errcode.LimitReached, "This client has too many active identities. Release unused access and try again.", nil)
	case errors.Is(err, errEmptyRequest):
		return writeControlError(w, http.StatusBadRequest, errcode.InvalidRequest, "Submit at least one pair.", nil)
	case errors.Is(err, errCursor):
		return writeControlError(w, http.StatusBadRequest, errcode.InvalidRequest, "Use the next_cursor returned by the previous page.", nil)
	case errors.Is(err, errSelector):
		return writeControlError(w, http.StatusBadRequest, errcode.InvalidRequest, "Use exactly one of all, grant_ids, or pairs.", nil)
	case errors.Is(err, errReleaseID):
		return writeControlError(w, http.StatusBadRequest, errcode.InvalidRequest, "Use full grant IDs from live_grants.", nil)
	case errors.Is(err, errReleaseLimit):
		return writeControlError(w, http.StatusBadRequest, errcode.InvalidRequest, "Submit at most 128 release selectors.", nil)
	case errors.Is(err, errInvalidDefaultLifetime):
		return writeControlError(w, http.StatusBadRequest, errcode.InvalidRequest, "Use default, never, or a positive duration up to 365d for defaults.lifetime.", nil)
	case errors.Is(err, errInvalidDefaultRedemptions):
		return writeControlError(w, http.StatusBadRequest, errcode.InvalidRequest, "Use a positive integer up to 2147483647 for defaults.max_redemptions.", nil)
	case errors.Is(err, errInvalidDefaultIP):
		return writeControlError(w, http.StatusBadRequest, errcode.InvalidRequest, "Use a single public IP address for defaults.source_ip.", nil)
	case errors.Is(err, sshpolicy.ErrSSHNotConfigured):
		return writeControlError(w, http.StatusNotFound, errcode.SSHNotConfigured, "SSH is not configured on this Baxter.", nil)
	case errors.Is(err, sshpolicy.ErrInvalidPublicKey):
		return writeControlError(w, http.StatusBadRequest, errcode.InvalidPublicKey, "Send one OpenSSH public key in authorized_keys format.", nil)
	case errors.Is(err, ErrTooManyPairs):
		return writeControlError(w, http.StatusBadRequest, errcode.TooManyPairs, "Submit at most 128 pairs in a batch.", nil)
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return writeControlError(w, http.StatusBadGateway, errcode.RequestInterrupted, "Baxter could not finish checking this request.", nil)
	default:
		return writeControlError(w, http.StatusInternalServerError, errcode.InternalError, "Baxter could not complete this request.", nil)
	}
}
