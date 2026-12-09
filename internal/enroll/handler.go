package enroll

import (
	"bytes"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/enrollproto"
	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
	"github.com/rot256/agent-oidc-gateway/internal/namestore"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

const (
	// RouteEnroll is the bootstrap enrollment endpoint.
	RouteEnroll = enrollproto.RouteEnroll
	// RouteEnrollCheck is the nonallocating bootstrap issuer check endpoint.
	RouteEnrollCheck = enrollproto.RouteEnrollCheck
	// RouteRenew is the mTLS-only leaf renewal endpoint.
	RouteRenew = enrollproto.RouteRenew

	maxEnrollBodyBytes = 64 << 10
	maxCheckBodyBytes  = 16 << 10
	maxRenewBodyBytes  = 4 << 10
)

// Type aliases keep internal/enroll source-compatible while sharing wire
// definitions with internal/gwclient via internal/enrollproto.
type (
	EnrollRequest  = enrollproto.EnrollRequest
	EnrollResponse = enrollproto.EnrollResponse
	CheckRequest   = enrollproto.CheckRequest
	CheckResponse  = enrollproto.CheckResponse
	RenewRequest   = enrollproto.RenewRequest
	RenewResponse  = enrollproto.RenewResponse
)

type errorEnvelope struct {
	Error errorBody `json:"error"`
}

type errorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Handler returns an http.Handler serving /gw/v1/enroll, /gw/v1/enroll/check,
// and /gw/v1/renew.
func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(RouteEnroll, s.ServeEnroll)
	mux.HandleFunc(RouteEnrollCheck, s.ServeEnrollCheck)
	mux.HandleFunc(RouteRenew, s.ServeRenew)
	return mux
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

var upgradeRequired = &APIError{Status: http.StatusUpgradeRequired, Code: "upgrade_required"}

func writeAPIError(w http.ResponseWriter, apiErr *APIError) {
	if apiErr == upgradeRequired {
		gwcompat.Reject(w)
		return
	}
	if apiErr.RetryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(apiErr.RetryAfter))
	}
	writeJSON(w, apiErr.Status, errorEnvelope{
		Error: errorBody{
			Code:    apiErr.Code,
			Message: apiErr.Message,
		},
	})
}

func decodeStrictJSON(r *http.Request, maxBytes int64, dst any, allowEmpty bool) *APIError {
	if r.Body == nil {
		if allowEmpty {
			return nil
		}
		return &APIError{Status: http.StatusBadRequest, Code: "invalid_json", Message: "request body is required"}
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxBytes+1))
	if err != nil {
		return &APIError{Status: http.StatusBadRequest, Code: "invalid_json", Message: "failed to read request body"}
	}
	if int64(len(raw)) > maxBytes {
		return &APIError{Status: http.StatusRequestEntityTooLarge, Code: "body_too_large", Message: "request body exceeds size limit"}
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		if allowEmpty {
			return nil
		}
		return &APIError{Status: http.StatusBadRequest, Code: "invalid_json", Message: "request body is required"}
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return &APIError{Status: http.StatusBadRequest, Code: "invalid_json", Message: "malformed JSON request"}
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return &APIError{Status: http.StatusBadRequest, Code: "invalid_json", Message: "unexpected trailing JSON data"}
	}
	return nil
}

func extractBearerToken(r *http.Request) (string, bool) {
	auth := r.Header.Get("Authorization")
	if len(auth) <= len("Bearer ") {
		return "", false
	}
	if !strings.EqualFold(auth[:len("Bearer ")], "Bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(auth[len("Bearer "):])
	if tok == "" {
		return "", false
	}
	return tok, true
}

func (s *Service) logOutcome(method, route, client, principalID, outcome string, start time.Time) {
	args := []any{
		"method", method,
		"route", route,
		"client", client,
		"principal_id", principalID,
		"outcome", outcome,
		"duration_ms", time.Since(start).Milliseconds(),
	}
	if s.auditEnqueue != nil {
		s.auditEnqueue(slog.LevelInfo, "gw_control_request", args...)
		if s.auditDrain != nil {
			s.auditDrain()
		}
		return
	}
	s.log.Info("gw_control_request", args...)
}

// logOutcomeLocked enqueues a state-changing outcome at publication while s.mu
// is held and defers any sink drain until after s.mu is released.
func (s *Service) logOutcomeLocked(method, route, client, principalID, outcome string, start time.Time) {
	args := []any{
		"method", method,
		"route", route,
		"client", client,
		"principal_id", principalID,
		"outcome", outcome,
		"duration_ms", time.Since(start).Milliseconds(),
	}
	if s.auditEnqueue != nil {
		s.auditEnqueue(slog.LevelInfo, "gw_control_request", args...)
		if s.auditDrain != nil {
			s.postUnlock = append(s.postUnlock, s.auditDrain)
		}
		return
	}
	s.postUnlock = append(s.postUnlock, func() {
		s.log.Info("gw_control_request", args...)
	})
}

// ServeEnroll handles POST /gw/v1/enroll.
func (s *Service) ServeEnroll(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	r = gwcompat.Mark(r)
	if r.Method != http.MethodPost {
		writeAPIError(w, &APIError{Status: http.StatusMethodNotAllowed, Code: "method_not_allowed", Message: "POST is required"})
		return
	}
	if apiErr := s.availabilityError(); apiErr != nil {
		s.logOutcome(r.Method, RouteEnroll, "", "", apiErr.Code, start)
		writeAPIError(w, apiErr)
		return
	}
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		s.logOutcome(r.Method, RouteEnroll, "", "", "client_cert_forbidden", start)
		writeAPIError(w, &APIError{Status: http.StatusBadRequest, Code: "client_cert_forbidden", Message: "bootstrap enrollment must not present a client certificate"})
		return
	}
	token, ok := extractBearerToken(r)
	if !ok {
		if apiErr := s.availabilityError(); apiErr != nil {
			s.logOutcome(r.Method, RouteEnroll, "", "", apiErr.Code, start)
			writeAPIError(w, apiErr)
			return
		}
		s.logOutcome(r.Method, RouteEnroll, "", "", "unauthorized", start)
		writeAPIError(w, &APIError{Status: http.StatusUnauthorized, Code: "unauthorized", Message: "bootstrap bearer token is required"})
		return
	}

	// Fast admission check (lock, bearer auth, per-client admission rate limit)
	// before doing body I/O or CSR verification.
	var (
		client     string
		startEpoch uint64
		admitErr   *APIError
	)
	s.mu.Lock()
	switch {
	case s.isClosing():
		admitErr = &APIError{Status: http.StatusServiceUnavailable, Code: "shutting_down", Message: "gateway is shutting down"}
	case s.fencedLocked():
		admitErr = &APIError{Status: http.StatusServiceUnavailable, Code: "store_fenced", Message: "namespace store is fenced pending operator verification"}
	case s.state.locked:
		admitErr = &APIError{Status: http.StatusServiceUnavailable, Code: "locked", Message: "gateway is locked"}
	default:
		var authOK bool
		client, authOK = config.AuthenticateClientMap(s.state.clients, token)
		if !authOK {
			admitErr = &APIError{Status: http.StatusUnauthorized, Code: "unauthorized", Message: "invalid bootstrap bearer token"}
		} else {
			startEpoch = s.state.epoch
			current := gwcompat.Check(r.Context()) == nil
			if allowed, retryAfter := s.allowEnrollRateLocked(client, s.state.enrollRateLimit, s.now().UTC(), current); !allowed {
				admitErr = &APIError{Status: http.StatusTooManyRequests, Code: "rate_limited", Message: "enrollment rate limit exceeded", RetryAfter: retryAfter}
			} else if !current {
				admitErr = upgradeRequired
			}
		}
	}
	s.unlock()
	if admitErr != nil {
		s.logOutcome(r.Method, RouteEnroll, client, "", admitErr.Code, start)
		writeAPIError(w, admitErr)
		return
	}

	// Body decoding, CSR verification, and randomness generation outside s.mu.
	var req EnrollRequest
	if apiErr := decodeStrictJSON(r, maxEnrollBodyBytes, &req, false); apiErr != nil {
		s.logOutcome(r.Method, RouteEnroll, client, "", apiErr.Code, start)
		writeAPIError(w, apiErr)
		return
	}
	canonOrigin, err := tlsutil.CanonicalizeOrigin(req.Origin)
	if err != nil {
		s.logOutcome(r.Method, RouteEnroll, client, "", "invalid_origin", start)
		writeAPIError(w, &APIError{Status: http.StatusBadRequest, Code: "invalid_origin", Message: "invalid canonical origin"})
		return
	}
	if req.ExpectedIssuerSPKI != "" {
		if _, err := agentpki.ValidateSPKIDigest(req.ExpectedIssuerSPKI); err != nil {
			s.logOutcome(r.Method, RouteEnroll, client, "", "invalid_issuer_spki", start)
			writeAPIError(w, &APIError{Status: http.StatusBadRequest, Code: "invalid_issuer_spki", Message: "malformed expected_issuer_spki digest"})
			return
		}
	}
	if err := agentpki.ValidateSlug(req.Slug); err != nil {
		s.logOutcome(r.Method, RouteEnroll, client, "", "invalid_slug", start)
		writeAPIError(w, &APIError{
			Status:  http.StatusBadRequest,
			Code:    "invalid_slug",
			Message: "invalid workspace slug (" + agentpki.SlugFormatHint + ")",
		})
		return
	}
	pubKey, err := agentpki.ParseAndVerifyCSR([]byte(req.CSR))
	if err != nil {
		s.logOutcome(r.Method, RouteEnroll, client, "", "invalid_csr", start)
		writeAPIError(w, &APIError{Status: http.StatusBadRequest, Code: "invalid_csr", Message: "invalid ML-DSA-65 CSR"})
		return
	}
	rawLeafSPKI, err := x509.MarshalPKIXPublicKey(pubKey)
	if err != nil {
		s.logOutcome(r.Method, RouteEnroll, client, "", "invalid_csr", start)
		writeAPIError(w, &APIError{Status: http.StatusBadRequest, Code: "invalid_csr", Message: "failed to encode CSR public key"})
		return
	}
	leafSPKIDigest := agentpki.SPKIDigest(rawLeafSPKI)

	nonce, err := agentpki.RandomNonce()
	if err != nil {
		s.logOutcome(r.Method, RouteEnroll, client, "", "internal_error", start)
		writeAPIError(w, &APIError{Status: http.StatusInternalServerError, Code: "internal_error", Message: "failed to generate enrollment nonce"})
		return
	}
	serialBig, err := agentpki.RandomSerial128()
	if err != nil {
		s.logOutcome(r.Method, RouteEnroll, client, "", "internal_error", start)
		writeAPIError(w, &APIError{Status: http.StatusInternalServerError, Code: "internal_error", Message: "failed to generate certificate serial"})
		return
	}

	if s.afterEnrollDecodeHook != nil {
		s.afterEnrollDecodeHook(r.Context())
	}

	// Single serialized critical section under s.mu covering precondition
	// verification, durable reservation, signing, and post-persistence validity
	// checks immediately before publishing the response.
	var (
		resp        EnrollResponse
		principalID string
		apiErr      *APIError
	)
	func() {
		s.mu.Lock()
		defer s.unlock()

		if s.isClosing() {
			apiErr = &APIError{Status: http.StatusServiceUnavailable, Code: "shutting_down", Message: "gateway is shutting down"}
			return
		}
		if s.fencedLocked() {
			apiErr = &APIError{Status: http.StatusServiceUnavailable, Code: "store_fenced", Message: "namespace store is fenced pending operator verification"}
			return
		}
		if s.state.locked {
			apiErr = &APIError{Status: http.StatusServiceUnavailable, Code: "locked", Message: "gateway locked before enrollment completed"}
			return
		}
		if s.state.epoch != startEpoch {
			apiErr = &APIError{Status: http.StatusConflict, Code: "config_changed", Message: "gateway configuration changed during enrollment"}
			return
		}
		if s.state.advertisedOrigin != "" && canonOrigin.Canonical != s.state.advertisedOrigin {
			apiErr = &APIError{Status: http.StatusBadRequest, Code: "origin_mismatch", Message: "request origin does not match gateway origin"}
			return
		}
		if s.state.ca == nil {
			apiErr = &APIError{Status: http.StatusServiceUnavailable, Code: "issuer_unavailable", Message: "client CA is not configured"}
			return
		}
		if req.ExpectedIssuerSPKI != "" && !agentpki.EqualSPKIDigest(req.ExpectedIssuerSPKI, s.state.ca.SPKIDigest) {
			apiErr = &APIError{Status: http.StatusConflict, Code: "issuer_mismatch", Message: "current client issuer SPKI does not match expected_issuer_spki"}
			return
		}
		if s.store == nil {
			apiErr = &APIError{Status: http.StatusServiceUnavailable, Code: "store_unavailable", Message: "namespace store is not available"}
			return
		}
		if s.fencedLocked() {
			apiErr = &APIError{Status: http.StatusServiceUnavailable, Code: "store_fenced", Message: "namespace store is fenced pending operator verification"}
			return
		}

		now := s.now().UTC()
		if err := agentpki.ValidateCAForIssuance(s.state.ca, now); err != nil {
			apiErr = &APIError{Status: http.StatusServiceUnavailable, Code: "issuer_unavailable", Message: "client CA is outside its validity window"}
			return
		}
		if !namestore.IsValidUnixNano(now) {
			apiErr = &APIError{Status: http.StatusServiceUnavailable, Code: "clock_not_advanced", Message: "gateway clock is not valid for enrollment"}
			return
		}
		nb, na, enrollmentExpiresAt, err := agentpki.ComputeLeafValidity(now, now.UnixNano(), s.state.certLifetime, s.state.maxIdentityAge, s.state.ca.Cert.NotAfter)
		if err != nil {
			apiErr = &APIError{Status: http.StatusServiceUnavailable, Code: "issuer_unavailable", Message: "cannot construct valid leaf lifetime"}
			return
		}
		if s.isClosing() {
			apiErr = &APIError{Status: http.StatusServiceUnavailable, Code: "shutting_down", Message: "gateway is shutting down"}
			return
		}

		res, err := s.store.Reserve(namestore.ReserveParams{
			Client:         client,
			Slug:           req.Slug,
			LeafSPKI:       leafSPKIDigest,
			IssuerSPKI:     s.state.ca.SPKIDigest,
			Nonce:          nonce,
			MaxIdentityAge: s.state.maxIdentityAge,
		}, func() time.Time { return now })
		if err != nil {
			s.handleWriteFailureLocked(err)
			apiErr = mapReserveError(err)
			return
		}

		enrolledAt := time.Unix(0, res.EnrolledAtUnixNano).UTC()
		leafPEM, leafCert, err := agentpki.IssueLeaf(s.state.ca, agentpki.LeafParams{
			Name:      res.Name,
			PublicKey: pubKey,
			Serial:    serialBig,
			NotBefore: nb,
			NotAfter:  na,
		})
		if err != nil {
			apiErr = &APIError{Status: http.StatusInternalServerError, Code: "signing_failed", Message: "failed to issue client certificate"}
			return
		}
		principal, err := agentpki.VerifyLeafIdentity(leafCert, s.state.ca.Cert, agentpki.IdentityClaims{
			Name:               res.Name,
			Client:             client,
			EnrolledAtUnixNano: res.EnrolledAtUnixNano,
			Nonce:              nonce,
			LeafSPKIDigest:     leafSPKIDigest,
			IssuerSPKIDigest:   s.state.ca.SPKIDigest,
		}, enrolledAt)
		if err != nil {
			apiErr = &APIError{Status: http.StatusInternalServerError, Code: "signing_failed", Message: "issued leaf failed identity verification"}
			return
		}
		principalID = principal.ID()

		if s.afterPersistHook != nil {
			s.afterPersistHook(r.Context())
		}

		// Final post-persistence validity checks at fresh publication time.
		pubNow := s.now().UTC()
		switch {
		case s.isClosing():
			apiErr = &APIError{Status: http.StatusServiceUnavailable, Code: "shutting_down", Message: "gateway is shutting down"}
			return
		case s.fencedLocked():
			apiErr = &APIError{Status: http.StatusServiceUnavailable, Code: "store_fenced", Message: "namespace store is fenced"}
			return
		case agentpki.ValidateCAForIssuance(s.state.ca, pubNow) != nil:
			apiErr = &APIError{Status: http.StatusServiceUnavailable, Code: "issuer_unavailable", Message: "client CA is no longer valid at publication"}
			return
		case pubNow.Before(leafCert.NotBefore) || !pubNow.Before(leafCert.NotAfter) || !pubNow.Before(enrollmentExpiresAt):
			apiErr = &APIError{Status: http.StatusServiceUnavailable, Code: "certificate_expired", Message: "issued certificate expired before publication"}
			return
		}

		resp = EnrollResponse{
			Origin:              canonOrigin.Canonical,
			Name:                principal.Name(),
			Client:              principal.Client(),
			PrincipalID:         principal.ID(),
			Nonce:               hex.EncodeToString(nonce[:]),
			Certificate:         string(leafPEM),
			IssuerCert:          string(s.state.ca.CertPEM),
			IssuerSPKI:          s.state.ca.SPKIDigest,
			EnrolledAt:          enrolledAt.Format(time.RFC3339Nano),
			NotBefore:           principal.NotBefore().Format(time.RFC3339Nano),
			NotAfter:            principal.NotAfter().Format(time.RFC3339Nano),
			EnrollmentExpiresAt: enrollmentExpiresAt.Format(time.RFC3339Nano),
		}
		s.logOutcomeLocked(r.Method, RouteEnroll, client, principalID, "ok", start)
	}()

	if apiErr != nil {
		s.logOutcome(r.Method, RouteEnroll, client, principalID, apiErr.Code, start)
		writeAPIError(w, apiErr)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func mapReserveError(err error) *APIError {
	switch {
	case errors.Is(err, namestore.ErrFenced):
		return &APIError{Status: http.StatusServiceUnavailable, Code: "store_fenced", Message: "namespace store is fenced pending operator verification"}
	case errors.Is(err, namestore.ErrWriteRefused):
		return &APIError{Status: http.StatusServiceUnavailable, Code: "store_unavailable", Message: "namespace store refused write before mutation"}
	case errors.Is(err, namestore.ErrClientRemoved):
		return &APIError{Status: http.StatusForbidden, Code: "client_disabled", Message: "client is disabled"}
	case errors.Is(err, namestore.ErrCutoffActive):
		return &APIError{Status: http.StatusForbidden, Code: "cutoff_active", Message: "gateway clock has not passed client cutoff"}
	case errors.Is(err, namestore.ErrClockNotAdvanced), errors.Is(err, namestore.ErrClockOutOfRange):
		return &APIError{Status: http.StatusServiceUnavailable, Code: "clock_not_advanced", Message: "gateway clock is not valid for enrollment"}
	case errors.Is(err, namestore.ErrClientEnrollmentCap):
		return &APIError{Status: http.StatusConflict, Code: "quota_exceeded", Message: "client active enrollment cap reached; wait for old enrollments to expire or ask the gateway owner to advance a client cutoff"}
	case errors.Is(err, namestore.ErrClientLifetimeSlugCap):
		return &APIError{Status: http.StatusConflict, Code: "lifetime_slug_quota_exceeded", Message: "client lifetime workspace slug cap reached; reuse an existing slug with --name"}
	case errors.Is(err, namestore.ErrClientSlugCap):
		return &APIError{Status: http.StatusConflict, Code: "quota_exceeded", Message: "client live workspace slug limit reached; reuse a stable slug with --name or wait for old enrollments to expire"}
	case errors.Is(err, namestore.ErrSnapshotTooLarge):
		return &APIError{Status: http.StatusConflict, Code: "quota_exceeded", Message: "namespace enrollment capacity reached; wait for old enrollments to expire or ask the gateway owner to advance a client cutoff"}
	case errors.Is(err, namestore.ErrNamespaceSlugCap), errors.Is(err, namestore.ErrSlugExhausted):
		return &APIError{Status: http.StatusConflict, Code: "quota_exceeded", Message: "name allocation quota exceeded"}
	default:
		return &APIError{Status: http.StatusInternalServerError, Code: "reservation_failed", Message: "name reservation failed"}
	}
}

// ServeEnrollCheck handles POST /gw/v1/enroll/check (rate-limited,
// nonallocating bootstrap check returning canonical origin, client, and current
// client issuer SPKI digest).
func (s *Service) ServeEnrollCheck(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	r = gwcompat.Mark(r)
	if r.Method != http.MethodPost {
		writeAPIError(w, &APIError{Status: http.StatusMethodNotAllowed, Code: "method_not_allowed", Message: "POST is required"})
		return
	}
	if apiErr := s.availabilityError(); apiErr != nil {
		s.logOutcome(r.Method, RouteEnrollCheck, "", "", apiErr.Code, start)
		writeAPIError(w, apiErr)
		return
	}
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		s.logOutcome(r.Method, RouteEnrollCheck, "", "", "client_cert_forbidden", start)
		writeAPIError(w, &APIError{Status: http.StatusBadRequest, Code: "client_cert_forbidden", Message: "bootstrap check must not present a client certificate"})
		return
	}
	token, ok := extractBearerToken(r)
	if !ok {
		if apiErr := s.availabilityError(); apiErr != nil {
			s.logOutcome(r.Method, RouteEnrollCheck, "", "", apiErr.Code, start)
			writeAPIError(w, apiErr)
			return
		}
		s.logOutcome(r.Method, RouteEnrollCheck, "", "", "unauthorized", start)
		writeAPIError(w, &APIError{Status: http.StatusUnauthorized, Code: "unauthorized", Message: "bootstrap bearer token is required"})
		return
	}

	var (
		client     string
		startEpoch uint64
		admitErr   *APIError
	)
	s.mu.Lock()
	switch {
	case s.isClosing():
		admitErr = &APIError{Status: http.StatusServiceUnavailable, Code: "shutting_down", Message: "gateway is shutting down"}
	case s.fencedLocked():
		admitErr = &APIError{Status: http.StatusServiceUnavailable, Code: "store_fenced", Message: "namespace store is fenced pending operator verification"}
	case s.state.locked:
		admitErr = &APIError{Status: http.StatusServiceUnavailable, Code: "locked", Message: "gateway is locked"}
	default:
		var authOK bool
		client, authOK = config.AuthenticateClientMap(s.state.clients, token)
		if !authOK {
			admitErr = &APIError{Status: http.StatusUnauthorized, Code: "unauthorized", Message: "invalid bootstrap bearer token"}
		} else {
			startEpoch = s.state.epoch
			current := gwcompat.Check(r.Context()) == nil
			if allowed, retryAfter := s.allowEnrollRateLocked(client, s.state.enrollRateLimit, s.now().UTC(), current); !allowed {
				admitErr = &APIError{Status: http.StatusTooManyRequests, Code: "rate_limited", Message: "admission rate limit exceeded", RetryAfter: retryAfter}
			} else if !current {
				admitErr = upgradeRequired
			}
		}
	}
	s.unlock()
	if admitErr != nil {
		s.logOutcome(r.Method, RouteEnrollCheck, client, "", admitErr.Code, start)
		writeAPIError(w, admitErr)
		return
	}

	var req CheckRequest
	if apiErr := decodeStrictJSON(r, maxCheckBodyBytes, &req, false); apiErr != nil {
		s.logOutcome(r.Method, RouteEnrollCheck, client, "", apiErr.Code, start)
		writeAPIError(w, apiErr)
		return
	}
	canonOrigin, err := tlsutil.CanonicalizeOrigin(req.Origin)
	if err != nil {
		s.logOutcome(r.Method, RouteEnrollCheck, client, "", "invalid_origin", start)
		writeAPIError(w, &APIError{Status: http.StatusBadRequest, Code: "invalid_origin", Message: "invalid canonical origin"})
		return
	}

	if s.afterCheckDecodeHook != nil {
		s.afterCheckDecodeHook(r.Context())
	}

	var (
		pubErr     *APIError
		issuerSPKI string
	)
	s.mu.Lock()
	switch {
	case s.isClosing():
		pubErr = &APIError{Status: http.StatusServiceUnavailable, Code: "shutting_down", Message: "gateway is shutting down"}
	case s.fencedLocked():
		pubErr = &APIError{Status: http.StatusServiceUnavailable, Code: "store_fenced", Message: "namespace store is fenced pending operator verification"}
	case s.state.locked:
		pubErr = &APIError{Status: http.StatusServiceUnavailable, Code: "locked", Message: "gateway is locked"}
	case s.state.epoch != startEpoch:
		pubErr = &APIError{Status: http.StatusConflict, Code: "config_changed", Message: "gateway configuration changed during bootstrap check"}
	case s.state.advertisedOrigin != "" && canonOrigin.Canonical != s.state.advertisedOrigin:
		pubErr = &APIError{Status: http.StatusBadRequest, Code: "origin_mismatch", Message: "request origin does not match gateway origin"}
	case s.state.ca == nil:
		pubErr = &APIError{Status: http.StatusServiceUnavailable, Code: "issuer_unavailable", Message: "client CA is not configured"}
	case agentpki.ValidateCAForIssuance(s.state.ca, s.now().UTC()) != nil:
		pubErr = &APIError{Status: http.StatusServiceUnavailable, Code: "issuer_unavailable", Message: "client CA is outside its validity window"}
	default:
		issuerSPKI = s.state.ca.SPKIDigest
	}
	s.unlock()

	if pubErr != nil {
		s.logOutcome(r.Method, RouteEnrollCheck, client, "", pubErr.Code, start)
		writeAPIError(w, pubErr)
		return
	}

	s.logOutcome(r.Method, RouteEnrollCheck, client, "", "ok", start)
	writeJSON(w, http.StatusOK, CheckResponse{
		Origin:     canonOrigin.Canonical,
		Client:     client,
		IssuerSPKI: issuerSPKI,
	})
}

// ServeRenew handles POST /gw/v1/renew (mTLS only, issuing a refreshed leaf
// certificate for the same key, name, principal ID, nonce, and enrolled_at
// without mutating namestore).
//
// Returns a clean no-op before checking the hourly cooldown when current
// policy cannot extend the leaf at whole-second precision. Because identity is
// bound to the key and name rather than certificate serials, older unexpired
// certificates for the same key remain usable until expiry and a lost renewal
// reply requires no special recovery state.
func (s *Service) ServeRenew(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	r = gwcompat.Mark(r)
	if r.Method != http.MethodPost {
		writeAPIError(w, &APIError{Status: http.StatusMethodNotAllowed, Code: "method_not_allowed", Message: "POST is required"})
		return
	}
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || len(r.TLS.VerifiedChains) == 0 {
		s.logOutcome(r.Method, RouteRenew, "", "", "unauthorized", start)
		writeAPIError(w, &APIError{Status: http.StatusUnauthorized, Code: "unauthorized", Message: "verified client certificate is required"})
		return
	}
	if apiErr := s.availabilityError(); apiErr != nil {
		s.logOutcome(r.Method, RouteRenew, "", "", apiErr.Code, start)
		writeAPIError(w, apiErr)
		return
	}

	// Decode optional small body outside s.mu so slow clients never block state transitions.
	var req RenewRequest
	if decErr := decodeStrictJSON(r, maxRenewBodyBytes, &req, true); decErr != nil {
		s.logOutcome(r.Method, RouteRenew, "", "", decErr.Code, start)
		writeAPIError(w, decErr)
		return
	}

	var (
		resp        RenewResponse
		client      string
		principalID string
		outcome     string
		apiErr      *APIError
	)

	func() {
		s.mu.Lock()
		defer s.unlock()

		now := s.now().UTC()
		principal, authErr := s.authenticateLocked(r, now)
		if authErr != nil {
			apiErr = authErr
			return
		}
		client = principal.Client()
		principalID = principal.ID()

		origLeaf := r.TLS.PeerCertificates[0]
		enrollmentExpiresAt := computeEnrollmentExpiresAt(principal.EnrolledAtUnixNano(), s.state.maxIdentityAge, s.state.ca.Cert.NotAfter)
		candidate := now.Add(s.state.certLifetime)
		if enrollmentExpiresAt.Before(candidate) {
			candidate = enrollmentExpiresAt
		}
		newNotAfter := agentpki.FloorWholeSecond(candidate)

		// No-op branch when policy cannot extend the leaf at whole-second
		// precision. Checked BEFORE the hourly throttle.
		if !newNotAfter.After(origLeaf.NotAfter) {
			if s.afterSignHook != nil {
				s.afterSignHook(r.Context())
			}
			pubNow := s.now().UTC()
			switch {
			case s.isClosing():
				apiErr = &APIError{Status: http.StatusServiceUnavailable, Code: "shutting_down", Message: "gateway is shutting down"}
				return
			case pubNow.Before(origLeaf.NotBefore) || !pubNow.Before(origLeaf.NotAfter):
				apiErr = &APIError{Status: http.StatusUnauthorized, Code: "certificate_expired", Message: "client certificate expired before renewal completed"}
				return
			case agentpki.ValidateCAForIssuance(s.state.ca, pubNow) != nil:
				apiErr = &APIError{Status: http.StatusServiceUnavailable, Code: "issuer_unavailable", Message: "client CA is no longer valid at publication"}
				return
			case !pubNow.Before(enrollmentExpiresAt):
				apiErr = &APIError{Status: http.StatusForbidden, Code: "enrollment_expired", Message: "enrollment expired before renewal completed"}
				return
			}
			if gwcompat.Check(r.Context()) != nil {
				apiErr = upgradeRequired
				return
			}
			outcome = "noop"
			resp = RenewResponse{
				Renewed:             false,
				Name:                principal.Name(),
				Client:              principal.Client(),
				PrincipalID:         principal.ID(),
				IssuerCert:          string(s.state.ca.CertPEM),
				IssuerSPKI:          s.state.ca.SPKIDigest,
				NotAfter:            principal.NotAfter().Format(time.RFC3339Nano),
				EnrollmentExpiresAt: enrollmentExpiresAt.Format(time.RFC3339Nano),
			}
			s.logOutcomeLocked(r.Method, RouteRenew, client, principalID, outcome, start)
			return
		}

		if allowed, retryAfter := s.checkRenewThrottleLocked(principal.ID(), now); !allowed {
			apiErr = &APIError{Status: http.StatusTooManyRequests, Code: "rate_limited", Message: "renewal rate limit exceeded", RetryAfter: retryAfter}
			return
		}

		if err := agentpki.ValidateCAForIssuance(s.state.ca, now); err != nil {
			apiErr = &APIError{Status: http.StatusServiceUnavailable, Code: "issuer_unavailable", Message: "client CA is outside its validity window"}
			return
		}
		nb, na, enrollmentExpiresAt, err := agentpki.ComputeLeafValidity(now, principal.EnrolledAtUnixNano(), s.state.certLifetime, s.state.maxIdentityAge, s.state.ca.Cert.NotAfter)
		if err != nil {
			apiErr = &APIError{Status: http.StatusForbidden, Code: "enrollment_expired", Message: "cannot extend leaf within enrollment lifetime"}
			return
		}
		pubKey, ok := origLeaf.PublicKey.(*mldsa.PublicKey)
		if !ok {
			apiErr = &APIError{Status: http.StatusForbidden, Code: "invalid_key", Message: "peer certificate key is not ML-DSA-65"}
			return
		}
		if gwcompat.Check(r.Context()) != nil {
			apiErr = upgradeRequired
			return
		}
		newSerialBig, err := agentpki.RandomSerial128()
		if err != nil {
			apiErr = &APIError{Status: http.StatusInternalServerError, Code: "internal_error", Message: "failed to generate certificate serial"}
			return
		}
		leafPEM, newLeafCert, err := agentpki.IssueLeaf(s.state.ca, agentpki.LeafParams{
			Name:      principal.Name(),
			PublicKey: pubKey,
			Serial:    newSerialBig,
			NotBefore: nb,
			NotAfter:  na,
		})
		if err != nil {
			apiErr = &APIError{Status: http.StatusInternalServerError, Code: "signing_failed", Message: "failed to renew client certificate"}
			return
		}

		if s.afterSignHook != nil {
			s.afterSignHook(r.Context())
		}

		commit := func() (time.Time, *APIError) {
			pubNow := s.now().UTC()
			switch {
			case s.isClosing():
				return pubNow, &APIError{Status: http.StatusServiceUnavailable, Code: "shutting_down", Message: "gateway is shutting down"}
			case pubNow.Before(origLeaf.NotBefore) || !pubNow.Before(origLeaf.NotAfter):
				return pubNow, &APIError{Status: http.StatusUnauthorized, Code: "certificate_expired", Message: "presented client certificate expired before renewal completed"}
			case agentpki.ValidateCAForIssuance(s.state.ca, pubNow) != nil:
				return pubNow, &APIError{Status: http.StatusServiceUnavailable, Code: "issuer_unavailable", Message: "client CA is no longer valid at publication"}
			case !pubNow.Before(enrollmentExpiresAt):
				return pubNow, &APIError{Status: http.StatusForbidden, Code: "enrollment_expired", Message: "enrollment expired before renewal completed"}
			case pubNow.Before(newLeafCert.NotBefore) || !pubNow.Before(newLeafCert.NotAfter):
				return pubNow, &APIError{Status: http.StatusServiceUnavailable, Code: "certificate_expired", Message: "renewed certificate is not valid at publication"}
			}

			s.renewLast[principal.ID()] = pubNow
			outcome = "renewed"
			resp = RenewResponse{
				Renewed:             true,
				Name:                principal.Name(),
				Client:              principal.Client(),
				PrincipalID:         principal.ID(),
				Certificate:         string(leafPEM),
				IssuerCert:          string(s.state.ca.CertPEM),
				IssuerSPKI:          s.state.ca.SPKIDigest,
				NotBefore:           newLeafCert.NotBefore.UTC().Format(time.RFC3339Nano),
				NotAfter:            newLeafCert.NotAfter.UTC().Format(time.RFC3339Nano),
				EnrollmentExpiresAt: enrollmentExpiresAt.Format(time.RFC3339Nano),
			}
			s.logOutcomeLocked(r.Method, RouteRenew, client, principalID, outcome, start)
			return pubNow, nil
		}
		if s.renewalGate != nil {
			var after func()
			apiErr, after = s.renewalGate(principal, newLeafCert, commit)
			if after != nil {
				s.postUnlock = append(s.postUnlock, after)
			}
		} else {
			_, apiErr = commit()
		}
	}()

	if apiErr != nil {
		s.logOutcome(r.Method, RouteRenew, client, principalID, apiErr.Code, start)
		writeAPIError(w, apiErr)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}
