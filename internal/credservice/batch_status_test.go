package credservice

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/errcode"
)

// A rejected gw add answers with its most actionable refusal: invalid
// input first, then an upstream rate limit (429 with the longest wait the
// upstream asked for), then an unavailable upstream, then policy.
func TestRejectedBatchStatus(t *testing.T) {
	for _, tc := range []struct {
		name       string
		codes      []errcode.Code
		wantStatus int
		wantCode   errcode.Code
		wantRetry  string
	}{
		{"rate limited only", []errcode.Code{errcode.RateLimited}, http.StatusTooManyRequests, errcode.RateLimited, "42"},
		{"rate limited and unavailable", []errcode.Code{errcode.UpstreamUnavailable, errcode.RateLimited}, http.StatusTooManyRequests, errcode.RateLimited, "42"},
		{"rate limited and policy", []errcode.Code{errcode.PermissionDenied, errcode.RateLimited}, http.StatusTooManyRequests, errcode.RateLimited, "42"},
		{"rate limited and invalid", []errcode.Code{errcode.RateLimited, errcode.InvalidRepository}, http.StatusBadRequest, errcode.InvalidPairs, ""},
		{"unavailable and policy", []errcode.Code{errcode.PermissionDenied, errcode.UpstreamUnavailable}, http.StatusBadGateway, errcode.UpstreamUnavailable, ""},
		{"policy only", []errcode.Code{errcode.PermissionDenied}, http.StatusForbidden, errcode.PermissionDenied, ""},
		{"upstream refusal", []errcode.Code{errcode.UpstreamForbidden}, http.StatusForbidden, errcode.UpstreamForbidden, ""},
		{"upstream refusal and invalid", []errcode.Code{errcode.UpstreamForbidden, errcode.InvalidRepository}, http.StatusBadRequest, errcode.InvalidPairs, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := &batchError{}
			for i, code := range tc.codes {
				bad.add(i, "github:read", code, "refused", "")
				if code == errcode.RateLimited {
					bad.retryAfter = max(bad.retryAfter, 41500*time.Millisecond)
				}
			}
			w := httptest.NewRecorder()
			if status := writeOperationError(w, bad); status != tc.wantStatus || w.Code != tc.wantStatus {
				t.Fatalf("status %d (wrote %d), want %d", status, w.Code, tc.wantStatus)
			}
			var body struct{ Error apiProblem }
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			problem := body.Error
			if problem.Code != tc.wantCode || len(problem.Pairs) != len(tc.codes) || w.Header().Get("Retry-After") != tc.wantRetry {
				t.Fatalf("problem %+v, Retry-After %q; want %s with every pair and Retry-After %q", problem, w.Header().Get("Retry-After"), tc.wantCode, tc.wantRetry)
			}
		})
	}
}
