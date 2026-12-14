package hcloudproxy

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
)

func TestPreflightRateLimitReturns429WithRateLimitHeaders(t *testing.T) {
	t.Run("single resource preflight fetch", func(t *testing.T) {
		h := newTestHarness(t)
		tok, _, _ := h.grantToken(credservice.PairInput{
			Permission: "hcloud:write",
			Target:     "staging[env=dev]",
		})
		h.api.setRateLimit(1, "3600", "0", "1734115200")

		rec := h.do(http.MethodPut, "/hcloud/staging/v1/servers/100", tok, `{"name":"renamed","labels":{"env":"dev"}}`)
		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("preflight 429 status = %d, want 429 (body=%s)", rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("RateLimit-Limit"); got != "3600" {
			t.Errorf("RateLimit-Limit = %q, want 3600", got)
		}
		if got := rec.Header().Get("RateLimit-Remaining"); got != "0" {
			t.Errorf("RateLimit-Remaining = %q, want 0", got)
		}
		if got := rec.Header().Get("RateLimit-Reset"); got != "1734115200" {
			t.Errorf("RateLimit-Reset = %q, want 1734115200", got)
		}
		var body struct {
			Error struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode 429 body: %v (%s)", err, rec.Body.String())
		}
		if body.Error.Code != "rate_limit_exceeded" {
			t.Errorf("error.code = %q, want rate_limit_exceeded", body.Error.Code)
		}
		if len(h.api.nonPreflightRequests()) != 0 {
			t.Fatal("rate-limited preflight still forwarded mutation upstream")
		}
	})

	t.Run("list preflight fetch", func(t *testing.T) {
		h := newTestHarness(t)
		tok, _, _ := h.grantToken(
			credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"},
			credservice.PairInput{Permission: "hcloud:dns", Target: "staging/example.com"},
		)
		h.api.setRateLimit(1, "3600", "0", "1734115260")

		// Creating a managed certificate lists /zones in preflight.
		rec := h.do(http.MethodPost, "/hcloud/staging/v1/certificates", tok, `{"name":"cert-1","type":"managed","domain_names":["app.example.com"]}`)
		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("list preflight 429 status = %d, want 429 (body=%s)", rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("RateLimit-Limit"); got != "3600" {
			t.Errorf("RateLimit-Limit = %q, want 3600", got)
		}
		if got := rec.Header().Get("RateLimit-Remaining"); got != "0" {
			t.Errorf("RateLimit-Remaining = %q, want 0", got)
		}
		if got := rec.Header().Get("RateLimit-Reset"); got != "1734115260" {
			t.Errorf("RateLimit-Reset = %q, want 1734115260", got)
		}
		if len(h.api.nonPreflightRequests()) != 0 {
			t.Fatal("rate-limited list preflight still forwarded mutation upstream")
		}
	})
}

func TestMixedCaseDNSNamesRejectedLikeHetznerAPI(t *testing.T) {
	h := newTestHarness(t)
	dnsOnlyTok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:dns", Target: "staging/example.com"})
	zoneTok, _, _ := h.grantToken(
		credservice.PairInput{Permission: "hcloud:dns", Target: "staging/example.com"},
		credservice.PairInput{Permission: "hcloud:dangerous", Target: "staging"},
		credservice.PairInput{Permission: "hcloud:write", Target: "staging"},
	)
	recTok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:dns", Target: "staging/example.com/www"})
	readTok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:read", Target: "staging"})

	cases := []struct {
		name   string
		tok    string
		method string
		path   string
		body   string
	}{
		{"GET mixed-case zone under DNS grant", dnsOnlyTok, http.MethodGet, "/hcloud/staging/v1/zones/Example.COM", ""},
		{"GET mixed-case RRSet under record grant", recTok, http.MethodGet, "/hcloud/staging/v1/zones/example.com/rrsets/WWW/A", ""},
		{"PUT mixed-case zone labels", zoneTok, http.MethodPut, "/hcloud/staging/v1/zones/Example.COM", `{"labels":{"env":"dev"}}`},
		{"POST mixed-case zone create", zoneTok, http.MethodPost, "/hcloud/staging/v1/zones", `{"name":"Example.COM","mode":"primary"}`},
		{"POST zone create with mixed-case inline RRSet", zoneTok, http.MethodPost, "/hcloud/staging/v1/zones", `{"name":"example.com","mode":"primary","rrsets":[{"name":"WWW","type":"A","records":[{"value":"198.51.100.1"}]}]}`},
		{"POST mixed-case RRSet create (zone grant)", zoneTok, http.MethodPost, "/hcloud/staging/v1/zones/example.com/rrsets", `{"name":"WWW","type":"A","records":[{"value":"198.51.100.1"}]}`},
		{"POST mixed-case RRSet create (record grant)", recTok, http.MethodPost, "/hcloud/staging/v1/zones/200/rrsets", `{"name":"WWW","type":"AAAA","records":[{"value":"2001:db8::1"}]}`},
		{"PUT mixed-case RRSet path", recTok, http.MethodPut, "/hcloud/staging/v1/zones/example.com/rrsets/WWW/A", `{"labels":{"a":"b"}}`},
		{"DELETE mixed-case RRSet path", recTok, http.MethodDelete, "/hcloud/staging/v1/zones/200/rrsets/WWW/A", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			beforeWrites := len(h.api.nonPreflightRequests())
			rec := h.do(tc.method, tc.path, tc.tok, tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("%s %s = %d (%s), want 400 invalid_request", tc.method, tc.path, rec.Code, rec.Body.String())
			}
			if got := len(h.api.nonPreflightRequests()) - beforeWrites; got != 0 {
				t.Fatalf("%s %s forwarded %d upstream requests despite 400", tc.method, tc.path, got)
			}
		})
	}

	// Verify the fake Hetzner API itself rejects uppercase inline RRSet names
	// on POST /v1/zones with 422 invalid_input, matching Hetzner's OpenAPI spec.
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, h.api.srv.URL+"/v1/zones",
		strings.NewReader(`{"name":"example.com","mode":"primary","rrsets":[{"name":"WWW","type":"A","records":[{"value":"198.51.100.1"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+testStagingToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := h.api.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("fake POST /v1/zones with uppercase inline RRSet = %d, want 422", resp.StatusCode)
	}

	// Under hcloud:read (direct pass-through without DNS policy lookup), the
	// realistic Hetzner fake returns 404/422 for mixed-case DNS names rather
	// than matching case-insensitively.
	if rec := h.do(http.MethodGet, "/hcloud/staging/v1/zones/Example.COM", readTok, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("passthrough GET /zones/Example.COM = %d (%s), want 404", rec.Code, rec.Body.String())
	}
	if rec := h.do(http.MethodGet, "/hcloud/staging/v1/zones/example.com/rrsets/WWW/A", readTok, ""); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("passthrough GET /zones/example.com/rrsets/WWW/A = %d (%s), want 422", rec.Code, rec.Body.String())
	}

	// Lowercase equivalents succeed.
	if rec := h.do(http.MethodGet, "/hcloud/staging/v1/zones/example.com", zoneTok, ""); rec.Code != http.StatusOK {
		t.Fatalf("GET /zones/example.com = %d (%s), want 200", rec.Code, rec.Body.String())
	}
	if rec := h.do(http.MethodGet, "/hcloud/staging/v1/zones/example.com/rrsets/www/A", recTok, ""); rec.Code != http.StatusOK {
		t.Fatalf("GET /zones/example.com/rrsets/www/A = %d (%s), want 200", rec.Code, rec.Body.String())
	}
	if rec := h.do(http.MethodPost, "/hcloud/staging/v1/zones", zoneTok, `{"name":"example.com","mode":"primary","rrsets":[{"name":"www","type":"A","records":[{"value":"198.51.100.1"}]}]}`); rec.Code != http.StatusCreated {
		t.Fatalf("POST /zones with lowercase inline RRSet = %d (%s), want 201", rec.Code, rec.Body.String())
	}
}
