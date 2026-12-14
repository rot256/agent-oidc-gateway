package cloudflare_test

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	cffake "github.com/rot256/agent-oidc-gateway/internal/testfixture/cloudflare"
)

func TestPermissionGroupsPagination(t *testing.T) {
	t.Run("resolves groups on page 2 with 50 per page", func(t *testing.T) {
		f := newFakeCloudflare(t)
		groups := make([]map[string]any, 0, 52)
		for i := range 50 {
			groups = append(groups, map[string]any{
				"id":     fmt.Sprintf("%032x", i+1),
				"name":   fmt.Sprintf("Filler Group %02d", i+1),
				"scopes": []string{"com.cloudflare.api.account.zone"},
			})
		}
		groups = append(groups,
			map[string]any{"id": cffake.DNSWriteID, "name": "DNS Write", "scopes": []string{"com.cloudflare.api.account.zone"}},
			map[string]any{"id": cffake.ZoneReadID, "name": "Zone Read", "scopes": []string{"com.cloudflare.api.account.zone"}},
		)
		f.SetPermissionGroups(groups)
		f.SetPermissionGroupPageSize(50)

		m := newTestManager(t, f, nil)
		if err := m.CheckTarget(t.Context(), "dns-edit", "example.com"); err != nil {
			t.Fatalf("CheckTarget failed when DNS Write is on page 2: %v", err)
		}
		grantCtx, cancel := context.WithCancel(t.Context())
		defer cancel()
		if _, err := m.Token(t.Context(), grantCtx, "gr_"+strings.Repeat("a", 64), "dns-edit", "example.com", time.Now().Add(time.Hour)); err != nil {
			t.Fatalf("Token failed when DNS Write is on page 2: %v", err)
		}
	})

	t.Run("paginates using total_count when total_pages is omitted", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Query().Get("page") == "2" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true, "errors": []any{}, "messages": []any{},
					"result": []map[string]any{
						{"id": cffake.ZoneReadID, "name": "Zone Read", "scopes": []string{"com.cloudflare.api.account.zone"}},
					},
					"result_info": map[string]int{"page": 2, "per_page": 1, "count": 1, "total_count": 2},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true, "errors": []any{}, "messages": []any{},
				"result": []map[string]any{
					{"id": cffake.DNSWriteID, "name": "DNS Write", "scopes": []string{"com.cloudflare.api.account.zone"}},
				},
				"result_info": map[string]int{"page": 1, "per_page": 1, "count": 1, "total_count": 2},
			})
		}))
		t.Cleanup(srv.Close)
		caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
		m, err := cloudflare.New(testConfig(), nil,
			cloudflare.WithBaseURL(srv.URL),
			cloudflare.WithUpstreamCA(caPEM),
			cloudflare.WithRetry(5*time.Millisecond, 2),
		)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(m.Close)
		if err := m.CheckTarget(t.Context(), "dns-edit", "example.com"); err != nil {
			t.Fatalf("CheckTarget failed without total_pages: %v", err)
		}
	})

	t.Run("fails loudly when pagination stalls on repeated page", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true, "errors": []any{}, "messages": []any{},
				"result": []map[string]any{
					{"id": cffake.DNSWriteID, "name": "DNS Write", "scopes": []string{"com.cloudflare.api.account.zone"}},
				},
				"result_info": map[string]int{"page": 1, "per_page": 1, "count": 1, "total_count": 2, "total_pages": 2},
			})
		}))
		t.Cleanup(srv.Close)
		caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
		m, err := cloudflare.New(testConfig(), nil,
			cloudflare.WithBaseURL(srv.URL),
			cloudflare.WithUpstreamCA(caPEM),
			cloudflare.WithRetry(5*time.Millisecond, 2),
		)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(m.Close)
		err = m.CheckTarget(t.Context(), "dns-edit", "example.com")
		if !errors.Is(err, cloudflare.ErrMint) || errors.Is(err, cloudflare.ErrScope) {
			t.Fatalf("got err=%v, want ErrMint (not ErrScope) for stalled pagination", err)
		}
	})

	t.Run("fails loudly when subsequent page omits result_info", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Query().Get("page") {
			case "2":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true, "errors": []any{}, "messages": []any{},
					"result": []map[string]any{
						{"id": fmt.Sprintf("%032x", 2), "name": "Other Group", "scopes": []string{"com.cloudflare.api.account.zone"}},
					},
				})
			case "3":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true, "errors": []any{}, "messages": []any{},
					"result": []map[string]any{
						{"id": cffake.ZoneReadID, "name": "Zone Read", "scopes": []string{"com.cloudflare.api.account.zone"}},
					},
					"result_info": map[string]int{"page": 3, "per_page": 1, "count": 1, "total_count": 3},
				})
			default:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true, "errors": []any{}, "messages": []any{},
					"result": []map[string]any{
						{"id": cffake.DNSWriteID, "name": "DNS Write", "scopes": []string{"com.cloudflare.api.account.zone"}},
					},
					"result_info": map[string]int{"page": 1, "per_page": 1, "count": 1, "total_count": 3},
				})
			}
		}))
		t.Cleanup(srv.Close)
		caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
		m, err := cloudflare.New(testConfig(), nil,
			cloudflare.WithBaseURL(srv.URL),
			cloudflare.WithUpstreamCA(caPEM),
			cloudflare.WithRetry(5*time.Millisecond, 2),
		)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(m.Close)
		err = m.CheckTarget(t.Context(), "dns-edit", "example.com")
		if !errors.Is(err, cloudflare.ErrMint) || errors.Is(err, cloudflare.ErrScope) {
			t.Fatalf("got err=%v, want ErrMint (not ErrScope) when page 2 omits result_info", err)
		}
	})

	t.Run("preserves advertised total when later page omits total_count", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Query().Get("page") {
			case "2":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true, "errors": []any{}, "messages": []any{},
					"result": []map[string]any{
						{"id": fmt.Sprintf("%032x", 2), "name": "Other Group", "scopes": []string{"com.cloudflare.api.account.zone"}},
					},
					"result_info": map[string]int{"page": 2},
				})
			case "3":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true, "errors": []any{}, "messages": []any{},
					"result": []map[string]any{
						{"id": cffake.ZoneReadID, "name": "Zone Read", "scopes": []string{"com.cloudflare.api.account.zone"}},
					},
					"result_info": map[string]int{"page": 3, "per_page": 1, "count": 1, "total_count": 3},
				})
			default:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true, "errors": []any{}, "messages": []any{},
					"result": []map[string]any{
						{"id": cffake.DNSWriteID, "name": "DNS Write", "scopes": []string{"com.cloudflare.api.account.zone"}},
					},
					"result_info": map[string]int{"page": 1, "per_page": 1, "count": 1, "total_count": 3},
				})
			}
		}))
		t.Cleanup(srv.Close)
		caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
		m, err := cloudflare.New(testConfig(), nil,
			cloudflare.WithBaseURL(srv.URL),
			cloudflare.WithUpstreamCA(caPEM),
			cloudflare.WithRetry(5*time.Millisecond, 2),
		)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(m.Close)
		if err := m.CheckTarget(t.Context(), "dns-edit", "example.com"); err != nil {
			t.Fatalf("CheckTarget failed when page 2 omitted total_count: %v", err)
		}
	})
}

func TestCloudflareFakeCanonicalZoneAndRateLimit(t *testing.T) {
	f := newFakeCloudflare(t)
	f.SetRateLimitFailures(1, "1")

	m := newTestManager(t, f, nil)
	grantCtx, cancel := context.WithCancel(t.Context())
	defer cancel()

	// First request hits HTTP 429 and retries; mixed-case zone resolves to
	// canonical lowercase zone ID.
	tok, err := m.Token(t.Context(), grantCtx, "gr_"+strings.Repeat("c", 64), "dns-edit", "Example.COM", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("Token failed after 429 retry and mixed-case zone lookup: %v", err)
	}
	if tok == "" {
		t.Fatal("expected non-empty minted token")
	}
}
