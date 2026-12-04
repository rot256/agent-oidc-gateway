package hcloudproxy

import (
	"net/http"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
)

func TestHCloudDNSZoneAndRecordLimits(t *testing.T) {
	h := newTestHarness(t)
	// Seed a second zone (id 201, name other.example.net) in staging.
	h.api.seed("staging", "/zones", 201, "other.example.net", map[string]string{"env": "prod"}, nil)

	zoneTok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:dns", Target: "staging/example.com"})
	recTok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:dns", Target: "staging/example.com/www"})
	apexTok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:dns", Target: "staging/example.com/@"})
	dangerZoneTok, _, _ := h.grantToken(
		credservice.PairInput{Permission: "hcloud:dns", Target: "staging/example.com"},
		credservice.PairInput{Permission: "hcloud:dangerous", Target: "staging"},
	)

	t.Run("zone_grant_allows_zone_and_rrsets_blocks_other_zone", func(t *testing.T) {
		allowed := []struct {
			method string
			path   string
			body   string
			want   int
		}{
			{http.MethodGet, "/hcloud/staging/v1/zones/example.com", "", http.StatusOK},
			{http.MethodGet, "/hcloud/staging/v1/zones/200", "", http.StatusOK},
			{http.MethodGet, "/hcloud/staging/v1/zones/example.com/rrsets", "", http.StatusOK},
			{http.MethodGet, "/hcloud/staging/v1/zones/example.com/zonefile", "", http.StatusOK},
			{http.MethodPost, "/hcloud/staging/v1/zones/example.com/actions/change_ttl", `{"ttl":300}`, http.StatusCreated},
			{http.MethodPost, "/hcloud/staging/v1/zones/example.com/rrsets", `{"name":"www","type":"A","records":[{"value":"198.51.100.1"}]}`, http.StatusCreated},
			{http.MethodPost, "/hcloud/staging/v1/zones/200/rrsets", `{"name":"api","type":"A","records":[{"value":"198.51.100.2"}]}`, http.StatusCreated},
			{http.MethodPut, "/hcloud/staging/v1/zones/example.com/rrsets/www/A", `{"labels":{"tier":"web"}}`, http.StatusOK},
			{http.MethodPost, "/hcloud/staging/v1/zones/example.com/rrsets/www/A/actions/set_records", `{"records":[{"value":"198.51.100.3"}]}`, http.StatusCreated},
			{http.MethodPost, "/hcloud/staging/v1/zones/example.com/rrsets/www/A/actions/add_records", `{"records":[{"value":"198.51.100.4"}]}`, http.StatusCreated},
			{http.MethodPost, "/hcloud/staging/v1/zones/example.com/rrsets/www/A/actions/remove_records", `{"records":[{"value":"198.51.100.4"}]}`, http.StatusCreated},
			{http.MethodPost, "/hcloud/staging/v1/zones/example.com/rrsets/www/A/actions/update_records", `{"records":[{"value":"198.51.100.5"}]}`, http.StatusCreated},
			{http.MethodPost, "/hcloud/staging/v1/zones/example.com/rrsets/www/A/actions/change_ttl", `{"ttl":600}`, http.StatusCreated},
			{http.MethodDelete, "/hcloud/staging/v1/zones/example.com/rrsets/www/A", "", http.StatusOK},
		}
		for _, tc := range allowed {
			rec := h.do(tc.method, tc.path, zoneTok, tc.body)
			if rec.Code != tc.want {
				t.Errorf("zone grant %s %s = %d (%s), want %d", tc.method, tc.path, rec.Code, rec.Body.String(), tc.want)
			}
		}

		// Denied: other zone (by name AND by numeric ID 201), other zone in POST /zones body,
		// non-DNS endpoints, and dangerous DNS actions.
		denied := []struct {
			method string
			path   string
			body   string
		}{
			// DNS grants never change zone labels (N2).
			{http.MethodPut, "/hcloud/staging/v1/zones/example.com", `{"labels":{"env":"dev"}}`},
			{http.MethodPut, "/hcloud/staging/v1/zones/200", `{"labels":{"env":"dev"}}`},
			{http.MethodGet, "/hcloud/staging/v1/zones/other.example.net", ""},
			{http.MethodGet, "/hcloud/staging/v1/zones/201", ""},
			{http.MethodGet, "/hcloud/staging/v1/zones", ""},
			{http.MethodGet, "/hcloud/staging/v1/servers", ""},
			{http.MethodPost, "/hcloud/staging/v1/zones", `{"name":"other.example.net","mode":"primary"}`},
			{http.MethodPut, "/hcloud/staging/v1/zones/other.example.net", `{"labels":{}}`},
			{http.MethodPut, "/hcloud/staging/v1/zones/201", `{"labels":{}}`},
			{http.MethodDelete, "/hcloud/staging/v1/zones/201", ""},
			{http.MethodPost, "/hcloud/staging/v1/zones/201/rrsets", `{"name":"www","type":"A","records":[]}`},
			{http.MethodPost, "/hcloud/staging/v1/zones/other.example.net/rrsets/www/A/actions/set_records", `{"records":[]}`},
			{http.MethodPost, "/hcloud/staging/v1/zones", `{"name":"example.com","mode":"primary"}`},
			{http.MethodDelete, "/hcloud/staging/v1/zones/example.com", ""},
			{http.MethodPost, "/hcloud/staging/v1/zones/example.com/actions/change_protection", `{"delete":false}`},
			{http.MethodPost, "/hcloud/staging/v1/zones/example.com/actions/import_zonefile", `{"zonefile":""}`},
			{http.MethodPost, "/hcloud/staging/v1/zones/example.com/rrsets/www/A/actions/change_protection", `{"change":false}`},
		}
		for _, tc := range denied {
			h.api.resetRequests()
			rec := h.do(tc.method, tc.path, zoneTok, tc.body)
			if rec.Code != http.StatusForbidden {
				t.Errorf("zone grant %s %s = %d (%s), want 403", tc.method, tc.path, rec.Code, rec.Body.String())
			}
			if len(h.api.nonPreflightRequests()) != 0 {
				t.Errorf("denied zone request %s %s reached upstream", tc.method, tc.path)
			}
		}
	})

	t.Run("record_grant_limits_path_and_body_record_name", func(t *testing.T) {
		// Allowed: reads of zone + www RRSet, create/modify/delete/actions for www (by zone name OR ID 200).
		allowed := []struct {
			method string
			path   string
			body   string
			want   int
		}{
			{http.MethodGet, "/hcloud/staging/v1/zones/example.com", "", http.StatusOK},
			{http.MethodGet, "/hcloud/staging/v1/zones/200/rrsets/www/A", "", http.StatusOK},
			{http.MethodPost, "/hcloud/staging/v1/zones/example.com/rrsets", `{"name":"www","type":"A","records":[{"value":"198.51.100.1"}]}`, http.StatusCreated},
			{http.MethodPost, "/hcloud/staging/v1/zones/200/rrsets", `{"name":"WWW","type":"AAAA","records":[{"value":"2001:db8::1"}]}`, http.StatusCreated},
			{http.MethodPut, "/hcloud/staging/v1/zones/example.com/rrsets/www/A", `{"labels":{"a":"b"}}`, http.StatusOK},
			{http.MethodPost, "/hcloud/staging/v1/zones/example.com/rrsets/www/A/actions/set_records", `{"records":[{"value":"198.51.100.2"}]}`, http.StatusCreated},
			{http.MethodDelete, "/hcloud/staging/v1/zones/200/rrsets/www/A", "", http.StatusOK},
		}
		for _, tc := range allowed {
			rec := h.do(tc.method, tc.path, recTok, tc.body)
			if rec.Code != tc.want {
				t.Errorf("record grant %s %s = %d (%s), want %d", tc.method, tc.path, rec.Code, rec.Body.String(), tc.want)
			}
		}

		// Apex record grant (@) works for @ and rejects www.
		if rec := h.do(http.MethodPost, "/hcloud/staging/v1/zones/example.com/rrsets", apexTok, `{"name":"@","type":"A","records":[{"value":"198.51.100.9"}]}`); rec.Code != http.StatusCreated {
			t.Errorf("apex grant create @ = %d, want 201", rec.Code)
		}
		if rec := h.do(http.MethodPost, "/hcloud/staging/v1/zones/example.com/rrsets", apexTok, `{"name":"www","type":"A","records":[]}`); rec.Code != http.StatusForbidden {
			t.Errorf("apex grant create www = %d, want 403", rec.Code)
		}

		// Denied for staging/example.com/www:
		// - another record name in path or body
		// - zone-level operations (create/update/delete zone, change_ttl, list all rrsets, zonefile)
		// - other zone by numeric ID 201
		// - dangerous actions
		denied := []struct {
			method string
			path   string
			body   string
		}{
			{http.MethodGet, "/hcloud/staging/v1/zones/example.com/rrsets", ""},
			{http.MethodGet, "/hcloud/staging/v1/zones/example.com/zonefile", ""},
			{http.MethodGet, "/hcloud/staging/v1/zones/example.com/rrsets/api/A", ""},
			{http.MethodPost, "/hcloud/staging/v1/zones", `{"name":"example.com","mode":"primary"}`},
			{http.MethodPut, "/hcloud/staging/v1/zones/example.com", `{"labels":{}}`},
			{http.MethodDelete, "/hcloud/staging/v1/zones/example.com", ""},
			{http.MethodPost, "/hcloud/staging/v1/zones/example.com/actions/change_ttl", `{"ttl":300}`},
			{http.MethodPost, "/hcloud/staging/v1/zones/example.com/rrsets", `{"name":"api","type":"A","records":[]}`},
			{http.MethodPost, "/hcloud/staging/v1/zones/example.com/rrsets", `{"name":"www.example.com.","type":"A","records":[]}`},
			{http.MethodPost, "/hcloud/staging/v1/zones/201/rrsets", `{"name":"www","type":"A","records":[]}`},
			{http.MethodPut, "/hcloud/staging/v1/zones/example.com/rrsets/api/A", `{"labels":{}}`},
			{http.MethodDelete, "/hcloud/staging/v1/zones/example.com/rrsets/api/A", ""},
			{http.MethodPost, "/hcloud/staging/v1/zones/example.com/rrsets/api/A/actions/set_records", `{"records":[]}`},
			{http.MethodPost, "/hcloud/staging/v1/zones/201/rrsets/www/A/actions/set_records", `{"records":[]}`},
			{http.MethodPost, "/hcloud/staging/v1/zones/example.com/rrsets/www/A/actions/change_protection", `{"change":false}`},
		}
		for _, tc := range denied {
			h.api.resetRequests()
			rec := h.do(tc.method, tc.path, recTok, tc.body)
			if rec.Code != http.StatusForbidden {
				t.Errorf("record grant %s %s = %d (%s), want 403", tc.method, tc.path, rec.Code, rec.Body.String())
			}
			if len(h.api.nonPreflightRequests()) != 0 {
				t.Errorf("denied record request %s %s reached upstream", tc.method, tc.path)
			}
		}
	})

	t.Run("dangerous_dns_actions_require_both_dns_and_dangerous", func(t *testing.T) {
		for _, tc := range []struct {
			method string
			path   string
			body   string
			want   int
		}{
			{http.MethodPost, "/hcloud/staging/v1/zones", `{"name":"example.com","mode":"primary"}`, http.StatusCreated},
			{http.MethodPost, "/hcloud/staging/v1/zones/example.com/actions/change_protection", `{"delete":false}`, http.StatusCreated},
			{http.MethodPost, "/hcloud/staging/v1/zones/example.com/actions/import_zonefile", `{"zonefile":"$ORIGIN example.com."}`, http.StatusCreated},
			{http.MethodPost, "/hcloud/staging/v1/zones/example.com/rrsets/www/A/actions/change_protection", `{"change":false}`, http.StatusCreated},
			{http.MethodDelete, "/hcloud/staging/v1/zones/example.com", "", http.StatusOK},
		} {
			if rec := h.do(tc.method, tc.path, dangerZoneTok, tc.body); rec.Code != tc.want {
				t.Errorf("dangerous+dns grant %s %s = %d (%s), want %d", tc.method, tc.path, rec.Code, rec.Body.String(), tc.want)
			}
		}
		// Out-of-scope zone must still be refused even with hcloud:dangerous staging.
		if rec := h.do(http.MethodPost, "/hcloud/staging/v1/zones/other.example.net/actions/import_zonefile", dangerZoneTok, `{"zonefile":""}`); rec.Code != http.StatusForbidden {
			t.Errorf("dangerous+dns grant on other zone = %d, want 403", rec.Code)
		}
	})
}
