package cloudflare

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

func TestGrantCatalogAndPair(t *testing.T) {
	if CatalogScopes(nil) != nil || CatalogScopes(&Config{}) == nil {
		t.Fatal("configured empty and unconfigured catalogs should be distinct")
	}
	cat := &grantval.Catalog{CloudflareScopes: CatalogScopes(&Config{Scopes: map[string]Scope{"dns": {}}})}
	for _, catalog := range []*grantval.Catalog{nil, cat} {
		pair, err := ParsePair("cloudflare:dns", "EXAMPLE.COM.", catalog)
		if err != nil || pair.String() != "cloudflare:dns example.com" {
			t.Fatalf("ParsePair = %v, %v", pair, err)
		}
		rule, err := ParseRule("cloudflare:*", "*")
		if err != nil || !rule.MatchesPair(pair) {
			t.Fatalf("rule %v did not match %v: %v", rule, pair, err)
		}
		pair.Target.Kind = grantval.TargetRepo
		if rule.MatchesPair(pair) {
			t.Fatal("rule matched a different target kind")
		}
	}
	for _, catalog := range []*grantval.Catalog{{}, cat} {
		if _, err := ParsePair("cloudflare:other", "bad", catalog); err == nil || err.Error() != `unknown cloudflare scope "other"` {
			t.Fatalf("expected scope error before target error, got %v", err)
		}
	}
}

func TestCredentialSummaries(t *testing.T) {
	loadedAt := time.Unix(42, 0)
	if rows := CredentialSummaries(nil, loadedAt); rows != nil {
		t.Fatalf("unconfigured rows = %v", rows)
	}
	rows := CredentialSummaries(&Config{APIToken: secret.New("private")}, loadedAt)
	if len(rows) != 1 || rows[0].Name != "cloudflare_api_token" || rows[0].Type != "cloudflare-api-token" || rows[0].LoadedAt != loadedAt {
		t.Fatalf("unexpected credential rows: %v", rows)
	}
}

func TestUnconfiguredManager(t *testing.T) {
	var m *Manager
	if err := m.CheckPairs(context.Background(), []grantval.Pair{{Permission: "sign:commit"}}); err != nil {
		t.Fatalf("unexpected error for another backend: %v", err)
	}
	pair, err := ParsePair("cloudflare:dns", "example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.CheckPairs(context.Background(), []grantval.Pair{pair}); err == nil || err.Error() != "cloudflare:dns example.com: cloudflare is not configured" {
		t.Fatalf("unexpected check error: %v", err)
	}
}

func TestCapabilityRendering(t *testing.T) {
	caps := &Capability{Scopes: []ScopeInfo{{Name: "dns"}, {Name: "workers", Description: "Deploy workers"}}}
	want := []grantval.PermissionCapability{
		{
			Permission:     "cloudflare:dns",
			Description:    "Cloudflare API access through a token Bxtion mints for this scope",
			TargetFormat:   `zone name (e.g. example.com) or "account", depending on the scope`,
			TargetKind:     grantval.CapabilityTargetKindRequired,
			TargetSyntax:   "<zone or account>",
			TargetNote:     `zone name or "account", depending on the scope`,
			TargetExamples: []string{"example.com", "account"},
		},
		{
			Permission:     "cloudflare:workers",
			Description:    "Deploy workers",
			TargetFormat:   `zone name (e.g. example.com) or "account", depending on the scope`,
			TargetKind:     grantval.CapabilityTargetKindRequired,
			TargetSyntax:   "<zone or account>",
			TargetNote:     `zone name or "account", depending on the scope`,
			TargetExamples: []string{"example.com", "account"},
		},
	}
	if got := caps.PermissionCapabilities(); !reflect.DeepEqual(got, want) {
		t.Fatalf("permission capabilities = %#v, want %#v", got, want)
	}
	if got := ApproveRow(grantval.Target{Kind: grantval.TargetCloudflare, Cloudflare: "account"}); got != "account" {
		t.Fatalf("approve row = %q", got)
	}
}

func TestScopesAndZonesResolvedPerRequest(t *testing.T) {
	var permCalls, zoneCalls atomic.Int32
	zoneID := "11111111111111111111111111111111"
	m, err := New(&Config{
		AccountID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		APIToken:  secret.New("admin-tok"),
		EgressIPs: []string{"127.0.0.1/32"},
		Scopes:    map[string]Scope{"dns": {PermissionGroups: []string{"DNS Write"}}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	m.api.http.Transport = handoffTransport(func(r *http.Request) (*http.Response, error) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/tokens/permission_groups"):
			permCalls.Add(1)
			return handoffResponse(t, []permissionGroup{{
				ID:     "22222222222222222222222222222222",
				Name:   "DNS Write",
				Scopes: []string{zoneLevel},
			}})
		case r.URL.Path == "/client/v4/zones":
			zoneCalls.Add(1)
			return handoffResponse(t, []map[string]string{{"id": zoneID, "name": "example.com"}})
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
			return nil, nil
		}
	})

	if err := m.CheckTarget(t.Context(), "dns", "example.com"); err != nil {
		t.Fatal(err)
	}
	if err := m.CheckTarget(t.Context(), "dns", "example.com"); err != nil {
		t.Fatal(err)
	}
	if got := permCalls.Load(); got != 2 {
		t.Fatalf("permission_groups calls = %d, want 2 (no cache)", got)
	}

	got1, err := m.zoneID(t.Context(), key{target: "example.com"})
	if err != nil || got1 != zoneID {
		t.Fatalf("zoneID #1 = %q, %v", got1, err)
	}
	zoneID = "33333333333333333333333333333333"
	got2, err := m.zoneID(t.Context(), key{target: "example.com"})
	if err != nil || got2 != zoneID {
		t.Fatalf("zoneID #2 = %q, %v; want updated %q", got2, err, zoneID)
	}
	if got := zoneCalls.Load(); got != 2 {
		t.Fatalf("zone lookup calls = %d, want 2 (no cache)", got)
	}
}

func TestAuditErrorKeepsStructuredUpstreamCode(t *testing.T) {
	// Use a dummy minting credential that happens to match a numeric
	// diagnostic code. Logging the code must not depend on credential values.
	var log bytes.Buffer
	m, err := New(&Config{
		AccountID: "test",
		APIToken:  secret.New("12345"),
		Scopes:    map[string]Scope{"workers": {PermissionGroups: []string{"Workers Scripts Write"}}},
	}, auditlog.New(&log, 10))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	m.api.http.Transport = handoffTransport(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("Authorization") != "Bearer 12345" {
			t.Error("expected the fixture credential in the upstream request header")
		}
		body := `{"success":false,"errors":[{"code":12345,"message":"arbitrary upstream message"}]}`
		return &http.Response{StatusCode: http.StatusForbidden, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	m.validateScopes(t.Context())

	want := `"error":"HTTP 403, code 12345"`
	if got := log.String(); !strings.Contains(got, want) || strings.Contains(got, "arbitrary upstream message") {
		t.Fatalf("want only structured upstream failure details, got %s", got)
	}
}
