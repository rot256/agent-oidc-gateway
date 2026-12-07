package cloudflare

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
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
	rows := CredentialSummaries(&Config{APIToken: "private"}, loadedAt)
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
	if err := UnconfiguredMintError(pair); !errors.Is(err, ErrCloudflareMint) || err.Error() != "cloudflare token could not be created for cloudflare:dns example.com: cloudflare is not configured" {
		t.Fatalf("unexpected reservation error: %v", err)
	}
}

func TestMintFailureReporting(t *testing.T) {
	if reason := MintFailureReason(ErrGrantEnded); reason != "the grant ended" {
		t.Fatalf("unexpected reason: %q", reason)
	}
	wrapped := fmt.Errorf("private detail: %w", mintError("public reason", errors.New("private cause")))
	if reason := MintFailureReason(wrapped); reason != "public reason" {
		t.Fatalf("unexpected reason: %q", reason)
	}
	if err := MintFailuresError([]string{"first", "second"}); !errors.Is(err, ErrCloudflareMint) || err.Error() != "cloudflare token could not be created (first; second); request the pair again" {
		t.Fatalf("unexpected mint error: %v", err)
	}
}

func TestCapabilityRendering(t *testing.T) {
	caps := &Capability{Scopes: []ScopeInfo{{Name: "dns"}, {Name: "workers", Description: "Deploy workers"}}}
	want := []grantval.PermissionCapability{
		{
			Permission:   "cloudflare:dns",
			Description:  "Cloudflare API access through a token the gateway mints for this scope",
			TargetFormat: `zone name (e.g. example.com) or "account", depending on the scope`,
		},
		{
			Permission:   "cloudflare:workers",
			Description:  "Deploy workers",
			TargetFormat: `zone name (e.g. example.com) or "account", depending on the scope`,
		},
	}
	if got := caps.PermissionCapabilities(); !slices.Equal(got, want) {
		t.Fatalf("permission capabilities = %#v", got)
	}
	if got := ApproveRow(grantval.Target{Kind: grantval.TargetCloudflare, Cloudflare: "account"}); got != "account" {
		t.Fatalf("approve row = %q", got)
	}
}
