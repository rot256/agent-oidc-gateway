package cloudflare

import (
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
