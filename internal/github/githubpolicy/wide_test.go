package githubpolicy

import (
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

func TestWidePair(t *testing.T) {
	for _, raw := range []string{"owner/repo@Feature", "owner/repo#42"} {
		target, err := ParseRepoTarget(raw)
		if err != nil {
			t.Fatal(err)
		}
		wide, ok := WidePair(grantval.Pair{Permission: "github:read", Target: target})
		if !ok || wide.Permission != "github:read" || wide.Target.Kind != grantval.TargetRepo || wide.Target.String() != "owner/repo" {
			t.Fatalf("WidePair(%q) = %v, %v", raw, wide, ok)
		}
		if _, ok := WidePair(wide); ok {
			t.Fatal("repo-wide pair should have no broader pair")
		}
	}
}
