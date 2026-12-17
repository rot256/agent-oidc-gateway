package credservice

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

// A project-wide Hetzner bearer uses every standing record of its project,
// so newer standing uses at the limit never replace them under a request
// in flight.
func TestStandingHetznerBearerKeepsProjectRecords(t *testing.T) {
	cfg := standingConfig(t)
	cfg.CredentialGroups["standing"] = append(cfg.CredentialGroups["standing"], "github:contents:read example/*")
	mgr, _ := newStandingManager(t, cfg)
	peer, identity := enrollTestPeer(t, mgr)
	b := controlResult[bearerOutput](t, control(mgr, t.Context(), peer, http.MethodPost, routeBearers,
		`{"audience":"hetzner/staging"}`), http.StatusOK)
	ctx := forwardingContext(bearer.RequestContext(httptest.NewRequest(http.MethodGet, enrolled.Origin+"/", nil)), identity)
	live, err := mgr.AuthorizeHetznerToken(ctx, b.Token, "staging")
	if err != nil {
		t.Fatal(err)
	}
	selected, _, ok := live.ConfirmUse(ctx, live.Pairs)
	if !ok || len(selected) == 0 {
		t.Fatal("could not confirm the Hetzner use")
	}
	for i := range maxStandingPerIdentity {
		if _, err := mgr.Authorize(t.Context(), identity, concPair(t, "github:contents:read", fmt.Sprintf("example/repo-%d", i))); err != nil {
			t.Fatalf("standing use %d: %v", i, err)
		}
	}
	for _, grantCtx := range selected {
		if grantCtx.Err() != nil {
			t.Fatal("a standing record backing the in-flight Hetzner request was replaced")
		}
	}
}
