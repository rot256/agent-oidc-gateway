//go:build gateway_integration

package main

import (
	"os"

	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
)

// Route this test build's Cloudflare traffic to the HTTPS fixture.
func init() {
	if origin := os.Getenv("GATEWAY_TEST_CLOUDFLARE_URL"); origin != "" {
		managerOptions = []credservice.ManagerOption{credservice.WithCloudflareOptions(
			cloudflare.WithBaseURL(origin),
			cloudflare.WithUpstreamCA(os.Getenv("GATEWAY_TEST_CLOUDFLARE_CA")),
		)}
	}
}
