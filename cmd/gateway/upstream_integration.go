//go:build gateway_integration

package main

import (
	"os"

	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy"
)

// Route this test build to local HTTPS upstream fixtures.
func init() {
	if origin := os.Getenv("GATEWAY_TEST_CLOUDFLARE_URL"); origin != "" {
		managerOptions = []credservice.ManagerOption{credservice.WithCloudflareOptions(
			cloudflare.WithBaseURL(origin),
			cloudflare.WithUpstreamCA(os.Getenv("GATEWAY_TEST_CLOUDFLARE_CA")),
		)}
	}
	if cloudURL := os.Getenv("GATEWAY_TEST_HCLOUD_URL"); cloudURL != "" {
		hcloudOptions = []hcloudproxy.Option{
			hcloudproxy.WithCloudBaseURL(cloudURL),
			hcloudproxy.WithHetznerBaseURL(os.Getenv("GATEWAY_TEST_STORAGE_URL")),
			hcloudproxy.WithUpstreamCA(os.Getenv("GATEWAY_TEST_HETZNER_CA")),
		}
	}
}
