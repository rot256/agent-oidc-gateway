package main

import (
	"bytes"
	"strconv"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

// The Cloudflare reference states the exit status bx run returns on a
// Baxter without Cloudflare.
func TestCloudflareReferenceStatesNotConfiguredExit(t *testing.T) {
	code := launchFailure(&bytes.Buffer{}, "bx run", gwclient.ErrCloudflareNotConfigured)
	page := skillPageNamed(t, loadSkill(t), "references/cloudflare.md")
	if want := gwclient.FormatClientError(gwclient.ErrCloudflareNotConfigured) + "` (exit " + strconv.Itoa(int(code)) + ")"; !strings.Contains(strings.Join(strings.Fields(page.text), " "), want) {
		t.Fatalf("cloudflare.md does not state %q for unavailable Cloudflare scopes", want)
	}
}
