package gwclient

import (
	"strings"
	"testing"
)

// A Cloudflare selector on a Bastion instance without Cloudflare says so: no grant
// would help, so gw prints no command.
func TestCloudflareNotConfiguredNamesNoCommand(t *testing.T) {
	sel, err := parseForwardSelector("cloudflare", "dns@example.com")
	if err != nil {
		t.Fatal(err)
	}
	_, err = sel.baseURL("https://gw.example", nil)
	if got := FormatClientError(err); got != "no Cloudflare scopes available to this client" {
		t.Fatalf("FormatClientError = %q, want that no Cloudflare scopes are available", got)
	}
}

// A grant_missing answer without need prints no command: gw cannot know
// which pair policy would let the agent add.
func TestForwardMissingGrantWithoutNeedNamesNoCommand(t *testing.T) {
	sel, err := parseForwardSelector("token", "deploy@https://api.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if got := FormatClientError(sel.missingGrant(nil)); got != "no matching forwarding grant" || strings.Contains(got, "bx add") {
		t.Fatalf("FormatClientError = %q, want no command", got)
	}
}
