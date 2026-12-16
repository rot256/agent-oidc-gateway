package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

// bx caps marks refused signing and project permissions and lists narrower grants.
func TestCapsPrintsRefusedMarks(t *testing.T) {
	var caps gwclient.CapabilitiesResponse
	if err := json.Unmarshal([]byte(`{
		"sign_commit_refused": true,
		"sign_tag_refused": true,
		"hetzner_projects": [{"name": "dnsonly", "refused_permissions": ["hcloud:read", "hetzner:storage:read"],
			"allowed_grants": ["hcloud:dns=dnsonly/example.com"]}]
	}`), &caps); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	printCapabilities(&out, caps)
	for _, want := range []string{
		"\nsign_commit_refused: true\n",
		"\nsign_tag_refused: true\n",
		"\n  dnsonly refused=hcloud:read,hetzner:storage:read allowed=hcloud:dns=dnsonly/example.com\n",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("bx caps output lacks %q:\n%s", want, out.String())
		}
	}
}
