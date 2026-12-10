package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

// A refused pair with an allowed alternative prints the gw add command for
// the alternative, quoted for the shell.
func TestRejectedPairPrintsAlternative(t *testing.T) {
	var stderr bytes.Buffer
	printControlAPIError(&stderr, "gw add", &gwclient.RemoteAPIError{
		Status: 403, Code: "permission_denied",
		Pairs: []gwclient.PairIssue{{
			Index: 0, Code: "permission_denied", Message: "Gateway policy does not allow this pair.",
			Suggestion:  "Ask the human for it, or request the alternative instead.",
			Alternative: &gwclient.GrantNeed{Permission: "github:contents:write", Target: "acme/app@agent/bob/*"},
		}, {
			Index: 1, Code: "permission_denied", Message: "Gateway policy does not allow this pair.",
			Alternative: &gwclient.GrantNeed{Permission: "github:contents:write", Target: "acme/app@bad..branch"},
		}},
	}, true)
	got := stderr.String()
	want := "  alternative: run: gw add 'github:contents:write=acme/app@agent/bob/*'\n"
	if !strings.Contains(got, want) || strings.Count(got, "alternative:") != 1 {
		t.Fatalf("stderr:\n%s\nwant one %q", got, want)
	}
}
