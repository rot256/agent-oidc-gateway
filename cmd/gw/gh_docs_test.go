package main

import (
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/docs"
)

// Regression: the docs listed only some of the variables that send a
// terminal invocation of gw gh to native gh.
func TestGHDocsListTerminalOverrideVariables(t *testing.T) {
	page, ok := docs.Topic("github")
	if !ok {
		t.Fatal("no github docs topic")
	}
	for _, list := range [][]string{ghTTYOnlyOverrideEnvVars, ghPipeAndTTYOverrideEnvVars} {
		for _, name := range list {
			if !strings.Contains(string(page), "`"+name+"`") {
				t.Errorf("github docs do not name %s, which delegates to native gh", name)
			}
		}
	}
}
