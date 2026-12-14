package githubpolicy

import (
	"os"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/testfixture/wsguard"
)

// TestMain keeps the tests away from the gw state and Git repository of
// whoever runs them (see wsguard).
func TestMain(m *testing.M) {
	os.Exit(wsguard.Run(m))
}
