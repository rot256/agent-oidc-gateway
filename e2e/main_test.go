//go:build e2e

package e2e_test

import (
	"os"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/testfixture/wsguard"
)

// TestMain fails the run when a test changed the gw state of whoever runs
// the tests (see wsguard): every gw run against a test gateway must use a
// temporary GW_DIR or working directory.
func TestMain(m *testing.M) {
	// A forwarding consumer child (TestRunForwardConsumer) is a fixture
	// of a guarded run and reads the gw environment it was given.
	if os.Getenv("GW_RUN_TEST_CHILD") != "" {
		os.Exit(m.Run())
	}
	os.Exit(wsguard.Run(m))
}
