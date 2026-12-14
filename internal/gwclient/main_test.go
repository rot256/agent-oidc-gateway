package gwclient

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/testfixture/wsguard"
)

// TestMain fails the run when a test changed the gw state of whoever runs
// the tests (see wsguard).
func TestMain(m *testing.M) {
	os.Exit(wsguard.Run(m))
}

// withStateDir returns getenv with GW_DIR set to dir/.gw: gw uses that state
// directory and never searches upward for one, so a fixture cannot reach a
// workspace above its temporary directory.
func withStateDir(dir string, getenv GetenvFunc) GetenvFunc {
	state := filepath.Join(dir, ".gw")
	return func(k string) string {
		if k == EnvDir {
			return state
		}
		return getenv(k)
	}
}
