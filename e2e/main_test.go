//go:build e2e

package e2e_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/testfixture/wsguard"
)

// TestMain keeps the tests away from the gw state and Git repository of
// whoever runs them (see wsguard): every bx run against a test Bastion must
// use a temporary BX_DIR or working directory. Fixture children this
// package starts (GW_RUN_TEST_CHILD) run under it too.
func TestMain(m *testing.M) {
	os.Exit(wsguard.Run(m))
}

// TestFixtureChildRunsIsolated: a fixture child of this package runs under
// the same isolation as the run that started it. Started with
// GW_RUN_TEST_CHILD and the caller's GIT_DIR, it neither inherits GIT_DIR
// nor uses a TMPDIR outside a contained root.
func TestFixtureChildRunsIsolated(t *testing.T) {
	if os.Getenv("GW_GUARD_PROBE") == "1" {
		if v, ok := os.LookupEnv("GIT_DIR"); ok {
			t.Fatalf("fixture child inherited GIT_DIR=%q", v)
		}
		if !strings.HasPrefix(filepath.Base(os.TempDir()), "gw-test-") {
			t.Fatalf("fixture child TMPDIR %q is not a contained root", os.TempDir())
		}
		return
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestFixtureChildRunsIsolated$", "-test.count=1")
	cmd.Env = append(os.Environ(), "GW_RUN_TEST_CHILD=reference", "GW_GUARD_PROBE=1",
		"GIT_DIR="+filepath.Join(t.TempDir(), "caller.git"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("fixture child: %v\n%s", err, out)
	}
}
