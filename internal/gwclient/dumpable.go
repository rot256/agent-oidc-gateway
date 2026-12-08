package gwclient

import (
	"fmt"

	"github.com/rot256/agent-oidc-gateway/internal/procutil"
)

var setDumpable = procutil.DisableCoreDumps

// DisableCoreDumps marks the current process non-dumpable on Linux so core
// dumps cannot persist plaintext secrets to disk. execve resets dumpable for
// launched child processes without altering RLIMIT_CORE.
func DisableCoreDumps() error {
	if err := setDumpable(); err != nil {
		return fmt.Errorf("disable core dumps: %w", err)
	}
	return nil
}

// CoreDumpsDisabled reports whether the current process has PR_GET_DUMPABLE == 0.
func CoreDumpsDisabled() (bool, error) {
	return procutil.CoreDumpsDisabled()
}
