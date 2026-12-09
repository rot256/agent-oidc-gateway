package gwclient

import (
	"fmt"
	"os"
	"path/filepath"
)

// writeRunTempFile writes a private read-only per-run file (such as an AWS
// credential_process config or additive CA bundle) inside a dedicated 0500
// temporary directory and returns its path together with a cleanup function
// that removes both the file and directory.
func writeRunTempFile(prefix, filename string, content []byte) (string, func(), error) {
	dir, err := os.MkdirTemp("", "gw-"+prefix+"-*")
	if err != nil {
		return "", nil, fmt.Errorf("create temp directory for %s: %w", prefix, err)
	}
	cleanup := func() {
		_ = os.Chmod(dir, 0o700)
		_ = os.RemoveAll(dir)
	}
	path := filepath.Join(dir, filename)
	if err := os.WriteFile(path, content, 0o400); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("write temp file for %s: %w", prefix, err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("seal temp directory for %s: %w", prefix, err)
	}
	return path, cleanup, nil
}
