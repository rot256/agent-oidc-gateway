package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestGwGencert_ForceTightensKeyPermissionsAtomically(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "certs")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Pre-create key files with overly permissive 0644 mode.
	for _, name := range []string{"ca-key.pem", "gateway-key.pem"} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("old-key"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	var stdout, stderr bytes.Buffer
	// Without -force, existing files must be refused.
	if err := run([]string{"-out", dir}, &stdout, &stderr); err == nil {
		t.Fatalf("expected error without -force when files exist")
	}

	// With -force, key files must be replaced atomically with mode 0600.
	if err := run([]string{"-out", dir, "-force"}, &stdout, &stderr); err != nil {
		t.Fatalf("run -force failed: %v", err)
	}

	for _, name := range []string{"ca-key.pem", "gateway-key.pem"} {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("stat %s: %v", name, err)
		}
		if got := fi.Mode().Perm(); got != 0o600 {
			t.Errorf("%s mode = %#o, want 0600", name, got)
		}
	}
}
