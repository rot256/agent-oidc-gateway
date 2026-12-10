package gwclient

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGeneratedCABundleWorkspaceCapacity(t *testing.T) {
	for _, tc := range []struct {
		name      string
		fileCount int
		fileBytes int64
	}{
		{"files", 255, 1},
		{"bytes", 1, (32 << 20) - 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), ".gw")
			w := createValidTestWorkspace(t, dir)
			defer w.Close()

			genID, retiredID := strings.Repeat("a", 32), strings.Repeat("b", 32)
			active := filepath.Join(dir, gensDirName, genID, cfgDirName)
			if err := os.MkdirAll(active, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, currentFilename), []byte(genID+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			retired := filepath.Join(dir, gensDirName, retiredID, cfgDirName)
			if err := os.MkdirAll(retired, 0o700); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < tc.fileCount; i++ {
				name := caBundleFilename(fmt.Appendf(nil, "retired %d", i))
				path := filepath.Join(retired, name)
				if err := os.WriteFile(path, nil, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Truncate(path, tc.fileBytes); err != nil {
					t.Fatal(err)
				}
			}
			var abandoned []string
			for _, cfgDir := range []string{active, retired} {
				// Simulate a process dying after writing, before the atomic rename.
				name := caBundleFilename([]byte("interrupted publication"))
				path := filepath.Join(cfgDir, ".tmp."+name+".0123456789abcdef")
				if err := os.WriteFile(path, nil, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Truncate(path, tc.fileBytes); err != nil {
					t.Fatal(err)
				}
				abandoned = append(abandoned, path)
			}

			write := func(content string) (string, error) {
				bundle := []byte(content)
				return w.writeGeneratedConfig(t.Context(), genID, caBundleFilename(bundle), bundle)
			}
			path, err := write("a")
			if err != nil {
				t.Fatalf("write bundle at capacity: %v", err)
			}
			for _, tmp := range abandoned {
				if _, err := os.Lstat(tmp); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("abandoned file %q still counts against %s limit: stat error %v", tmp, tc.name, err)
				}
			}
			if extra, err := write("b"); !errors.Is(err, ErrConfigCapacityExceeded) || extra != "" {
				t.Fatalf("write past capacity = (%q, %v), want ErrConfigCapacityExceeded", extra, err)
			}
			if same, err := write("a"); err != nil || same != path {
				t.Fatalf("reuse at capacity = (%q, %v), want %q", same, err, path)
			}
			if info, err := os.ReadFile(path); err != nil || string(info) != "a" {
				t.Fatalf("existing bundle changed after refusal: %q, %v", info, err)
			}
			// A mismatched mode forces a rewrite, which still needs room
			// for its temporary file alongside the existing bundle.
			if err := os.Chmod(path, 0o400); err != nil {
				t.Fatal(err)
			}
			if rewritten, err := write("a"); !errors.Is(err, ErrConfigCapacityExceeded) || rewritten != "" {
				t.Fatalf("rewrite at capacity = (%q, %v), want ErrConfigCapacityExceeded", rewritten, err)
			}
		})
	}
}
