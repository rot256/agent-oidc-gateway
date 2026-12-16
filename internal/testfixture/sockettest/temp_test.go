package sockettest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUseWithLongTempDirInParallelSubtest(t *testing.T) {
	long := filepath.Join(t.TempDir(), strings.Repeat("x", 112))
	if err := os.Mkdir(long, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", long)
	want, err := os.Stat(long)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("parallel parent", func(t *testing.T) {
		t.Parallel()
		t.Run("socket directory", func(t *testing.T) {
			dir := Use(t)
			if len(dir) > 60 {
				t.Fatalf("socket directory is too long: %q", dir)
			}
			got, err := os.Stat(dir)
			if err != nil {
				t.Fatal(err)
			}
			if !os.SameFile(got, want) {
				t.Fatalf("socket directory %q does not refer to %q", dir, long)
			}
			if got := os.TempDir(); got != long {
				t.Fatalf("TMPDIR changed to %q, want %q", got, long)
			}
		})
	})
}
