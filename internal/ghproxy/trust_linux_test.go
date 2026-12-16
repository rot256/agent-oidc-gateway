package ghproxy

import (
	"bytes"
	"errors"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestInvocationSealedTrust(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir()+"/missing")
	p, err := Start(t.Context(), time.Now().Add(time.Minute), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	pem, err := os.ReadFile(p.CAPath)
	if err != nil || len(pem) == 0 {
		t.Fatalf("read CA: %v", err)
	}
	f, err := os.OpenFile(p.CAPath, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteAt([]byte("X"), 0); !errors.Is(err, unix.EPERM) {
		t.Fatalf("overwrite sealed CA: %v", err)
	}
	for _, n := range []int64{0, int64(len(pem) + 1)} {
		if err := f.Truncate(n); !errors.Is(err, unix.EPERM) {
			t.Fatalf("resize sealed CA to %d: %v", n, err)
		}
	}
	if got, err := os.ReadFile(p.CAPath); err != nil || !bytes.Equal(got, pem) {
		t.Fatalf("CA changed: %v", err)
	}
}
