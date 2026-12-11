package ghtext

import (
	"errors"
	"strings"
	"testing"
)

func TestContentOutSanitize(t *testing.T) {
	got, err := ContentOutSanitize([]byte("a\x1b[31mb\tc\r\n\x00\x1c\u0085\u009bz\n"))
	if err != nil {
		t.Fatal(err)
	}
	if want := "a^[[31mb\tc\r\n^@^\\\\^E^[z\n"; string(got) != want {
		t.Fatalf("ContentOutSanitize = %q, want %q", got, want)
	}

	// An invalid UTF-8 byte stops the never-closed transform writer: the
	// remainder stays buffered and is not written.
	got, err = ContentOutSanitize([]byte("ok\nbad\xffrest\n"))
	if err != nil || string(got) != "ok\nbad" {
		t.Fatalf("invalid UTF-8: got %q, %v", got, err)
	}
	long := append([]byte("x\xff"), []byte(strings.Repeat("y", transformBufSize))...)
	if got, err = ContentOutSanitize(long); !errors.Is(err, ErrShortSource) || string(got) != "x" {
		t.Fatalf("long invalid remainder: got %q, %v", got, err)
	}
}

func TestReaderBytes(t *testing.T) {
	got, err := ReaderBytes([]byte("ok\nbad\xffrest\n"))
	if !errors.Is(err, ErrInvalidUTF8) || string(got) != "ok\nbad" {
		t.Fatalf("invalid UTF-8: got %q, %v", got, err)
	}
	// A remainder of exactly the transform buffer no longer fits it.
	long := append([]byte("x\xff"), []byte(strings.Repeat("y", transformBufSize-1))...)
	if got, err = ReaderBytes(long); !errors.Is(err, ErrShortSource) || string(got) != "x" {
		t.Fatalf("long invalid remainder: got %q, %v", got, err)
	}
	if got, err = ReaderBytes(long[:len(long)-1]); !errors.Is(err, ErrInvalidUTF8) || string(got) != "x" {
		t.Fatalf("short invalid remainder: got %q, %v", got, err)
	}
}
