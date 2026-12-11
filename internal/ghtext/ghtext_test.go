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

func TestAPIString(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"plain", "plain"},
		// ESC and the C1 CSI become caret notation; \t, \n, \v and \r stay.
		{"a\x1b[1m\u009bz", "a^[[1m^[z"},
		{"t\tn\nv\vr\r", "t\tn\nv\vr\r"},
		// GitHub sends backspace and form feed as \b and \f.
		{"b\bf\f", "b\bf\f"},
		// The replacement for 28 and 156 is written into the JSON text,
		// where its two backslashes decode to one.
		{"\x00\x1c\x7f", "^@^\\\x7f"},
		{"a\u009cb", `a^\b`},
		// Escape text after a literal backslash: lower-case u, hex in
		// either case, only the escapes the sanitizer maps.
		{`x\u001by`, `x\^[y`},
		{`x\u001By`, `x\^[y`},
		{`x\U001by`, `x\U001by`},
		{`x\u0009y`, `x\u0009y`},
		{`x\u0085y`, `x\^Ey`},
		{`x\u001cy`, `x\^\y`},
		{`x\u009Cy`, `x\^\y`},
		{`x\\u001by`, `x\\^[y`},
		{`x\u001`, `x\u001`},
		{`x\u00zz`, `x\u00zz`},
		{"x\\\x1b", `x\^[`},
	} {
		if got := APIString(tc.in); got != tc.want {
			t.Errorf("APIString(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
