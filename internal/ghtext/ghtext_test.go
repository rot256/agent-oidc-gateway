package ghtext

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/iotest"
	"unicode/utf8"

	"golang.org/x/text/transform"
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
	// The never-closed writer fails once the remainder fills its buffer.
	long := append([]byte("x\xff"), []byte(strings.Repeat("y", transformBufSize-1))...)
	if got, err = ContentOutSanitize(long); !errors.Is(err, ErrShortSource) || string(got) != "x" {
		t.Fatalf("long invalid remainder: got %q, %v", got, err)
	}
	if got, err = ContentOutSanitize(long[:len(long)-1]); err != nil || string(got) != "x" {
		t.Fatalf("short invalid remainder: got %q, %v", got, err)
	}
}

func TestReaderBytes(t *testing.T) {
	got, err := ReaderBytes([]byte("ok\nbad\xffrest\n"), EOFAfterLastBytes)
	if !errors.Is(err, ErrInvalidUTF8) || string(got) != "ok\nbad" {
		t.Fatalf("invalid UTF-8: got %q, %v", got, err)
	}
	// Only a remainder (from the invalid byte on) of exactly the transform
	// buffer depends on how the source reports its end.
	for _, tc := range []struct {
		rest int
		end  SourceEnd
		want error
	}{
		{transformBufSize - 1, EOFAfterLastBytes, ErrInvalidUTF8},
		{transformBufSize - 1, EOFWithLastBytes, ErrInvalidUTF8},
		{transformBufSize, EOFWithLastBytes, ErrInvalidUTF8},
		{transformBufSize, EOFAfterLastBytes, ErrShortSource},
		{transformBufSize + 1, EOFWithLastBytes, ErrShortSource},
		{transformBufSize + 1, EOFAfterLastBytes, ErrShortSource},
	} {
		raw := append([]byte("x\xff"), []byte(strings.Repeat("y", tc.rest-1))...)
		if got, err = ReaderBytes(raw, tc.end); !errors.Is(err, tc.want) || string(got) != "x" {
			t.Fatalf("remainder %d, end %d: got %q, %v; want %v", tc.rest, tc.end, got, err, tc.want)
		}
	}
}

// utf8Stop is go-gh v2.17.1 asciisanitizer.Sanitizer's handling of
// invalid UTF-8 (it passes the ASCII text of these tests through
// unchanged): it asks for more input at an invalid sequence until it is
// called at the end of its source, then fails.
type utf8Stop struct{ transform.NopResetter }

func (utf8Stop) Transform(dst, src []byte, atEOF bool) (nDst, nSrc int, err error) {
	for nSrc < len(src) {
		r, size := utf8.DecodeRune(src[nSrc:])
		if r == utf8.RuneError && size < 2 {
			if !atEOF {
				return nDst, nSrc, transform.ErrShortSrc
			}
			return nDst, nSrc, ErrInvalidUTF8
		}
		if nDst+size > len(dst) {
			return nDst, nSrc, transform.ErrShortDst
		}
		nDst += copy(dst[nDst:], src[nSrc:nSrc+size])
		nSrc += size
	}
	return nDst, nSrc, nil
}

// eofWithLastBytes returns io.EOF with the last bytes of r, like an
// HTTP/1.1 body of known length.
type eofWithLastBytes struct{ r *bytes.Reader }

func (e eofWithLastBytes) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if err == nil && e.r.Len() == 0 {
		err = io.EOF
	}
	return n, err
}

// flushingCloser sync-flushes a deflate stream before closing it.
type flushingCloser struct{ *flate.Writer }

func (f flushingCloser) Close() error {
	if err := f.Flush(); err != nil {
		return err
	}
	return f.Writer.Close()
}

// TestReaderBytesMatchesTransformReader checks ReaderBytes, given the end
// an EndReader records, against a real golang.org/x/text/transform Reader
// reading the same source: readers that report their end with or after
// their last bytes, and stored and deflated zip entries of sizes around
// compress/flate's 32 KiB window, read the way gh reads run logs.
func TestReaderBytesMatchesTransformReader(t *testing.T) {
	body := func(total, rest int) []byte {
		b := bytes.Repeat([]byte("abcdefghij"), total/10+1)[:total]
		for i := 79; i < total; i += 80 {
			b[i] = '\n'
		}
		b[total-rest] = 0xff
		return b
	}
	check := func(t *testing.T, name string, raw []byte, open func() io.Reader) {
		t.Helper()
		er := NewEndReader(open())
		if _, err := io.Copy(io.Discard, er); err != nil {
			t.Fatal(err)
		}
		want, wantErr := io.ReadAll(transform.NewReader(open(), utf8Stop{}))
		got, gotErr := ReaderBytes(raw, er.End())
		if !bytes.Equal(got, want) || gotErr == nil || wantErr == nil || gotErr.Error() != wantErr.Error() {
			t.Errorf("%s: ReaderBytes = %d bytes, %v; transform.Reader = %d bytes, %v", name, len(got), gotErr, len(want), wantErr)
		}
	}
	sizes := []int{4096, 4097, 5000, 32767, 32768, 32769, 65536, 65537, 98304, 100000}
	rests := []int{transformBufSize - 1, transformBufSize, transformBufSize + 1}
	for _, total := range sizes {
		for _, rest := range rests {
			if rest > total {
				continue
			}
			raw := body(total, rest)
			name := fmt.Sprintf("total %d rest %d", total, rest)
			check(t, name+" bytes.Reader", raw, func() io.Reader { return bytes.NewReader(raw) })
			check(t, name+" one byte at a time", raw, func() io.Reader { return iotest.OneByteReader(bytes.NewReader(raw)) })
			check(t, name+" EOF with last bytes", raw, func() io.Reader { return eofWithLastBytes{bytes.NewReader(raw)} })
			for _, entry := range []struct {
				method  uint16
				flushed bool
			}{{zip.Store, false}, {zip.Deflate, false}, {zip.Deflate, true}} {
				var zb bytes.Buffer
				zw := zip.NewWriter(&zb)
				if entry.flushed {
					// A sync flush before the final block: the deflated
					// output is all returned before the final block ends,
					// whatever its size.
					zw.RegisterCompressor(zip.Deflate, func(w io.Writer) (io.WriteCloser, error) {
						fw, err := flate.NewWriter(w, flate.DefaultCompression)
						return flushingCloser{fw}, err
					})
				}
				w, err := zw.CreateHeader(&zip.FileHeader{Name: "1_Run tests.txt", Method: entry.method})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := w.Write(raw); err != nil {
					t.Fatal(err)
				}
				if err := zw.Close(); err != nil {
					t.Fatal(err)
				}
				zr, err := zip.NewReader(bytes.NewReader(zb.Bytes()), int64(zb.Len()))
				if err != nil {
					t.Fatal(err)
				}
				check(t, fmt.Sprintf("%s zip method %d flushed %v", name, entry.method, entry.flushed), raw, func() io.Reader {
					rc, err := zr.File[0].Open()
					if err != nil {
						t.Fatal(err)
					}
					return rc
				})
			}
		}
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
