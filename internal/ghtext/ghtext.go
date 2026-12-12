// Package ghtext reproduces how gh 2.107.0 sanitizes text it prints: go-gh
// v2.17.1 pkg/asciisanitizer behind golang.org/x/text/transform readers and
// writers. gw and the gateway both use it, so gh's output can be matched
// byte for byte wherever it is produced.
package ghtext

import (
	"bytes"
	"errors"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

// transformBufSize is golang.org/x/text/transform's internal buffer size.
const transformBufSize = 4096

// ErrShortSource mirrors transform.ErrShortSrc, which a gh transform
// reports when an invalid UTF-8 remainder no longer fits its buffer.
var ErrShortSource = errors.New("transform: short source buffer")

// ErrInvalidUTF8 is go-gh v2.17.1 pkg/asciisanitizer's error for an invalid
// UTF-8 sequence at the end of its input.
var ErrInvalidUTF8 = errors.New("invalid UTF-8 string")

// ContentOutSanitize reproduces what gh 2.107.0 writes through its
// sanitizing IOStreams.ContentOut (a golang.org/x/text/transform.Writer
// around go-gh v2.17.1 pkg/asciisanitizer.Sanitizer that is never closed):
// C0 and C1 control characters other than \t, \n, \v and \r become caret
// notation. An invalid UTF-8 sequence stops the transform; the writer keeps
// the remainder buffered and never flushes it, or fails once the remainder
// no longer fits its buffer.
func ContentOutSanitize(raw []byte) ([]byte, error) {
	out, rest := sanitizeValid(raw)
	if rest >= transformBufSize {
		return out, ErrShortSource
	}
	return out, nil
}

// SourceEnd is how the source under a golang.org/x/text/transform Reader
// reports its end: with its last bytes, or in a further Read. Some sources
// end either way: a chunked HTTP/1.1 body returns io.EOF with its last bytes
// when net/http has already buffered the terminating zero-length chunk, and
// from a further Read when that chunk arrives later.
type SourceEnd int

const (
	// EOFWithLastBytes: the Read that returns the source's last bytes also
	// returns io.EOF. An HTTP/1.1 body of known length (net/http stops at
	// its Content-Length), and a deflated stream (a zip entry or a gzip
	// body) whose last output was still pending when its final block
	// ended (compress/flate returns that output with io.EOF).
	EOFWithLastBytes SourceEnd = iota + 1
	// EOFAfterLastBytes: the source returns its last bytes with a nil error
	// and io.EOF only from the next Read. An HTTP/2 body (net/http's
	// HTTP/2 body never returns data with io.EOF), a stored zip entry (an
	// io.SectionReader), and a deflated stream whose output was all
	// returned before its final block ended (as when its size is a
	// multiple of compress/flate's 32 KiB window, or a sync flush precedes
	// the final block).
	EOFAfterLastBytes
)

// EndReader passes reads through to a source and records how the source
// reports its end (End).
type EndReader struct {
	r   io.Reader
	end SourceEnd
}

// NewEndReader returns an EndReader reading from r.
func NewEndReader(r io.Reader) *EndReader {
	return &EndReader{r: r}
}

func (e *EndReader) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if n > 0 {
		if err == io.EOF {
			e.end = EOFWithLastBytes
		} else {
			e.end = EOFAfterLastBytes
		}
	}
	return n, err
}

// End reports how the source returned its last bytes, once it has been
// read to io.EOF. For an empty source it is EOFAfterLastBytes; ReaderBytes
// does not depend on it then.
func (e *EndReader) End() SourceEnd {
	if e.end == 0 {
		return EOFAfterLastBytes
	}
	return e.end
}

// ReaderBytes reproduces reading raw through a golang.org/x/text/transform
// Reader around go-gh's sanitizer, as gh 2.107.0 does for a pull request
// diff (pkg/cmd/pr/diff/diff.go sanitizedReader) and a run log
// (pkg/cmd/run/view/view.go copyLogWithLinePrefix): the sanitized bytes
// before the first invalid UTF-8 sequence, then the read error there. end
// is how the source gh reads raw from reports its end.
//
// At an invalid sequence the sanitizer consumes nothing more and asks for
// more input (transform.ErrShortSrc) until it is called at the end of the
// source, where it fails with ErrInvalidUTF8. The Reader keeps the
// unconsumed bytes, from the invalid sequence on, at the start of its
// transformBufSize-byte source buffer and reads more after them. If the
// buffer is full and the source has not reported its end, the Reader
// fails with ErrShortSource. So a remainder from the invalid sequence on of
// fewer than transformBufSize bytes is always ErrInvalidUTF8 and one of more
// is always ErrShortSource. A remainder of exactly transformBufSize bytes
// fills the buffer with the Read that returns the source's last bytes: it
// is ErrInvalidUTF8 if that Read also returns io.EOF (EOFWithLastBytes) and
// ErrShortSource otherwise (EOFAfterLastBytes).
func ReaderBytes(raw []byte, end SourceEnd) ([]byte, error) {
	out, rest := sanitizeValid(raw)
	switch {
	case rest == 0:
		return out, nil
	case rest < transformBufSize:
		return out, ErrInvalidUTF8
	case rest > transformBufSize:
		return out, ErrShortSource
	}
	switch end {
	case EOFWithLastBytes:
		return out, ErrInvalidUTF8
	case EOFAfterLastBytes:
		return out, ErrShortSource
	default:
		panic("ghtext: unknown SourceEnd " + strconv.Itoa(int(end)))
	}
}

// sanitizeValid returns raw up to its first invalid UTF-8 sequence with
// control characters in caret notation (Caret), and the number of bytes
// from that sequence to the end of raw (0 when raw is valid).
func sanitizeValid(raw []byte) ([]byte, int) {
	var out bytes.Buffer
	out.Grow(len(raw))
	for i := 0; i < len(raw); {
		r, size := utf8.DecodeRune(raw[i:])
		if r == utf8.RuneError && size < 2 {
			return out.Bytes(), len(raw) - i
		}
		if repl, ok := Caret(r); ok {
			out.WriteString(repl)
		} else {
			out.Write(raw[i : i+size])
		}
		i += size
	}
	return out.Bytes(), 0
}

// Caret ports go-gh v2.17.1 pkg/asciisanitizer mapControlToCaret: the caret
// notation of a C0 or C1 control character other than \t, \n, \v and \r
// (the map values are Go raw strings, so 28 and 156 map to a caret
// followed by two backslashes).
func Caret(r rune) (string, bool) {
	switch {
	case r == 9 || r == 10 || r == 11 || r == 13:
		return "", false
	case r >= 0 && r <= 31:
		return caretNotation(r), true
	case r >= 128 && r <= 159:
		return caretNotation(r - 128), true
	default:
		return "", false
	}
}

func caretNotation(c rune) string {
	if c == 28 {
		return `^\\`
	}
	return "^" + string(rune('@'+c))
}

// APIString returns what gh 2.107.0 reads for a string value s in a GitHub
// REST JSON response. go-gh v2.17.1's API transport runs JSON responses
// through the sanitizer in JSON mode: the escapes \u0000 to \u001f and
// \u0080 to \u009f (other than \t, \n, \v and \r) and raw C1 controls
// become caret notation, written into the JSON text before it is decoded,
// so the two backslashes of the replacement for 28 and 156 decode to one
// (jsonCaret). GitHub escapes backspace and form feed as \b and
// \f, which the sanitizer leaves alone, and the other C0 controls as \u00XX.
// A literal backslash followed by text that reads as such an escape is
// encoded as an escaped backslash and that text, which the sanitizer
// rewrites too: a backslash before "u001b" reads as a backslash before
// "^[".
func APIString(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		switch {
		case r == '\\':
			b.WriteByte('\\')
			if repl, ok := escapeTextCaret(s[i:]); ok {
				b.WriteString(repl)
				i += len("u00XX")
			}
		case r == '\b' || r == '\f':
			b.WriteRune(r)
		default:
			if repl, ok := jsonCaret(r); ok {
				b.WriteString(repl)
			} else {
				b.WriteString(s[i-size : i])
			}
		}
	}
	return b.String()
}

// escapeTextCaret reports whether rest starts with the text of a JSON
// \u00XX escape (lower-case "u", hex digits in either case) that go-gh's
// mapJSONControlToCaret replaces, and with what gh reads (jsonCaret).
func escapeTextCaret(rest string) (string, bool) {
	if len(rest) < len("u00XX") || !strings.HasPrefix(rest, "u00") {
		return "", false
	}
	v, err := strconv.ParseUint(rest[3:5], 16, 8)
	if err != nil {
		return "", false
	}
	return jsonCaret(rune(v))
}

// jsonCaret is what gh reads for a control character go-gh's sanitizer
// replaced inside JSON text: Caret, decoded as a JSON string. Only the
// replacement for 28 and 156 contains JSON syntax: its two backslashes are
// one escaped backslash, so gh reads a caret and one backslash.
func jsonCaret(r rune) (string, bool) {
	if r == 28 || r == 156 {
		return `^\`, true
	}
	return Caret(r)
}
