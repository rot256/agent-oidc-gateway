// Package ghtext reproduces how gh 2.107.0 sanitizes text it prints: go-gh
// v2.17.1 pkg/asciisanitizer behind golang.org/x/text/transform readers and
// writers. gw and the gateway both use it, so gh's output can be matched
// byte for byte wherever it is produced.
package ghtext

import (
	"bytes"
	"errors"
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
	out, err := ReaderBytes(raw)
	if errors.Is(err, ErrInvalidUTF8) {
		return out, nil
	}
	return out, err
}

// ReaderBytes reproduces reading raw through a golang.org/x/text/transform
// Reader around go-gh's sanitizer, as gh 2.107.0 does for a pull request
// diff (pkg/cmd/pr/diff/diff.go sanitizedReader) and a run log
// (pkg/cmd/run/view/view.go copyLogWithLinePrefix): the sanitized bytes
// before the first invalid UTF-8 sequence, then the read error there. The
// sanitizer waits for more input at an invalid sequence, so the reader fails
// with ErrInvalidUTF8 at EOF, or with ErrShortSource once the remainder no
// longer fits its buffer.
func ReaderBytes(raw []byte) ([]byte, error) {
	var out bytes.Buffer
	out.Grow(len(raw))
	for i := 0; i < len(raw); {
		r, size := utf8.DecodeRune(raw[i:])
		if r == utf8.RuneError && size < 2 {
			if len(raw)-i >= transformBufSize {
				return out.Bytes(), ErrShortSource
			}
			return out.Bytes(), ErrInvalidUTF8
		}
		if repl, ok := Caret(r); ok {
			out.WriteString(repl)
		} else {
			out.Write(raw[i : i+size])
		}
		i += size
	}
	return out.Bytes(), nil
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
