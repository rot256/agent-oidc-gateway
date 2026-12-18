// Package logtext escapes control/non-printable bytes and bounds serialized
// JSON string lengths for caller- or upstream-supplied log fields.
package logtext

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	hexDigits = "0123456789abcdef"
	hashBytes = 16 // 128-bit SHA-256 prefix (32 lowercase hex chars)
)

// HashPrefix returns the 32-character lowercase hex SHA-256 prefix used by
// EscapeHashed when truncating long inputs.
func HashPrefix(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:hashBytes])
}

// Escape returns a single-line, valid UTF-8, printable representation of s
// whose serialized JSON string length (excluding surrounding quotes) is at
// most maxJSONBytes. Literal backslashes are doubled and ASCII control bytes,
// DEL, invalid UTF-8 bytes, and non-printable Unicode runes (including C1
// controls, U+2028/U+2029, and format/BiDi controls) are rendered as \xNN per
// raw byte. Overlong inputs are truncated with a non-forgeable "\..." marker.
func Escape(s string, maxJSONBytes int) string {
	return truncateEscaped(s, maxJSONBytes, false)
}

// EscapeHashed behaves like Escape, but appends "\...#<sha256-prefix>" on
// truncation so distinct long inputs remain disambiguated.
func EscapeHashed(s string, maxJSONBytes int) string {
	return truncateEscaped(s, maxJSONBytes, true)
}

// nextEscapedUnit returns the logged representation of the next rune or
// invalid byte starting at s[i], its serialized byte length in slog's JSON
// string encoding (where '"' and '\' expand to 2 bytes), and the number of
// input bytes consumed from s.
func nextEscapedUnit(s string, i int) (unit string, jsonLen int, consumed int) {
	b := s[i]
	if b < utf8.RuneSelf {
		switch {
		case b == '\\':
			return `\\`, 4, 1
		case b == '"':
			return `"`, 2, 1
		case b >= 0x20 && b <= 0x7e:
			return s[i : i+1], 1, 1
		default:
			var esc [4]byte
			esc[0] = '\\'
			esc[1] = 'x'
			esc[2] = hexDigits[b>>4]
			esc[3] = hexDigits[b&0x0f]
			return string(esc[:]), 5, 1
		}
	}
	r, size := utf8.DecodeRuneInString(s[i:])
	if r == utf8.RuneError && size == 1 {
		var esc [4]byte
		esc[0] = '\\'
		esc[1] = 'x'
		esc[2] = hexDigits[b>>4]
		esc[3] = hexDigits[b&0x0f]
		return string(esc[:]), 5, 1
	}
	if !unicode.IsPrint(r) {
		var esc [4 * utf8.UTFMax]byte
		n := 0
		for k := 0; k < size; k++ {
			c := s[i+k]
			esc[n] = '\\'
			esc[n+1] = 'x'
			esc[n+2] = hexDigits[c>>4]
			esc[n+3] = hexDigits[c&0x0f]
			n += 4
		}
		return string(esc[:n]), size * 5, size
	}
	return s[i : i+size], size, size
}

func truncateEscaped(s string, maxLen int, withHash bool) string {
	if maxLen <= 0 {
		return ""
	}
	// Fast path for ordinary clean strings that fit within maxLen JSON bytes.
	if len(s) <= maxLen {
		clean := true
		jsonTotal := 0
		for i := 0; i < len(s); {
			b := s[i]
			if b < utf8.RuneSelf {
				if b == '\\' || b < 0x20 || b == 0x7f {
					clean = false
					break
				}
				if b == '"' {
					jsonTotal += 2
				} else {
					jsonTotal++
				}
				i++
				continue
			}
			r, size := utf8.DecodeRuneInString(s[i:])
			if (r == utf8.RuneError && size == 1) || !unicode.IsPrint(r) {
				clean = false
				break
			}
			jsonTotal += size
			i += size
		}
		if clean && jsonTotal <= maxLen {
			return s
		}
	}

	// Prefix the truncation marker with a single backslash so it cannot be
	// forged by literal input (nextEscapedUnit doubles literal backslashes
	// and uses \xNN for non-printable bytes). Account for the extra JSON escape
	// byte emitted for '\'.
	const ellipsis = `\...`
	suffixJSONLen := len(ellipsis) + 1
	if withHash {
		suffixJSONLen += 1 + hashBytes*2
	}
	if maxLen <= suffixJSONLen {
		suffix := ellipsis
		if withHash {
			suffix = ellipsis + "#" + HashPrefix(s)
		}
		if maxLen <= 1 {
			return ""
		}
		return suffix[:maxLen-1]
	}
	prefixLimit := maxLen - suffixJSONLen

	var b strings.Builder
	b.Grow(min(len(s), maxLen))
	totalJSON := 0
	prefixCut := 0
	truncated := false

	for i := 0; i < len(s); {
		unit, uJSON, consumed := nextEscapedUnit(s, i)
		if totalJSON+uJSON > maxLen {
			truncated = true
			break
		}
		b.WriteString(unit)
		totalJSON += uJSON
		if totalJSON <= prefixLimit {
			prefixCut = b.Len()
		}
		i += consumed
	}

	if !truncated {
		return b.String()
	}

	out := b.String()[:prefixCut]
	if withHash {
		return out + ellipsis + "#" + HashPrefix(s)
	}
	return out + ellipsis
}

// JSON marshals v for logging as a nested JSON value. Caller- or
// upstream-supplied strings inside v stay parseable: every non-ASCII rune that
// is not printable (C1 controls, U+2028/U+2029, format and BiDi controls) is
// written as a \uXXXX escape, so a log viewer never renders it. ASCII control
// bytes, quotes and backslashes are already escaped by encoding/json.
func JSON(v any) (json.RawMessage, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	clean := true
	for _, r := range string(raw) {
		if r >= utf8.RuneSelf && !unicode.IsPrint(r) {
			clean = false
			break
		}
	}
	if clean {
		return raw, nil
	}
	var b strings.Builder
	b.Grow(len(raw) + 16)
	for _, r := range string(raw) {
		if r < utf8.RuneSelf || unicode.IsPrint(r) {
			b.WriteRune(r)
			continue
		}
		// Non-ASCII runes occur only inside JSON strings, where \uXXXX is valid.
		if r > 0xffff {
			r1, r2 := utf16.EncodeRune(r)
			writeU16(&b, r1)
			writeU16(&b, r2)
			continue
		}
		writeU16(&b, r)
	}
	return json.RawMessage(b.String()), nil
}

func writeU16(b *strings.Builder, r rune) {
	b.WriteString(`\u`)
	for shift := 12; shift >= 0; shift -= 4 {
		b.WriteByte(hexDigits[(r>>shift)&0xf])
	}
}
