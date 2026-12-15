// Package termtext strips terminal escape sequences for safe display output.
package termtext

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// StripTerminalEscapes removes 7-bit ESC (\x1b) and 8-bit C1 (U+0090, U+0098,
// U+009B, U+009D, U+009E, U+009F) CSI, OSC/DCS/SOS/PM/APC, and Fe/nF escape
// sequences so neither escape introducers nor their parameter payloads reach
// terminal output.
func StripTerminalEscapes(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, width := utf8.DecodeRuneInString(s[i:])
		if next, ok := SkipTerminalEscape(s, i, r, width); ok {
			i = next
			continue
		}
		b.WriteRune(r)
		i += width
	}
	return b.String()
}

// SkipTerminalEscape advances past a 7-bit or 8-bit terminal escape sequence
// starting at s[i] (decoded as r of byte length width).
func SkipTerminalEscape(s string, i int, r rune, width int) (int, bool) {
	switch {
	case r == '\x1b':
		i += width
		if i >= len(s) {
			return i, true
		}
		next, nextW := utf8.DecodeRuneInString(s[i:])
		switch next {
		case '\x18', '\x1a': // CAN or SUB cancels escape; consume it and resume normal text
			return i + nextW, true
		case '[':
			return skipCSIBody(s, i+nextW), true
		case ']', 'P', 'X', '^', '_':
			return skipControlStringBody(s, i+nextW), true
		default:
			// Intermediates 0x20..0x2F followed by final 0x30..0x7E.
			for i < len(s) && s[i] >= 0x20 && s[i] <= 0x2F {
				i++
			}
			if i < len(s) && (s[i] == 0x18 || s[i] == 0x1a) {
				return i + 1, true
			}
			if i < len(s) && s[i] >= 0x30 && s[i] <= 0x7E {
				i++
			}
			return i, true
		}
	case r == '\u009b': // 8-bit C1 CSI
		return skipCSIBody(s, i+width), true
	case r == '\u009d' || r == '\u0090' || r == '\u0098' || r == '\u009e' || r == '\u009f': // 8-bit C1 OSC/DCS/SOS/PM/APC
		return skipControlStringBody(s, i+width), true
	default:
		return i, false
	}
}

func skipCSIBody(s string, i int) int {
	for i < len(s) {
		b := s[i]
		if b == 0x18 || b == 0x1a { // CAN or SUB cancels CSI; consume it and resume normal text
			return i + 1
		}
		if b >= 0x20 && b <= 0x3F {
			i++
			continue
		}
		if b < 0x20 && b != '\n' && b != '\r' && b != '\x1b' {
			i++
			continue
		}
		r, w := utf8.DecodeRuneInString(s[i:])
		if unicode.Is(unicode.Cf, r) {
			i += w
			continue
		}
		break
	}
	if i < len(s) && s[i] >= 0x40 && s[i] <= 0x7E {
		i++
	}
	return i
}

func skipControlStringBody(s string, i int) int {
	for i < len(s) {
		r, w := utf8.DecodeRuneInString(s[i:])
		if r == '\x07' || r == '\u009c' || r == '\x18' || r == '\x1a' {
			return i + w
		}
		if r == '\n' || r == '\r' {
			// Bound unclosed control strings at line end so a malformed sequence
			// cannot swallow subsequent lines.
			return i
		}
		if r == '\x1b' && i+w < len(s) && s[i+w] == '\\' {
			return i + w + 1
		}
		i += w
	}
	return i
}

// IsFormatOrIgnorable reports format and default-ignorable characters that
// may disappear or affect rendering when printed literally.
func IsFormatOrIgnorable(r rune) bool {
	return unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Variation_Selector, r) ||
		unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r)
}

// ContainsDisallowedIntentRune reports whether s is invalid UTF-8 or contains
// control (Cc other than '\n', '\r', '\t'), format, bidi, tag (U+E0000..U+E007F),
// default-ignorable, variation-selector, Braille pattern blank (U+2800),
// surrogate (Cs), private-use (Co), unassigned (Cn), noncharacter, or Unicode
// line/paragraph separator (Zl/Zp) runes that could hide or reorder
// instructions between human review and an automatic decider.
func ContainsDisallowedIntentRune(s string) bool {
	if !utf8.ValidString(s) {
		return true
	}
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' {
			continue
		}
		if r == '\u2800' ||
			unicode.Is(unicode.Cc, r) ||
			unicode.Is(unicode.Cs, r) ||
			unicode.Is(unicode.Co, r) ||
			unicode.Is(unicode.Zl, r) ||
			unicode.Is(unicode.Zp, r) ||
			unicode.Is(unicode.Bidi_Control, r) ||
			unicode.Is(unicode.Noncharacter_Code_Point, r) ||
			IsFormatOrIgnorable(r) ||
			(r >= 0xE0000 && r <= 0xE007F) ||
			!unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S, unicode.Zs) {
			return true
		}
	}
	return false
}

const (
	// MaxIntentConsecutiveBlankLines bounds consecutive blank lines in intent
	// text so padding cannot push instructions out of the human reviewer's view.
	MaxIntentConsecutiveBlankLines = 2
	// MaxIntentWhitespaceRun bounds contiguous whitespace characters within a
	// single line of intent text (reset at line breaks so indented markdown,
	// YAML, and aligned tables are accepted).
	MaxIntentWhitespaceRun = 64
)

// NormalizeIntentText validates agent-supplied intent text for both the CLI and
// Bastion and trims any trailing blank lines so the exact text reviewed by the
// human is sent to the decider without hidden characters or vertical/horizontal
// padding.
func NormalizeIntentText(s string) (string, error) {
	if !utf8.ValidString(s) {
		return "", errors.New("intent text must be valid UTF-8")
	}
	if ContainsDisallowedIntentRune(s) {
		return "", errors.New("intent text must not contain control, format, bidi, tag, unassigned, noncharacter, or invisible characters")
	}
	if strings.TrimSpace(s) == "" {
		return "", errors.New("intent text must not be empty")
	}
	// Reject bare CR (not part of CRLF) and runs of >64 whitespace characters
	// within a single line (counter resets at line breaks; newlines do not count).
	wsRun := 0
	for i := 0; i < len(s); {
		r, w := utf8.DecodeRuneInString(s[i:])
		if r == '\r' {
			if i+w >= len(s) || s[i+w] != '\n' {
				return "", errors.New("intent text must not contain bare carriage returns")
			}
			i += w
			continue
		}
		if r == '\n' {
			wsRun = 0
			i += w
			continue
		}
		if unicode.IsSpace(r) {
			wsRun++
			if wsRun > MaxIntentWhitespaceRun {
				return "", fmt.Errorf("intent text must not contain runs of more than %d whitespace characters on a line", MaxIntentWhitespaceRun)
			}
		} else {
			wsRun = 0
		}
		i += w
	}
	normalized := strings.ReplaceAll(s, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) == "" {
		return "", errors.New("intent text must not start with a blank line")
	}
	// Trim trailing blank lines rather than rejecting piped markdown/documents
	// that end with extra blank lines.
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	consecBlank := 0
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			consecBlank++
			if consecBlank > MaxIntentConsecutiveBlankLines {
				return "", fmt.Errorf("intent text must not contain more than %d consecutive blank lines", MaxIntentConsecutiveBlankLines)
			}
		} else {
			consecBlank = 0
		}
	}
	return strings.Join(lines, "\n"), nil
}

// ValidateIntentText validates agent-supplied intent text for both the CLI and
// Bastion so the exact text reviewed by the human is sent to the decider
// without hidden characters or whitespace/blank-line padding.
func ValidateIntentText(s string) error {
	_, err := NormalizeIntentText(s)
	return err
}

func isInvisibleOrControlDisplayRune(r rune) bool {
	return unicode.IsControl(r) || IsFormatOrIgnorable(r) || (unicode.IsSpace(r) && r != ' ')
}

// EscapeDisplayName formats an identifier (such as a branch name or grant
// target) for human-readable terminal output without dropping characters:
// literal backslashes are doubled so escapes stay unambiguous, invalid UTF-8
// bytes are rendered as \xNN, while control
// characters, Unicode format and default-ignorable characters, and non-ASCII
// whitespace (such as NBSP) are rendered visibly as \uXXXX (or
// \UXXXXXXXX above U+FFFF).
func EscapeDisplayName(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, width := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && width == 1 {
			fmt.Fprintf(&b, "\\x%02x", s[i])
			i++
			continue
		}
		if r == '\\' {
			b.WriteString(`\\`)
			i += width
			continue
		}
		if isInvisibleOrControlDisplayRune(r) {
			if r <= 0xFFFF {
				fmt.Fprintf(&b, "\\u%04x", r)
			} else {
				fmt.Fprintf(&b, "\\U%08x", r)
			}
			i += width
			continue
		}
		b.WriteRune(r)
		i += width
	}
	return b.String()
}
