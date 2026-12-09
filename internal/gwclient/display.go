package gwclient

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/termtext"
)

func filterDisplayRunes(s string, multiline bool) string {
	if s == "" {
		return ""
	}
	norm := strings.ReplaceAll(s, "\r\n", "\n")
	var b strings.Builder
	b.Grow(len(norm))
	for i := 0; i < len(norm); {
		r, width := utf8.DecodeRuneInString(norm[i:])
		if nextPos, ok := termtext.SkipTerminalEscape(norm, i, r, width); ok {
			i = nextPos
			continue
		}
		if multiline {
			if r == '\n' || r == '\t' {
				b.WriteRune(r)
			} else if r != '\r' && r != '\u2028' && r != '\u2029' && !unicode.IsControl(r) && !unicode.Is(unicode.Cf, r) {
				b.WriteRune(r)
			}
		} else {
			if r == '\t' || r == '\n' || r == '\r' || r == '\u2028' || r == '\u2029' {
				b.WriteByte(' ')
			} else if !unicode.IsControl(r) && !unicode.Is(unicode.Cf, r) {
				b.WriteRune(r)
			}
		}
		i += width
	}
	return b.String()
}

// FormatSafeDiagnostic checks message against knownSecrets held by gw itself
// (such as raw secrets redeemed during gw run or read from stdin by gw
// tokenize), masks the entire diagnostic if any known secret matches, and
// applies single-line terminal display sanitization to safe messages.
func FormatSafeDiagnostic(message string, knownSecrets ...string) string {
	normMsg := strings.ReplaceAll(message, "\r\n", "\n")
	for _, value := range knownSecrets {
		if value == "" {
			continue
		}
		normVal := strings.ReplaceAll(value, "\r\n", "\n")
		if strings.Contains(message, value) || strings.Contains(normMsg, normVal) {
			return "[REDACTED]"
		}
	}
	clean := SanitizeDisplayText(message)
	for _, value := range knownSecrets {
		if value == "" {
			continue
		}
		if strings.Contains(clean, value) {
			return "[REDACTED]"
		}
		if norm := SanitizeDisplayText(value); strings.TrimSpace(norm) != "" && strings.Contains(clean, norm) {
			return "[REDACTED]"
		}
	}
	return clean
}

// SanitizeDisplayText removes ANSI/C1 terminal escape sequences, normalizes
// line breaks and tabs to single spaces, and strips all C0/C1 control
// characters, line/paragraph separators, and Unicode format/BiDi characters
// (unicode.Cf).
func SanitizeDisplayText(s string) string {
	return filterDisplayRunes(s, false)
}

// SanitizeMultilineDisplayText normalizes CRLF to LF, removes ANSI/C1 terminal
// escape sequences, preserves LF and TAB for Markdown layout/indentation, and
// strips bare CR, U+2028/U+2029, C0/C1 controls, and Unicode format/BiDi
// characters (unicode.Cf).
func SanitizeMultilineDisplayText(s string) string {
	return filterDisplayRunes(s, true)
}
