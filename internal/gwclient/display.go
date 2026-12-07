package gwclient

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/logscrub"
)

func normalizeCRLFWithMap(s string) (string, []int) {
	posMap := make([]int, len(s)+1)
	if !strings.Contains(s, "\r\n") {
		for i := range posMap {
			posMap[i] = i
		}
		return s, posMap
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		posMap[i] = b.Len()
		if s[i] == '\r' && i+1 < len(s) && s[i+1] == '\n' {
			b.WriteByte('\n')
			posMap[i+1] = b.Len()
			i += 2
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	posMap[len(s)] = b.Len()
	return b.String(), posMap
}

func filterDisplayRunesWithMap(s string, multiline bool) (string, []int) {
	posMap := make([]int, len(s)+1)
	var b strings.Builder
	b.Grow(len(s))
	markSkipped := func(start, end, dst int) {
		for j := start; j < end; j++ {
			posMap[j] = dst
		}
	}
	for i := 0; i < len(s); {
		cur := b.Len()
		r, width := utf8.DecodeRuneInString(s[i:])
		if nextPos, ok := logscrub.SkipTerminalEscape(s, i, r, width); ok {
			markSkipped(i, nextPos, cur)
			i = nextPos
			continue
		}
		markSkipped(i, i+width, cur)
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
	posMap[len(s)] = b.Len()
	return b.String(), posMap
}

func filterDisplayRunes(s string, multiline bool) string {
	norm, _ := normalizeCRLFWithMap(s)
	out, _ := filterDisplayRunesWithMap(norm, multiline)
	return out
}

func crlfNormalizedSecrets(knownSecrets []string) []string {
	if len(knownSecrets) == 0 {
		return nil
	}
	out := make([]string, 0, len(knownSecrets))
	for _, secret := range knownSecrets {
		if secret == "" {
			continue
		}
		out = append(out, strings.ReplaceAll(secret, "\r\n", "\n"))
	}
	return out
}

func displayNormalizedSecrets(knownSecrets []string, multiline bool) []string {
	if len(knownSecrets) == 0 {
		return nil
	}
	out := make([]string, 0, len(knownSecrets))
	for _, secret := range knownSecrets {
		if secret == "" {
			continue
		}
		norm := filterDisplayRunes(secret, multiline)
		// Avoid redacting ordinary spaces when a control- or whitespace-only
		// secret collapses to whitespace; raw matches were already scrubbed.
		if strings.TrimSpace(norm) != "" {
			out = append(out, norm)
		}
	}
	return out
}

func sanitizeDisplay(s string, multiline bool, knownSecrets []string) string {
	if s == "" {
		return ""
	}
	norm, rawToNorm := normalizeCRLFWithMap(s)
	filtered, normToFiltered := filterDisplayRunesWithMap(norm, multiline)

	var spans []secretSpan
	for _, sp := range collectSecretSpans(s, knownSecrets) {
		spans = append(spans, secretSpan{
			start: normToFiltered[rawToNorm[sp.start]],
			end:   normToFiltered[rawToNorm[sp.end]],
			isPEM: sp.isPEM,
		})
	}
	if norm != s || len(knownSecrets) > 0 {
		for _, sp := range collectSecretSpans(norm, crlfNormalizedSecrets(knownSecrets)) {
			spans = append(spans, secretSpan{
				start: normToFiltered[sp.start],
				end:   normToFiltered[sp.end],
				isPEM: sp.isPEM,
			})
		}
	}
	spans = append(spans, collectSecretSpans(filtered, displayNormalizedSecrets(knownSecrets, multiline))...)
	return applySecretSpans(filtered, spans)
}

// FormatSafeDiagnostic checks message against knownSecrets before any display
// normalization so secrets containing newlines, tabs, or control characters are
// caught, masks the entire diagnostic if any known secret matches, and applies
// single-line display sanitization to safe messages.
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
	return SanitizeDisplayText(message, knownSecrets...)
}

// SanitizeDisplayText scrubs gateway bearer tokens and private keys, removes
// ANSI/C1 terminal escape sequences, normalizes line breaks and tabs to single
// spaces, and strips all C0/C1 control characters, line/paragraph separators,
// and Unicode format/BiDi characters (unicode.Cf).
func SanitizeDisplayText(s string, knownSecrets ...string) string {
	return sanitizeDisplay(s, false, knownSecrets)
}

// SanitizeMultilineDisplayText scrubs gateway bearer tokens and private keys,
// normalizes CRLF to LF, removes ANSI/C1 terminal escape sequences, preserves
// LF and TAB for Markdown layout/indentation, and strips bare CR, U+2028/U+2029,
// C0/C1 controls, and Unicode format/BiDi characters (unicode.Cf).
func SanitizeMultilineDisplayText(s string, knownSecrets ...string) string {
	return sanitizeDisplay(s, true, knownSecrets)
}
