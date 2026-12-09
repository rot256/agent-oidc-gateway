package grantval

import (
	"encoding/json/jsontext"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf16"

	"github.com/rot256/agent-oidc-gateway/internal/strictjson"
	"github.com/rot256/agent-oidc-gateway/internal/termtext"
)

// HintPair is one (permission, target) selector formatted into a `gw request` hint.
type HintPair struct {
	Permission string `json:"permission"`
	Target     string `json:"target"`
}

func (h HintPair) arg() string {
	if h.Target == "" {
		return h.Permission
	}
	return h.Permission + "=" + h.Target
}

func posixSingleQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}

func isHintUnsafeRune(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
}

func escapeJSONUnsafeRunes(raw []byte) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range string(raw) {
		if isHintUnsafeRune(r) {
			if r <= 0xFFFF {
				fmt.Fprintf(&b, "\\u%04x", r)
			} else {
				r1, r2 := utf16.EncodeRune(r)
				fmt.Fprintf(&b, "\\u%04x\\u%04x", r1, r2)
			}
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// FormatRequestHint formats a safe `gw request` hint for one or more missing
// (permission, target) selectors. Printable targets use POSIX single-quote
// quoting (escaping embedded single quotes) so the command is byte-exact in
// every POSIX shell regardless of locale. Targets containing control, Unicode
// format, or U+2028/U+2029 line/paragraph separator runes omit the shell
// command, render visible escapes, warn about invisible characters, and provide
// the exact JSON payload for `gw request --json -`.
func FormatRequestHint(pairs []HintPair) string {
	if len(pairs) == 0 {
		return ""
	}
	hasUnsafe := false
	for _, p := range pairs {
		if strings.ContainsFunc(p.Permission, isHintUnsafeRune) || strings.ContainsFunc(p.Target, isHintUnsafeRune) {
			hasUnsafe = true
			break
		}
	}
	if !hasUnsafe {
		parts := make([]string, len(pairs))
		for i, p := range pairs {
			parts[i] = posixSingleQuote(p.arg())
		}
		return "run: gw request " + strings.Join(parts, " ")
	}
	escaped := make([]string, len(pairs))
	for i, p := range pairs {
		escaped[i] = termtext.EscapeDisplayName(p.arg())
	}
	hint := "target contains invisible characters (no shell command): " + strings.Join(escaped, ", ")
	if raw, err := strictjson.Marshal(struct {
		Pairs []HintPair `json:"pairs"`
	}{Pairs: pairs}, jsontext.EscapeForHTML(false)); err == nil {
		hint += "; use gw request --json - with " + escapeJSONUnsafeRunes(raw)
	}
	return hint
}
