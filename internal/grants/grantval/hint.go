package grantval

import (
	"encoding/json/jsontext"
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/strictjson"
	"github.com/rot256/agent-oidc-gateway/internal/termtext"
)

// IntentHint directs agents back to the tool that can request an automatic decision.
const IntentHint = `submit an intent with bx intent "...", wait for approval with bx wait, then retry the operation`

// HintPair is one (permission, target) selector formatted into a `bx add` hint.
// MaxRedemptions is the redemption budget a raw secret is requested with.
type HintPair struct {
	Permission     string `json:"permission"`
	Target         string `json:"target"`
	MaxRedemptions int    `json:"max_redemptions,omitzero"`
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
	return unicode.IsControl(r) || termtext.IsFormatOrIgnorable(r) || r == '\u2028' || r == '\u2029'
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

func invalidUTF8HintPrefix(pairs []HintPair) string {
	hasBranch := false
	hasTag := false
	hasOther := false
	for _, p := range pairs {
		if utf8.ValidString(p.Permission) && utf8.ValidString(p.Target) {
			continue
		}
		if p.Permission == "github:contents:write" {
			if _, ref, ok := strings.Cut(p.Target, "@"); ok {
				if strings.HasPrefix(ref, "tag:") {
					hasTag = true
				} else {
					hasBranch = true
				}
				continue
			}
		}
		hasOther = true
	}
	switch {
	case hasTag && !hasBranch && !hasOther:
		return "tag name is not valid UTF-8 and cannot be requested through bx; rename the tag: "
	case hasBranch && !hasTag && !hasOther:
		return "branch name is not valid UTF-8 and cannot be requested through bx; rename the branch: "
	case hasBranch && hasTag && !hasOther:
		return "ref name is not valid UTF-8 and cannot be requested through bx; rename the ref: "
	default:
		return "target is not valid UTF-8 and cannot be requested through bx: "
	}
}

// FormatRequestHint formats a safe `bx add` hint for one or more missing
// (permission, target) selectors. Targets that are not valid UTF-8 cannot be
// requested through `bx`, so they omit both shell commands and JSON payloads,
// render invalid bytes unambiguously as \xNN, and suggest renaming the branch
// or tag. Valid printable targets use POSIX single-quote quoting (escaping
// embedded single quotes) so the command is byte-exact in every POSIX shell
// regardless of locale. Valid targets containing control, Unicode format,
// default-ignorable, or U+2028/U+2029 separator runes omit the shell command, render
// visible escapes, warn about invisible characters, and provide the exact JSON
// payload for `bx add --json -`. Show a shared redemption budget with
// `--max-redemptions` and keep differing budgets in the JSON payload.
func FormatRequestHint(pairs []HintPair) string {
	if len(pairs) == 0 {
		return ""
	}
	hasInvalidUTF8 := false
	for _, p := range pairs {
		if !utf8.ValidString(p.Permission) || !utf8.ValidString(p.Target) {
			hasInvalidUTF8 = true
			break
		}
	}
	if hasInvalidUTF8 {
		escaped := make([]string, len(pairs))
		for i, p := range pairs {
			escaped[i] = termtext.EscapeDisplayName(p.arg())
		}
		return invalidUTF8HintPrefix(pairs) + strings.Join(escaped, ", ")
	}
	hasUnsafe := false
	sharedBudget := true
	for _, p := range pairs {
		if strings.ContainsFunc(p.Permission, isHintUnsafeRune) || strings.ContainsFunc(p.Target, isHintUnsafeRune) {
			hasUnsafe = true
			break
		}
		sharedBudget = sharedBudget && p.MaxRedemptions == pairs[0].MaxRedemptions
	}
	if !hasUnsafe && sharedBudget {
		parts := make([]string, len(pairs))
		for i, p := range pairs {
			parts[i] = posixSingleQuote(p.arg())
		}
		cmd := "run: bx add " + strings.Join(parts, " ")
		if n := pairs[0].MaxRedemptions; n > 0 {
			cmd += " --max-redemptions " + strconv.Itoa(n)
		}
		return cmd
	}
	if !hasUnsafe {
		return "use bx add --json - with " + hintJSON(pairs)
	}
	escaped := make([]string, len(pairs))
	for i, p := range pairs {
		escaped[i] = termtext.EscapeDisplayName(p.arg())
	}
	hint := "target contains invisible characters (no shell command): " + strings.Join(escaped, ", ")
	if raw := hintJSON(pairs); raw != "" {
		hint += "; use bx add --json - with " + raw
	}
	return hint
}

// hintJSON returns the `bx add --json -` payload for pairs with unsafe runes
// escaped, or "" if it cannot be encoded.
func hintJSON(pairs []HintPair) string {
	raw, err := strictjson.Marshal(struct {
		Pairs []HintPair `json:"pairs"`
	}{Pairs: pairs}, jsontext.EscapeForHTML(false))
	if err != nil {
		return ""
	}
	return escapeJSONUnsafeRunes(raw)
}
