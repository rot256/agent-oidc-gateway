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

// HintPair is one (permission, target) selector formatted into a `gw add` hint.
// SourceIP is the AWS source address the grant is bound to, if any;
// MaxRedemptions is the redemption budget a raw secret is requested with.
type HintPair struct {
	Permission     string `json:"permission"`
	Target         string `json:"target"`
	SourceIP       string `json:"source_ip,omitempty"`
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

// FormatRequestHint formats a safe `gw add` hint for one or more missing
// (permission, target) selectors. Targets that are not valid UTF-8 cannot be
// requested through `gw`, so they omit both shell commands and JSON payloads,
// render invalid bytes unambiguously as \xNN, and suggest renaming the branch
// or tag. Valid printable targets use POSIX single-quote quoting (escaping
// embedded single quotes) so the command is byte-exact in every POSIX shell
// regardless of locale. Valid targets containing control, Unicode format,
// default-ignorable, or U+2028/U+2029 separator runes omit the shell command, render
// visible escapes, warn about invisible characters, and provide the exact JSON
// payload for `gw add --json -`. A source IP and a redemption budget shared
// by every pair become `--source-ip` and `--max-redemptions`; pairs with
// differing terms get the JSON payload, which carries each pair's own.
func FormatRequestHint(pairs []HintPair) string {
	if len(pairs) == 0 {
		return ""
	}
	hasInvalidUTF8 := false
	for _, p := range pairs {
		if !utf8.ValidString(p.Permission) || !utf8.ValidString(p.Target) || !utf8.ValidString(p.SourceIP) {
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
	sharedIP := true
	for _, p := range pairs {
		if strings.ContainsFunc(p.Permission, isHintUnsafeRune) || strings.ContainsFunc(p.Target, isHintUnsafeRune) ||
			strings.ContainsFunc(p.SourceIP, isHintUnsafeRune) {
			hasUnsafe = true
			break
		}
		sharedIP = sharedIP && p.SourceIP == pairs[0].SourceIP && p.MaxRedemptions == pairs[0].MaxRedemptions
	}
	if !hasUnsafe && sharedIP {
		parts := make([]string, len(pairs))
		for i, p := range pairs {
			parts[i] = posixSingleQuote(p.arg())
		}
		cmd := "run: bx add " + strings.Join(parts, " ")
		if ip := pairs[0].SourceIP; ip != "" {
			cmd += " --source-ip " + posixSingleQuote(ip)
		}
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

// hintJSON returns the `gw add --json -` payload for pairs with unsafe runes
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
