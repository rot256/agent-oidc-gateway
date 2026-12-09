// Package logscrub removes credentials from CI failure artifacts and untrusted
// upstream text.
package logscrub

import (
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/bearer"
)

const wrap = `(?:\r?\n[ \t]{0,8})?`
const alphabet = "[A-Za-z0-9_-]"

type format struct {
	prefix  string
	wrapped *regexp.Regexp
}

func wrappedFormat(prefix string, length int) format {
	// Bound the match by the known credential length so adjacent log fields
	// are preserved. Each break may include indentation from the log writer.
	pattern := strings.Join(strings.Split(strings.TrimSuffix(prefix, "_"), ""), wrap)
	pattern += wrap + "(?:_|%5[fF])" + wrap
	pattern += "(?:" + alphabet + wrap + "){" + strconv.Itoa(length-len(prefix)-1) + "}" + alphabet + "+"
	return format{prefix, regexp.MustCompile(pattern)}
}

const pemWS = `[\t\n\v\f\r \p{Z}]*`

func flexPEMWord(word string) string {
	parts := make([]string, len(word))
	for i := 0; i < len(word); i++ {
		parts[i] = regexp.QuoteMeta(word[i : i+1])
	}
	return strings.Join(parts, pemWS)
}

var gateway = []format{
	wrappedFormat(bearer.BootstrapPrefix, bearer.BootstrapLength),
	wrappedFormat(bearer.ForwardPrefix, bearer.ForwardLength),
	wrappedFormat(bearer.HetznerPrefix, bearer.HetznerLength),
}

// SecretPrefixes is the canonical list of credential prefixes recognized by
// both upstream text scrubbing (Scrub) and structured audit log redaction
// (ContainsSecret).
var SecretPrefixes = []string{
	bearer.BootstrapPrefix,
	bearer.ForwardPrefix,
	bearer.HetznerPrefix,
	"cfat_",
	"ghp_",
	"gho_",
	"ghu_",
	"ghs_",
	"ghr_",
	"github_pat_",
	"AGE-SECRET-KEY-",
}

type prefixScrubRule struct {
	re   *regexp.Regexp
	repl string
}

var (
	// Shorter contiguous fragments and third-party tokens can also be
	// sensitive, including when embedded directly after letters or digits.
	prefixRules, redactPrefixPatterns, secretPrefixPattern = buildPrefixMatchers(SecretPrefixes)

	pemAnchorPattern = regexp.MustCompile(flexPEMWord("PRIVATE") + pemWS + flexPEMWord("KEY") + pemWS + flexPEMWord("-----"))
	pemBeginPattern  = regexp.MustCompile(flexPEMWord("-----") + pemWS + flexPEMWord("BEGIN"))
	pemDashesPattern = regexp.MustCompile(flexPEMWord("-----"))
	fixture          = regexp.MustCompile(`e2e-(?:pocketid|kc|sym)-[A-Za-z0-9-]+`)
)

func buildPrefixMatchers(prefixes []string) ([]prefixScrubRule, []*regexp.Regexp, *regexp.Regexp) {
	var underscoreStems []string
	var dashPrefixes []string
	var containsAlts []string

	for _, p := range prefixes {
		if stem, ok := strings.CutSuffix(p, "_"); ok {
			escaped := regexp.QuoteMeta(stem)
			underscoreStems = append(underscoreStems, escaped)
			containsAlts = append(containsAlts, strings.ReplaceAll(regexp.QuoteMeta(p), "_", "(?:_|%5[fF])"))
		} else {
			escaped := regexp.QuoteMeta(p)
			dashPrefixes = append(dashPrefixes, escaped)
			containsAlts = append(containsAlts, escaped)
		}
	}

	var rules []prefixScrubRule
	var redact []*regexp.Regexp
	if len(underscoreStems) > 0 {
		stemAlt := strings.Join(underscoreStems, "|")
		rules = append(rules, prefixScrubRule{
			re:   regexp.MustCompile(`(` + stemAlt + `)(?:_|%5[fF])[A-Za-z0-9_-]{8,}`),
			repl: "${1}_[REDACTED]",
		})
		redact = append(redact, regexp.MustCompile(`(?:`+stemAlt+`)(?:_|%5[fF])[A-Za-z0-9_-]*`))
	}
	if len(dashPrefixes) > 0 {
		dashAlt := strings.Join(dashPrefixes, "|")
		rules = append(rules, prefixScrubRule{
			re:   regexp.MustCompile(`(` + dashAlt + `)[A-Za-z0-9]+`),
			repl: "${1}[REDACTED]",
		})
		redact = append(redact, regexp.MustCompile(`(?:`+dashAlt+`)[A-Za-z0-9]*`))
	}
	containsRe := regexp.MustCompile(`(?:` + strings.Join(containsAlts, "|") + `)`)
	return rules, redact, containsRe
}

func containsSecretDirect(s string) bool {
	if bearer.Contains([]byte(s)) || secretPrefixPattern.MatchString(s) || findPrivateKeyStartIn(s) >= 0 {
		return true
	}
	for _, f := range gateway {
		if f.wrapped.MatchString(s) {
			return true
		}
	}
	return false
}

// ContainsSecret reports whether s (or its control/format/escape-stripped
// projections) contains a gateway bearer, a token matching any prefix in
// SecretPrefixes, or a PEM private-key header.
func ContainsSecret(s string) bool {
	if s == "" {
		return false
	}
	if containsSecretDirect(s) {
		return true
	}
	if !HasObfuscatingRunes(s) {
		return false
	}
	noCtrl, _, _ := StripObfuscatingMapped(s, false, false)
	if containsSecretDirect(noCtrl) {
		return true
	}
	noFmt, _, _ := StripObfuscatingMapped(s, true, false)
	noEsc, _, _ := StripObfuscatingMapped(noFmt, false, true)
	return containsSecretDirect(noEsc)
}

// RedactSubstrings replaces each matching secret substring in s with
// "[REDACTED]" (and any PEM private-key header through the end of s with
// "[REDACTED PRIVATE KEY]"), preserving surrounding context such as ref
// prefixes and OID transitions. If any secret pattern still matches after
// substring replacement, the entire string falls back to "[REDACTED]".
func RedactSubstrings(s string) string {
	if !ContainsSecret(s) {
		return s
	}
	out := RedactPrivateKey(s)
	for _, f := range gateway {
		out = f.wrapped.ReplaceAllString(out, "[REDACTED]")
	}
	for _, re := range redactPrefixPatterns {
		out = re.ReplaceAllString(out, "[REDACTED]")
	}
	if ContainsSecret(out) {
		return "[REDACTED]"
	}
	return out
}

func findPrivateKeyStartIn(p string) int {
	m := pemAnchorPattern.FindStringIndex(p)
	if m == nil {
		return -1
	}
	anchorStart := m[0]
	prefix := p[:anchorStart]
	if begins := pemBeginPattern.FindAllStringIndex(prefix, -1); len(begins) > 0 {
		last := begins[len(begins)-1]
		if !pemDashesPattern.MatchString(prefix[last[1]:]) {
			return last[0]
		}
	}
	return anchorStart
}

// FindPrivateKeyStart returns the starting byte offset in s of the first
// private-key PEM header (or bare "PRIVATE KEY-----" anchor) across s and its
// control/format/escape-stripped projections, or -1 if none is present.
//
// In each projection, detection anchors on the first occurrence of
// "PRIVATE KEY" immediately followed by "-----" without imposing a label
// grammar. Redaction begins at the nearest preceding "-----BEGIN" when no
// "-----" boundary intervenes between that opener and the anchor, or at the
// "PRIVATE KEY" anchor itself otherwise.
func FindPrivateKeyStart(s string) int {
	if s == "" {
		return -1
	}
	best := -1
	update := func(idx int) {
		if idx >= 0 && (best < 0 || idx < best) {
			best = idx
		}
	}
	if idx := findPrivateKeyStartIn(s); idx >= 0 {
		update(idx)
	}
	if !HasObfuscatingRunes(s) {
		return best
	}

	noCtrl, start1, _ := StripObfuscatingMapped(s, false, false)
	if idx := findPrivateKeyStartIn(noCtrl); idx >= 0 && idx < len(start1) {
		update(start1[idx])
	}

	noFmt, fmtStart, _ := StripObfuscatingMapped(s, true, false)
	noEsc, escStart, _ := StripObfuscatingMapped(noFmt, false, true)
	if idx := findPrivateKeyStartIn(noEsc); idx >= 0 && idx < len(escStart) {
		if mid := escStart[idx]; mid < len(fmtStart) {
			update(fmtStart[mid])
		}
	}
	return best
}

// RedactPrivateKey redacts s from the first private-key PEM BEGIN header to
// the end of the field, returning s unchanged when no such header is present.
func RedactPrivateKey(s string) string {
	start := FindPrivateKeyStart(s)
	if start < 0 {
		return s
	}
	return s[:start] + "[REDACTED PRIVATE KEY]"
}

func Scrub(raw string) string {
	raw = RedactPrivateKey(raw)
	for _, f := range gateway {
		// Redact the whole wrapped bearer before masking contiguous fragments.
		raw = f.wrapped.ReplaceAllString(raw, f.prefix+"[REDACTED]")
	}
	for _, r := range prefixRules {
		raw = r.re.ReplaceAllString(raw, r.repl)
	}
	return fixture.ReplaceAllString(raw, "[REDACTED]")
}

// IsObfuscatingRune reports whether r at byte index i of s is a control,
// line/paragraph separator, bare carriage return, or Unicode format character
// that could interrupt a credential or PEM delimiter. LF, TAB, and CRLF are
// preserved as layout separators.
func IsObfuscatingRune(s string, i int, r rune, width int) bool {
	if r == '\n' || r == '\t' {
		return false
	}
	if r == '\r' {
		return i+width >= len(s) || s[i+width] != '\n'
	}
	return r == '\u2028' || r == '\u2029' || unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
}

// HasObfuscatingRunes reports whether s contains any rune matched by
// IsObfuscatingRune.
func HasObfuscatingRunes(s string) bool {
	for i := 0; i < len(s); {
		r, width := utf8.DecodeRuneInString(s[i:])
		if IsObfuscatingRune(s, i, r, width) {
			return true
		}
		i += width
	}
	return false
}

// StripObfuscatingMapped strips either Unicode format characters (when
// formatOnly is true) or obfuscating controls/format characters (and ANSI/C1
// terminal escapes when stripEscapes is true), returning the stripped string
// alongside per-byte start and end offsets into s.
func StripObfuscatingMapped(s string, formatOnly, stripEscapes bool) (string, []int, []int) {
	var b strings.Builder
	b.Grow(len(s))
	origStart := make([]int, 0, len(s))
	origEnd := make([]int, 0, len(s))
	for i := 0; i < len(s); {
		r, width := utf8.DecodeRuneInString(s[i:])
		if stripEscapes {
			if next, ok := SkipTerminalEscape(s, i, r, width); ok {
				i = next
				continue
			}
		}
		if formatOnly {
			if unicode.Is(unicode.Cf, r) {
				i += width
				continue
			}
		} else if IsObfuscatingRune(s, i, r, width) {
			i += width
			continue
		}
		for k := 0; k < width; k++ {
			b.WriteByte(s[i+k])
			origStart = append(origStart, i+k)
			origEnd = append(origEnd, i+k+1)
		}
		i += width
	}
	return b.String(), origStart, origEnd
}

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
