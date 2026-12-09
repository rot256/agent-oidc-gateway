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
const alphabet = `(?:[A-Za-z0-9_-]|%5[fF])`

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
// (ContainsSecret). Matching enforces each credential's documented token shape
// rather than matching bare prefixes so ordinary identifiers (e.g.
// "highs_and_lows", "boroughs_east") are never redacted.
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

type tokenRule struct {
	hint string
	re   *regexp.Regexp
	repl string
}

var (
	// Shape-based rules for third-party and age credentials. Gateway bearers
	// (gwc_/gwd_ with 43 base64url chars, gwh_ with 60 base64url chars) are
	// handled by the wrappedFormat rules in gateway above.
	//
	// Documented shapes:
	//   - GitHub classic tokens: gh[pousr]_ + >=36 base62 chars ([A-Za-z0-9]).
	//   - GitHub fine-grained PATs: github_pat_ + 22 base62 + _ + 59 base62 (>=80 chars).
	//   - Cloudflare account API tokens: cfat_ + 40 alphanumeric + 8-char hex checksum (>=40 alnum).
	//   - age secret keys (X25519 / PQ hybrid): AGE-SECRET-KEY-[PQ-]1 + >=58 uppercase Bech32 chars.
	tokenRules = []tokenRule{
		{
			hint: "gh",
			re:   regexp.MustCompile(`(gh[pousr])(?:_|%5[fF])[A-Za-z0-9]{36,}`),
			repl: "${1}_[REDACTED]",
		},
		{
			hint: "github",
			re:   regexp.MustCompile(`github(?:_|%5[fF])pat(?:_|%5[fF])(?:[A-Za-z0-9_]|%5[fF]){80,}`),
			repl: "github_pat_[REDACTED]",
		},
		{
			hint: "cfat",
			re:   regexp.MustCompile(`cfat(?:_|%5[fF])[A-Za-z0-9]{40,}`),
			repl: "cfat_[REDACTED]",
		},
		{
			hint: "AGE-SECRET-KEY-",
			re:   regexp.MustCompile(`AGE-SECRET-KEY-(?:PQ-)?1[023456789ACDEFGHJKLMNPQRSTUVWXYZ]{58,}`),
			repl: "AGE-SECRET-KEY-[REDACTED]",
		},
	}

	lineWrapPattern = regexp.MustCompile(`(?:\r\n|\r|\n)[ \t]{0,8}`)
	pctUnderscore   = strings.NewReplacer("%5F", "_", "%5f", "_")

	// Shape-based detectors for additional credentials handled by the gateway:
	//   - JWTs (three base64url segments beginning with JSON-object header "eyJ").
	//   - HTTP Authorization / Proxy-Authorization headers with Bearer or Basic credentials.
	//   - AWS access key IDs (AKIA/ASIA + 16 chars) paired with a following 40-char secret.
	//   - URL userinfo credentials (scheme://user:pass@host).
	jwtPattern         = regexp.MustCompile(`(^|[^A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{16,})`)
	authHeaderPattern  = regexp.MustCompile(`(?i)(^|[^A-Za-z0-9_])(authorization[ \t]*:[ \t]*(?:bearer|basic)[ \t]+)([A-Za-z0-9._~+/=-]{8,})`)
	awsAccessKeyIDRe   = regexp.MustCompile(`(?:^|[^A-Za-z0-9])((?:AKIA|ASIA)[A-Z0-9]{16})(?:$|[^A-Za-z0-9])`)
	awsSecretTokenRe   = regexp.MustCompile(`(?:^|[^A-Za-z0-9/+])([A-Za-z0-9/+][A-Za-z0-9/+=]{39})(?:$|[^A-Za-z0-9/+=])`)
	urlUserinfoPattern = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://[^:@/\s?#\[\]{}<>"']*:)([^@/\s?#\[\]{}<>"']+)(@[A-Za-z0-9.\[\]-]+)`)

	pemAnchorPattern = regexp.MustCompile(flexPEMWord("PRIVATE") + pemWS + flexPEMWord("KEY") + pemWS + flexPEMWord("-----"))
	pemBeginPattern  = regexp.MustCompile(flexPEMWord("-----") + pemWS + flexPEMWord("BEGIN"))
	pemDashesPattern = regexp.MustCompile(flexPEMWord("-----"))
	fixture          = regexp.MustCompile(`e2e-(?:pocketid|kc|sym)-[A-Za-z0-9-]+`)
)

const awsSecretPairWindow = 160

// hasASCIIFold reports whether s contains needle (which must be lowercase ASCII)
// using ASCII case-insensitive matching without allocating.
func hasASCIIFold(s, needle string) bool {
	n := len(needle)
	if n == 0 || len(s) < n {
		return false
	}
	for i := 0; i <= len(s)-n; i++ {
		match := true
		for j := 0; j < n; j++ {
			c := s[i+j]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != needle[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// looksLikeAWSSecret checks that a 40-char base64 token following an AWS access
// key ID has mixed secret entropy rather than a 40-char lowercase hex git SHA,
// a lowercase path, a repeated separator line, or an all-caps banner.
func looksLikeAWSSecret(tok string) bool {
	if len(tok) != 40 {
		return false
	}
	var hasUpper, hasOther bool
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		if c >= 'A' && c <= 'Z' {
			hasUpper = true
		} else if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '/' || c == '+' {
			hasOther = true
		}
		if hasUpper && hasOther {
			return true
		}
	}
	return false
}

// findAWSSecretSpans returns byte [start, end] spans of 40-char AWS secret
// access keys appearing within awsSecretPairWindow bytes after an AKIA/ASIA
// access key ID.
func findAWSSecretSpans(s string) [][2]int {
	if !strings.Contains(s, "AKIA") && !strings.Contains(s, "ASIA") {
		return nil
	}
	var spans [][2]int
	pos := 0
	for pos < len(s) {
		m := awsAccessKeyIDRe.FindStringSubmatchIndex(s[pos:])
		if m == nil {
			break
		}
		keyEnd := pos + m[3]
		winEnd := min(len(s), keyEnd+awsSecretPairWindow)
		window := s[keyEnd:winEnd]
		wpos := 0
		for wpos < len(window) {
			sm := awsSecretTokenRe.FindStringSubmatchIndex(window[wpos:])
			if sm == nil {
				break
			}
			secStart := keyEnd + wpos + sm[2]
			secEnd := keyEnd + wpos + sm[3]
			if looksLikeAWSSecret(s[secStart:secEnd]) {
				if len(spans) == 0 || secStart >= spans[len(spans)-1][1] {
					spans = append(spans, [2]int{secStart, secEnd})
				}
				break
			}
			wpos += sm[3]
		}
		pos = keyEnd
	}
	return spans
}

func scrubAWSSecrets(s string) string {
	spans := findAWSSecretSpans(s)
	if len(spans) == 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	prev := 0
	for _, sp := range spans {
		b.WriteString(s[prev:sp[0]])
		b.WriteString("[REDACTED]")
		prev = sp[1]
	}
	b.WriteString(s[prev:])
	return b.String()
}

func containsJWT(s string) bool {
	return strings.Contains(s, "eyJ") && jwtPattern.MatchString(s)
}

func containsAuthHeader(s string) bool {
	return strings.IndexByte(s, ':') >= 0 && hasASCIIFold(s, "authorization") && authHeaderPattern.MatchString(s)
}

func containsURLUserinfo(s string) bool {
	return strings.IndexByte(s, '@') >= 0 && strings.Contains(s, "://") && urlUserinfoPattern.MatchString(s)
}

func containsTokenShape(s string) bool {
	if findPrivateKeyStartIn(s) >= 0 || containsJWT(s) {
		return true
	}
	if strings.IndexByte(s, 'g') >= 0 {
		if bearer.Contains([]byte(s)) {
			return true
		}
		for _, f := range gateway {
			if f.wrapped.MatchString(s) {
				return true
			}
		}
	}
	for _, r := range tokenRules {
		if r.hint != "" && !strings.Contains(s, r.hint) {
			continue
		}
		if r.re.MatchString(s) {
			return true
		}
	}
	return false
}

func containsStructuredSecret(s string) bool {
	return containsAuthHeader(s) || containsURLUserinfo(s) || len(findAWSSecretSpans(s)) > 0
}

// ContainsSecret reports whether s (or its accidental-leak projections)
// contains a gateway bearer, a third-party credential matching a documented
// token shape, a JWT, an Authorization Bearer/Basic header, an AWS access key
// paired with a 40-char secret, a URL with userinfo credentials, or a PEM
// private-key header.
//
// Only accidental-leak projections (CR/LF line wraps with optional indentation,
// and %5F/%5f URL-encoded underscores) are checked. Deliberate-obfuscation
// projections (zero-width runes, NUL/control bytes, ANSI escapes) are
// intentionally omitted: an agent that wants to plant a secret in logs can
// always encode it (hex, base64, reversal, etc.), so chasing obfuscation adds
// complexity without security value.
func ContainsSecret(s string) bool {
	if s == "" {
		return false
	}
	if containsTokenShape(s) || containsStructuredSecret(s) {
		return true
	}
	normalized := s
	if strings.Contains(normalized, "%5F") || strings.Contains(normalized, "%5f") {
		normalized = pctUnderscore.Replace(normalized)
		if containsTokenShape(normalized) || containsStructuredSecret(normalized) {
			return true
		}
	}
	// Strip CR/LF line wraps only for contiguous token shapes (not URLs or
	// headers, so adjacent lines such as a URL followed by an email cannot fuse).
	if strings.ContainsAny(normalized, "\r\n") {
		unwrapped := lineWrapPattern.ReplaceAllString(normalized, "")
		if containsTokenShape(unwrapped) {
			return true
		}
	}
	return false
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
	if strings.IndexByte(raw, 'g') >= 0 {
		for _, f := range gateway {
			raw = f.wrapped.ReplaceAllString(raw, f.prefix+"[REDACTED]")
		}
	}
	if strings.IndexByte(raw, ':') >= 0 && hasASCIIFold(raw, "authorization") {
		raw = authHeaderPattern.ReplaceAllString(raw, "${1}${2}[REDACTED]")
	}
	if strings.IndexByte(raw, '@') >= 0 && strings.Contains(raw, "://") {
		raw = urlUserinfoPattern.ReplaceAllString(raw, "${1}[REDACTED]${3}")
	}
	if strings.Contains(raw, "eyJ") {
		raw = jwtPattern.ReplaceAllString(raw, "${1}[REDACTED]")
	}
	raw = scrubAWSSecrets(raw)
	for _, r := range tokenRules {
		if r.hint != "" && !strings.Contains(raw, r.hint) {
			continue
		}
		raw = r.re.ReplaceAllString(raw, r.repl)
	}
	if strings.Contains(raw, "e2e-") {
		raw = fixture.ReplaceAllString(raw, "[REDACTED]")
	}
	return raw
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
