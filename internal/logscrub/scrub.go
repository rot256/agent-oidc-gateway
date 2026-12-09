// Package logscrub removes credentials from CI failure artifacts and untrusted
// upstream text.
package logscrub

import (
	"bytes"
	"encoding/base64"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/bearer"
)

const wrap = `(?:(?:\r\n|\r|\n)[ \t]{0,8})?`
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
	"cfut_",
	"cfk_",
	"ghp_",
	"gho_",
	"ghu_",
	"ghs_",
	"ghr_",
	"github_pat_",
	"AGE-SECRET-KEY-",
}

var (
	pctUnderscore = strings.NewReplacer("%5F", "_", "%5f", "_")

	// Shape-based detectors for additional credentials handled by the gateway:
	//   - HTTP Authorization / Proxy-Authorization headers (including JSON, Go map,
	//     and key=value forms) with Bearer, Basic, or token credentials.
	//   - AWS access key IDs (AKIA/ASIA + 16 chars) paired with a following 40-char secret.
	//   - URL userinfo credentials (scheme://user:pass@host, extending pass to the
	//     last '@' in the authority before '/', whitespace, ',', or '=').
	//
	// Documented token shapes (handled by the line-wrap-aware scanners below so
	// both ContainsSecret and Scrub catch accidental CR/LF wraps and %5F encoding):
	//   - Gateway bearers: gwc_/gwd_ (43 base64url chars), gwh_ (60 base64url chars).
	//   - GitHub tokens: gh[pousr]_ with a non-alphanumeric left boundary and either
	//     stateless App installation form gh<kind>_<digits>_<JWT> or >=36 chars in
	//     [A-Za-z0-9._-].
	//   - GitHub fine-grained PATs: github_pat_ + >=80 chars ([A-Za-z0-9_]).
	//   - Cloudflare prefixed credentials (developers.cloudflare.com/fundamentals/api/get-started/token-formats):
	//     cfat_ (Account API Token), cfut_ (User API Token), cfk_ (Global API Key)
	//     followed by 40 alphanumeric chars + checksum (>=40 alnum).
	//   - age secret keys (X25519 / PQ hybrid): AGE-SECRET-KEY-[PQ-]1 + >=58 uppercase Bech32 chars.
	//   - JWTs: three base64url segments beginning with JSON-object header "eyJ"
	//     after a non-token left boundary (including a line break).
	authHeaderPattern  = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_])authorization[ \t"'\\\]]*[:=][ \t"'\\\[]*(bearer|basic|token)[ \t]+([A-Za-z0-9._~+/=-]+)`)
	awsAccessKeyIDRe   = regexp.MustCompile(`(?:^|[^A-Za-z0-9])((?:AKIA|ASIA)[A-Z0-9]{16})(?:$|[^A-Za-z0-9])`)
	awsSecretTokenRe   = regexp.MustCompile(`(?:^|[^A-Za-z0-9/+])([A-Za-z0-9/+][A-Za-z0-9/+=]{39})(?:$|[^A-Za-z0-9/+=])`)
	urlUserinfoPattern = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://[^:@/\s?#\[\]{}<>"',=]*:)([^/\s?#\[\]{}<>"',=]+)(@(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\]))`)

	pemAnchorPattern = regexp.MustCompile(flexPEMWord("PRIVATE") + pemWS + flexPEMWord("KEY") + pemWS + flexPEMWord("-----"))
	pemBeginPattern  = regexp.MustCompile(flexPEMWord("-----") + pemWS + flexPEMWord("BEGIN"))
	pemDashesPattern = regexp.MustCompile(flexPEMWord("-----"))
	fixture          = regexp.MustCompile(`e2e-(?:pocketid|kc|sym)-[A-Za-z0-9-]+`)
)

type textReplacement struct {
	start int
	end   int
	repl  string
}

func applyReplacements(s string, reps []textReplacement) string {
	if len(reps) == 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	prev := 0
	for _, r := range reps {
		b.WriteString(s[prev:r.start])
		b.WriteString(r.repl)
		prev = r.end
	}
	b.WriteString(s[prev:])
	return b.String()
}

func isASCIIAlnum(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

func isGHBodyChar(b byte) bool {
	return isASCIIAlnum(b) || b == '.' || b == '_' || b == '-'
}

func isGithubPATChar(b byte) bool {
	return isASCIIAlnum(b) || b == '_'
}

func isJWTChar(b byte) bool {
	return isASCIIAlnum(b) || b == '_' || b == '-'
}

func isUpperBech32(b byte) bool {
	if b >= '2' && b <= '9' || b == '0' {
		return true
	}
	return b >= 'A' && b <= 'Z' && b != 'B' && b != 'I' && b != 'O'
}

// skipLineWrap advances past one accidental CR/LF line wrap with up to 8 bytes
// of horizontal indentation.
func skipLineWrap(s string, pos int) (int, bool) {
	if pos >= len(s) {
		return pos, false
	}
	switch s[pos] {
	case '\r':
		pos++
		if pos < len(s) && s[pos] == '\n' {
			pos++
		}
	case '\n':
		pos++
	default:
		return pos, false
	}
	for indent := 0; indent < 8 && pos < len(s) && (s[pos] == ' ' || s[pos] == '\t'); indent++ {
		pos++
	}
	return pos, true
}

func matchUnderscore(s string, pos int) (int, bool) {
	if pos < len(s) && s[pos] == '_' {
		return pos + 1, true
	}
	if pos+2 < len(s) && s[pos] == '%' && s[pos+1] == '5' && (s[pos+2] == 'F' || s[pos+2] == 'f') {
		return pos + 3, true
	}
	return pos, false
}

func matchWrappedLiteral(s string, pos int, lit string, allowWrap, pctUnderscore bool) (int, bool) {
	for i := 0; i < len(lit); i++ {
		if i > 0 && allowWrap {
			if next, ok := skipLineWrap(s, pos); ok {
				pos = next
			}
		}
		if pctUnderscore && lit[i] == '_' {
			next, ok := matchUnderscore(s, pos)
			if !ok {
				return pos, false
			}
			pos = next
			continue
		}
		if pos >= len(s) || s[pos] != lit[i] {
			return pos, false
		}
		pos++
	}
	return pos, true
}

// scanFixedBody consumes at least minChars bytes matching pred (plus %5F/%5f
// when pctUnderscore is true). When allowWrap is true, line wraps are crossed
// while count < minChars; once minChars is reached, only contiguous same-line
// characters are consumed so subsequent log lines are never swallowed.
func scanFixedBody(s string, pos, minChars int, allowWrap, pctUnderscore bool, pred func(byte) bool) (int, int) {
	if allowWrap {
		if next, ok := skipLineWrap(s, pos); ok {
			pos = next
		}
	}
	count := 0
	for pos < len(s) {
		p := pos
		if allowWrap && count < minChars {
			if next, ok := skipLineWrap(s, p); ok {
				p = next
			}
		}
		if pctUnderscore {
			if next, ok := matchUnderscore(s, p); ok {
				pos = next
				count++
				continue
			}
		}
		if p < len(s) && pred(s[p]) {
			pos = p + 1
			count++
			continue
		}
		break
	}
	return pos, count
}

func isJWTContTerm(s string, pos int) bool {
	if pos >= len(s) {
		return true
	}
	switch s[pos] {
	case '\r', '\n', '"', '\'', '}', ']', ')', ',', ';', '&', '?', '#':
		return true
	default:
		return false
	}
}

func looksLikeBase64Chunk(chunk string) bool {
	var hasUpper, hasLower, hasDigit, hasSym bool
	for i := 0; i < len(chunk); i++ {
		c := chunk[i]
		switch {
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= '0' && c <= '9':
			hasDigit = true
		case c == '_' || c == '-':
			hasSym = true
		}
	}
	if !hasUpper && !hasLower {
		return false
	}
	if hasDigit {
		return true
	}
	if hasUpper && hasLower {
		if hasSym {
			return true
		}
		// Reject Title-case English words like "Done", "Error", "Failed".
		for i := 1; i < len(chunk); i++ {
			if chunk[i] >= 'A' && chunk[i] <= 'Z' {
				return true
			}
		}
	}
	return false
}

func scanJWTAt(s string, pos int, allowWrap bool) (int, bool) {
	p, ok := matchWrappedLiteral(s, pos, "eyJ", allowWrap, false)
	if !ok {
		return pos, false
	}
	seg1Len := 0
	for p < len(s) {
		q := p
		if allowWrap {
			if next, w := skipLineWrap(s, q); w {
				q = next
			}
		}
		if next, ok := matchUnderscore(s, q); ok {
			p = next
			seg1Len++
			continue
		}
		if q < len(s) && isJWTChar(s[q]) {
			p = q + 1
			seg1Len++
			continue
		}
		break
	}
	if seg1Len < 10 {
		return pos, false
	}
	if allowWrap {
		if next, w := skipLineWrap(s, p); w {
			p = next
		}
	}
	if p >= len(s) || s[p] != '.' {
		return pos, false
	}
	p++

	seg2Len := 0
	for p < len(s) {
		q := p
		if allowWrap {
			if next, w := skipLineWrap(s, q); w {
				q = next
			}
		}
		if next, ok := matchUnderscore(s, q); ok {
			p = next
			seg2Len++
			continue
		}
		if q < len(s) && isJWTChar(s[q]) {
			p = q + 1
			seg2Len++
			continue
		}
		break
	}
	if seg2Len < 10 {
		return pos, false
	}
	if allowWrap {
		if next, w := skipLineWrap(s, p); w {
			p = next
		}
	}
	if p >= len(s) || s[p] != '.' {
		return pos, false
	}
	p++

	if allowWrap {
		if next, w := skipLineWrap(s, p); w {
			p = next
		}
	}
	sigLen := 0
	for p < len(s) {
		if next, ok := matchUnderscore(s, p); ok {
			p = next
			sigLen++
			continue
		}
		if isJWTChar(s[p]) {
			p++
			sigLen++
			continue
		}
		break
	}
	if allowWrap {
		for p < len(s) {
			next, w := skipLineWrap(s, p)
			if !w {
				break
			}
			runStart := next
			runEnd := runStart
			runChars := 0
			for runEnd < len(s) {
				if u, ok := matchUnderscore(s, runEnd); ok {
					runEnd = u
					runChars++
					continue
				}
				if isJWTChar(s[runEnd]) {
					runEnd++
					runChars++
					continue
				}
				break
			}
			if runChars == 0 {
				break
			}
			run := s[runStart:runEnd]
			switch {
			case sigLen < 16:
				p = runEnd
				sigLen += runChars
			case isJWTContTerm(s, runEnd) && (sigLen < 43 || looksLikeBase64Chunk(run)):
				p = runEnd
				sigLen += runChars
			case runEnd < len(s) && (s[runEnd] == ' ' || s[runEnd] == '\t') && looksLikeBase64Chunk(run) && (sigLen < 43 || runChars >= 8):
				p = runEnd
				sigLen += runChars
			default:
				goto doneSig
			}
		}
	}
doneSig:
	if sigLen < 16 {
		return pos, false
	}
	return p, true
}

func findJWTSpans(s string, allowWrap bool) []textReplacement {
	if !allowWrap && !strings.Contains(s, "eyJ") {
		return nil
	}
	if strings.IndexByte(s, 'e') < 0 || strings.IndexByte(s, 'J') < 0 {
		return nil
	}
	var reps []textReplacement
	for i := 0; i < len(s); {
		idx := strings.IndexByte(s[i:], 'e')
		if idx < 0 {
			break
		}
		start := i + idx
		if start > 0 && isJWTChar(s[start-1]) {
			i = start + 1
			continue
		}
		if end, ok := scanJWTAt(s, start, allowWrap); ok {
			reps = append(reps, textReplacement{start: start, end: end, repl: "[REDACTED]"})
			i = end
			continue
		}
		i = start + 1
	}
	return reps
}

func scanGHAppJWTTail(s string, pos int, allowWrap bool) (int, bool) {
	p := pos
	if allowWrap {
		if next, ok := skipLineWrap(s, p); ok {
			p = next
		}
	}
	digits := 0
	for p < len(s) {
		q := p
		if allowWrap && digits > 0 {
			if next, ok := skipLineWrap(s, q); ok {
				q = next
			}
		}
		if q < len(s) && s[q] >= '0' && s[q] <= '9' {
			p = q + 1
			digits++
			continue
		}
		break
	}
	if digits == 0 {
		return pos, false
	}
	if allowWrap {
		if next, ok := skipLineWrap(s, p); ok {
			p = next
		}
	}
	p, ok := matchUnderscore(s, p)
	if !ok {
		return pos, false
	}
	if allowWrap {
		if next, ok := skipLineWrap(s, p); ok {
			p = next
		}
	}
	return scanJWTAt(s, p, allowWrap)
}

func findGHTokenSpans(s string, allowWrap bool) []textReplacement {
	if strings.IndexByte(s, 'g') < 0 {
		return nil
	}
	var reps []textReplacement
	for i := 0; i < len(s); {
		idx := strings.IndexByte(s[i:], 'g')
		if idx < 0 {
			break
		}
		start := i + idx
		if start > 0 && isASCIIAlnum(s[start-1]) {
			i = start + 1
			continue
		}
		p := start + 1
		if allowWrap {
			if next, ok := skipLineWrap(s, p); ok {
				p = next
			}
		}
		if p >= len(s) || s[p] != 'h' {
			i = start + 1
			continue
		}
		p++
		if allowWrap {
			if next, ok := skipLineWrap(s, p); ok {
				p = next
			}
		}
		if p >= len(s) {
			break
		}
		kind := s[p]
		if kind != 'p' && kind != 'o' && kind != 'u' && kind != 's' && kind != 'r' {
			i = start + 1
			continue
		}
		p++
		if allowWrap {
			if next, ok := skipLineWrap(s, p); ok {
				p = next
			}
		}
		afterPrefix, ok := matchUnderscore(s, p)
		if !ok {
			i = start + 1
			continue
		}

		// Stateless GitHub App installation tokens: gh<kind>_<APPID>_<JWT>.
		if end, matched := scanGHAppJWTTail(s, afterPrefix, allowWrap); matched {
			reps = append(reps, textReplacement{
				start: start,
				end:   end,
				repl:  "gh" + string(kind) + "_[REDACTED]",
			})
			i = end
			continue
		}

		end, count := scanFixedBody(s, afterPrefix, 36, allowWrap, true, isGHBodyChar)
		for end > afterPrefix && s[end-1] == '.' {
			end--
			count--
		}
		if count >= 36 {
			reps = append(reps, textReplacement{
				start: start,
				end:   end,
				repl:  "gh" + string(kind) + "_[REDACTED]",
			})
			i = end
			continue
		}
		i = start + 1
	}
	return reps
}

func findGithubPATSpans(s string, allowWrap bool) []textReplacement {
	if !allowWrap && !strings.Contains(s, "github") {
		return nil
	}
	if strings.IndexByte(s, 'g') < 0 {
		return nil
	}
	var reps []textReplacement
	for i := 0; i < len(s); {
		idx := strings.IndexByte(s[i:], 'g')
		if idx < 0 {
			break
		}
		start := i + idx
		afterPrefix, ok := matchWrappedLiteral(s, start, "github_pat_", allowWrap, true)
		if !ok {
			i = start + 1
			continue
		}
		end, count := scanFixedBody(s, afterPrefix, 80, allowWrap, true, isGithubPATChar)
		if count >= 80 {
			reps = append(reps, textReplacement{
				start: start,
				end:   end,
				repl:  "github_pat_[REDACTED]",
			})
			i = end
			continue
		}
		i = start + 1
	}
	return reps
}

func findCloudflareSpans(s string, allowWrap bool) []textReplacement {
	if !allowWrap && !strings.Contains(s, "cf") {
		return nil
	}
	if strings.IndexByte(s, 'c') < 0 {
		return nil
	}
	var reps []textReplacement
	for i := 0; i < len(s); {
		idx := strings.IndexByte(s[i:], 'c')
		if idx < 0 {
			break
		}
		start := i + idx
		p := start + 1
		if allowWrap {
			if next, ok := skipLineWrap(s, p); ok {
				p = next
			}
		}
		if p >= len(s) || s[p] != 'f' {
			i = start + 1
			continue
		}
		p++
		if allowWrap {
			if next, ok := skipLineWrap(s, p); ok {
				p = next
			}
		}
		var prefix string
		var afterKind int
		switch {
		case p < len(s) && s[p] == 'k':
			prefix = "cfk_"
			afterKind = p + 1
		case p < len(s) && (s[p] == 'a' || s[p] == 'u'):
			mid := s[p]
			q := p + 1
			if allowWrap {
				if next, ok := skipLineWrap(s, q); ok {
					q = next
				}
			}
			if q < len(s) && s[q] == 't' {
				prefix = "cf" + string(mid) + "t_"
				afterKind = q + 1
			}
		}
		if prefix == "" {
			i = start + 1
			continue
		}
		if allowWrap {
			if next, ok := skipLineWrap(s, afterKind); ok {
				afterKind = next
			}
		}
		afterPrefix, ok := matchUnderscore(s, afterKind)
		if !ok {
			i = start + 1
			continue
		}
		end, count := scanFixedBody(s, afterPrefix, 40, allowWrap, false, isASCIIAlnum)
		if count >= 40 {
			reps = append(reps, textReplacement{
				start: start,
				end:   end,
				repl:  prefix + "[REDACTED]",
			})
			i = end
			continue
		}
		i = start + 1
	}
	return reps
}

func findAgeKeySpans(s string, allowWrap bool) []textReplacement {
	if !allowWrap && !strings.Contains(s, "AGE-SECRET-KEY-") {
		return nil
	}
	if strings.IndexByte(s, 'A') < 0 {
		return nil
	}
	var reps []textReplacement
	for i := 0; i < len(s); {
		idx := strings.IndexByte(s[i:], 'A')
		if idx < 0 {
			break
		}
		start := i + idx
		p, ok := matchWrappedLiteral(s, start, "AGE-SECRET-KEY-", allowWrap, false)
		if !ok {
			i = start + 1
			continue
		}
		if allowWrap {
			if next, w := skipLineWrap(s, p); w {
				p = next
			}
		}
		if pqEnd, ok := matchWrappedLiteral(s, p, "PQ-", allowWrap, false); ok {
			p = pqEnd
			if allowWrap {
				if next, w := skipLineWrap(s, p); w {
					p = next
				}
			}
		}
		if p >= len(s) || s[p] != '1' {
			i = start + 1
			continue
		}
		p++
		end, count := scanFixedBody(s, p, 58, allowWrap, false, isUpperBech32)
		if count >= 58 {
			reps = append(reps, textReplacement{
				start: start,
				end:   end,
				repl:  "AGE-SECRET-KEY-[REDACTED]",
			})
			i = end
			continue
		}
		i = start + 1
	}
	return reps
}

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

func isValidBasicCredential(cred string) bool {
	if len(cred) < 8 {
		return false
	}
	var decoded []byte
	var err error
	if strings.ContainsRune(cred, '=') || len(cred)%4 == 0 {
		decoded, err = base64.StdEncoding.DecodeString(cred)
	} else {
		decoded, err = base64.RawStdEncoding.DecodeString(cred)
	}
	if err != nil || len(decoded) < 2 || bytes.IndexByte(decoded, ':') < 0 {
		return false
	}
	for _, b := range decoded {
		if b < 0x20 || b == 0x7f {
			return false
		}
	}
	return utf8.Valid(decoded)
}

// looksLikeAuthCredential rejects prose and placeholders (e.g.
// "authorization: bearer authentication is required", "Bearer YOUR_TOKEN_HERE")
// by requiring either a valid RFC 7617 Basic credential, a token-shaped value
// (>=16 chars with at least one digit), or a known credential shape.
func looksLikeAuthCredential(scheme, cred string) bool {
	if strings.EqualFold(scheme, "basic") && isValidBasicCredential(cred) {
		return true
	}
	if len(cred) >= 16 {
		for i := 0; i < len(cred); i++ {
			if cred[i] >= '0' && cred[i] <= '9' {
				return true
			}
		}
	}
	return containsTokenShape(cred, false)
}

func findAuthHeaderSpans(s string) []textReplacement {
	if !hasASCIIFold(s, "authorization") || !strings.ContainsAny(s, ":=") {
		return nil
	}
	matches := authHeaderPattern.FindAllStringSubmatchIndex(s, -1)
	if len(matches) == 0 {
		return nil
	}
	var reps []textReplacement
	for _, m := range matches {
		scheme := s[m[2]:m[3]]
		credStart, credEnd := m[4], m[5]
		if looksLikeAuthCredential(scheme, s[credStart:credEnd]) {
			reps = append(reps, textReplacement{start: credStart, end: credEnd, repl: "[REDACTED]"})
		}
	}
	return reps
}

func containsAuthHeader(s string) bool {
	return len(findAuthHeaderSpans(s)) > 0
}

func containsURLUserinfo(s string) bool {
	return strings.IndexByte(s, '@') >= 0 && strings.Contains(s, "://") && urlUserinfoPattern.MatchString(s)
}

func containsTokenShape(s string, allowWrap bool) bool {
	if findPrivateKeyStartIn(s) >= 0 {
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
		if len(findGHTokenSpans(s, allowWrap)) > 0 || len(findGithubPATSpans(s, allowWrap)) > 0 {
			return true
		}
	}
	if strings.IndexByte(s, 'e') >= 0 && len(findJWTSpans(s, allowWrap)) > 0 {
		return true
	}
	if strings.IndexByte(s, 'c') >= 0 && len(findCloudflareSpans(s, allowWrap)) > 0 {
		return true
	}
	if strings.IndexByte(s, 'A') >= 0 && len(findAgeKeySpans(s, allowWrap)) > 0 {
		return true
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
	allowWrap := strings.ContainsAny(s, "\r\n")
	if containsTokenShape(s, allowWrap) || containsStructuredSecret(s) {
		return true
	}
	if strings.Contains(s, "%5F") || strings.Contains(s, "%5f") {
		normalized := pctUnderscore.Replace(s)
		if containsTokenShape(normalized, allowWrap) || containsStructuredSecret(normalized) {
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
	if strings.IndexByte(raw, '@') >= 0 && strings.Contains(raw, "://") {
		raw = urlUserinfoPattern.ReplaceAllString(raw, "${1}[REDACTED]${3}")
	}
	allowWrap := strings.ContainsAny(raw, "\r\n")
	if strings.IndexByte(raw, 'g') >= 0 {
		for _, f := range gateway {
			raw = f.wrapped.ReplaceAllString(raw, f.prefix+"[REDACTED]")
		}
		raw = applyReplacements(raw, findGHTokenSpans(raw, allowWrap))
		raw = applyReplacements(raw, findGithubPATSpans(raw, allowWrap))
	}
	if strings.IndexByte(raw, 'c') >= 0 {
		raw = applyReplacements(raw, findCloudflareSpans(raw, allowWrap))
	}
	if strings.IndexByte(raw, 'A') >= 0 {
		raw = applyReplacements(raw, findAgeKeySpans(raw, allowWrap))
	}
	if strings.IndexByte(raw, 'e') >= 0 {
		raw = applyReplacements(raw, findJWTSpans(raw, allowWrap))
	}
	raw = applyReplacements(raw, findAuthHeaderSpans(raw))
	raw = scrubAWSSecrets(raw)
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
