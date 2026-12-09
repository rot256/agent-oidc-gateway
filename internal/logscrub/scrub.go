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

const (
	wrapSep       = `(?:\r\n|\r|\n)[ \t]{0,8}`
	base64URLChar = `[A-Za-z0-9_-]`
	patBodyChar   = `[A-Za-z0-9_]`
	alnumChar     = `[A-Za-z0-9]`
	bech32Upper   = `[023456789ACDEFGHJKLMNPQRSTUVWXYZ]`
)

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
	"cfoat_",
	"cfk_",
	"ghp_",
	"gho_",
	"ghu_",
	"ghs_",
	"ghr_",
	"github_pat_",
	"AGE-SECRET-KEY-",
}

type fixedTokenRule struct {
	hint           string         // literal prefix stem for SIMD strings.Index
	firstByte      byte           // first byte of prefix (for split-prefix scan)
	maxPreLen      int            // max bytes in prefix before a wrap inside prefix
	fixedPrefix    string         // non-empty when all matches share one canonical prefix
	minBody        int            // minimum body chars
	maxUnderscores int            // max '_' in entire token (1 for alnum-body rules, -1 unlimited)
	hasLeftBound   bool           // require non-alphanumeric left boundary (gh[pousr]_)
	unwrapped      *regexp.Regexp // anchored ^ 0-wrap exact match
	wrappedBody    *regexp.Regexp // anchored ^ intact prefix + 1..2 wraps in body
	wrappedPre     *regexp.Regexp // anchored ^ 1 wrap inside prefix + 0..1 wrap in body
	prefixRe       *regexp.Regexp // anchored ^ prefix matcher
}

func buildSplitLiteral(lit string) (string, string) {
	unwrapped := regexp.QuoteMeta(lit)
	if len(lit) < 2 {
		return unwrapped, ""
	}
	splits := make([]string, 0, len(lit)-1)
	for i := 1; i < len(lit); i++ {
		splits = append(splits, regexp.QuoteMeta(lit[:i])+wrapSep+regexp.QuoteMeta(lit[i:]))
	}
	return unwrapped, "(?:" + strings.Join(splits, "|") + ")"
}

func buildSplitLiterals(lits []string) (string, string) {
	u, w := make([]string, 0, len(lits)), make([]string, 0, len(lits))
	for _, lit := range lits {
		uPart, wPart := buildSplitLiteral(lit)
		u = append(u, uPart)
		if wPart != "" {
			w = append(w, wPart)
		}
	}
	return "(?:" + strings.Join(u, "|") + ")", "(?:" + strings.Join(w, "|") + ")"
}

// newFixedTokenRule builds anchored, capture-free RE2 patterns for a prefixed
// token: unwrapped (0 wraps), wrappedBody (intact prefix + 1..2 body wraps),
// and wrappedPre (1 prefix wrap + 0..1 body wrap).
func newFixedTokenRule(hint string, firstByte byte, maxPreLen int, fixedPrefix, pre0, pre1, bodyAtom string, minBody, maxUnderscores int, hasLeftBound bool) fixedTokenRule {
	return fixedTokenRule{
		hint:           hint,
		firstByte:      firstByte,
		maxPreLen:      maxPreLen,
		fixedPrefix:    fixedPrefix,
		minBody:        minBody,
		maxUnderscores: maxUnderscores,
		hasLeftBound:   hasLeftBound,
		unwrapped:      regexp.MustCompile(`^` + pre0 + bodyAtom + `{` + strconv.Itoa(minBody) + `,}`),
		wrappedBody:    regexp.MustCompile(`^` + pre0 + bodyAtom + `*(?:` + wrapSep + bodyAtom + `+){1,2}`),
		wrappedPre:     regexp.MustCompile(`^` + pre1 + bodyAtom + `*(?:` + wrapSep + bodyAtom + `+)?`),
		prefixRe:       regexp.MustCompile(`^(?:` + pre0 + `|` + pre1 + `)`),
	}
}

// buildJWTRegexes returns anchored, capture-free RE2 patterns for standalone
// JWTs and stateless GitHub App tokens (gh[pousr]_<digits>_<JWT>), both
// unwrapped (0 wraps) and wrapped (1..2 CR/LF wraps total). Signature wrapping
// only occurs before 16 signature chars so following log lines are never swallowed.
func buildJWTRegexes() (jwt0Re, jwt12Re, jwtSplitRe, gh0Re, gh12Re, ghSplitRe *regexp.Regexp) {
	c := base64URLChar
	h0, p0, s0 := `eyJ`+c+`{10,}`, c+`{10,}`, c+`{16,}`
	eyJ1 := `(?:e` + wrapSep + `yJ|ey` + wrapSep + `J)`
	seg1 := c + `*` + wrapSep + c + `*`
	seg2 := c + `*` + wrapSep + c + `+` + wrapSep + c + `*`
	s1 := c + `{0,15}` + wrapSep + c + `+`

	h1Intact, h2Intact := `eyJ`+seg1, `eyJ`+seg2
	h1Split, h2Split := eyJ1+c+`{10,}`, eyJ1+seg1

	jwt0 := h0 + `\.` + p0 + `\.` + s0
	jwt1All := `(?:` + h0 + `\.(?:` + p0 + `\.` + s1 + `|` + seg1 + `\.` + s0 + `)|(?:` + h1Intact + `|` + h1Split + `)\.` + p0 + `\.` + s0 + `)`
	jwt12Intact := `(?:` +
		h0 + `\.(?:` + p0 + `\.` + s1 + `|` + seg1 + `\.(?:` + s0 + `|` + s1 + `)|` + seg2 + `\.` + s0 + `)|` +
		h1Intact + `\.(?:` + p0 + `\.(?:` + s0 + `|` + s1 + `)|` + seg1 + `\.` + s0 + `)|` +
		h2Intact + `\.` + p0 + `\.` + s0 + `)`
	jwt12Split := `(?:` +
		h1Split + `\.(?:` + p0 + `\.(?:` + s0 + `|` + s1 + `)|` + seg1 + `\.` + s0 + `)|` +
		h2Split + `\.` + p0 + `\.` + s0 + `)`

	ghPre0 := `gh[pousr]_[0-9]+_`
	ghPre1 := `(?:(?:g` + wrapSep + `h[pousr]|gh` + wrapSep + `[pousr]|gh[pousr]` + wrapSep + `)_[0-9]+_|gh[pousr]_(?:` + wrapSep + `[0-9]+|[0-9]+` + wrapSep + `[0-9]*)_|gh[pousr]_[0-9]+_` + wrapSep + `)`

	return regexp.MustCompile(`^` + jwt0),
		regexp.MustCompile(`^` + jwt12Intact),
		regexp.MustCompile(`^` + jwt12Split),
		regexp.MustCompile(`^` + ghPre0 + jwt0),
		regexp.MustCompile(`^` + ghPre0 + jwt12Intact),
		regexp.MustCompile(`^(?:` + ghPre0 + jwt12Split + `|` + ghPre1 + `(?:` + jwt0 + `|` + jwt1All + `))`)
}

const pemWS = `[\t\n\v\f\r \p{Z}]*`

func flexPEMWord(word string) string {
	parts := make([]string, len(word))
	for i := 0; i < len(word); i++ {
		parts[i] = regexp.QuoteMeta(word[i : i+1])
	}
	return strings.Join(parts, pemWS)
}

var (
	pctUnderscore = strings.NewReplacer("%5F", "_", "%5f", "_")

	fixedRules = func() []fixedTokenRule {
		gw43Pre1 := `(?:g` + wrapSep + `w[cd]_|gw` + wrapSep + `[cd]_|gw[cd]` + wrapSep + `_)`
		gwhPre0, gwhPre1 := buildSplitLiteral(bearer.HetznerPrefix)
		ghPre1 := `(?:g` + wrapSep + `h[pousr]_|gh` + wrapSep + `[pousr]_|gh[pousr]` + wrapSep + `_)`
		patPre0, patPre1 := buildSplitLiteral("github_pat_")
		cfPre0, cfPre1 := buildSplitLiterals([]string{"cfat_", "cfut_", "cfoat_", "cfk_"})
		agePre0, agePre1 := buildSplitLiterals([]string{"AGE-SECRET-KEY-1", "AGE-SECRET-KEY-PQ-1"})

		return []fixedTokenRule{
			newFixedTokenRule("gw", 'g', 4, "", `gw[cd]_`, gw43Pre1, base64URLChar, bearer.BootstrapLength-len(bearer.BootstrapPrefix), -1, false),
			newFixedTokenRule("gwh_", 'g', 4, bearer.HetznerPrefix, gwhPre0, gwhPre1, base64URLChar, bearer.HetznerLength-len(bearer.HetznerPrefix), -1, false),
			newFixedTokenRule("gh", 'g', 4, "", `gh[pousr]_`, ghPre1, alnumChar, 36, 1, true),
			newFixedTokenRule("github_pat_", 'g', 11, "github_pat_", patPre0, patPre1, patBodyChar, 80, -1, false),
			newFixedTokenRule("cf", 'c', 6, "", cfPre0, cfPre1, alnumChar, 40, 1, false),
			newFixedTokenRule("AGE-SECRET-KEY-", 'A', 19, "AGE-SECRET-KEY-", agePre0, agePre1, bech32Upper, 58, 0, false),
		}
	}()

	jwtUnwrappedRe, jwtWrappedRe, jwtWrappedSplitRe, ghStatelessUnwrappedRe, ghStatelessWrappedRe, ghStatelessSplitRe = buildJWTRegexes()

	// Shape-based detectors for additional credentials handled by the gateway:
	//   - HTTP Authorization / Proxy-Authorization headers (including JSON, Go map,
	//     and env/key=value forms such as HTTP_AUTHORIZATION=Bearer ...) with
	//     Bearer, Basic, or token credentials.
	//   - AWS access key IDs (AKIA/ASIA + 16 chars) paired with a following 40-char secret.
	//   - URL userinfo credentials (scheme://user:pass@host; commas/equals are
	//     excluded from user and host parts while permitted in passwords).
	authHeaderPattern  = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9])authorization[ \t"'\\\]]*[:=][ \t"'\\\[]*(bearer|basic|token)[ \t]+([A-Za-z0-9._~+/=-]+)`)
	awsAccessKeyIDRe   = regexp.MustCompile(`(?:^|[^A-Za-z0-9])((?:AKIA|ASIA)[A-Z0-9]{16})(?:$|[^A-Za-z0-9])`)
	awsSecretTokenRe   = regexp.MustCompile(`(?:^|[^A-Za-z0-9/+])([A-Za-z0-9/+][A-Za-z0-9/+=]{39})(?:$|[^A-Za-z0-9/+=])`)
	urlUserinfoPattern = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://[^:@/\s?#\[\]{}<>"',;=]*:)([^/\s?#\[\]{}<>"']+)(@(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\]))`)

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

func hasPctUnderscore(s string) bool {
	return strings.Contains(s, "%5F") || strings.Contains(s, "%5f")
}

func normalizePctUnderscoreMapped(s string) (string, []int, []int) {
	var b strings.Builder
	b.Grow(len(s))
	origStart := make([]int, 0, len(s))
	origEnd := make([]int, 0, len(s))
	for i := 0; i < len(s); {
		if i+2 < len(s) && s[i] == '%' && s[i+1] == '5' && (s[i+2] == 'F' || s[i+2] == 'f') {
			b.WriteByte('_')
			origStart = append(origStart, i)
			origEnd = append(origEnd, i+3)
			i += 3
			continue
		}
		b.WriteByte(s[i])
		origStart = append(origStart, i)
		origEnd = append(origEnd, i+1)
		i++
	}
	return b.String(), origStart, origEnd
}

func applyMappedPass(raw string, find func(s string) []textReplacement) string {
	if !hasPctUnderscore(raw) {
		return applyReplacements(raw, find(raw))
	}
	norm, origStart, origEnd := normalizePctUnderscoreMapped(raw)
	reps := find(norm)
	for i := range reps {
		reps[i].start = origStart[reps[i].start]
		reps[i].end = origEnd[reps[i].end-1]
	}
	return applyReplacements(raw, reps)
}

func isASCIIAlnum(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

func isJWTChar(b byte) bool {
	return isASCIIAlnum(b) || b == '_' || b == '-'
}

func skipWrapAt(s string, pos int) (int, bool) {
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

// sliceTokenCandidate returns the prefix of s[start:] that can participate in a
// token with at most maxWraps CR/LF line wraps (and at most maxUnderscores '_'
// bytes when maxUnderscores >= 0).
func sliceTokenCandidate(s string, start, maxWraps, maxUnderscores int) string {
	wraps, indent, underscores := 0, 0, 0
	inIndent := false
	for i := start; i < len(s); i++ {
		c := s[i]
		if c == '\r' || c == '\n' {
			if wraps == maxWraps {
				return s[start:i]
			}
			wraps++
			if c == '\r' && i+1 < len(s) && s[i+1] == '\n' {
				i++
			}
			inIndent, indent = true, 0
			continue
		}
		if c == ' ' || c == '\t' {
			if inIndent && indent < 8 {
				indent++
				continue
			}
			return s[start:i]
		}
		if c == '_' && maxUnderscores >= 0 {
			underscores++
			if underscores > maxUnderscores {
				return s[start:i]
			}
		}
		inIndent = false
	}
	return s[start:]
}

func hasWrapWithin(s string, start, maxLen int) bool {
	end := min(len(s), start+maxLen)
	for i := start + 1; i < end; i++ {
		if s[i] == '\n' || s[i] == '\r' {
			return true
		}
	}
	return false
}

func stripWraps(s string) string {
	if !strings.ContainsAny(s, "\r\n") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if next, ok := skipWrapAt(s, i); ok {
			i = next
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// matchTrimmedWrapped matches cand at offset 0 with re and trims the match to
// the earliest wrap boundary where the body reaches r.minBody chars so
// subsequent log lines are never swallowed.
func matchTrimmedWrapped(cand string, r *fixedTokenRule, re *regexp.Regexp) (end, preEnd int, ok bool) {
	m := re.FindStringIndex(cand)
	if m == nil {
		return 0, 0, false
	}
	preLoc := r.prefixRe.FindStringIndex(cand[:m[1]])
	if preLoc == nil {
		return 0, 0, false
	}
	prefixEnd := preLoc[1]
	body := cand[prefixEnd:m[1]]
	total := 0
	for i := 0; i < len(body); {
		segStart := i
		for i < len(body) && body[i] != '\r' && body[i] != '\n' {
			i++
		}
		total += i - segStart
		if total >= r.minBody {
			return prefixEnd + i, prefixEnd, true
		}
		if next, hasWrap := skipWrapAt(body, i); hasWrap {
			i = next
		} else {
			break
		}
	}
	return 0, 0, false
}

func findFixedSpans(s string, r *fixedTokenRule, allowWrap, splitPrefix, stopFirst bool) []textReplacement {
	var reps []textReplacement
	for pos := 0; pos < len(s); {
		var idx, step int
		if splitPrefix {
			idx, step = strings.IndexByte(s[pos:], r.firstByte), 1
		} else {
			idx, step = strings.Index(s[pos:], r.hint), len(r.hint)
		}
		if idx < 0 {
			break
		}
		start := pos + idx
		if (splitPrefix && !hasWrapWithin(s, start, r.maxPreLen)) ||
			(r.hasLeftBound && start > 0 && isASCIIAlnum(s[start-1])) {
			pos = start + step
			continue
		}
		if !splitPrefix {
			if cand := sliceTokenCandidate(s, start, 0, r.maxUnderscores); len(cand) >= len(r.hint)+r.minBody {
				if m := r.unwrapped.FindStringIndex(cand); m != nil {
					prefix := r.fixedPrefix
					if prefix == "" {
						pre := r.prefixRe.FindStringIndex(cand[:m[1]])
						prefix = cand[:pre[1]]
					}
					reps = append(reps, textReplacement{start: start, end: start + m[1], repl: prefix + "[REDACTED]"})
					if stopFirst {
						return reps
					}
					pos = start + m[1]
					continue
				}
			}
		}
		if allowWrap || splitPrefix {
			cand := sliceTokenCandidate(s, start, 2, r.maxUnderscores)
			if len(cand) >= r.minBody+4 && strings.ContainsAny(cand, "\r\n") {
				re := r.wrappedBody
				if splitPrefix {
					re = r.wrappedPre
				}
				if end, preEnd, ok := matchTrimmedWrapped(cand, r, re); ok {
					prefix := r.fixedPrefix
					if prefix == "" {
						prefix = stripWraps(cand[:preEnd])
					}
					reps = append(reps, textReplacement{start: start, end: start + end, repl: prefix + "[REDACTED]"})
					if stopFirst {
						return reps
					}
					pos = start + end
					continue
				}
			}
		}
		pos = start + step
	}
	return reps
}

func validWrappedJWT(cand string) bool {
	dot1 := strings.IndexByte(cand, '.')
	if dot1 < 0 {
		return false
	}
	rest := cand[dot1+1:]
	dot2 := strings.IndexByte(rest, '.')
	if dot2 < 0 {
		return false
	}
	return len(stripWraps(cand[:dot1])) >= 13 &&
		len(stripWraps(rest[:dot2])) >= 10 &&
		len(stripWraps(rest[dot2+1:])) >= 16
}

func extractGHKind(match string) byte {
	seen := 0
	for i := 0; i < len(match); i++ {
		if c := match[i]; c >= 'a' && c <= 'z' {
			seen++
			if seen == 3 {
				return c
			}
		}
	}
	return 's'
}

func findAnchoredJWTSpans(s string, stateless, allowWrap, splitPrefix, stopFirst bool) []textReplacement {
	if strings.IndexByte(s, '.') < 0 || (splitPrefix && strings.IndexByte(s, 'J') < 0) {
		return nil
	}
	var reps []textReplacement
	minLen := 41
	if stateless {
		minLen = 47
	}
	for pos := 0; pos < len(s); {
		var idx, step int
		switch {
		case splitPrefix && stateless:
			idx, step = strings.IndexByte(s[pos:], 'g'), 1
		case splitPrefix:
			idx, step = strings.IndexByte(s[pos:], 'e'), 1
		case stateless:
			idx, step = strings.Index(s[pos:], "gh"), 2
		default:
			idx, step = strings.Index(s[pos:], "eyJ"), 3
		}
		if idx < 0 {
			break
		}
		start := pos + idx
		if start > 0 && ((stateless && isASCIIAlnum(s[start-1])) || (!stateless && isJWTChar(s[start-1]))) {
			pos = start + step
			continue
		}
		if splitPrefix && !stateless && !hasWrapWithin(s, start, 3) {
			pos = start + 1
			continue
		}
		if !splitPrefix {
			if cand0 := sliceTokenCandidate(s, start, 0, -1); len(cand0) >= minLen && strings.IndexByte(cand0, '.') >= 13 {
				re := jwtUnwrappedRe
				if stateless {
					re = ghStatelessUnwrappedRe
				}
				if m := re.FindStringIndex(cand0); m != nil {
					repl := "[REDACTED]"
					if stateless {
						repl = "gh" + string(s[start+2]) + "_[REDACTED]"
					}
					reps = append(reps, textReplacement{start: start, end: start + m[1], repl: repl})
					if stopFirst {
						return reps
					}
					pos = start + m[1]
					continue
				}
			}
		}
		if allowWrap || splitPrefix {
			cand := sliceTokenCandidate(s, start, 2, -1)
			dot := strings.IndexByte(cand, '.')
			if len(cand) >= minLen+1 && dot >= 0 && strings.ContainsAny(cand, "\r\n") &&
				(!splitPrefix || !stateless || strings.ContainsAny(cand[:dot], "\r\n")) {
				re := jwtWrappedRe
				switch {
				case stateless && splitPrefix:
					re = ghStatelessSplitRe
				case stateless:
					re = ghStatelessWrappedRe
				case splitPrefix:
					re = jwtWrappedSplitRe
				}
				if m := re.FindStringIndex(cand); m != nil {
					matched := cand[:m[1]]
					jwtPart := matched
					if stateless {
						if j := strings.IndexByte(matched, 'e'); j >= 0 {
							jwtPart = matched[j:]
						} else {
							jwtPart = ""
						}
					}
					if validWrappedJWT(jwtPart) {
						repl := "[REDACTED]"
						if stateless {
							repl = "gh" + string(extractGHKind(matched)) + "_[REDACTED]"
						}
						reps = append(reps, textReplacement{start: start, end: start + m[1], repl: repl})
						if stopFirst {
							return reps
						}
						pos = start + m[1]
						continue
					}
				}
			}
		}
		pos = start + step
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
func findAWSSecretSpans(s string) []textReplacement {
	if !strings.Contains(s, "AKIA") && !strings.Contains(s, "ASIA") {
		return nil
	}
	var reps []textReplacement
	for pos := 0; pos < len(s); {
		m := awsAccessKeyIDRe.FindStringSubmatchIndex(s[pos:])
		if m == nil {
			break
		}
		keyStart, keyEnd := pos+m[2], pos+m[3]
		if keyStart > 0 && isASCIIAlnum(s[keyStart-1]) {
			pos = keyStart + 1
			continue
		}
		window := s[keyEnd:min(len(s), keyEnd+awsSecretPairWindow)]
		for wpos := 0; wpos < len(window); {
			sm := awsSecretTokenRe.FindStringSubmatchIndex(window[wpos:])
			if sm == nil {
				break
			}
			secStart, secEnd := keyEnd+wpos+sm[2], keyEnd+wpos+sm[3]
			if looksLikeAWSSecret(s[secStart:secEnd]) {
				if len(reps) == 0 || secStart >= reps[len(reps)-1].end {
					reps = append(reps, textReplacement{start: secStart, end: secEnd, repl: "[REDACTED]"})
				}
				break
			}
			wpos += sm[3]
		}
		pos = keyEnd
	}
	return reps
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
	var reps []textReplacement
	for _, m := range authHeaderPattern.FindAllStringSubmatchIndex(s, -1) {
		if looksLikeAuthCredential(s[m[2]:m[3]], s[m[4]:m[5]]) {
			reps = append(reps, textReplacement{start: m[4], end: m[5], repl: "[REDACTED]"})
		}
	}
	return reps
}

// isPortDelimitedPass reports whether pass starts like a URL port immediately
// followed by a record separator (e.g. "8080,owner=bob" in
// "url=https://example.com:8080,owner=bob@example.com").
func isPortDelimitedPass(pass string) bool {
	i := 0
	for i < len(pass) && i < 5 && pass[i] >= '0' && pass[i] <= '9' {
		i++
	}
	return i > 0 && i < len(pass) && (pass[i] == ',' || pass[i] == ';')
}

func findURLUserinfoSpans(s string) []textReplacement {
	if strings.IndexByte(s, '@') < 0 || !strings.Contains(s, "://") {
		return nil
	}
	var reps []textReplacement
	for _, m := range urlUserinfoPattern.FindAllStringSubmatchIndex(s, -1) {
		if !isPortDelimitedPass(s[m[4]:m[5]]) {
			reps = append(reps, textReplacement{start: m[4], end: m[5], repl: "[REDACTED]"})
		}
	}
	return reps
}

func containsTokenShape(s string, allowWrap bool) bool {
	if findPrivateKeyStartIn(s) >= 0 {
		return true
	}
	for i := range fixedRules {
		r := &fixedRules[i]
		if len(findFixedSpans(s, r, allowWrap, false, true)) > 0 {
			return true
		}
		if allowWrap && len(findFixedSpans(s, r, true, true, true)) > 0 {
			return true
		}
	}
	if strings.IndexByte(s, '.') >= 0 {
		for _, stateless := range []bool{true, false} {
			if len(findAnchoredJWTSpans(s, stateless, allowWrap, false, true)) > 0 {
				return true
			}
			if allowWrap && len(findAnchoredJWTSpans(s, stateless, true, true, true)) > 0 {
				return true
			}
		}
	}
	return false
}

// ContainsSecret reports whether s (or its accidental-leak projections)
// contains a gateway bearer, a third-party credential matching a documented
// token shape, a JWT, an Authorization Bearer/Basic/token header, an AWS access
// key paired with a 40-char secret, a URL with userinfo credentials, or a PEM
// private-key header.
//
// Only accidental-leak projections (up to two CR/LF line wraps with optional
// indentation, and %5F/%5f URL-encoded underscores) are checked.
// Deliberate-obfuscation projections (zero-width runes, NUL/control bytes, ANSI
// escapes) are intentionally omitted.
func ContainsSecret(s string) bool {
	if s == "" {
		return false
	}
	allowWrap := strings.ContainsAny(s, "\r\n")
	check := func(v string) bool {
		return containsTokenShape(v, allowWrap) ||
			len(findAuthHeaderSpans(v)) > 0 ||
			len(findURLUserinfoSpans(v)) > 0 ||
			len(findAWSSecretSpans(v)) > 0
	}
	if check(s) {
		return true
	}
	if hasPctUnderscore(s) {
		return check(pctUnderscore.Replace(s))
	}
	return false
}

func findPrivateKeyStartIn(p string) int {
	if strings.IndexByte(p, 'P') < 0 || strings.IndexByte(p, '-') < 0 {
		return -1
	}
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
	raw = applyReplacements(raw, findURLUserinfoSpans(raw))
	allowWrap := strings.ContainsAny(raw, "\r\n")

	// Scrub stateless GitHub App tokens (gh[pousr]_<digits>_<JWT>) before
	// standalone JWTs so the gh<kind>_ prefix is preserved.
	if strings.IndexByte(raw, '.') >= 0 {
		raw = applyMappedPass(raw, func(s string) []textReplacement { return findAnchoredJWTSpans(s, true, allowWrap, false, false) })
		if allowWrap {
			raw = applyMappedPass(raw, func(s string) []textReplacement { return findAnchoredJWTSpans(s, true, true, true, false) })
		}
	}
	for i := range fixedRules {
		r := &fixedRules[i]
		raw = applyMappedPass(raw, func(s string) []textReplacement { return findFixedSpans(s, r, allowWrap, false, false) })
		if allowWrap {
			raw = applyMappedPass(raw, func(s string) []textReplacement { return findFixedSpans(s, r, true, true, false) })
		}
	}
	if strings.IndexByte(raw, '.') >= 0 {
		raw = applyMappedPass(raw, func(s string) []textReplacement { return findAnchoredJWTSpans(s, false, allowWrap, false, false) })
		if allowWrap {
			raw = applyMappedPass(raw, func(s string) []textReplacement { return findAnchoredJWTSpans(s, false, true, true, false) })
		}
	}

	raw = applyReplacements(raw, findAuthHeaderSpans(raw))
	raw = applyReplacements(raw, findAWSSecretSpans(raw))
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
		if b := s[i]; b < utf8.RuneSelf {
			if (b >= 0x20 && b < 0x7f) || b == '\n' || b == '\t' {
				i++
				continue
			}
			if b == '\r' && i+1 < len(s) && s[i+1] == '\n' {
				i += 2
				continue
			}
			return true
		}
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
