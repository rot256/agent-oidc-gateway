package tokenproxy

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"slices"
)

const (
	redactedPlaceholder = "[REDACTED]"
	minEncodedNeedleLen = 4
)

// secretRedactor matches a real secret in raw and standard/URL-safe base64
// forms across all three byte alignments (0, 1, 2).
type secretRedactor struct {
	needles      [][]byte
	maxNeedleLen int
}

// newSecretRedactor matches every non-empty secret given, for example the
// value from a request's first authorization and the one actually injected.
func newSecretRedactor(secrets ...string) *secretRedactor {
	seen := make(map[string]struct{}, 12*len(secrets))
	var needles [][]byte
	for _, secret := range secrets {
		if secret != "" {
			needles = appendSecretNeedles(needles, seen, secret)
		}
	}
	return finishRedactor(needles)
}

func appendSecretNeedles(needles [][]byte, seen map[string]struct{}, secret string) [][]byte {
	add := func(s string, minLen int) {
		if len(s) < minLen {
			return
		}
		if _, dup := seen[s]; dup {
			return
		}
		seen[s] = struct{}{}
		needles = append(needles, []byte(s))
	}

	// Raw secret.
	add(secret, 1)

	// Standard and URL-safe base64: full padded/unpadded plus invariant cores
	// for all three byte alignments (k = 0, 1, 2).
	raw := []byte(secret)
	encodings := []struct {
		padded   *base64.Encoding
		unpadded *base64.Encoding
	}{
		{base64.StdEncoding, base64.RawStdEncoding},
		{base64.URLEncoding, base64.RawURLEncoding},
	}
	for _, enc := range encodings {
		add(enc.padded.EncodeToString(raw), minEncodedNeedleLen)
		add(enc.unpadded.EncodeToString(raw), minEncodedNeedleLen)

		for align := 0; align < 3; align++ {
			buf := make([]byte, align+len(raw))
			copy(buf[align:], raw)
			encoded := enc.unpadded.EncodeToString(buf)
			clear(buf)

			dropLead := 0
			switch align {
			case 1:
				dropLead = 2
			case 2:
				dropLead = 3
			}
			dropTrail := 0
			if (align+len(raw))%3 != 0 {
				dropTrail = 1
			}
			if len(encoded)-dropLead-dropTrail >= minEncodedNeedleLen {
				add(encoded[dropLead:len(encoded)-dropTrail], minEncodedNeedleLen)
			}
		}
	}
	return needles
}

func finishRedactor(needles [][]byte) *secretRedactor {
	if len(needles) == 0 {
		return &secretRedactor{}
	}
	// Sort longest-first (with deterministic tie-break) so fuller matches such as
	// padded base64 replace the entire token instead of leaving trailing characters.
	slices.SortFunc(needles, func(a, b []byte) int {
		if len(a) != len(b) {
			if len(a) > len(b) {
				return -1
			}
			return 1
		}
		return bytes.Compare(a, b)
	})

	maxLen := 0
	if len(needles) > 0 {
		maxLen = len(needles[0])
	}
	return &secretRedactor{
		needles:      needles,
		maxNeedleLen: maxLen,
	}
}

func (r *secretRedactor) findEarliestMatch(data []byte) (pos, length int, found bool) {
	if r == nil || len(r.needles) == 0 || len(data) == 0 {
		return -1, 0, false
	}
	pos = -1
	for _, needle := range r.needles {
		idx := bytes.Index(data, needle)
		if idx < 0 {
			continue
		}
		if !found || idx < pos || (idx == pos && len(needle) > length) {
			pos = idx
			length = len(needle)
			found = true
		}
	}
	return pos, length, found
}

// holdbackLen returns the length of the longest suffix of buf that is a proper
// prefix of any needle. This bounds holdback to at most maxNeedleLen-1 bytes
// while flushing non-matching chunks (such as SSE events ending in "\n\n") immediately.
func (r *secretRedactor) holdbackLen(buf []byte) int {
	if r == nil || len(r.needles) == 0 || len(buf) == 0 {
		return 0
	}
	maxHold := 0
	for _, needle := range r.needles {
		limit := min(len(buf), len(needle)-1)
		for k := limit; k > maxHold; k-- {
			if bytes.Equal(buf[len(buf)-k:], needle[:k]) {
				maxHold = k
				break
			}
		}
	}
	return maxHold
}

// couldExtend reports whether rest, which starts with a complete needle, is
// a proper prefix of a longer needle, so that later bytes could still
// complete the longer form.
func (r *secretRedactor) couldExtend(rest []byte) bool {
	for _, needle := range r.needles {
		if len(needle) > len(rest) && bytes.HasPrefix(needle, rest) {
			return true
		}
	}
	return false
}

// RedactString replaces all occurrences of secret variants in s with [REDACTED].
func (r *secretRedactor) RedactString(s string) (string, bool) {
	if r == nil || len(r.needles) == 0 || s == "" {
		return s, false
	}
	data := []byte(s)
	pos, length, found := r.findEarliestMatch(data)
	if !found {
		return s, false
	}
	var out bytes.Buffer
	out.Grow(len(data))
	for found {
		out.Write(data[:pos])
		out.WriteString(redactedPlaceholder)
		data = data[pos+length:]
		pos, length, found = r.findEarliestMatch(data)
	}
	out.Write(data)
	return out.String(), true
}

// RedactHeader scrubs secret variants from all header values (and drops any
// header whose name itself contains a secret variant). Returns true if any
// redaction occurred.
func (r *secretRedactor) RedactHeader(hdr http.Header) bool {
	if r == nil || len(r.needles) == 0 || len(hdr) == 0 {
		return false
	}
	redacted := false
	for k, vals := range hdr {
		if _, keyHit := r.RedactString(k); keyHit {
			delete(hdr, k)
			redacted = true
			continue
		}
		for i, v := range vals {
			if cleaned, hit := r.RedactString(v); hit {
				vals[i] = cleaned
				redacted = true
			}
		}
	}
	return redacted
}

// streamRedactor incrementally redacts a streamed response body with a bounded
// holdback of at most maxNeedleLen-1 bytes.
type streamRedactor struct {
	r        *secretRedactor
	pending  []byte
	redacted bool
}

func newStreamRedactor(r *secretRedactor) *streamRedactor {
	return &streamRedactor{r: r}
}

// Process appends chunk and returns the safe redacted bytes ready to emit now,
// along with whether a redaction occurred during this call.
func (s *streamRedactor) Process(chunk []byte) ([]byte, bool) {
	if len(chunk) == 0 {
		return nil, false
	}
	s.pending = append(s.pending, chunk...)

	var out []byte
	hitNow := false
	data := s.pending
	for {
		pos, length, found := s.r.findEarliestMatch(data)
		if !found || s.r.couldExtend(data[pos:]) {
			// No match, or one that more bytes could turn into a longer
			// form (unpadded vs padded base64): hold it back, as one-shot
			// redaction would replace the longer form as a whole.
			break
		}
		out = append(out, data[:pos]...)
		out = append(out, redactedPlaceholder...)
		data = data[pos+length:]
		s.redacted = true
		hitNow = true
	}

	hold := s.r.holdbackLen(data)
	safe := len(data) - hold
	if safe > 0 {
		out = append(out, data[:safe]...)
		data = data[safe:]
	}

	oldLen := len(s.pending)
	n := copy(s.pending, data)
	clear(s.pending[n:oldLen])
	s.pending = s.pending[:n]
	return out, hitNow
}

// Flush emits any remaining held-back bytes at clean EOF, redacting a match
// that was held back in case it grew into a longer form, and clears internal
// state. It reports whether a redaction occurred.
func (s *streamRedactor) Flush() ([]byte, bool) {
	if len(s.pending) == 0 {
		return nil, false
	}
	var out []byte
	hit := false
	data := s.pending
	for {
		pos, length, found := s.r.findEarliestMatch(data)
		if !found {
			break
		}
		out = append(out, data[:pos]...)
		out = append(out, redactedPlaceholder...)
		data = data[pos+length:]
		hit = true
	}
	out = append(out, data...)
	s.Clear()
	if hit {
		s.redacted = true
	}
	return out, hit
}

// Clear scrubs any retained holdback bytes from memory.
func (s *streamRedactor) Clear() {
	clear(s.pending)
	s.pending = nil
}
