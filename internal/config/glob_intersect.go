package config

import (
	"slices"
	"strings"
)

// globSegmentKind selects the GitHub repository segment grammar whose
// automaton is intersected with the glob patterns.
type globSegmentKind int

const (
	segmentOwner globSegmentKind = iota
	segmentRepo
)

// globMatchStatus distinguishes a found witness, a proven empty
// intersection, and an exhausted search budget.
type globMatchStatus int

const (
	globMatched globMatchStatus = iota
	globEmpty
	globBudgetExhausted
)

const (
	maxOwnerSegmentLen  = 39
	maxRepoSegmentLen   = 100
	maxGlobSearchStates = 32768
)

// globBitSet helpers operate on a dynamically-sized []uint64 bitset holding
// NFA positions 0..len(p) for a normalized pattern of arbitrary length
// (up to 202+ positions for 100 literals with alternating stars).
func globWordCount(patLen int) int {
	return (patLen + 64) / 64
}

func globBitSet(words []uint64, pos int) {
	words[pos>>6] |= 1 << (uint(pos) & 63)
}

func globBitHas(words []uint64, pos int) bool {
	return (words[pos>>6] & (1 << (uint(pos) & 63))) != 0
}

func globBitsZero(words []uint64) bool {
	for _, w := range words {
		if w != 0 {
			return false
		}
	}
	return true
}

func collapseStars(p string) string {
	var b strings.Builder
	b.Grow(len(p))
	prevStar := false
	for i := range len(p) {
		ch := p[i]
		if ch == '*' {
			if prevStar {
				continue
			}
			prevStar = true
		} else {
			prevStar = false
		}
		b.WriteByte(ch)
	}
	return b.String()
}

func globEpsClose(p string, words []uint64) {
	for i := range len(p) {
		if p[i] == '*' && globBitHas(words, i) {
			globBitSet(words, i+1)
		}
	}
}

func globStep(p string, src, dst []uint64, ch byte) bool {
	for i := range len(p) {
		if !globBitHas(src, i) {
			continue
		}
		if p[i] == '*' {
			globBitSet(dst, i)
		} else if p[i] == ch {
			globBitSet(dst, i+1)
		}
	}
	globEpsClose(p, dst)
	return !globBitsZero(dst)
}

// Segment grammar DFAs matching internal/github/githubpolicy/grammar.go:
//
// Owner: ^[a-z0-9][a-z0-9-]*(?:_[a-z0-9]{3,8})?$ with 1 <= len <= 39.
// States:
//   0: empty
//   1: handle body (accepting)
//   2..4: saw '_' + 0..2 EMU shortcode chars (not accepting)
//   5..10: saw '_' + 3..8 EMU shortcode chars (accepting)
//
// Repo: ^[a-z0-9._-]{1,100}$ excluding ".", "..", and "*.git".
// States:
//   0: empty
//   1: "." (not accepting)
//   2: ".." (not accepting)
//   3: ends with "." (len >= 2 and != "..", accepting)
//   4: ends with ".g" (accepting)
//   5: ends with ".gi" (accepting)
//   6: ends with ".git" (not accepting)
//   7: other non-empty valid string (accepting)

func isLowerAlphaNum(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')
}

func segmentCharValid(kind globSegmentKind, ch byte) bool {
	if isLowerAlphaNum(ch) || ch == '-' {
		return true
	}
	if kind == segmentOwner {
		return ch == '_'
	}
	return ch == '_' || ch == '.'
}

func segmentStep(kind globSegmentKind, st uint8, ch byte) (uint8, bool) {
	if kind == segmentOwner {
		switch {
		case st == 0:
			if isLowerAlphaNum(ch) {
				return 1, true
			}
			return 0, false
		case st == 1:
			if isLowerAlphaNum(ch) || ch == '-' {
				return 1, true
			}
			if ch == '_' {
				return 2, true
			}
			return 0, false
		case st >= 2 && st < 10:
			if isLowerAlphaNum(ch) {
				return st + 1, true
			}
			return 0, false
		default:
			return 0, false
		}
	}
	// segmentRepo
	if !segmentCharValid(segmentRepo, ch) {
		return 0, false
	}
	switch st {
	case 0:
		if ch == '.' {
			return 1, true
		}
		return 7, true
	case 1:
		switch ch {
		case '.':
			return 2, true
		case 'g':
			return 4, true
		default:
			return 7, true
		}
	case 2, 3:
		switch ch {
		case '.':
			return 3, true
		case 'g':
			return 4, true
		default:
			return 7, true
		}
	case 4:
		switch ch {
		case '.':
			return 3, true
		case 'i':
			return 5, true
		default:
			return 7, true
		}
	case 5:
		switch ch {
		case '.':
			return 3, true
		case 't':
			return 6, true
		default:
			return 7, true
		}
	default: // 6 or 7
		if ch == '.' {
			return 3, true
		}
		return 7, true
	}
}

func segmentAccepts(kind globSegmentKind, st uint8) bool {
	if kind == segmentOwner {
		return st == 1 || (st >= 5 && st <= 10)
	}
	return st == 3 || st == 4 || st == 5 || st == 7
}

func segmentMaxLen(kind globSegmentKind) int {
	if kind == segmentOwner {
		return maxOwnerSegmentLen
	}
	return maxRepoSegmentLen
}

func encodeGlobState(words []uint64, gram uint8) string {
	buf := make([]byte, len(words)*8+1)
	for i, v := range words {
		off := i * 8
		for b := range 8 {
			buf[off+b] = byte(v >> (b * 8))
		}
	}
	buf[len(buf)-1] = gram
	return string(buf)
}

// intersectGlobs checks whether there exists a string accepted by the
// segment grammar for kind and matching every pattern in rawPatterns.
// It searches the exact product of all glob NFAs and the segment grammar
// DFA via BFS up to the grammar's length bound (39 for owners, 100 for
// repositories), so results are order-independent and exact whenever the
// search finishes within maxGlobSearchStates.
func intersectGlobs(rawPatterns []string, kind globSegmentKind) (string, globMatchStatus) {
	return intersectGlobsWithBudget(rawPatterns, kind, maxGlobSearchStates)
}

func intersectGlobsWithBudget(rawPatterns []string, kind globSegmentKind, budget int) (string, globMatchStatus) {
	maxLen := segmentMaxLen(kind)
	pats := make([]string, 0, len(rawPatterns))
	for _, raw := range rawPatterns {
		p := collapseStars(strings.ToLower(raw))
		if p == "" {
			return "", globEmpty
		}
		// Count non-wildcard bytes: if already longer than maxLen, empty.
		nonStar := 0
		for i := range len(p) {
			if p[i] != '*' {
				if !segmentCharValid(kind, p[i]) {
					return "", globEmpty
				}
				nonStar++
			}
		}
		if nonStar > maxLen {
			return "", globEmpty
		}
		if !slices.Contains(pats, p) {
			pats = append(pats, p)
		}
	}
	if len(pats) == 0 {
		return "a", globMatched
	}
	// Sort so search order is strictly invariant under pattern permutations.
	slices.Sort(pats)
	// Drop redundant "*" when other patterns exist.
	if len(pats) > 1 {
		filtered := pats[:0]
		for _, p := range pats {
			if p != "*" {
				filtered = append(filtered, p)
			}
		}
		if len(filtered) > 0 {
			pats = filtered
		}
	}

	// Minimal exact alphabet: every literal byte occurring in any pattern,
	// plus 'a' as a general wildcard filler accepted everywhere in both DFAs.
	var alpha []byte
	addChar := func(ch byte) {
		if segmentCharValid(kind, ch) && !slices.Contains(alpha, ch) {
			alpha = append(alpha, ch)
		}
	}
	addChar('a')
	for _, p := range pats {
		for i := range len(p) {
			if p[i] != '*' {
				addChar(p[i])
			}
		}
	}
	slices.Sort(alpha)

	offsets := make([]int, len(pats))
	counts := make([]int, len(pats))
	totalWords := 0
	for i, p := range pats {
		offsets[i] = totalWords
		counts[i] = globWordCount(len(p))
		totalWords += counts[i]
	}

	initWords := make([]uint64, totalWords)
	for i, p := range pats {
		w := initWords[offsets[i] : offsets[i]+counts[i]]
		globBitSet(w, 0)
		globEpsClose(p, w)
	}

	type node struct {
		words []uint64
		gram  uint8
		word  string
	}
	visited := make(map[string]struct{}, 256)
	visited[encodeGlobState(initWords, 0)] = struct{}{}
	queue := []node{{words: initWords, gram: 0}}

	expansions := 0
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]

		if segmentAccepts(kind, cur.gram) {
			allMatch := true
			for i, p := range pats {
				if !globBitHas(cur.words[offsets[i]:offsets[i]+counts[i]], len(p)) {
					allMatch = false
					break
				}
			}
			if allMatch {
				return cur.word, globMatched
			}
		}
		if len(cur.word) >= maxLen {
			continue
		}
		expansions++
		if expansions > budget {
			return "", globBudgetExhausted
		}
		for _, ch := range alpha {
			nextGram, ok := segmentStep(kind, cur.gram, ch)
			if !ok {
				continue
			}
			nextWords := make([]uint64, totalWords)
			alive := true
			for i, p := range pats {
				off, cnt := offsets[i], counts[i]
				if !globStep(p, cur.words[off:off+cnt], nextWords[off:off+cnt], ch) {
					alive = false
					break
				}
			}
			if !alive {
				continue
			}
			key := encodeGlobState(nextWords, nextGram)
			if _, seen := visited[key]; seen {
				continue
			}
			visited[key] = struct{}{}
			queue = append(queue, node{words: nextWords, gram: nextGram, word: cur.word + string(ch)})
		}
	}
	return "", globEmpty
}

// intersectTwoGlobs finds a valid segment string matching both glob patterns
// p1 and p2. It delegates to intersectGlobs using the owner or repository
// segment automaton indicated by valid.
func intersectTwoGlobs(p1, p2 string, valid func(string) bool) (string, bool) {
	kind := segmentOwner
	if valid("a.") {
		kind = segmentRepo
	}
	w, st := intersectGlobs([]string{p1, p2}, kind)
	if st != globMatched || !valid(w) {
		return "", false
	}
	return w, true
}
