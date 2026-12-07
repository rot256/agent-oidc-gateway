package gwclient

import (
	"strings"
	"testing"
	"time"
)

// referenceOpenSSHMatchPattern mirrors OpenSSH 10.0p2 match.c:match_pattern
// for small inputs so iterative wildcardMatch equivalence can be checked
// exhaustively.
func referenceOpenSSHMatchPattern(s, pattern string) bool {
	for {
		if len(pattern) == 0 {
			return len(s) == 0
		}
		if pattern[0] == '*' {
			for len(pattern) > 0 && pattern[0] == '*' {
				pattern = pattern[1:]
			}
			if len(pattern) == 0 {
				return true
			}
			if pattern[0] != '?' && pattern[0] != '*' {
				for i := 0; i < len(s); i++ {
					if s[i] == pattern[0] && referenceOpenSSHMatchPattern(s[i+1:], pattern[1:]) {
						return true
					}
				}
				return false
			}
			for i := 0; i < len(s); i++ {
				if referenceOpenSSHMatchPattern(s[i:], pattern) {
					return true
				}
			}
			return false
		}
		if len(s) == 0 {
			return false
		}
		if pattern[0] != '?' && pattern[0] != s[0] {
			return false
		}
		s = s[1:]
		pattern = pattern[1:]
	}
}

func TestWildcardMatchParityAndPathologicalPatterns(t *testing.T) {
	// Exhaustive parity check over all patterns of length <= 5 from {'a','b','*','?'}
	// against all strings of length <= 5 from {'a','b','c','*','?'}, plus literal
	// known_hosts metacharacters ('[', ']', ':', '\\', '.').
	patAlphabet := []byte{'a', 'b', '*', '?'}
	strAlphabet := []byte{'a', 'b', 'c', '*', '?'}

	var patterns []string
	var genPat func(cur []byte, maxLen int)
	genPat = func(cur []byte, maxLen int) {
		patterns = append(patterns, string(cur))
		if len(cur) == maxLen {
			return
		}
		for _, ch := range patAlphabet {
			genPat(append(cur, ch), maxLen)
		}
	}
	genPat(nil, 5)

	var inputs []string
	var genStr func(cur []byte, maxLen int)
	genStr = func(cur []byte, maxLen int) {
		inputs = append(inputs, string(cur))
		if len(cur) == maxLen {
			return
		}
		for _, ch := range strAlphabet {
			genStr(append(cur, ch), maxLen)
		}
	}
	genStr(nil, 5)

	for _, pat := range patterns {
		for _, str := range inputs {
			got := wildcardMatch(pat, str)
			want := referenceOpenSSHMatchPattern(str, pat)
			if got != want {
				t.Fatalf("wildcardMatch(%q, %q) = %v, OpenSSH match_pattern = %v", pat, str, got, want)
			}
		}
	}

	extraCases := []struct {
		pat string
		str string
	}{
		{`[*.example.test]:2222`, `[staging.example.test]:2222`},
		{`[*.example.test]:222?`, `[staging.example.test]:2222`},
		{`[*.example.test]:222?`, `[staging.example.test]:222`},
		{`*staging*`, `[staging.example.test]:2222`},
		{`*\?.example.test`, `a?.example.test`},
		{`*\?.example.test`, `a\?.example.test`},
		{`[ab].example.test`, `a.example.test`},
		{`[ab].example.test`, `[ab].example.test`},
	}
	for _, tc := range extraCases {
		got := wildcardMatch(tc.pat, tc.str)
		want := referenceOpenSSHMatchPattern(tc.str, tc.pat)
		if got != want {
			t.Fatalf("wildcardMatch(%q, %q) = %v, OpenSSH match_pattern = %v", tc.pat, tc.str, got, want)
		}
	}

	// Pathological multi-'*' patterns that trigger exponential backtracking
	// in naive recursive matchers must complete immediately.
	start := time.Now()
	host := "[" + strings.Repeat("a", 200) + ".example.test]:2222"
	nonMatchingPat := strings.Repeat("*a", 64) + "z"
	if wildcardMatch(nonMatchingPat, host) {
		t.Fatalf("wildcardMatch(%q, %q) = true, want false", nonMatchingPat, host)
	}
	matchingPat := "[*" + strings.Repeat("*a*?", 32) + "*.example.test]:2222"
	if !wildcardMatch(matchingPat, host) {
		t.Fatalf("wildcardMatch(%q, %q) = false, want true", matchingPat, host)
	}
	repeatedStars := strings.Repeat("***a??", 25) + "***z"
	if wildcardMatch(repeatedStars, strings.Repeat("a", 240)) {
		t.Fatalf("wildcardMatch(%q, ...) = true, want false", repeatedStars)
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("pathological wildcardMatch took %s", elapsed)
	}
}
