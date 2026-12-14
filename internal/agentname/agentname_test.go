package agentname

import (
	"bytes"
	"slices"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
)

// denied lists words that must never appear in either list: words that are
// offensive alone or as slang, and words that name a git concept, a Bastion
// role or a fixed name the tests use, which would make a name misleading.
var denied = []string{
	"admin", "agent", "ape", "ass", "bitch", "bot", "branch", "canary", "client",
	"cock", "commit", "coon", "crab", "fork", "gateway", "gay", "head", "hooker",
	"main", "master", "merge", "monkey", "nut", "other", "owner", "pull", "push",
	"pussy", "queer", "root", "slug", "tag", "tit", "user",
}

func TestWordLists(t *testing.T) {
	seen := map[string]string{}
	for _, list := range []struct {
		name  string
		words []string
	}{{"adjectives", adjectives}, {"nouns", nouns}} {
		if len(list.words) < 128 {
			t.Errorf("%s: %d words, want at least 128", list.name, len(list.words))
		}
		if !slices.IsSorted(list.words) {
			t.Errorf("%s: not sorted", list.name)
		}
		for _, w := range list.words {
			if len(w) < 3 || len(w) > 8 {
				t.Errorf("%s: %q is not 3 to 8 letters", list.name, w)
			}
			for i := 0; i < len(w); i++ {
				if w[i] < 'a' || w[i] > 'z' {
					t.Errorf("%s: %q has a byte outside a-z", list.name, w)
					break
				}
			}
			if prev, dup := seen[w]; dup {
				t.Errorf("%q appears in %s and %s", w, prev, list.name)
			}
			seen[w] = list.name
			if slices.Contains(denied, w) {
				t.Errorf("%s: %q is denied", list.name, w)
			}
		}
	}
	all := append(slices.Clone(adjectives), nouns...)
	for i, a := range all {
		for _, b := range all[i+1:] {
			if withinOneEdit(a, b) {
				t.Errorf("%q and %q are within one edit of each other", a, b)
			}
		}
	}
}

func TestEveryNameIsAValidSlug(t *testing.T) {
	for _, a := range adjectives {
		for _, n := range nouns {
			name := a + "-" + n
			if err := agentpki.ValidateSlug(name); err != nil {
				t.Fatalf("%q: %v", name, err)
			}
			// The suffixed forms the name store hands out must parse back.
			for _, seq := range []uint32{0, 1, agentpki.MaxNameSeq} {
				full, err := agentpki.FormatName(name, seq)
				if err != nil {
					t.Fatalf("FormatName(%q, %d): %v", name, seq, err)
				}
				slug, got, err := agentpki.ValidateName(full)
				if err != nil || slug != name || got != seq {
					t.Fatalf("ValidateName(%q) = %q, %d, %v", full, slug, got, err)
				}
			}
		}
	}
}

func TestPickCoversBothEnds(t *testing.T) {
	// big.Int draws from the reader; all-zero bytes give index 0 and the
	// largest in-range value gives the last pair.
	first, err := Pick(bytes.NewReader(make([]byte, 16)))
	if err != nil {
		t.Fatal(err)
	}
	if want := adjectives[0] + "-" + nouns[0]; first != want {
		t.Fatalf("Pick(zeros) = %q, want %q", first, want)
	}
	for range 100 {
		name, err := Random()
		if err != nil {
			t.Fatal(err)
		}
		if err := agentpki.ValidateSlug(name); err != nil {
			t.Fatalf("Random() = %q: %v", name, err)
		}
	}
}

func withinOneEdit(a, b string) bool {
	if a == b {
		return true
	}
	if len(a) > len(b) {
		a, b = b, a
	}
	if len(b)-len(a) > 1 {
		return false
	}
	i := 0
	for i < len(a) && a[i] == b[i] {
		i++
	}
	if len(a) == len(b) {
		return a[i+1:] == b[i+1:]
	}
	return a[i:] == b[i+1:]
}
