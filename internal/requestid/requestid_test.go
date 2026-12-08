package requestid

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestValid(t *testing.T) {
	valid := []string{
		"aaaaaaaa",
		"zzzzzzzz",
		"234567ab",
		"deadbeef",
		"ab234567",
		"77777777",
	}
	for _, id := range valid {
		if !Valid(id) {
			t.Errorf("Valid(%q) = false, want true", id)
		}
	}

	invalid := []struct {
		name string
		id   string
	}{
		{"empty", ""},
		{"too short", "abcdefg"},
		{"too long", "abcdefghi"},
		{"old 64-char hex", strings.Repeat("a", 64)},
		{"old 64-char hex with digits", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},
		{"uppercase", "ABCDEFGH"},
		{"mixed case", "Abcdefgh"},
		{"digit 0", "abc0defg"},
		{"digit 1", "abc1defg"},
		{"digit 8", "abc8defg"},
		{"digit 9", "abc9defg"},
		{"padding equals", "abcdefg="},
		{"hyphen", "abcd-efg"},
		{"underscore", "abcd_efg"},
		{"slash", "abcd/efg"},
		{"space", "abcd efg"},
		{"newline", "abcdefg\n"},
		{"non-ascii", "abcdefg\u00e9"},
	}
	for _, tc := range invalid {
		if Valid(tc.id) {
			t.Errorf("Valid(%q) [%s] = true, want false", tc.id, tc.name)
		}
	}
}

func TestGenerateFormatAndEntropy(t *testing.T) {
	seen := make(map[string]struct{}, 256)
	for range 256 {
		id, err := Generate()
		if err != nil {
			t.Fatalf("Generate: %v", err)
		}
		if !Valid(id) {
			t.Fatalf("Generate() = %q, not valid", id)
		}
		seen[id] = struct{}{}
	}
	if len(seen) < 250 {
		t.Fatalf("Generate() produced only %d distinct IDs out of 256", len(seen))
	}
}

func TestGenerateFromBoundariesAndErrors(t *testing.T) {
	id, err := GenerateFrom(bytes.NewReader([]byte{0x00, 0x00, 0x00, 0x00, 0x00}))
	if err != nil || id != "aaaaaaaa" {
		t.Fatalf("GenerateFrom(all zeros) = %q, %v; want aaaaaaaa, nil", id, err)
	}
	id, err = GenerateFrom(bytes.NewReader([]byte{0xff, 0xff, 0xff, 0xff, 0xff}))
	if err != nil || id != "77777777" {
		t.Fatalf("GenerateFrom(all ones) = %q, %v; want 77777777, nil", id, err)
	}
	if _, err := GenerateFrom(bytes.NewReader([]byte{1, 2, 3, 4})); err == nil {
		t.Fatal("GenerateFrom(short reader) succeeded, want error")
	}
	wantErr := errors.New("entropy failure")
	if _, err := GenerateFrom(errReader{wantErr}); !errors.Is(err, wantErr) {
		t.Fatalf("GenerateFrom(errReader) = %v, want wrapped %v", err, wantErr)
	}
}

type errReader struct{ err error }

func (r errReader) Read([]byte) (int, error) { return 0, r.err }
