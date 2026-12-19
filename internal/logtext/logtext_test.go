package logtext

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

func TestEscapePreservesPrintableAndEscapesControls(t *testing.T) {
	if got := Escape("PROPFIND", 64); got != "PROPFIND" {
		t.Fatalf("Escape(PROPFIND) = %q, want PROPFIND", got)
	}
	if got := Escape("bad\r\nuser\x1b[31m\x00", 64); got != `bad\x0d\x0auser\x1b[31m\x00` {
		t.Fatalf("Escape(controls) = %q", got)
	}
	if got := Escape(`a\b`, 64); got != `a\\b` {
		t.Fatalf("Escape(backslash) = %q, want %q", got, `a\\b`)
	}
	// Invalid UTF-8 and BiDi controls are escaped to valid UTF-8.
	bad := "u\xff\u202eok"
	got := Escape(bad, 64)
	if !utf8.ValidString(got) || strings.ContainsRune(got, '\u202e') || !strings.Contains(got, `\xff`) {
		t.Fatalf("Escape(invalid/bidi) = %q", got)
	}
}

func TestEscapeBoundsJSONLength(t *testing.T) {
	const maxLen = 64
	inputs := []string{
		strings.Repeat("a", 200),
		strings.Repeat("\n", 100),
		strings.Repeat(`"`, 100),
		strings.Repeat(`\`, 100),
		strings.Repeat("é", 100),
	}
	for _, in := range inputs {
		for _, fn := range []struct {
			name string
			run  func(string, int) string
		}{
			{"Escape", Escape},
			{"EscapeHashed", EscapeHashed},
		} {
			got := fn.run(in, maxLen)
			if !utf8.ValidString(got) {
				t.Fatalf("%s returned invalid UTF-8: %q", fn.name, got)
			}
			encoded, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			// Subtract the two surrounding JSON quote bytes.
			if jsonLen := len(encoded) - 2; jsonLen > maxLen {
				t.Fatalf("%s exceeded JSON byte limit %d: got %d (%s)", fn.name, maxLen, jsonLen, string(encoded))
			}
			if !strings.Contains(got, `\...`) {
				t.Fatalf("%s missing truncation marker: %q", fn.name, got)
			}
		}
	}

	// EscapeHashed disambiguates inputs that share a long prefix.
	a := strings.Repeat("x", 100) + "1"
	b := strings.Repeat("x", 100) + "2"
	if EscapeHashed(a, 64) == EscapeHashed(b, 64) {
		t.Fatal("EscapeHashed collided for distinct long inputs")
	}
}

func TestJSONEscapesUnprintableRunesAndStaysParseable(t *testing.T) {
	in := map[string]string{
		"plain": `feat/hmac "x" \ é`,
		"odd":   "a\u202eb\u2028c\u0085d\U000e0041e\nf",
	}
	raw, err := JSON(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range string(raw) {
		if r >= utf8.RuneSelf && !unicode.IsPrint(r) {
			t.Fatalf("unprintable rune %U left in %s", r, raw)
		}
		if r < 0x20 {
			t.Fatalf("control byte %#x left in %s", r, raw)
		}
	}
	var out map[string]string
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("not parseable: %v: %s", err, raw)
	}
	if out["plain"] != in["plain"] || out["odd"] != in["odd"] {
		t.Fatalf("round trip changed the value: %q", out)
	}
}
