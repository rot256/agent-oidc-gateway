package termtext

import (
	"strings"
	"testing"
)

func TestStripTerminalEscapes(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"plain", "hello world", "hello world"},
		{"csi_color", "\x1b[31mred\x1b[0m", "red"},
		{"c1_csi", "\u009b31mred\u009b0m", "red"},
		{"osc_bel", "\x1b]0;title\x07ok", "ok"},
		{"osc_st", "\x1b]0;title\x1b\\ok", "ok"},
		{"c1_osc_st", "\u009d0;title\u009cok", "ok"},
		{"unclosed_osc_stops_at_newline", "\x1b]0;title\nnext", "\nnext"},
		{"csi_can", "\x1b[31\x18Error", "Error"},
		{"csi_sub", "\x1b[31\x1aError", "Error"},
		{"csi_empty_can", "\x1b[\x18Error", "Error"},
		{"csi_empty_sub", "\x1b[\x1aError", "Error"},
		{"c1_csi_can", "\u009b31\x18Error", "Error"},
		{"c1_csi_sub", "\u009b31\x1aError", "Error"},
		{"esc_can", "\x1b\x18Error", "Error"},
		{"esc_intermediate_sub", "\x1b \x1aError", "Error"},
		{"dangling_esc", "abc\x1b", "abc"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := StripTerminalEscapes(tc.in); got != tc.want {
				t.Fatalf("StripTerminalEscapes(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestEscapeDisplayName(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"empty", "", ""},
		{"plain", "acme/widgets@main", "acme/widgets@main"},
		{"zwj", "acme/widgets@a\u200db", `acme/widgets@a\u200db`},
		{"line_separator", "acme/widgets@a\u2028b", `acme/widgets@a\u2028b`},
		{"invalid_byte_ff", "acme/widgets@topic/\xff", `acme/widgets@topic/\xff`},
		{"invalid_byte_and_zwj", "acme/widgets@topic/\xff\u200d", `acme/widgets@topic/\xff\u200d`},
		{"truncated_utf8_sequence", "topic/\xc3", `topic/\xc3`},
		{"valid_utf8_replacement_rune", "topic/\uFFFD", "topic/\uFFFD"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := EscapeDisplayName(tc.in); got != tc.want {
				t.Fatalf("EscapeDisplayName(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestEscapeDisplayNameKeepsLiteralEscapesDistinct(t *testing.T) {
	zwj := EscapeDisplayName("alpha\u200dbeta")
	literal := EscapeDisplayName(`alpha\u200dbeta`)
	if zwj == literal {
		t.Fatalf("ZWJ and literal backslash escape both render as %q", zwj)
	}
	if literal != `alpha\\u200dbeta` {
		t.Fatalf("EscapeDisplayName(literal) = %q, want doubled backslash", literal)
	}
}

func TestContainsDisallowedIntentRune(t *testing.T) {
	allowed := []string{
		"Fix unit tests in acme/app.",
		"Line 1\n\tLine 2\r\nLine 3 with café and 日本語.",
	}
	for _, s := range allowed {
		if ContainsDisallowedIntentRune(s) {
			t.Errorf("ContainsDisallowedIntentRune(%q) = true, want false", s)
		}
	}
	disallowed := map[string]string{
		"invalid_utf8":   "abc\xffdef",
		"nul_control":    "abc\x00def",
		"esc_control":    "abc\x1b[31mred",
		"rlo_bidi":       "Fix tests \u202eetirw\u202c",
		"bidi_isolate":   "Fix \u2066tests\u2069",
		"zwsp_format":    "Fix\u200btests",
		"zwj_format":     "Fix\u200dtests",
		"tag_smuggle":    "Fix tests" + string(rune(0xE0041)) + string(rune(0xE0042)),
		"var_selector":   "Fix\ufe0ftests",
		"default_ignore": "Fix\u3164tests",
		"line_sep":       "Fix\u2028tests",
		"private_use":    "Fix\ue000tests",
		"braille_blank":  "Fix\u2800tests",
		"nonchar_ffff":   "Fix\ufffftests",
		"nonchar_10ffff": "Fix" + string(rune(0x10FFFF)) + "tests",
		"nonchar_fdd0":   "Fix\ufdd0tests",
		"unassigned":     "Fix" + string(rune(0x0378)) + "tests",
	}
	for name, s := range disallowed {
		if !ContainsDisallowedIntentRune(s) {
			t.Errorf("ContainsDisallowedIntentRune(%s: %q) = false, want true", name, s)
		}
	}
}

func TestValidateIntentText(t *testing.T) {
	valid := []string{
		"Fix unit tests in acme/app.",
		"Line 1\nLine 2\n",
		"Paragraph 1\n\nParagraph 2\r\n",
		"Paragraph 1\n\n\nParagraph 2",             // 2 consecutive blank lines allowed
		"A" + strings.Repeat(" ", 64) + "B",        // 64 in-line whitespace chars allowed
		"Indent\n" + strings.Repeat(" ", 64) + "c", // newline resets counter; 64 spaces allowed
		"Fix tests\n\n",                            // trailing blank lines trimmed
		"Fix tests\n   \n\n",                       // trailing whitespace-only lines trimmed
	}
	for _, s := range valid {
		if err := ValidateIntentText(s); err != nil {
			t.Errorf("ValidateIntentText(%q) = %v, want nil", s, err)
		}
	}
	if got, err := NormalizeIntentText("Fix tests\n\n   \n"); err != nil || got != "Fix tests" {
		t.Fatalf("NormalizeIntentText trailing blank lines = (%q, %v), want (%q, nil)", got, err, "Fix tests")
	}
	if got, err := NormalizeIntentText("Line 1\r\n\r\nLine 2\r\n\r\n"); err != nil || got != "Line 1\n\nLine 2" {
		t.Fatalf("NormalizeIntentText CRLF trailing blank lines = (%q, %v), want (%q, nil)", got, err, "Line 1\n\nLine 2")
	}
	invalid := map[string]string{
		"empty":              "   ",
		"leading_blank":      "\nFix tests",
		"leading_crlf":       "\r\nFix tests",
		"three_blank_lines":  "Fix\n\n\n\nHidden",
		"400_blank_lines":    "Fix" + strings.Repeat("\n", 400) + "Hidden",
		"crlf_padding":       "Fix" + strings.Repeat("\r\n", 200) + "Hidden",
		"65_spaces":          "Fix" + strings.Repeat(" ", 65) + "Hidden",
		"nl_plus_65_spaces":  "Indent\n" + strings.Repeat(" ", 65) + "code",
		"bare_cr":            "Fix\rHidden",
		"braille_blank":      "Fix\u2800Hidden",
		"unassigned_cp":      "Fix" + string(rune(0x0378)) + "Hidden",
		"noncharacter_ffff":  "Fix\uffffHidden",
		"noncharacter_10fff": "Fix" + string(rune(0x10FFFF)) + "Hidden",
	}
	for name, s := range invalid {
		if err := ValidateIntentText(s); err == nil {
			t.Errorf("ValidateIntentText(%s) = nil, want error", name)
		}
	}
}

// Ported from reviews/intents-r3-evidence/internal/termtext/zz_r3v_markdown_test.go:
// normal markdown plans (aligned tables, nested code blocks, YAML manifests,
// 16-space indentation, tabs, trailing blank lines) must be accepted.
func TestR3VMarkdownPlanAccepted(t *testing.T) {
	cases := map[string]string{
		"prettier_table":  "Plan:\n\n| Step | Command                                   |\n| ---- | ----------------------------------------- |\n| 1    | go test ./...                             |\n| 2    | gh pr create                              |\n",
		"python_4_levels": "Fix loop:\n\n```python\nclass A:\n    def f(self):\n        for x in y:\n            if x:\n                return x\n```\n",
		"k8s_yaml":        "Deploy:\n\n```yaml\nspec:\n  template:\n    spec:\n      containers:\n        - name: app\n          env:\n            - name: TOKEN\n              valueFrom:\n                secretKeyRef:\n                  name: tok\n```\n",
		"exact_16_indent": "Code:\n" + strings.Repeat(" ", 16) + "x\n",
		"exact_15_indent": "Code:\n" + strings.Repeat(" ", 15) + "x\n",
		"inline_16":       "a" + strings.Repeat(" ", 16) + "b\n",
		"trailing_blank":  "Fix tests\n\n",
		"go_tabs":         "Go:\n\t\t\t\t\t\t\t\t\t\t\t\t\t\t\t\tx\n",
	}
	for name, s := range cases {
		if err := ValidateIntentText(s); err != nil {
			t.Errorf("%s: rejected: %v", name, err)
		}
	}
}
