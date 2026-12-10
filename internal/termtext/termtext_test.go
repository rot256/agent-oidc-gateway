package termtext

import "testing"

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
