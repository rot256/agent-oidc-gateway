package logscrub

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestScrubWrappedGatewayCredentials(t *testing.T) {
	for _, f := range []struct {
		prefix string
		n      int
	}{
		{"gwc_", 43},
		{"gwd_", 43},
		{"gwh_", 60},
	} {
		token := f.prefix + strings.Repeat("a", f.n-2) + "-_"
		for i := 1; i < len(token); i++ {
			t.Run(fmt.Sprintf("%s%d", f.prefix, i), func(t *testing.T) {
				raw := "before Bearer " + token[:i] + "\r\n  " + token[i:] + "\nafter next-event"
				want := "before Bearer " + f.prefix + "[REDACTED]\nafter next-event"
				if got := Scrub(raw); got != want {
					t.Fatalf("got %q, want %q", got, want)
				}
			})
		}
		raw := "a path /" + strings.Replace(token, "_", "%5F", 1) + "?foo=bar"
		want := "a path /" + f.prefix + "[REDACTED]?foo=bar"
		if got := Scrub(raw); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	if got := Scrub("before gwh_12345678; after"); got != "before gwh_[REDACTED]; after" {
		t.Errorf("contiguous fragment redaction = %q", got)
	}
	raw := "ordinary text gwd_\nunfinished\nmore log lines"
	if got := Scrub(raw); got != raw {
		t.Errorf("ordinary text changed: %q", got)
	}
}

func TestSecretPrefixesCompleteAndScrubbed(t *testing.T) {
	wantPrefixes := []string{
		"gwc_",
		"gwd_",
		"gwh_",
		"cfat_",
		"ghp_",
		"gho_",
		"ghu_",
		"ghs_",
		"ghr_",
		"github_pat_",
		"AGE-SECRET-KEY-",
	}
	if !slices.Equal(SecretPrefixes, wantPrefixes) {
		t.Fatalf("SecretPrefixes = %v, want %v", SecretPrefixes, wantPrefixes)
	}

	for _, prefix := range SecretPrefixes {
		t.Run(prefix, func(t *testing.T) {
			const tail = "1A2B3C4D5E6F7G8H"
			tok := prefix + tail
			for _, candidate := range []string{
				tok,
				"header=" + tok,
				"var_" + tok,
				"abc" + tok,
				"123" + tok,
			} {
				if !ContainsSecret(candidate) {
					t.Fatalf("ContainsSecret(%q) = false, want true", candidate)
				}
			}

			wantToken := prefix + "[REDACTED]"
			for _, tc := range []struct {
				in   string
				want string
			}{
				{tok, wantToken},
				{"before " + tok + "; after", "before " + wantToken + "; after"},
				{"var_" + tok + " next " + tok, "var_" + wantToken + " next " + wantToken},
				{"abc" + tok + "; after", "abc" + wantToken + "; after"},
				{"123" + tok + "; after", "123" + wantToken + "; after"},
			} {
				if got := Scrub(tc.in); got != tc.want {
					t.Fatalf("Scrub(%q) = %q, want %q", tc.in, got, tc.want)
				}
			}

			if stem, ok := strings.CutSuffix(prefix, "_"); ok {
				for _, enc := range []string{"%5F", "%5f"} {
					encodedTok := stem + enc + tail
					for _, candidate := range []string{
						encodedTok,
						"abc" + encodedTok,
						"123" + encodedTok,
					} {
						if !ContainsSecret(candidate) {
							t.Fatalf("ContainsSecret(%q) = false, want true", candidate)
						}
					}
					for _, pred := range []string{"url=/", "abc", "123"} {
						if got, want := Scrub(pred+encodedTok+"?x=1"), pred+prefix+"[REDACTED]?x=1"; got != want {
							t.Fatalf("Scrub(%q) = %q, want %q", pred+encodedTok, got, want)
						}
					}
				}
			}
		})
	}

	// Regression cases for tokens embedded immediately after letters or digits.
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"abcghp_12345678", "abcghp_[REDACTED]"},
		{"9ghp_12345678", "9ghp_[REDACTED]"},
		{"abcgwd_12345678", "abcgwd_[REDACTED]"},
		{"9gwd_12345678", "9gwd_[REDACTED]"},
		{"abccfat_12345678", "abccfat_[REDACTED]"},
		{"9cfat_12345678", "9cfat_[REDACTED]"},
		{"abcAGE-SECRET-KEY-1ABCDEF", "abcAGE-SECRET-KEY-[REDACTED]"},
		{"123AGE-SECRET-KEY-1ABCDEF", "123AGE-SECRET-KEY-[REDACTED]"},
	} {
		if !ContainsSecret(tc.in) {
			t.Errorf("ContainsSecret(%q) = false, want true", tc.in)
		}
		if got := Scrub(tc.in); got != tc.want {
			t.Errorf("Scrub(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// Obfuscated prefixes (zero-width/format, control, ANSI escape, wrapped
	// gateway bearers, and percent-encoded inner underscores) must also match
	// ContainsSecret.
	wrappedGWC := "gw\nc_" + strings.Repeat("a", 41) + "-_"
	for _, candidate := range []string{
		"github%5Fpat_" + strings.Repeat("a", 22) + "_" + strings.Repeat("b", 59),
		"github%5fpat%5f" + strings.Repeat("a", 22) + "%5f" + strings.Repeat("b", 59),
		"gh\u200bp_ABCDEFGH12345678",
		"ghp\u200b_ABCDEFGH12345678",
		"gh\x00p_ABCDEFGH12345678",
		"gh\x1b[31mp_ABCDEFGH12345678",
		"AGE-SECRET\u200b-KEY-1ABCDEF",
		wrappedGWC,
		"PRIVATE\u200bKEY-----",
	} {
		if !ContainsSecret(candidate) {
			t.Errorf("ContainsSecret(%q) = false, want true", candidate)
		}
	}
}

func TestRedactPrivateKeyFromFirstHeaderAndCancelCSI(t *testing.T) {
	long64 := strings.Repeat("A", 64)
	long80 := "CUSTOM-LONG-KEY-" + strings.Repeat("B", 80)

	cases := []struct {
		name       string
		in         string
		wantPrefix string
	}{
		{
			name:       "header_split_lf_crlf_spaces",
			in:         "Prose before\n- - - - - B E G I N\r\nR S A\nP R I V A T E\tK E Y - - - - -\nINERT_PAYLOAD_ONE==\n-----END RSA PRIVATE KEY-----\nTrailing text",
			wantPrefix: "Prose before\n",
		},
		{
			name:       "header_split_zwsp_bidi_and_c0_interrupted_csi",
			in:         "Prose before\n-----BEGIN \x1b[3\x071mEC\u200c\u202e PRIVATE\u200b KEY-----\nINERT_PAYLOAD_ONE==\nINERT_PAYLOAD_TWO==",
			wantPrefix: "Prose before\n",
		},
		{
			name:       "header_split_can_and_sub_canceled_csi",
			in:         "Prose before\n-----BEGIN \x1b[31\x18PRIVATE \u009b32\x1aKEY-----\nINERT_PAYLOAD_ONE==",
			wantPrefix: "Prose before\n",
		},
		{
			name:       "fake_footer_inside_osc_escape",
			in:         "Prose before\n-----BEGIN PRIVATE KEY-----\n\x1b]0;-----END PRIVATE KEY-----\x07\nINERT_PAYLOAD_ONE==\nINERT_PAYLOAD_TWO==",
			wantPrefix: "Prose before\n",
		},
		{
			name:       "two_sequential_keys_with_middle_prose",
			in:         "Prose before\n-----BEGIN PRIVATE KEY-----\nINERT_PAYLOAD_ONE==\n-----END PRIVATE KEY-----\nMiddle prose\n-----BEGIN RSA PRIVATE KEY-----\nINERT_PAYLOAD_TWO==\n-----END RSA PRIVATE KEY-----\nAfter",
			wantPrefix: "Prose before\n",
		},
		{
			name:       "nested_unclosed_second_key",
			in:         "Prose before\n-----BEGIN RSA PRIVATE KEY-----\nINERT_PAYLOAD_ONE==\n-----BEGIN EC PRIVATE KEY-----\nINERT_PAYLOAD_TWO==\n-----END RSA PRIVATE KEY-----\nINERT_PAYLOAD_THREE==",
			wantPrefix: "Prose before\n",
		},
		{
			name:       "long_label_64_chars",
			in:         "Prose before\n-----BEGIN " + long64 + " PRIVATE KEY-----\nINERT_PAYLOAD_ONE==",
			wantPrefix: "Prose before\n",
		},
		{
			name:       "long_label_over_64_chars",
			in:         "Prose before\n-----BEGIN " + long80 + " PRIVATE KEY-----\nINERT_PAYLOAD_ONE==",
			wantPrefix: "Prose before\n",
		},
		{
			name:       "missing_footer",
			in:         "Prose before\n-----BEGIN OPENSSH PRIVATE KEY-----\nINERT_PAYLOAD_ONE==\nINERT_PAYLOAD_TWO==",
			wantPrefix: "Prose before\n",
		},
		{
			name:       "public_cert_before_private_key_preserved",
			in:         "Prose before\n-----BEGIN CERTIFICATE-----\nPUBLIC_CERT_OK==\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\nINERT_PAYLOAD_ONE==",
			wantPrefix: "Prose before\n-----BEGIN CERTIFICATE-----\nPUBLIC_CERT_OK==\n-----END CERTIFICATE-----\n",
		},
		{
			name:       "adjacent_public_cert_footer_and_private_key_header",
			in:         "Prose before\n-----BEGIN CERTIFICATE-----\nPUBLIC_CERT_OK==\n-----END CERTIFICATE----------BEGIN RSA PRIVATE KEY-----\nINERT_PAYLOAD_ONE==",
			wantPrefix: "Prose before\n-----BEGIN CERTIFICATE-----\nPUBLIC_CERT_OK==\n-----END CERTIFICATE-----",
		},
		{
			name:       "main_label_dsa",
			in:         "Prose before\n-----BEGIN DSA PRIVATE KEY-----\nINERT_PAYLOAD_ONE==\n-----END DSA PRIVATE KEY-----",
			wantPrefix: "Prose before\n",
		},
		{
			name:       "main_label_encrypted",
			in:         "Prose before\n-----BEGIN ENCRYPTED PRIVATE KEY-----\nINERT_PAYLOAD_ONE==\n-----END ENCRYPTED PRIVATE KEY-----",
			wantPrefix: "Prose before\n",
		},
		{
			name:       "hyphenated_leading_and_trailing_label",
			in:         "Prose before\n-----BEGIN -RSA- PRIVATE KEY-----\nINERT_PAYLOAD_ONE==\n-----END -RSA- PRIVATE KEY-----",
			wantPrefix: "Prose before\n",
		},
		{
			name:       "hyphenated_single_and_four_dash_tokens",
			in:         "Prose before\n-----BEGIN - FOO ---- RSA- PRIVATE KEY-----\nINERT_PAYLOAD_ONE==",
			wantPrefix: "Prose before\n",
		},
		{
			name:       "whitespace_split_five_dash_run_in_label",
			in:         "Prose before\n-----BEGIN - ---- RSA- PRIVATE KEY-----\nINERT_PAYLOAD_ONE==",
			wantPrefix: "Prose before\n-----BEGIN - ---- RSA- ",
		},
		{
			name:       "mixed_case_custom_label",
			in:         "Prose before\n-----BEGIN Custom-Mixed-Case--v2 PRIVATE KEY-----\nINERT_PAYLOAD_ONE==",
			wantPrefix: "Prose before\n",
		},
		{
			name:       "five_dash_run_in_label_anchors_at_private_key",
			in:         "Prose before\n-----BEGIN FOO-----BAR PRIVATE KEY-----\nINERT_PAYLOAD_ONE==\n-----END FOO-----BAR PRIVATE KEY-----",
			wantPrefix: "Prose before\n-----BEGIN FOO-----BAR ",
		},
		{
			name:       "six_dash_only_label_anchors_at_private_key",
			in:         "Prose before\n-----BEGIN ------ PRIVATE KEY-----\nINERT_PAYLOAD_ONE==\n-----END ------ PRIVATE KEY-----",
			wantPrefix: "Prose before\n-----BEGIN ------ ",
		},
		{
			name:       "anchor_without_begin",
			in:         "Prose before\nOrphan header RSA PRIVATE KEY-----\nINERT_PAYLOAD_ONE==",
			wantPrefix: "Prose before\nOrphan header RSA ",
		},
		{
			name:       "cert_then_anchor_without_begin",
			in:         "Prose before\n-----BEGIN CERTIFICATE-----\nPUBLIC_CERT_OK==\n-----END CERTIFICATE-----\nOrphan PRIVATE KEY-----\nINERT_PAYLOAD_ONE==",
			wantPrefix: "Prose before\n-----BEGIN CERTIFICATE-----\nPUBLIC_CERT_OK==\n-----END CERTIFICATE-----\nOrphan ",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Scrub(tc.in)
			want := tc.wantPrefix + "[REDACTED PRIVATE KEY]"
			if got != want {
				t.Fatalf("Scrub() =\n  %q\nwant:\n  %q", got, want)
			}
		})
	}

	// A public CERTIFICATE block followed by ordinary prose must pass unchanged.
	certAndProse := "Prose before\n-----BEGIN CERTIFICATE-----\nPUBLIC_CERT_OK==\n-----END CERTIFICATE-----\nTrailing ordinary prose after public certificate."
	if got := Scrub(certAndProse); got != certAndProse {
		t.Fatalf("Scrub(certAndProse) =\n  %q\nwant unchanged:\n  %q", got, certAndProse)
	}

	// CAN (0x18) and SUB (0x1A) cancel an in-progress CSI sequence without
	// consuming the following printable character.
	for _, esc := range []string{
		"\x1b[31\x18Error",
		"\x1b[31\x1aError",
		"\x1b[\x18Error",
		"\x1b[\x1aError",
		"\u009b31\x18Error",
		"\u009b31\x1aError",
		"\x1b\x18Error",
		"\x1b \x1aError",
	} {
		if got := StripTerminalEscapes(esc); got != "Error" {
			t.Fatalf("StripTerminalEscapes(%q) = %q, want %q", esc, got, "Error")
		}
	}
}

func TestRedactSubstrings(t *testing.T) {
	wrappedGWC := "gwc_" + strings.Repeat("a", 41) + "-_"
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "plain_ref_unchanged",
			in:   "refs/heads/agent/alice-00000000/feature:000000000000->111111111111",
			want: "refs/heads/agent/alice-00000000/feature:000000000000->111111111111",
		},
		{
			name: "ref_with_ghp_keeps_prefix_and_oids",
			in:   "refs/heads/agent/alice-00000000/ghp_ABCDEFGH12345678:000000000000->111111111111",
			want: "refs/heads/agent/alice-00000000/[REDACTED]:000000000000->111111111111",
		},
		{
			name: "ref_with_short_suffix_still_redacted",
			in:   "refs/heads/agent/alice-00000000/ghp_short:000000000000->111111111111",
			want: "refs/heads/agent/alice-00000000/[REDACTED]:000000000000->111111111111",
		},
		{
			name: "ref_with_bare_prefix_still_redacted",
			in:   "refs/heads/agent/alice-00000000/ghp_:000000000000->111111111111",
			want: "refs/heads/agent/alice-00000000/[REDACTED]:000000000000->111111111111",
		},
		{
			name: "ref_with_truncated_hash_keeps_hash_and_oids",
			in:   "refs/heads/agent/alice-00000000/ghp_ABCDEFGH12345678...#deadbeef:000000000000->111111111111",
			want: "refs/heads/agent/alice-00000000/[REDACTED]...#deadbeef:000000000000->111111111111",
		},
		{
			name: "ref_with_percent_encoded_underscore",
			in:   "refs/heads/agent/alice-00000000/ghp%5FABCDEFGH12345678:000000000000->111111111111",
			want: "refs/heads/agent/alice-00000000/[REDACTED]:000000000000->111111111111",
		},
		{
			name: "ref_with_multiple_secrets",
			in:   "refs/heads/agent/ghp_FIRST1234/gwd_SECOND5678:000000000000->111111111111",
			want: "refs/heads/agent/[REDACTED]/[REDACTED]:000000000000->111111111111",
		},
		{
			name: "ref_with_age_secret_key",
			in:   "refs/heads/agent/AGE-SECRET-KEY-1ABCDEF:000000000000->111111111111",
			want: "refs/heads/agent/[REDACTED]:000000000000->111111111111",
		},
		{
			name: "prefix_after_letter_and_digit",
			in:   "refs/heads/agent/abcghp_12345678/9gwd_87654321:000000000000->111111111111",
			want: "refs/heads/agent/abc[REDACTED]/9[REDACTED]:000000000000->111111111111",
		},
		{
			name: "wrapped_gateway_bearer",
			in:   "before " + wrappedGWC[:12] + "\n  " + wrappedGWC[12:] + " after",
			want: "before [REDACTED] after",
		},
		{
			name: "pem_private_key_keeps_prefix",
			in:   "refs/heads/agent/-----BEGIN PRIVATE KEY-----\nINERT_BODY",
			want: "refs/heads/agent/[REDACTED PRIVATE KEY]",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := RedactSubstrings(tc.in)
			if got != tc.want {
				t.Fatalf("RedactSubstrings(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if ContainsSecret(got) {
				t.Fatalf("ContainsSecret(RedactSubstrings(%q)) = true for %q", tc.in, got)
			}
		})
	}
}
