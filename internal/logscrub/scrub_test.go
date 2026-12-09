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
				if !ContainsSecret(raw) {
					t.Fatalf("ContainsSecret(%q) = false, want true", raw)
				}
			})
		}
		raw := "a path /" + strings.Replace(token, "_", "%5F", 1) + "?foo=bar"
		want := "a path /" + f.prefix + "[REDACTED]?foo=bar"
		if got := Scrub(raw); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
		if !ContainsSecret(raw) {
			t.Errorf("ContainsSecret(%q) = false, want true", raw)
		}
	}
	raw := "ordinary text gwd_\nunfinished\nmore log lines"
	if got := Scrub(raw); got != raw {
		t.Errorf("ordinary text changed: %q", got)
	}
	if ContainsSecret(raw) {
		t.Errorf("ContainsSecret(%q) = true, want false", raw)
	}
}

func sampleTokenForPrefix(prefix string) string {
	switch prefix {
	case "gwc_", "gwd_":
		return prefix + strings.Repeat("a", 41) + "-_"
	case "gwh_":
		return prefix + strings.Repeat("b", 58) + "-_"
	case "cfat_":
		return prefix + strings.Repeat("c", 40) + "01234567"
	case "ghp_", "gho_", "ghu_", "ghs_", "ghr_":
		return prefix + "0123456789abcdefghijklmnopqrstuvwxyz"
	case "github_pat_":
		return prefix + strings.Repeat("A", 22) + "_" + strings.Repeat("b", 59)
	case "AGE-SECRET-KEY-":
		return prefix + "1" + strings.Repeat("Q", 58)
	default:
		panic("unexpected prefix: " + prefix)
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
			tok := sampleTokenForPrefix(prefix)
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
				if ContainsSecret(tc.want) {
					t.Fatalf("ContainsSecret(%q) = true after scrubbing, want false", tc.want)
				}
			}

			// Accidental-leak line wraps (LF, CRLF, CR, with optional log indentation).
			split := len(prefix) + 5
			for _, sep := range []string{"\n", "\r\n", "\r", "\n  ", "\r\n\t"} {
				wrapped := tok[:split] + sep + tok[split:]
				if !ContainsSecret(wrapped) {
					t.Fatalf("ContainsSecret(wrapped %q) = false, want true", wrapped)
				}
			}

			if stem, ok := strings.CutSuffix(prefix, "_"); ok {
				tail := strings.TrimPrefix(tok, prefix)
				for _, enc := range []string{"%5F", "%5f"} {
					encodedTok := strings.ReplaceAll(stem, "_", enc) + enc + strings.ReplaceAll(tail, "_", enc)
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

	// Post-quantum hybrid age secret key shape.
	pqAgeKey := "AGE-SECRET-KEY-PQ-1" + strings.Repeat("Q", 80)
	if !ContainsSecret(pqAgeKey) {
		t.Errorf("ContainsSecret(%q) = false, want true", pqAgeKey)
	}
	if got, want := Scrub("key="+pqAgeKey), "key=AGE-SECRET-KEY-[REDACTED]"; got != want {
		t.Errorf("Scrub(pqAgeKey) = %q, want %q", got, want)
	}

	// Accidental-leak projections (line wraps and %5F-encoded underscores) match ContainsSecret.
	wrappedGWC := "gw\nc_" + strings.Repeat("a", 41) + "-_"
	wrappedGHP := "gh\np_" + strings.Repeat("A", 36)
	for _, candidate := range []string{
		"github%5Fpat_" + strings.Repeat("a", 22) + "_" + strings.Repeat("b", 59),
		"github%5fpat%5f" + strings.Repeat("a", 22) + "%5f" + strings.Repeat("b", 59),
		"github_pat_" + strings.Repeat("a", 22) + "%5F" + strings.Repeat("b", 59),
		wrappedGWC,
		wrappedGHP,
		"-----BEGIN\r\nPRIVATE KEY-----",
	} {
		if !ContainsSecret(candidate) {
			t.Errorf("ContainsSecret(%q) = false, want true", candidate)
		}
	}

	// Deliberate-obfuscation projections (zero-width, NUL, ANSI escapes) are
	// intentionally not stripped by ContainsSecret.
	for _, obfuscated := range []string{
		"gh\u200bp_" + strings.Repeat("A", 36),
		"ghp\u200b_" + strings.Repeat("A", 36),
		"gh\x00p_" + strings.Repeat("A", 36),
		"gh\x1b[31mp_" + strings.Repeat("A", 36),
		"AGE-SECRET\u200b-KEY-1" + strings.Repeat("Q", 58),
		"PRIVATE\u200bKEY-----",
	} {
		if ContainsSecret(obfuscated) {
			t.Errorf("ContainsSecret(%q) = true, want false (no deliberate-obfuscation stripping)", obfuscated)
		}
	}
}

func TestTokenShapeFalsePositives(t *testing.T) {
	safeInputs := []string{
		// Ordinary words, repo names, and branch refs containing prefix substrings.
		"refs/heads/agent/highs_and_lows",
		"octo/highs_and_lows",
		"fix-laughs_counter",
		"boroughs_east",
		"boroughs_west",
		"refs/heads/agent/alice/boroughs_east",
		"my_cfat_column",
		"octo/cfat_metrics_exporter",
		"refs/heads/agent/highs_some_very_long_snake_case_identifier_with_fifty_chars",
		"refs/heads/agent/laughs-and-highs_more_words_with_underscores_exceeding_36_chars",
		"docs/github_pat_guide",
		"docs/github_pat_short_example_name",
		// Bare prefixes and fragments shorter than documented token lengths.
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
		"gwc_" + strings.Repeat("a", 42),
		"gwd_" + strings.Repeat("a", 42),
		"gwh_" + strings.Repeat("a", 59),
		"cfat_" + strings.Repeat("a", 39),
		"cfat_" + strings.Repeat("a", 20) + "_" + strings.Repeat("b", 20),
		"ghp_" + strings.Repeat("a", 35),
		"ghs_" + strings.Repeat("a", 20) + "_" + strings.Repeat("b", 20),
		"gho_" + strings.Repeat("a", 20) + "-" + strings.Repeat("b", 20),
		"github_pat_" + strings.Repeat("a", 79),
		"AGE-SECRET-KEY-1" + strings.Repeat("Q", 57),
		"AGE-SECRET-KEY-1" + strings.Repeat("q", 58), // lowercase not valid Bech32 age key
		"AGE-SECRET-KEY-1" + strings.Repeat("B", 58), // 'B' not in Bech32 alphabet
	}

	for _, in := range safeInputs {
		if ContainsSecret(in) {
			t.Errorf("ContainsSecret(%q) = true, want false", in)
		}
		if got := Scrub(in); got != in {
			t.Errorf("Scrub(%q) = %q, want unchanged", in, got)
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
