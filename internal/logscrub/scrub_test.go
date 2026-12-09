package logscrub

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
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
	case "cfat_", "cfut_", "cfoat_", "cfk_":
		return prefix + strings.Repeat("c", 40) + "01234567"
	case "ghp_", "gho_", "ghu_", "ghr_":
		return prefix + "0123456789abcdefghijklmnopqrstuvwxyz"
	case "ghs_":
		return prefix + "1234567_eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwiaXNzIjoiaHR0cHM6Ly9naXRodWIuY29tIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	case "github_pat_":
		return prefix + strings.Repeat("A", 22) + "_" + strings.Repeat("b", 59)
	case "AGE-SECRET-KEY-":
		return prefix + "1" + strings.Repeat("Q", 58)
	default:
		panic("unexpected prefix: " + prefix)
	}
}

func isGHShortPrefix(prefix string) bool {
	return len(prefix) == 4 && strings.HasPrefix(prefix, "gh") && strings.HasSuffix(prefix, "_")
}

func TestSecretPrefixesCompleteAndScrubbed(t *testing.T) {
	wantPrefixes := []string{
		"gwc_",
		"gwd_",
		"gwh_",
		"cfat_",
		"cfut_",
		"cfoat_",
		"cfk_",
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
			candidates := []string{
				tok,
				"header=" + tok,
				"var_" + tok,
			}
			if !isGHShortPrefix(prefix) {
				candidates = append(candidates, "abc"+tok, "123"+tok)
			}
			for _, candidate := range candidates {
				if !ContainsSecret(candidate) {
					t.Fatalf("ContainsSecret(%q) = false, want true", candidate)
				}
			}

			wantToken := prefix + "[REDACTED]"
			scrubCases := []struct {
				in   string
				want string
			}{
				{tok, wantToken},
				{"before " + tok + "; after", "before " + wantToken + "; after"},
				{"var_" + tok + " next " + tok, "var_" + wantToken + " next " + wantToken},
			}
			if !isGHShortPrefix(prefix) {
				scrubCases = append(scrubCases,
					struct{ in, want string }{"abc" + tok + "; after", "abc" + wantToken + "; after"},
					struct{ in, want string }{"123" + tok + "; after", "123" + wantToken + "; after"},
				)
			}
			for _, tc := range scrubCases {
				if got := Scrub(tc.in); got != tc.want {
					t.Fatalf("Scrub(%q) = %q, want %q", tc.in, got, tc.want)
				}
				if ContainsSecret(tc.want) {
					t.Fatalf("ContainsSecret(%q) = true after scrubbing, want false", tc.want)
				}
			}

			// Accidental-leak line wraps (LF, CRLF, CR, with optional log indentation,
			// 1 wrap and 2 wraps) must be detected by ContainsSecret AND masked
			// completely by Scrub without swallowing subsequent lines.
			split := len(prefix) + 5
			for _, sep := range []string{"\n", "\r\n", "\r", "\n  ", "\r\n\t"} {
				wrapped := tok[:split] + sep + tok[split:]
				if !ContainsSecret(wrapped) {
					t.Fatalf("ContainsSecret(wrapped %q) = false, want true", wrapped)
				}
				raw := "before " + wrapped + "\nafter next-event"
				want := "before " + wantToken + "\nafter next-event"
				if got := Scrub(raw); got != want {
					t.Fatalf("Scrub(wrapped %q) = %q, want %q", raw, got, want)
				} else if ContainsSecret(got) {
					t.Fatalf("ContainsSecret(Scrub(wrapped)) = true on %q", got)
				}
			}
			// Two line wraps inside one token are also caught cleanly.
			split2 := len(prefix) + 20
			if split2 < len(tok)-2 {
				wrapped2 := tok[:split] + "\n" + tok[split:split2] + "\r\n  " + tok[split2:]
				if !ContainsSecret(wrapped2) {
					t.Fatalf("ContainsSecret(2-wrap %q) = false, want true", wrapped2)
				}
				raw2 := "before " + wrapped2 + "\nafter next-event"
				want2 := "before " + wantToken + "\nafter next-event"
				if got := Scrub(raw2); got != want2 {
					t.Fatalf("Scrub(2-wrap %q) = %q, want %q", raw2, got, want2)
				}
			}

			if stem, ok := strings.CutSuffix(prefix, "_"); ok {
				tail := strings.TrimPrefix(tok, prefix)
				for _, enc := range []string{"%5F", "%5f"} {
					encodedTok := strings.ReplaceAll(stem, "_", enc) + enc + strings.ReplaceAll(tail, "_", enc)
					encCandidates := []string{encodedTok, "url=/" + encodedTok}
					encPreds := []string{"url=/"}
					if !isGHShortPrefix(prefix) {
						encCandidates = append(encCandidates, "abc"+encodedTok, "123"+encodedTok)
						encPreds = append(encPreds, "abc", "123")
					}
					for _, candidate := range encCandidates {
						if !ContainsSecret(candidate) {
							t.Fatalf("ContainsSecret(%q) = false, want true", candidate)
						}
					}
					for _, pred := range encPreds {
						if got, want := Scrub(pred+encodedTok+"?x=1"), pred+prefix+"[REDACTED]?x=1"; got != want {
							t.Fatalf("Scrub(%q) = %q, want %q", pred+encodedTok, got, want)
						}
					}
				}
			}
		})
	}

	// Stateless GitHub App installation tokens (~520 chars: ghs_<APPID>_<JWT>),
	// including env, JSON, sentence-trailing period, and multi-line wrapped forms.
	realisticRS256Sig := strings.Repeat("AbCdEf0123456789_-", 19) // 342 chars
	realisticGHS := "ghs_1234567_eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9." +
		"eyJpc3MiOiJodHRwczovL2dpdGh1Yi5jb20iLCJpbnN0YWxsYXRpb25faWQiOjEyMzQ1Njc4LCJleHAiOjE3OTY5MTQwMDB9." +
		realisticRS256Sig
	for _, tc := range []struct {
		name string
		in   string
		want string
	}{
		{"bare", realisticGHS, "ghs_[REDACTED]"},
		{"env", "GITHUB_TOKEN=" + realisticGHS, "GITHUB_TOKEN=ghs_[REDACTED]"},
		{"json", `{"token":"` + realisticGHS + `"}`, `{"token":"ghs_[REDACTED]"}`},
		{"trailing_period", "leaked " + realisticGHS + ".", "leaked ghs_[REDACTED]."},
		{"after_letter_newline", "token\n" + realisticGHS[:40] + "\n  " + realisticGHS[40:] + "\nstatus=failed", "token\nghs_[REDACTED]\nstatus=failed"},
		{
			"wrapped_two_breaks",
			"tok=" + realisticGHS[:80] + "\n" + realisticGHS[80:160] + "\n  " + realisticGHS[160:] + "\nafter next-event",
			"tok=ghs_[REDACTED]\nafter next-event",
		},
	} {
		t.Run("stateless_ghs_"+tc.name, func(t *testing.T) {
			if !ContainsSecret(tc.in) {
				t.Fatalf("ContainsSecret(%q) = false, want true", tc.in)
			}
			got := Scrub(tc.in)
			if got != tc.want {
				t.Fatalf("Scrub() =\n  %q\nwant:\n  %q", got, tc.want)
			}
			if ContainsSecret(got) {
				t.Fatalf("ContainsSecret(Scrub()) = true on %q", got)
			}
		})
	}
	// Multi-line 80-col wrapped RS256 token (>2 wraps): prefix, header, payload,
	// and initial signature segment are redacted without swallowing following lines.
	wrapped80 := "tok=" + realisticGHS[:80] + "\n" + realisticGHS[80:160] + "\n" + realisticGHS[160:240] + "\n" + realisticGHS[240:320] + "\n" + realisticGHS[320:400] + "\n" + realisticGHS[400:] + "\nafter next-event"
	if !ContainsSecret(wrapped80) {
		t.Fatalf("ContainsSecret(wrapped80) = false, want true")
	}
	got80 := Scrub(wrapped80)
	if !strings.HasPrefix(got80, "tok=ghs_[REDACTED]") || !strings.HasSuffix(got80, "\nafter next-event") {
		t.Fatalf("Scrub(wrapped80) = %q, want prefix tok=ghs_[REDACTED] and preserved trailing line", got80)
	}
	if ContainsSecret(got80) {
		t.Fatalf("ContainsSecret(Scrub(wrapped80)) = true on %q", got80)
	}

	// Wrapped ghp_ token split at every index (including inside prefix) must be
	// masked completely without swallowing the following line.
	sampleGHP := "ghp_0123456789abcdefghijklmnopqrstuvwxyz"
	for i := 1; i < len(sampleGHP); i++ {
		raw := "token\n" + sampleGHP[:i] + "\r\n  " + sampleGHP[i:] + "\nafter next-event"
		want := "token\nghp_[REDACTED]\nafter next-event"
		if !ContainsSecret(raw) {
			t.Fatalf("ContainsSecret(split ghp at %d) = false, want true", i)
		}
		if got := Scrub(raw); got != want {
			t.Fatalf("Scrub(split ghp at %d) = %q, want %q", i, got, want)
		}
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
		"my_cfut_token",
		"my_cfoat_token",
		"my_cfk_key",
		"refs/heads/ghs_cleanup-of-the-old-installation-token-handling-code",
		"ghs_" + strings.Repeat("a", 20) + "_" + strings.Repeat("b", 20),
		"gho_" + strings.Repeat("a", 20) + "-" + strings.Repeat("b", 20),
		"ghp_" + strings.Repeat("a", 20) + "." + strings.Repeat("b", 20),
		"refs/heads/laughs_" + strings.Repeat("a1", 20),
		"refs/heads/agent/highs_" + strings.Repeat("0123456789abcdef", 3),
		"octo/boroughs_" + strings.Repeat("a", 40),
		"abcghp_" + strings.Repeat("a", 36),
		"123ghs_" + strings.Repeat("a", 36),
		"refs/heads/agent/highs_some_very_long_snake_case_identifier_with_fifty_chars",
		"refs/heads/agent/laughs-and-highs_more_words_with_underscores_exceeding_36_chars",
		"docs/github_pat_guide",
		"docs/github_pat_short_example_name",
		// Bare prefixes and fragments shorter than documented token lengths.
		"gwc_",
		"gwd_",
		"gwh_",
		"cfat_",
		"cfut_",
		"cfoat_",
		"cfk_",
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
		"cfut_" + strings.Repeat("a", 39),
		"cfoat_" + strings.Repeat("a", 39),
		"cfk_" + strings.Repeat("a", 39),
		"cfat_" + strings.Repeat("a", 20) + "_" + strings.Repeat("b", 20),
		// Prefix-shaped words must not stitch many short lines together.
		"gwd_short\nline1\nline2\nline3\nline4\nline5\nline6\nline7\nline8\nline9\nline10",
		"gwc_word\naaaa\nbbbb\ncccc\ndddd\neeee\nffff\ngggg\nhhhh\niiii\njjjj\nkkkk",
		"gwh_word\n" + strings.Repeat("short\n", 15),
		"ghp_word\n" + strings.Repeat("short\n", 10),
		"cfat_word\n" + strings.Repeat("short\n", 10),
		"github_pat_word\n" + strings.Repeat("short\n", 20),
		"AGE-SECRET-KEY-1SHORT\n" + strings.Repeat("QQQQQ\n", 15),
		"ghp_" + strings.Repeat("a", 35),
		"ghs_1234567_short",
		"ghs_" + strings.Repeat("a", 35),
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

func TestGatewayCredentialShapes(t *testing.T) {
	const (
		sampleJWT    = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwiaXNzIjoiaHR0cHM6Ly9pZHAuZXhhbXBsZS5jb20ifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
		sampleAWSSec = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
		sampleAKIA   = "AKIAIOSFODNN7EXAMPLE"
		sampleASIA   = "ASIAIOSFODNN7EXAMPLE"
		sampleCommit = "0123456789abcdef0123456789abcdef01234567"
	)

	truePositives := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "jwt_plain",
			in:   "id_token=" + sampleJWT + "&state=ok",
			want: "id_token=[REDACTED]&state=ok",
		},
		{
			name: "jwt_in_json",
			in:   `{"token":"` + sampleJWT + `"}`,
			want: `{"token":"[REDACTED]"}`,
		},
		{
			name: "authorization_bearer",
			in:   "Authorization: Bearer opaque-secret-value-12345",
			want: "Authorization: Bearer [REDACTED]",
		},
		{
			name: "authorization_bearer_json",
			in:   `{"Authorization":"Bearer abcdef0123456789"}`,
			want: `{"Authorization":"Bearer [REDACTED]"}`,
		},
		{
			name: "authorization_bearer_escaped_json",
			in:   `{\"Authorization\":\"Bearer abcdef0123456789\"}`,
			want: `{\"Authorization\":\"Bearer [REDACTED]\"}`,
		},
		{
			name: "authorization_bearer_go_map",
			in:   "map[Authorization:[Bearer abcdef0123456789]]",
			want: "map[Authorization:[Bearer [REDACTED]]]",
		},
		{
			name: "authorization_bearer_equals",
			in:   `Authorization="Bearer abcdef0123456789"`,
			want: `Authorization="Bearer [REDACTED]"`,
		},
		{
			name: "http_authorization_env_bearer",
			in:   "HTTP_AUTHORIZATION=Bearer secret-token-12345678",
			want: "HTTP_AUTHORIZATION=Bearer [REDACTED]",
		},
		{
			name: "http_authorization_env_quoted_bearer",
			in:   `HTTP_AUTHORIZATION="Bearer secret-token-12345678"`,
			want: `HTTP_AUTHORIZATION="Bearer [REDACTED]"`,
		},
		{
			name: "proxy_authorization_env_basic",
			in:   "PROXY_AUTHORIZATION=Basic dXNlcjpwYXNz",
			want: "PROXY_AUTHORIZATION=Basic [REDACTED]",
		},
		{
			name: "authorization_token_40hex",
			in:   "Authorization: token 0123456789abcdef0123456789abcdef01234567",
			want: "Authorization: token [REDACTED]",
		},
		{
			name: "authorization_token_ghs_stateless",
			in:   "Authorization: token ghs_1234567_" + sampleJWT,
			want: "Authorization: token ghs_[REDACTED]",
		},
		{
			name: "authorization_basic_lowercase",
			in:   "authorization: basic dXNlcjpwYXNz",
			want: "authorization: basic [REDACTED]",
		},
		{
			name: "proxy_authorization_basic",
			in:   "Proxy-Authorization: Basic dXNlcjpwYXNz",
			want: "Proxy-Authorization: Basic [REDACTED]",
		},
		{
			name: "authorization_bearer_with_wrapped_gateway_token",
			in:   "Authorization: Bearer gwc_" + strings.Repeat("a", 20) + "\r\n  " + strings.Repeat("b", 23),
			want: "Authorization: Bearer gwc_[REDACTED]",
		},
		{
			name: "authorization_prose_then_real_secret",
			in:   `msg="authorization: bearer authentication is required" real="Authorization: Bearer secret-token-12345678"`,
			want: `msg="authorization: bearer authentication is required" real="Authorization: Bearer [REDACTED]"`,
		},
		{
			name: "aws_akia_env_pair",
			in:   "AWS_ACCESS_KEY_ID=" + sampleAKIA + " AWS_SECRET_ACCESS_KEY=" + sampleAWSSec,
			want: "AWS_ACCESS_KEY_ID=" + sampleAKIA + " AWS_SECRET_ACCESS_KEY=[REDACTED]",
		},
		{
			name: "aws_asia_json_pair",
			in:   `{"AccessKeyId":"` + sampleASIA + `","SecretAccessKey":"` + sampleAWSSec + `"}`,
			want: `{"AccessKeyId":"` + sampleASIA + `","SecretAccessKey":"[REDACTED]"}`,
		},
		{
			name: "aws_ini_multiline_pair",
			in:   "aws_access_key_id = " + sampleAKIA + "\naws_secret_access_key = " + sampleAWSSec + "\n",
			want: "aws_access_key_id = " + sampleAKIA + "\naws_secret_access_key = [REDACTED]\n",
		},
		{
			name: "aws_colon_pair",
			in:   sampleAKIA + ":" + sampleAWSSec,
			want: sampleAKIA + ":[REDACTED]",
		},
		{
			name: "url_userinfo_https",
			in:   "remote https://alice:s3cr3tPass@github.com/octo/repo.git failed",
			want: "remote https://alice:[REDACTED]@github.com/octo/repo.git failed",
		},
		{
			name: "url_userinfo_empty_user",
			in:   "https://:secret-token@github.com/octo/repo.git",
			want: "https://:[REDACTED]@github.com/octo/repo.git",
		},
		{
			name: "url_userinfo_ipv6_host",
			in:   "http://user:pass123@[::1]:8080/api",
			want: "http://user:[REDACTED]@[::1]:8080/api",
		},
		{
			name: "url_userinfo_password_with_colons",
			in:   "https://user:p:a:s:s@proxy.internal:8443/v1",
			want: "https://user:[REDACTED]@proxy.internal:8443/v1",
		},
		{
			name: "url_userinfo_password_with_at_sign",
			in:   "https://user:p@ssw0rd@host",
			want: "https://user:[REDACTED]@host",
		},
		{
			name: "url_userinfo_password_with_multiple_at_signs_and_following_email",
			in:   "url=https://user:p@ss@w0rd@host.example.com:8443/repo.git,owner=bob@example.com",
			want: "url=https://user:[REDACTED]@host.example.com:8443/repo.git,owner=bob@example.com",
		},
		{
			name: "url_userinfo_password_with_at_sign_and_ipv6_host",
			in:   "http://user:p@ssw0rd@[::1]:8080/api",
			want: "http://user:[REDACTED]@[::1]:8080/api",
		},
		{
			name: "url_userinfo_password_with_equals",
			in:   "https://user:pass=123@github.com/octo/repo.git",
			want: "https://user:[REDACTED]@github.com/octo/repo.git",
		},
		{
			name: "url_userinfo_password_with_base64_padding",
			in:   "https://user:dG9rZW4==@github.com/octo/repo.git",
			want: "https://user:[REDACTED]@github.com/octo/repo.git",
		},
		{
			name: "url_userinfo_password_with_comma",
			in:   "https://user:p,ass@github.com/octo/repo.git",
			want: "https://user:[REDACTED]@github.com/octo/repo.git",
		},
		{
			name: "url_userinfo_password_with_equals_and_comma",
			in:   "https://user:a=1,b=2@host.example.com:8443/v1",
			want: "https://user:[REDACTED]@host.example.com:8443/v1",
		},
	}

	for _, tc := range truePositives {
		t.Run(tc.name, func(t *testing.T) {
			if !ContainsSecret(tc.in) {
				t.Fatalf("ContainsSecret(%q) = false, want true", tc.in)
			}
			got := Scrub(tc.in)
			if got != tc.want {
				t.Fatalf("Scrub(%q) =\n  %q\nwant:\n  %q", tc.in, got, tc.want)
			}
			if ContainsSecret(got) {
				t.Fatalf("ContainsSecret(Scrub(%q)) = true on %q, want false", tc.in, got)
			}
		})
	}

	// Line-wrapped JWTs (including after a letter + newline, 1 wrap across
	// header/payload/initial signature, and 2 wraps) must match ContainsSecret
	// and be scrubbed without ever swallowing subsequent log lines.
	sigStart := strings.LastIndexByte(sampleJWT, '.') + 1
	for i := 1; i < len(sampleJWT); i++ {
		wrapped := "token\n" + sampleJWT[:i] + "\n  " + sampleJWT[i:] + "\nafter next-event"
		if !ContainsSecret(wrapped) {
			t.Fatalf("ContainsSecret(wrappedJWT split at %d) = false, want true", i)
		}
		got := Scrub(wrapped)
		if i < sigStart+16 {
			want := "token\n[REDACTED]\nafter next-event"
			if got != want {
				t.Fatalf("Scrub(wrappedJWT split at %d) =\n  %q\nwant:\n  %q", i, got, want)
			}
		} else {
			if !strings.HasPrefix(got, "token\n[REDACTED]") || !strings.HasSuffix(got, "\nafter next-event") {
				t.Fatalf("Scrub(wrappedJWT split at %d) = %q, want prefix redacted and trailing line preserved", i, got)
			}
			if ContainsSecret(got) {
				t.Fatalf("ContainsSecret(Scrub(wrappedJWT split at %d)) = true on %q", i, got)
			}
		}
	}
	// Two wraps across header and payload are scrubbed completely.
	twoWrapJWT := "token\n" + sampleJWT[:20] + "\n  " + sampleJWT[20:70] + "\r\n\t" + sampleJWT[70:] + "\nafter next-event"
	if !ContainsSecret(twoWrapJWT) {
		t.Fatalf("ContainsSecret(twoWrapJWT) = false, want true")
	}
	if got, want := Scrub(twoWrapJWT), "token\n[REDACTED]\nafter next-event"; got != want {
		t.Fatalf("Scrub(twoWrapJWT) = %q, want %q", got, want)
	}
	// Complete JWTs must never swallow following log lines (even base64-like ones).
	shortSigJWT := "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.0123456789abcdef0123"
	for _, nextLine := range []string{
		"status=failed",
		"HTTP_200=ok",
		"2026-12-09T14:00:00Z INFO request completed",
		"req-12345678 failed",
		"  AbCdEf123456 next-event",
	} {
		for _, jwt := range []string{sampleJWT, shortSigJWT} {
			in := "token=" + jwt + "\n" + nextLine
			want := "token=[REDACTED]\n" + nextLine
			if got := Scrub(in); got != want {
				t.Fatalf("Scrub(%q) =\n  %q\nwant:\n  %q", in, got, want)
			}
		}
	}

	falsePositives := []string{
		// Ordinary text, JWT-like non-secrets.
		"eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0", // only two segments
		"eyJshort.eyJshort.short",                          // segments too short
		"prefixeyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
		// Authorization header templates, placeholders, already-scrubbed values, and prose.
		"Authorization: Bearer {}",
		"Authorization: Bearer [REDACTED]",
		"Authorization: Bearer <token>",
		"Authorization: Bearer $TOKEN",
		"Authorization: Bearer short",
		"Authorization: Bearer short123",
		"authorization: bearer authentication is required",
		"Authorization: Bearer YOUR_TOKEN_HERE",
		"Authorization: Bearer YOUR_SECRET_API_TOKEN_HERE",
		"Authorization: token YOUR_GITHUB_TOKEN_HERE",
		"authorization: token is expired",
		"authorization: basic authentication is required",
		"Authorization: Digest username=\"alice\"",
		"Bearer not-an-authorization-header-12345678",
		"Bearer YOUR_TOKEN_HERE",
		// Bare AWS key IDs or key IDs followed by non-secret 40-char strings.
		sampleAKIA,
		"AWS_ACCESS_KEY_ID=" + sampleASIA,
		sampleAKIA + " commit=" + sampleCommit,
		sampleAKIA + "\n" + strings.Repeat("=", 40),
		sampleAKIA + " " + strings.Repeat("A", 40),
		sampleAKIA + " /var/log/agent/workspace/project/file001",
		// Standalone 40-char base64 without an AWS access key ID.
		sampleAWSSec,
		// URLs without userinfo passwords, SSH URLs, emails, and multiline URL+email.
		"https://github.com/octo/repo.git",
		"ssh://git@github.com/octo/repo.git",
		"git@github.com:octo/repo.git",
		"https://github.com:443/octo/repo@v1",
		"https://example.com/@scope/pkg:1.0",
		"https://example.com/search?q=a:b@c",
		"https://user:@example.com/path",
		"https://user:[REDACTED]@example.com/path",
		"https://user:<password>@example.com/path",
		"https://user:{password}@example.com/path",
		"mailto:alice@example.com",
		"github:write=example/manual-repo@boroughs_east",
		"https://example.com\nfoo:bar@example.com",
		"url=https://example.com:8080,owner=bob@example.com",
		"https://example.com:8080,bob@example.com",
		"https://example.com:8080;owner=bob@example.com",
	}

	for _, in := range falsePositives {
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

func repeatToSize(pattern string, size int) string {
	n := (size + len(pattern) - 1) / len(pattern)
	return strings.Repeat(pattern, n)[:size]
}

var adversarialInputs = []struct {
	name    string
	pattern string
}{
	{"eyJ_lines", "eyJaaaaaaaaaaaaa\n"},
	{"eyJ_dot_lines", "eyJaaaaaaaaaaaaa.short\n"},
	{"eyJ_split_lines", "e\ny\nJ\n"},
	{"eyJ_split_dot_lines", "e\ny\nJ.\n"},
	{"ghs_stateless_lines", "ghs_1_eyJaaaaaaaaaaaaa\n"},
	{"ghs_stateless_dot_lines", "ghs_1_eyJaaaaaaaaaa.short\n"},
	{"prefix_word_lines", "gwd_shortword\nghp_shortword\ncfat_shortword\ncfoat_shortword\ngithub_pat_short\n"},
	{"long_prefix_word_lines", "gwd_" + strings.Repeat("shortword ", 10) + "ghp_" + strings.Repeat("word ", 10) + "\n"},
}

func medianDuration(fn func()) time.Duration {
	var d [3]time.Duration
	for i := range d {
		start := time.Now()
		fn()
		d[i] = time.Since(start)
	}
	slices.Sort(d[:])
	return d[1]
}

func TestScrubAndContainsSecretAdversarialLinear(t *testing.T) {
	const (
		halfSize = 512 * 1024
		fullSize = 1024 * 1024
	)
	for _, tc := range adversarialInputs {
		t.Run(tc.name, func(t *testing.T) {
			half := repeatToSize(tc.pattern, halfSize)
			full := repeatToSize(tc.pattern, fullSize)

			// Warm up on a small slice so first-call effects do not skew the ratio.
			_ = Scrub(half[:16*1024])
			_ = ContainsSecret(half[:16*1024])

			scrubHalf := medianDuration(func() { _ = Scrub(half) })
			var got string
			scrubFull := medianDuration(func() { got = Scrub(full) })
			if len(got) == 0 {
				t.Fatalf("Scrub returned empty output")
			}

			containsHalf := medianDuration(func() { _ = ContainsSecret(half) })
			containsFull := medianDuration(func() { _ = ContainsSecret(full) })

			t.Logf("Scrub: 512KiB=%v 1MiB=%v | ContainsSecret: 512KiB=%v 1MiB=%v",
				scrubHalf, scrubFull, containsHalf, containsFull)

			if scrubFull >= time.Second {
				t.Errorf("Scrub(1MiB %s) took %v, want < 1s", tc.name, scrubFull)
			}
			if containsFull >= time.Second {
				t.Errorf("ContainsSecret(1MiB %s) took %v, want < 1s", tc.name, containsFull)
			}
			// Guard linearity: 2x input must take at most ~3x time (with a small floor
			// for sub-millisecond fast paths where scheduler noise dominates).
			const floor = 25 * time.Millisecond
			if scrubFull > floor && scrubFull > 3*scrubHalf {
				t.Errorf("Scrub(%s) scaled super-linearly: 512KiB=%v, 1MiB=%v (ratio %.2f)",
					tc.name, scrubHalf, scrubFull, float64(scrubFull)/float64(max(scrubHalf, 1)))
			}
			if containsFull > floor && containsFull > 3*containsHalf {
				t.Errorf("ContainsSecret(%s) scaled super-linearly: 512KiB=%v, 1MiB=%v (ratio %.2f)",
					tc.name, containsHalf, containsFull, float64(containsFull)/float64(max(containsHalf, 1)))
			}
		})
	}
}

func BenchmarkScrubAdversarial1MiB(b *testing.B) {
	const size = 1024 * 1024
	for _, tc := range adversarialInputs {
		in := repeatToSize(tc.pattern, size)
		b.Run(tc.name, func(b *testing.B) {
			b.SetBytes(size)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_ = Scrub(in)
			}
		})
	}
}

func BenchmarkContainsSecretAdversarial1MiB(b *testing.B) {
	const size = 1024 * 1024
	for _, tc := range adversarialInputs {
		in := repeatToSize(tc.pattern, size)
		b.Run(tc.name, func(b *testing.B) {
			b.SetBytes(size)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_ = ContainsSecret(in)
			}
		})
	}
}
