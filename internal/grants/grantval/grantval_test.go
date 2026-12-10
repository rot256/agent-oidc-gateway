package grantval

import (
	"os/exec"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestPairRequestHintShellQuoting(t *testing.T) {
	cases := []struct {
		name     string
		pair     Pair
		wantHint string
		wantArg  string
	}{
		{
			name:     "bare permission without target",
			pair:     Pair{Permission: "sign:commit", Target: Target{Kind: TargetNone}},
			wantHint: "run: gw add 'sign:commit'",
			wantArg:  "sign:commit",
		},
		{
			name:     "simple repo target quoted",
			pair:     Pair{Permission: "github:contents:read", Target: Target{Kind: TargetRepo, Owner: "acme", Repo: "widgets"}},
			wantHint: "run: gw add 'github:contents:read=acme/widgets'",
			wantArg:  "github:contents:read=acme/widgets",
		},
		{
			name:     "simple branch quoted",
			pair:     Pair{Permission: "github:contents:write", Target: Target{Kind: TargetRepoBranch, Owner: "acme", Repo: "widgets", Branch: "main"}},
			wantHint: "run: gw add 'github:contents:write=acme/widgets@main'",
			wantArg:  "github:contents:write=acme/widgets@main",
		},
		{
			name:     "wildcard branch pattern quoted",
			pair:     Pair{Permission: "github:contents:write", Target: Target{Kind: TargetRepoBranch, Owner: "acme", Repo: "widgets", Branch: "agent/bot/*"}},
			wantHint: "run: gw add 'github:contents:write=acme/widgets@agent/bot/*'",
			wantArg:  "github:contents:write=acme/widgets@agent/bot/*",
		},
		{
			name:     "branch delete space quoted",
			pair:     Pair{Permission: "github:contents:write", Target: Target{Kind: TargetRepoBranch, Owner: "acme", Repo: "widgets", Branch: "release", AllowDelete: true}},
			wantHint: "run: gw add 'github:contents:write=acme/widgets@release delete'",
			wantArg:  "github:contents:write=acme/widgets@release delete",
		},
		{
			name:     "tag with single quote escaped",
			pair:     Pair{Permission: "github:contents:write", Target: Target{Kind: TargetRepoTag, Owner: "acme", Repo: "widgets", Tag: "team's-fix"}},
			wantHint: `run: gw add 'github:contents:write=acme/widgets@tag:team'\''s-fix'`,
			wantArg:  "github:contents:write=acme/widgets@tag:team's-fix",
		},
		{
			name:     "tag with single quote and options escaped",
			pair:     Pair{Permission: "github:contents:write", Target: Target{Kind: TargetRepoTag, Owner: "acme", Repo: "widgets", Tag: "team's-fix", AllowDelete: true, AllowUpdate: true}},
			wantHint: `run: gw add 'github:contents:write=acme/widgets@tag:team'\''s-fix delete update'`,
			wantArg:  "github:contents:write=acme/widgets@tag:team's-fix delete update",
		},
		{
			name:     "branch with dollar command substitution",
			pair:     Pair{Permission: "github:contents:write", Target: Target{Kind: TargetRepoBranch, Owner: "acme", Repo: "widgets", Branch: "fix$(id);$HOME"}},
			wantHint: "run: gw add 'github:contents:write=acme/widgets@fix$(id);$HOME'",
			wantArg:  "github:contents:write=acme/widgets@fix$(id);$HOME",
		},
		{
			name:     "branch with backticks and hash",
			pair:     Pair{Permission: "github:contents:write", Target: Target{Kind: TargetRepoBranch, Owner: "acme", Repo: "widgets", Branch: "fix`whoami`#42"}},
			wantHint: "run: gw add 'github:contents:write=acme/widgets@fix`whoami`#42'",
			wantArg:  "github:contents:write=acme/widgets@fix`whoami`#42",
		},
		{
			name:     "branch with double quotes and pipes",
			pair:     Pair{Permission: "github:contents:write", Target: Target{Kind: TargetRepoBranch, Owner: "acme", Repo: "widgets", Branch: `feat/"a"|b&c`}},
			wantHint: `run: gw add 'github:contents:write=acme/widgets@feat/"a"|b&c'`,
			wantArg:  `github:contents:write=acme/widgets@feat/"a"|b&c`,
		},
	}

	shPath, shErr := exec.LookPath("sh")
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.pair.RequestHint()
			if got != tc.wantHint {
				t.Fatalf("RequestHint() = %q, want %q", got, tc.wantHint)
			}
			if shErr != nil {
				return
			}
			argExpr := strings.TrimPrefix(got, "run: gw add ")
			out, err := exec.Command(shPath, "-c", "printf '%s' "+argExpr).CombinedOutput()
			if err != nil {
				t.Fatalf("sh evaluation of %q failed: %v (%q)", got, err, string(out))
			}
			if string(out) != tc.wantArg {
				t.Fatalf("sh unquoted %q = %q, want %q", got, string(out), tc.wantArg)
			}
		})
	}
}

func TestPairRequestHintControlAndFormatFallback(t *testing.T) {
	cases := []struct {
		name   string
		branch string
		escape string
	}{
		{name: "zwj", branch: "a\u200db", escape: `a\u200db`},
		{name: "variation_selector", branch: "review\ufe0f", escape: `review\ufe0f`},
		{name: "default_ignorable", branch: "main\u115f", escape: `main\u115f`},
		{name: "line_separator_u2028", branch: "a\u2028b", escape: `a\u2028b`},
		{name: "paragraph_separator_u2029", branch: "a\u2029b", escape: `a\u2029b`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := Pair{
				Permission: "github:contents:write",
				Target:     Target{Kind: TargetRepoBranch, Owner: "acme", Repo: "widgets", Branch: tc.branch},
			}
			got := p.RequestHint()
			want := `target contains invisible characters (no shell command): github:contents:write=acme/widgets@` + tc.escape + `; use gw add --json - with {"pairs":[{"permission":"github:contents:write","target":"acme/widgets@` + tc.escape + `"}]}`
			if got != want {
				t.Fatalf("RequestHint(%s) =\n got: %q\nwant: %q", tc.name, got, want)
			}
		})
	}
}

func TestPairRequestHintInvalidUTF8(t *testing.T) {
	cases := []struct {
		name string
		pair Pair
		want string
	}{
		{
			name: "branch_raw_0xff",
			pair: Pair{
				Permission: "github:contents:write",
				Target:     Target{Kind: TargetRepoBranch, Owner: "acme", Repo: "widgets", Branch: "topic/\xff"},
			},
			want: `branch name is not valid UTF-8 and cannot be requested through gw; rename the branch: github:contents:write=acme/widgets@topic/\xff`,
		},
		{
			name: "branch_raw_0xff_and_zwj",
			pair: Pair{
				Permission: "github:contents:write",
				Target:     Target{Kind: TargetRepoBranch, Owner: "acme", Repo: "widgets", Branch: "topic/\xff\u200d"},
			},
			want: `branch name is not valid UTF-8 and cannot be requested through gw; rename the branch: github:contents:write=acme/widgets@topic/\xff\u200d`,
		},
		{
			name: "tag_raw_0xff",
			pair: Pair{
				Permission: "github:contents:write",
				Target:     Target{Kind: TargetRepoTag, Owner: "acme", Repo: "widgets", Tag: "v1/\xff"},
			},
			want: `tag name is not valid UTF-8 and cannot be requested through gw; rename the tag: github:contents:write=acme/widgets@tag:v1/\xff`,
		},
		{
			name: "tag_raw_0xff_with_options_and_zwj",
			pair: Pair{
				Permission: "github:contents:write",
				Target:     Target{Kind: TargetRepoTag, Owner: "acme", Repo: "widgets", Tag: "v1/\xff\u200d", AllowDelete: true, AllowUpdate: true},
			},
			want: `tag name is not valid UTF-8 and cannot be requested through gw; rename the tag: github:contents:write=acme/widgets@tag:v1/\xff\u200d delete update`,
		},
		{
			name: "non_ref_target_raw_0xff",
			pair: Pair{
				Permission: "box:ssh",
				Target:     Target{Kind: TargetBox, Box: "boxes.dev\xff"},
			},
			want: `target is not valid UTF-8 and cannot be requested through gw: box:ssh=boxes.dev\xff`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.pair.RequestHint()
			if !utf8.ValidString(got) {
				t.Fatalf("RequestHint(%s) emitted invalid UTF-8: %q", tc.name, got)
			}
			if strings.ContainsRune(got, utf8.RuneError) {
				t.Fatalf("RequestHint(%s) emitted replacement character U+FFFD: %q", tc.name, got)
			}
			if strings.ContainsRune(got, '\u200d') {
				t.Fatalf("RequestHint(%s) emitted raw ZWJ: %q", tc.name, got)
			}
			if strings.Contains(got, "run: gw add") || strings.Contains(got, "gw add --json") || strings.Contains(got, "{") {
				t.Fatalf("RequestHint(%s) unexpectedly emitted command or JSON: %q", tc.name, got)
			}
			if got != tc.want {
				t.Fatalf("RequestHint(%s) =\n got: %q\nwant: %q", tc.name, got, tc.want)
			}
		})
	}

	t.Run("mixed_branch_and_tag", func(t *testing.T) {
		got := FormatRequestHint([]HintPair{
			{Permission: "github:contents:write", Target: "acme/widgets@topic/\xff"},
			{Permission: "github:contents:write", Target: "acme/widgets@tag:v1/\xff"},
		})
		want := `ref name is not valid UTF-8 and cannot be requested through gw; rename the ref: github:contents:write=acme/widgets@topic/\xff, github:contents:write=acme/widgets@tag:v1/\xff`
		if got != want {
			t.Fatalf("FormatRequestHint(mixed) =\n got: %q\nwant: %q", got, want)
		}
	})
}

// A missing AWS grant bound to a source IP must be requestable with the same
// source IP, so the hint carries it.
func TestFormatRequestHintSourceIP(t *testing.T) {
	cases := []struct {
		name  string
		pairs []HintPair
		want  string
	}{
		{
			name:  "one_pair",
			pairs: []HintPair{{Permission: "aws:assume", Target: "deploy", SourceIP: "203.0.113.7"}},
			want:  `run: gw add 'aws:assume=deploy' --source-ip '203.0.113.7'`,
		},
		{
			name: "shared",
			pairs: []HintPair{
				{Permission: "aws:assume", Target: "deploy", SourceIP: "203.0.113.7"},
				{Permission: "aws:assume", Target: "read", SourceIP: "203.0.113.7"},
			},
			want: `run: gw add 'aws:assume=deploy' 'aws:assume=read' --source-ip '203.0.113.7'`,
		},
		{
			name: "differing",
			pairs: []HintPair{
				{Permission: "aws:assume", Target: "deploy", SourceIP: "203.0.113.7"},
				{Permission: "aws:assume", Target: "read"},
			},
			want: `use gw add --json - with {"pairs":[{"permission":"aws:assume","target":"deploy","source_ip":"203.0.113.7"},{"permission":"aws:assume","target":"read"}]}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := FormatRequestHint(tc.pairs); got != tc.want {
				t.Fatalf("FormatRequestHint =\n got: %q\nwant: %q", got, tc.want)
			}
		})
	}
}
