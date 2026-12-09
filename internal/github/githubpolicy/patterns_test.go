package githubpolicy

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateMatchesGitCheckRefFormat(t *testing.T) {
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git binary not found in PATH")
	}

	// Run outside any git repository so `git check-ref-format --branch` never
	// expands repository-dependent syntax such as @{-1}.
	dir := t.TempDir()
	var env []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "GIT_DIR=") || strings.HasPrefix(kv, "GIT_WORK_TREE=") || strings.HasPrefix(kv, "GIT_CEILING_DIRECTORIES=") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "GIT_CEILING_DIRECTORIES="+filepath.Dir(dir))

	runGit := func(args ...string) bool {
		cmd := exec.Command(gitBin, args...)
		cmd.Dir = dir
		cmd.Env = env
		return cmd.Run() == nil
	}

	corpus := []string{
		"",
		"main",
		"fix#42",
		"release/a@b",
		"100%ok",
		"agent/alice/fix-1",
		"refs/topic",
		"refs/heads/main",
		"refs/tags/v1",
		"@",
		"@@",
		"@team",
		"a@b",
		"foo@",
		"@/a",
		"a/@",
		"@}",
		"@{",
		"@{0}",
		"@{-1}",
		"foo@{bar}",
		"HEAD",
		"head",
		"HEAD/foo",
		"foo/HEAD",
		"FETCH_HEAD",
		"-",
		"--",
		"-foo",
		"-/a",
		"a/-b",
		"/",
		"/leading",
		"trailing/",
		"foo//bar",
		".",
		"..",
		".hidden",
		"trailing.",
		"a./b",
		"a/b.",
		"foo/.hidden",
		"foo/.",
		"foo/..",
		"foo..bar",
		"foo...bar",
		".lock",
		"foo.lock",
		"foo.lock/bar",
		"foo/bar.lock",
		"foo.LOCK",
		"foo.lockx",
		"has space",
		"a\tb",
		"a\nb",
		"a\rb",
		"a\x01b",
		"a\x1fb",
		"a\x7fb",
		"bad~char",
		"bad^char",
		"bad:char",
		"bad?char",
		"bad*char",
		"bad[char",
		`bad\char`,
		"ok]char",
		"ok{brace}",
		"café",
		"a\u00a0b",    // NBSP
		"a\u200db",    // ZWJ
		"a\u2028b",    // line separator
		"a\xffb",      // invalid UTF-8
		"a\x80\xfe/b", // invalid UTF-8 with slash
		strings.Repeat("a", 255),
		strings.Repeat("a", 256),
		strings.Repeat("a", 300),
		strings.Repeat(strings.Repeat("a", 100)+"/", 4) + "leaf",
	}

	for _, name := range corpus {
		t.Run("branch/"+name, func(t *testing.T) {
			wantValid := runGit("check-ref-format", "--branch", name)
			err := ValidateBranchName(name)
			gotValid := err == nil
			if gotValid != wantValid {
				t.Errorf("ValidateBranchName(%q) valid=%v (err=%v), git check-ref-format --branch valid=%v", name, gotValid, err, wantValid)
			}
			if err != nil {
				if !errors.Is(err, ErrInvalidRefName) {
					t.Errorf("ValidateBranchName(%q) err=%v does not unwrap ErrInvalidRefName", name, err)
				}
				var refErr *RefNameError
				if !errors.As(err, &refErr) || refErr.Kind != RefKindBranch {
					t.Errorf("ValidateBranchName(%q) err=%v is not *RefNameError{Kind: branch}", name, err)
				}
			}
		})
		t.Run("tag/"+name, func(t *testing.T) {
			wantValid := runGit("check-ref-format", "refs/tags/"+name)
			err := ValidateTagName(name)
			gotValid := err == nil
			if gotValid != wantValid {
				t.Errorf("ValidateTagName(%q) valid=%v (err=%v), git check-ref-format refs/tags/%q valid=%v", name, gotValid, err, name, wantValid)
			}
			if err != nil {
				if !errors.Is(err, ErrInvalidRefName) {
					t.Errorf("ValidateTagName(%q) err=%v does not unwrap ErrInvalidRefName", name, err)
				}
				var refErr *RefNameError
				if !errors.As(err, &refErr) || refErr.Kind != RefKindTag {
					t.Errorf("ValidateTagName(%q) err=%v is not *RefNameError{Kind: tag}", name, err)
				}
			}
		})
	}
}

func TestValidateBranchAndTagTypedErrors(t *testing.T) {
	branchCases := []struct {
		name         string
		wantReason   RefNameReason
		wantReserved bool
	}{
		{"", RefNameEmpty, false},
		{"HEAD", RefNameReserved, true},
		{"-bad", RefNameReserved, true},
		{"-", RefNameReserved, true},
		{"/leading", RefNameLeadingSlash, false},
		{"trailing/", RefNameTrailingSlash, false},
		{"trailing.", RefNameTrailingDot, false},
		{"foo//bar", RefNameDoubleSlash, false},
		{"foo..bar", RefNameDoubleDot, false},
		{"foo@{bar}", RefNameReflogSyntax, false},
		{"a\x00b", RefNameControlByte, false},
		{"has space", RefNameControlByte, false},
		{"a\x7fb", RefNameControlByte, false},
		{"bad:char", RefNameForbiddenChar, false},
		{"bad*char", RefNameForbiddenChar, false},
		{"foo/.hidden", RefNameLeadingDotSegment, false},
		{"foo/bar.lock", RefNameLockSuffix, false},
	}
	for _, tc := range branchCases {
		err := ValidateBranchName(tc.name)
		if err == nil {
			t.Fatalf("ValidateBranchName(%q) = nil, want error", tc.name)
		}
		if !errors.Is(err, ErrInvalidRefName) {
			t.Errorf("ValidateBranchName(%q): !errors.Is(err, ErrInvalidRefName)", tc.name)
		}
		if got := errors.Is(err, ErrReservedBranchName); got != tc.wantReserved {
			t.Errorf("ValidateBranchName(%q): errors.Is(ErrReservedBranchName) = %v, want %v", tc.name, got, tc.wantReserved)
		}
		var refErr *RefNameError
		if !errors.As(err, &refErr) {
			t.Fatalf("ValidateBranchName(%q): err %T is not *RefNameError", tc.name, err)
		}
		if refErr.Kind != RefKindBranch || refErr.Reason != tc.wantReason || refErr.Value != tc.name {
			t.Errorf("ValidateBranchName(%q) = %+v, want kind=%q reason=%q value=%q", tc.name, refErr, RefKindBranch, tc.wantReason, tc.name)
		}
	}

	// Tags accept HEAD and leading '-' (matching git check-ref-format refs/tags/<tag>).
	for _, validTag := range []string{"HEAD", "-v1", "-", "@", "refs/topic", "v1.0.0"} {
		if err := ValidateTagName(validTag); err != nil {
			t.Errorf("ValidateTagName(%q) unexpected error: %v", validTag, err)
		}
	}
	if err := ValidateTagName("a\x00b"); !errors.Is(err, ErrInvalidRefName) {
		t.Fatalf("ValidateTagName(NUL) = %v, want ErrInvalidRefName", err)
	}
}

func TestValidateBranchAndTagPatterns(t *testing.T) {
	validBranches := []string{
		"main",
		"agent/alice/fix-1",
		"agent/alice/*",
		"release/*",
		"v1.*",
		"v*",
		"*",
		"feat-*",
		"fix#42",
		"fix#*",
		"@",
		"@*",
		"@team*",
		"refs/topic",
		"refs/*",
		"HEAD*",
	}
	for _, p := range validBranches {
		if err := ValidateBranchPattern(p); err != nil {
			t.Errorf("ValidateBranchPattern(%q) unexpected error: %v", p, err)
		}
	}

	// Specifically verify acme/app@@* works through ParseContentsWriteTarget and ParseRule.
	if tgt, err := ParseContentsWriteTarget("acme/app@@*"); err != nil || tgt.Branch != "@*" {
		t.Fatalf("ParseContentsWriteTarget(acme/app@@*) = (%+v, %v), want branch @*", tgt, err)
	}
	if _, rr, err := ParseRule(PermContentsWrite, "acme/app@@*", nil); err != nil || rr.BranchPattern != "@*" {
		t.Fatalf("ParseRule(acme/app@@*) = (%+v, %v), want branch @*", rr, err)
	}
	if tgt, err := ParseContentsWriteTarget("acme/app@tag:HEAD"); err != nil || tgt.Tag != "HEAD" {
		t.Fatalf("ParseContentsWriteTarget(acme/app@tag:HEAD) = (%+v, %v), want tag HEAD", tgt, err)
	}
	if tgt, err := ParseContentsWriteTarget("acme/app@tag:-v*"); err != nil || tgt.Tag != "-v*" {
		t.Fatalf("ParseContentsWriteTarget(acme/app@tag:-v*) = (%+v, %v), want tag -v*", tgt, err)
	}
	if _, rr, err := ParseRule(PermContentsWrite, "acme/app@tag:HEAD", nil); err != nil || rr.TagPattern != "HEAD" {
		t.Fatalf("ParseRule(acme/app@tag:HEAD) = (%+v, %v), want tag HEAD", rr, err)
	}

	invalidBranches := []struct {
		pattern    string
		wantReason RefNameReason
	}{
		{"", RefNameEmpty},
		{"a*b", RefNameForbiddenChar},
		{"a*b*", RefNameInvalidWildcard},
		{"**", RefNameInvalidWildcard},
		{"HEAD", RefNameReserved},
		{"-bad", RefNameReserved},
		{"-bad*", RefNameReserved},
		{"/leading", RefNameLeadingSlash},
		{"/leading*", RefNameLeadingSlash},
		{"trailing/", RefNameTrailingSlash},
		{"foo//bar*", RefNameDoubleSlash},
		{"foo..bar*", RefNameDoubleDot},
		{"foo/.hidden/*", RefNameLeadingDotSegment},
		{"foo/.hidden*", RefNameLeadingDotSegment},
		{".hidden*", RefNameLeadingDotSegment},
		{"foo.lock/*", RefNameLockSuffix},
		{"foo@{bar}*", RefNameReflogSyntax},
		{"has space*", RefNameControlByte},
		{"bad:char*", RefNameForbiddenChar},
	}
	for _, tc := range invalidBranches {
		err := ValidateBranchPattern(tc.pattern)
		var refErr *RefNameError
		if !errors.As(err, &refErr) || refErr.Kind != RefKindBranch || refErr.Reason != tc.wantReason {
			t.Errorf("ValidateBranchPattern(%q) = %v, want *RefNameError{branch, %s}", tc.pattern, err, tc.wantReason)
		}
	}

	for _, validTagPat := range []string{"*", "HEAD", "-v1", "-*", "@*", "v1.*"} {
		if err := ValidateTagPattern(validTagPat); err != nil {
			t.Errorf("ValidateTagPattern(%q) unexpected error: %v", validTagPat, err)
		}
	}
}

func TestValidateRuleRefPattern(t *testing.T) {
	valid := []string{
		"agent/{agent}/*",
		"{agent}/*",
		"release/{agent}-*",
		"v*",
		"*",
		"main",
		"@*",
	}
	for _, p := range valid {
		if err := ValidateRuleBranchPattern(p); err != nil {
			t.Errorf("ValidateRuleBranchPattern(%q) unexpected error: %v", p, err)
		}
		if err := ValidateRuleTagPattern(p); err != nil {
			t.Errorf("ValidateRuleTagPattern(%q) unexpected error: %v", p, err)
		}
	}

	invalid := []struct {
		pattern    string
		wantReason RefNameReason
	}{
		{"", RefNameEmpty},
		{"agent/{other}/*", RefNameInvalidPlaceholder},
		{"agent/{agent/*", RefNameInvalidPlaceholder},
		{"agent/agent}/*", RefNameInvalidPlaceholder},
		{"agent/{agent}*foo", RefNameForbiddenChar},
	}
	for _, tc := range invalid {
		err := ValidateRuleBranchPattern(tc.pattern)
		var refErr *RefNameError
		if !errors.As(err, &refErr) || refErr.Reason != tc.wantReason {
			t.Errorf("ValidateRuleBranchPattern(%q) = %v, want *RefNameError{%s}", tc.pattern, err, tc.wantReason)
		}
	}
}

func TestPatternCoversAndMatch(t *testing.T) {
	tests := []struct {
		held, req string
		want      bool
	}{
		{"*", "*", true},
		{"*", "main", true},
		{"*", "agent/alice/*", true},
		{"agent/alice/*", "agent/alice/*", true},
		{"agent/alice/*", "agent/alice/sub/*", true},
		{"agent/alice/*", "agent/alice/fix", true},
		{"agent/alice/*", "agent/alice", false},
		{"agent/alice/*", "agent/alice2/*", false},
		{"agent/alice/*", "agent/*", false},
		{"agent/alice/*", "*", false},
		{"v*", "v1.0.0", true},
		{"v*", "v1.*", true},
		{"v1.*", "v*", false},
		{"main", "main", true},
		{"main", "main*", false},
		{"main", "main-2", false},
	}
	for _, tc := range tests {
		if got := PatternCovers(tc.held, tc.req); got != tc.want {
			t.Errorf("PatternCovers(%q, %q) = %v, want %v", tc.held, tc.req, got, tc.want)
		}
	}

	if !MatchRefPattern("v*", "v1.2.3") || MatchRefPattern("v*", "r1.2.3") {
		t.Fatal("MatchRefPattern mismatch on v*")
	}
	if !MatchRefPattern("*", "main") || MatchRefPattern("*", "") {
		t.Fatal("MatchRefPattern mismatch on *")
	}
}

func TestBranchOwnerFromPattern(t *testing.T) {
	tests := []struct {
		pattern   string
		wantOwner string
		wantOK    bool
	}{
		{"agent/alice/*", "alice", true},
		{"agent/alice/feat", "alice", true},
		{"agent/alice-2/feat", "alice-2", true},
		{"agent/alice", "alice", true},
		{"agent/*", "", false},
		{"agent/alice*", "", false},
		{"main", "", false},
		{"*", "", false},
		{"agent/", "", false},
	}
	for _, tc := range tests {
		owner, ok := BranchOwnerFromPattern(tc.pattern)
		if owner != tc.wantOwner || ok != tc.wantOK {
			t.Errorf("BranchOwnerFromPattern(%q) = (%q, %v), want (%q, %v)", tc.pattern, owner, ok, tc.wantOwner, tc.wantOK)
		}
	}
}

func TestValidateUTF8RefNames(t *testing.T) {
	rawName := "work-\xff"

	// Raw Git validators keep accepting raw non-UTF-8 git ref names.
	if err := ValidateBranchName(rawName); err != nil {
		t.Fatalf("ValidateBranchName(%q) unexpected error: %v", rawName, err)
	}
	if err := ValidateTagName(rawName); err != nil {
		t.Fatalf("ValidateTagName(%q) unexpected error: %v", rawName, err)
	}

	// UTF-8/JSON validators reject non-UTF-8 with a typed *RefNameError.
	for _, tc := range []struct {
		name string
		fn   func(string) error
		kind RefKind
	}{
		{"branch", ValidateUTF8BranchName, RefKindBranch},
		{"tag", ValidateUTF8TagName, RefKindTag},
	} {
		err := tc.fn(rawName)
		if !errors.Is(err, ErrInvalidRefName) {
			t.Fatalf("%s(%q) = %v, want errors.Is(ErrInvalidRefName)", tc.name, rawName, err)
		}
		var refErr *RefNameError
		if !errors.As(err, &refErr) || refErr.Kind != tc.kind || refErr.Reason != RefNameInvalidUTF8 || refErr.Value != rawName {
			t.Fatalf("%s(%q) = %+v, want *RefNameError{Kind:%q Reason:%q Value:%q}", tc.name, rawName, refErr, tc.kind, RefNameInvalidUTF8, rawName)
		}
	}
}

func TestContentsGrantsAndRulesAcceptGitValidRefs(t *testing.T) {
	nested601 := strings.Repeat(strings.Repeat("a", 100)+"/", 5) + strings.Repeat("b", 96)
	if len(nested601) != 601 {
		t.Fatalf("nested601 len = %d, want 601", len(nested601))
	}
	for _, tc := range []struct {
		name string
		ref  string
	}{
		{"trailing_nbsp", "release\u00a0"},
		{"interior_nbsp", "a\u00a0b"},
		{"zwj", "a\u200db"},
		{"nested_601_bytes", nested601},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateBranchName(tc.ref); err != nil {
				t.Fatalf("ValidateBranchName(%q): %v", tc.ref, err)
			}
			tgt, err := ParseContentsWriteTarget("acme/app@" + tc.ref)
			if err != nil {
				t.Fatalf("ParseContentsWriteTarget(branch %q): %v", tc.ref, err)
			}
			if tgt.Branch != tc.ref {
				t.Fatalf("ParseContentsWriteTarget branch = %q, want %q", tgt.Branch, tc.ref)
			}
			tgtDel, err := ParseContentsWriteTarget("acme/app@" + tc.ref + " delete")
			if err != nil || tgtDel.Branch != tc.ref || !tgtDel.AllowDelete {
				t.Fatalf("ParseContentsWriteTarget(branch %q delete) = (%+v, %v)", tc.ref, tgtDel, err)
			}
			tagTgt, err := ParseContentsWriteTarget("acme/app@tag:" + tc.ref)
			if err != nil || tagTgt.Tag != tc.ref {
				t.Fatalf("ParseContentsWriteTarget(tag %q) = (%+v, %v)", tc.ref, tagTgt, err)
			}
			_, rr, err := ParseRule(PermContentsWrite, "acme/app@"+tc.ref, nil)
			if err != nil || rr.BranchPattern != tc.ref {
				t.Fatalf("ParseRule(branch %q) = (%+v, %v)", tc.ref, rr, err)
			}
			_, tagRR, err := ParseRule(PermContentsWrite, "acme/app@tag:"+tc.ref, []string{"update"})
			if err != nil || tagRR.TagPattern != tc.ref || !tagRR.AllowUpdate {
				t.Fatalf("ParseRule(tag %q) = (%+v, %v)", tc.ref, tagRR, err)
			}
		})
	}

	// Non-UTF-8 branch/tag targets are rejected with a typed invalid_utf8 error.
	if _, err := ParseContentsWriteTarget("acme/app@work-\xff"); !errors.Is(err, ErrInvalidRefName) {
		t.Fatalf("ParseContentsWriteTarget(invalid UTF-8) = %v, want ErrInvalidRefName", err)
	}
	if _, _, err := ParseRule(PermContentsWrite, "acme/app@work-\xff", nil); !errors.Is(err, ErrInvalidRefName) {
		t.Fatalf("ParseRule(invalid UTF-8) = %v, want ErrInvalidRefName", err)
	}
}
