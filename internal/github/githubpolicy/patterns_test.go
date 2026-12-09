package githubpolicy

import (
	"strings"
	"testing"
)

func TestValidateBranchName(t *testing.T) {
	valid := []string{
		"main",
		"fix#42",
		"release/a@b",
		"100%ok",
		"agent/alice/fix-1",
	}
	for _, b := range valid {
		if err := ValidateBranchName(b); err != nil {
			t.Errorf("ValidateBranchName(%q) unexpected error: %v", b, err)
		}
	}

	invalid := []string{
		"",
		strings.Repeat("a", 256),
		"bad\xffutf8",
		"-bad",
		"HEAD",
		"refs/heads/main",
		"@",
		"foo@{bar}",
		"/leading",
		"trailing/",
		".hidden",
		"trailing.",
		"foo//bar",
		"foo..bar",
		"foo/.hidden",
		"foo/bar.lock",
		"has space",
		"bad:char",
		"bad?char",
		"bad*char",
		"bad[char",
		"bad~char",
		"bad^char",
		`bad\char`,
	}
	for _, b := range invalid {
		if err := ValidateBranchName(b); err == nil {
			t.Errorf("ValidateBranchName(%q) = nil, want error", b)
		}
	}
}

func TestValidateRefPattern(t *testing.T) {
	valid := []string{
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
	}
	for _, p := range valid {
		if err := ValidateRefPattern(p); err != nil {
			t.Errorf("ValidateRefPattern(%q) unexpected error: %v", p, err)
		}
	}

	invalid := []string{
		"",
		"a*b",
		"a*b*",
		"**",
		"refs/heads/main",
		"refs/heads/*",
		"HEAD",
		"-bad",
		"-bad*",
		"/leading",
		"/leading*",
		"trailing/",
		"foo//bar*",
		"foo..bar*",
		"foo/.hidden/*",
		"foo/.hidden*",
		".hidden*",
		"foo.lock/*",
		"foo@{bar}*",
		"has space*",
		"bad:char*",
	}
	for _, p := range invalid {
		if err := ValidateRefPattern(p); err == nil {
			t.Errorf("ValidateRefPattern(%q) = nil, want error", p)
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
	}
	for _, p := range valid {
		if err := ValidateRuleRefPattern(p); err != nil {
			t.Errorf("ValidateRuleRefPattern(%q) unexpected error: %v", p, err)
		}
	}

	invalid := []string{
		"",
		"agent/{other}/*",
		"agent/{agent/*",
		"agent/agent}/*",
		"agent/{agent}*foo",
	}
	for _, p := range invalid {
		if err := ValidateRuleRefPattern(p); err == nil {
			t.Errorf("ValidateRuleRefPattern(%q) = nil, want error", p)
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
