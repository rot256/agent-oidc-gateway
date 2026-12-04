package grants

import (
	"strings"
	"testing"
)

func testCatalog() *Catalog {
	return &Catalog{
		Boxes: map[string]map[string]struct{}{
			"buildbox": {"agent": {}},
		},
		Secrets: map[string]map[string]struct{}{
			"openai":     {"https://api.openai.com": {}},
			"openrouter": {"https://openrouter.ai": {}},
		},
	}
}

func TestParsePair_ValidAndCanonical(t *testing.T) {
	cat := testCatalog()
	tests := []struct {
		perm   string
		target string
		want   string
	}{
		{"github:read", "Rot256/Infra", "github:read rot256/infra"},
		{"github:write", "rot256/infra@agent/7f3a/fix-backup", "github:write rot256/infra@agent/7f3a/fix-backup"},
		{"github:merge", "rot256/infra#41", "github:merge rot256/infra#41"},
		{"sign:commit", "", "sign:commit"},
		{"ssh:buildbox:agent", "buildbox", "ssh:buildbox:agent buildbox"},
		{"ssh:buildbox:agent:exec", "buildbox", "ssh:buildbox:agent:exec buildbox"},
		{"ssh:buildbox:agent:sftp", "buildbox", "ssh:buildbox:agent:sftp buildbox"},
		{"token:use", "https://API.OpenAI.com:443", "token:use openai@https://api.openai.com"},
		{"token:use", "openai@https://api.openai.com/", "token:use openai@https://api.openai.com"},
	}

	for _, tc := range tests {
		p, err := ParsePair(tc.perm, tc.target, cat)
		if err != nil {
			t.Errorf("ParsePair(%q, %q) unexpected error: %v", tc.perm, tc.target, err)
			continue
		}
		if got := p.String(); got != tc.want {
			t.Errorf("ParsePair(%q, %q) = %q, want %q", tc.perm, tc.target, got, tc.want)
		}
	}
}

func TestParsePair_InvalidRejected(t *testing.T) {
	cat := testCatalog()
	badCases := []struct {
		perm   string
		target string
	}{
		{"openid", ""},
		{"profile", ""},
		{"email", ""},
		{"groups", ""},
		{"offline_access", ""},
		{"gateway:refresh", ""},
		{"gateway:lifetime:3d", ""},
		{"unknown:perm", "rot256/infra"},
		{"github:read", ""},
		{"github:read", "rot256"},
		{"github:read", "rot256/infra/extra"},
		{"github:read", "rot256/.."},
		{"github:read", "rot256/infra.git"},
		{"github:write", "rot256/infra@bad..branch"},
		{"github:write", "rot256/infra@/leading"},
		{"github:write", "rot256/infra@bad.lock"},
		{"github:write", "rot256/infra@-x"},
		{"github:write", "rot256/infra@--force"},
		{"github:write", "rot256/infra@HEAD"},
		{"github:write", "rot256/infra@refs/heads/main"},
		{"github:merge", "rot256/infra#0"},
		{"github:merge", "rot256/infra#01"},
		{"github:merge", "rot256/infra#abc"},
		{"github:merge", "rot256/infra@main#12"},
		{"sign:commit", "rot256/infra"},
		{"ssh:buildbox:agent", "otherbox"},
		{"ssh:buildbox:root", "buildbox"},
		{"ssh:unknown:agent", "unknown"},
		{"ssh:buildbox:agent:shell", "buildbox"},
		{"token:use", "http://api.openai.com"},
		{"token:use", "https://api.openai.com/v1"},
		{"token:use", "https://evil.example"},
		{"token:use", "openai@https://openrouter.ai"},
	}

	for _, tc := range badCases {
		if p, err := ParsePair(tc.perm, tc.target, cat); err == nil {
			t.Errorf("ParsePair(%q, %q) unexpectedly succeeded: %v", tc.perm, tc.target, p)
		}
	}
}

func TestSubtractHeldAndCovers(t *testing.T) {
	repoWrite, _ := ParsePair("github:write", "rot256/infra", nil)
	branchWrite, _ := ParsePair("github:write", "rot256/infra@agent/abc/work", nil)
	prMerge, _ := ParsePair("github:merge", "rot256/infra#41", nil)
	repoRead, _ := ParsePair("github:read", "rot256/infra", nil)

	missing := SubtractHeld([]Pair{branchWrite, prMerge, repoRead}, []Pair{repoWrite})
	if len(missing) != 2 || missing[0] != prMerge || missing[1] != repoRead {
		t.Fatalf("SubtractHeld = %v, want [%v, %v]", missing, prMerge, repoRead)
	}
}

func TestScopesForRequest(t *testing.T) {
	p1, _ := ParsePair("github:write", "rot256/infra", nil)
	p2, _ := ParsePair("github:write", "rot256/other", nil)
	p3, _ := ParsePair("github:pr", "rot256/infra", nil)

	scopes, err := ScopesForRequest([]Pair{p1, p2, p3}, "3d", true)
	if err != nil {
		t.Fatalf("ScopesForRequest error: %v", err)
	}
	want := []string{"gateway:lifetime:3d", "gateway:refresh", "github:pr", "github:write"}
	if len(scopes) != len(want) {
		t.Fatalf("scopes = %v, want %v", scopes, want)
	}
	for i := range want {
		if scopes[i] != want[i] {
			t.Fatalf("scopes[%d] = %q, want %q", i, scopes[i], want[i])
		}
	}

	if _, err := ScopesForRequest([]Pair{p1}, "30d", false); err == nil {
		t.Fatalf("expected invalid lifetime error for 30d")
	}
}

func TestTargetRejectsBidiControlFormatAndOversized(t *testing.T) {
	badTargets := []struct {
		name   string
		perm   string
		target string
	}{
		{"RLO U+202E in branch", "github:merge", "rot256/infra@agent/\u202etxet"},
		{"LRI U+2066 in branch", "github:write", "rot256/infra@feat/\u2066abc"},
		{"ZWSP U+200B in branch", "github:merge", "rot256/infra@ma\u200bin"},
		{"BOM U+FEFF in branch", "github:merge", "rot256/infra@\ufeffmain"},
		{"soft hyphen U+00AD in branch", "github:merge", "rot256/infra@ma\u00adin"},
		{"C1 control U+0085 in branch", "github:merge", "rot256/infra@ma\u0085in"},
		{"NBSP U+00A0 in branch", "github:merge", "rot256/infra@main\u00a0extra"},
		{"invalid UTF-8 in branch", "github:merge", "rot256/infra@main\xff"},
		{"ZWSP in destination", "token:use", "https://api.open\u200bai.com"},
		{"RLO in destination", "token:use", "https://\u202eapi.openai.com"},
		{"C0 control in box", "ssh:devbox:agent", "devbox\x00"},
		{"oversized destination", "token:use", "https://" + strings.Repeat("a", MaxTargetLength) + ".example"},
		{"oversized branch", "github:write", "rot256/infra@" + strings.Repeat("a", MaxTargetLength)},
	}
	for _, tc := range badTargets {
		if p, err := ParsePair(tc.perm, tc.target, nil); err == nil {
			t.Errorf("%s: ParsePair(%q, %q) unexpectedly succeeded: %v", tc.name, tc.perm, tc.target, p)
		}
	}

	// Normal printable Unicode letters in branch names remain valid.
	if _, err := ParsePair("github:write", "rot256/infra@feat/løsning", nil); err != nil {
		t.Errorf("valid UTF-8 branch rejected: %v", err)
	}
}
