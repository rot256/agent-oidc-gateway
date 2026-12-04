package grants

import (
	"strings"
	"testing"
)

func testCatalog() *Catalog {
	return &Catalog{
		Boxes: map[string]map[string]struct{}{
			"box1": {"agent": {}},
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
		{"github:read", "Acme/Infra", "github:read acme/infra"},
		{"github:write", "acme/infra@agent/7f3a/fix-backup", "github:write acme/infra@agent/7f3a/fix-backup"},
		{"github:merge", "acme/infra#41", "github:merge acme/infra#41"},
		{"sign:commit", "", "sign:commit"},
		{"ssh:box1:agent", "box1", "ssh:box1:agent box1"},
		{"ssh:box1:agent:exec", "box1", "ssh:box1:agent:exec box1"},
		{"ssh:box1:agent:sftp", "box1", "ssh:box1:agent:sftp box1"},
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
		{"unknown:perm", "acme/infra"},
		{"github:read", ""},
		{"github:read", "acme"},
		{"github:read", "acme/infra/extra"},
		{"github:read", "acme/.."},
		{"github:read", "acme/infra.git"},
		{"github:write", "acme/infra@bad..branch"},
		{"github:write", "acme/infra@/leading"},
		{"github:write", "acme/infra@bad.lock"},
		{"github:write", "acme/infra@-x"},
		{"github:write", "acme/infra@--force"},
		{"github:write", "acme/infra@HEAD"},
		{"github:write", "acme/infra@refs/heads/main"},
		{"github:merge", "acme/infra#0"},
		{"github:merge", "acme/infra#01"},
		{"github:merge", "acme/infra#abc"},
		{"github:merge", "acme/infra@main#12"},
		{"sign:commit", "acme/infra"},
		{"ssh:box1:agent", "otherbox"},
		{"ssh:box1:root", "box1"},
		{"ssh:unknown:agent", "unknown"},
		{"ssh:box1:agent:shell", "box1"},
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
	repoWrite, _ := ParsePair("github:write", "acme/infra", nil)
	branchWrite, _ := ParsePair("github:write", "acme/infra@agent/abc/work", nil)
	prMerge, _ := ParsePair("github:merge", "acme/infra#41", nil)
	repoRead, _ := ParsePair("github:read", "acme/infra", nil)

	missing := SubtractHeld([]Pair{branchWrite, prMerge, repoRead}, []Pair{repoWrite})
	if len(missing) != 2 || missing[0] != prMerge || missing[1] != repoRead {
		t.Fatalf("SubtractHeld = %v, want [%v, %v]", missing, prMerge, repoRead)
	}
}

func TestScopesForRequest(t *testing.T) {
	p1, _ := ParsePair("github:write", "acme/infra", nil)
	p2, _ := ParsePair("github:write", "acme/other", nil)
	p3, _ := ParsePair("github:pr", "acme/infra", nil)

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
		{"RLO U+202E in branch", "github:merge", "acme/infra@agent/\u202etxet"},
		{"LRI U+2066 in branch", "github:write", "acme/infra@feat/\u2066abc"},
		{"ZWSP U+200B in branch", "github:merge", "acme/infra@ma\u200bin"},
		{"BOM U+FEFF in branch", "github:merge", "acme/infra@\ufeffmain"},
		{"soft hyphen U+00AD in branch", "github:merge", "acme/infra@ma\u00adin"},
		{"C1 control U+0085 in branch", "github:merge", "acme/infra@ma\u0085in"},
		{"NBSP U+00A0 in branch", "github:merge", "acme/infra@main\u00a0extra"},
		{"invalid UTF-8 in branch", "github:merge", "acme/infra@main\xff"},
		{"ZWSP in destination", "token:use", "https://api.open\u200bai.com"},
		{"RLO in destination", "token:use", "https://\u202eapi.openai.com"},
		{"C0 control in box", "ssh:box1:agent", "box1\x00"},
		{"oversized destination", "token:use", "https://" + strings.Repeat("a", MaxTargetLength) + ".example"},
		{"oversized branch", "github:write", "acme/infra@" + strings.Repeat("a", MaxTargetLength)},
	}
	for _, tc := range badTargets {
		if p, err := ParsePair(tc.perm, tc.target, nil); err == nil {
			t.Errorf("%s: ParsePair(%q, %q) unexpectedly succeeded: %v", tc.name, tc.perm, tc.target, p)
		}
	}

	// Normal printable Unicode letters in branch names remain valid.
	if _, err := ParsePair("github:write", "acme/infra@feat/løsning", nil); err != nil {
		t.Errorf("valid UTF-8 branch rejected: %v", err)
	}
}

func TestSSHPairDefaultTargetAndCovers(t *testing.T) {
	cat := testCatalog()

	full, err := ParsePair("ssh:box1:agent", "", cat)
	if err != nil {
		t.Fatalf("ParsePair ssh with empty target: %v", err)
	}
	if full.String() != "ssh:box1:agent box1" {
		t.Fatalf("got %q, want %q", full.String(), "ssh:box1:agent box1")
	}

	execPair, err := ParsePair("ssh:box1:agent:exec", "box1", cat)
	if err != nil {
		t.Fatalf("ParsePair exec: %v", err)
	}
	sftpPair, err := ParsePair("ssh:box1:agent:sftp", "box1", cat)
	if err != nil {
		t.Fatalf("ParsePair sftp: %v", err)
	}

	if !Covers(full, execPair) {
		t.Errorf("expected ssh:box1:agent to cover ssh:box1:agent:exec")
	}
	if !Covers(full, sftpPair) {
		t.Errorf("expected ssh:box1:agent to cover ssh:box1:agent:sftp")
	}
	if Covers(execPair, full) {
		t.Errorf("exec-only permission must not cover full ssh permission")
	}
	if Covers(execPair, sftpPair) {
		t.Errorf("exec-only permission must not cover sftp permission")
	}
	if Covers(sftpPair, execPair) {
		t.Errorf("sftp-only permission must not cover exec permission")
	}
}

func TestCloudflarePairs(t *testing.T) {
	cat := &Catalog{CloudflareScopes: map[string]struct{}{"dns-edit": {}}}
	p, err := ParsePair("cloudflare:dns-edit", "Example.COM.", cat)
	if err != nil {
		t.Fatal(err)
	}
	if p.Target.Kind != TargetCloudflare || p.String() != "cloudflare:dns-edit example.com" {
		t.Fatalf("pair = %+v (%s)", p, p)
	}
	acct, err := ParsePair("cloudflare:dns-edit", "account", cat)
	if err != nil {
		t.Fatal(err)
	}
	if Covers(acct, p) || Covers(p, acct) {
		t.Fatal("account and zone targets must not cover each other")
	}
	for _, bad := range [][2]string{
		{"cloudflare:dns-edit", ""},
		{"cloudflare:dns-edit", "*"},
		{"cloudflare:workers", "example.com"},
	} {
		if _, err := ParsePair(bad[0], bad[1], cat); err == nil {
			t.Errorf("ParsePair(%q, %q) accepted", bad[0], bad[1])
		}
	}
	if _, err := ParsePair("cloudflare:dns-edit", "example.com", testCatalog()); err == nil {
		t.Error("cloudflare pair accepted without cloudflare configured")
	}
	if err := ValidateScope("cloudflare:dns-edit", cat); err != nil {
		t.Error(err)
	}
}
