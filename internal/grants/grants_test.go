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
		{"github:contents:read", "Acme/Infra", "github:contents:read acme/infra"},
		{"github:contents:read", "Acme/Infra", "github:contents:read acme/infra"},
		{"github:contents:write", "Acme/Infra", "github:contents:write acme/infra@*"},
		{"github:contents:write", "Acme/Infra delete", "github:contents:write acme/infra@* delete"},
		{"github:contents:write", "acme/infra@agent/7f3a/fix-backup", "github:contents:write acme/infra@agent/7f3a/fix-backup"},
		{"github:contents:write", "acme/infra@fix#42", "github:contents:write acme/infra@fix#42"},
		{"github:contents:write", "acme/infra@fix#*", "github:contents:write acme/infra@fix#*"},
		{"github:contents:write", "acme/infra@tag:v1#rc1", "github:contents:write acme/infra@tag:v1#rc1"},
		{"github:contents:write", "acme/infra@agent/7f3a/*", "github:contents:write acme/infra@agent/7f3a/*"},
		{"github:contents:write", "acme/infra@agent/7f3a/* delete", "github:contents:write acme/infra@agent/7f3a/* delete"},
		{"github:contents:write", "acme/infra@tag:v*", "github:contents:write acme/infra@tag:v*"},
		{"github:contents:write", "acme/infra@tag:v* update delete", "github:contents:write acme/infra@tag:v* delete update"},
		{"github:pull-requests:read", "Acme/Infra", "github:pull-requests:read acme/infra"},
		{"github:pull-requests:write", "Acme/Infra", "github:pull-requests:write acme/infra"},
		{"github:issues:read", "Acme/Infra", "github:issues:read acme/infra"},
		{"github:issues:write", "Acme/Infra", "github:issues:write acme/infra"},
		{"github:actions:read", "Acme/Infra", "github:actions:read acme/infra"},
		{"github:actions:write", "Acme/Infra", "github:actions:write acme/infra"},
		{"sign:commit", "", "sign:commit"},
		{"ssh:box1:agent", "box1", "ssh:box1:agent box1"},
		{"ssh:box1:agent:exec", "box1", "ssh:box1:agent:exec box1"},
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
		{"github:contents:read", ""},
		{"github:contents:read", "acme"},
		{"github:contents:read", "acme/infra/extra"},
		{"github:contents:read", "acme/.."},
		{"github:contents:read", "acme/infra.git"},
		{"github:contents:read", "acme/infra@main"},
		{"github:contents:read", "acme/infra@main"},
		{"github:pull-requests:write", "acme/infra#41"},
		{"github:pull-requests:write", "acme/infra@main"},
		{"github:issues:write", "acme/infra#41"},
		{"github:actions:write", "acme/infra@main"},
		{"github:contents:write", "acme/infra@bad..branch"},
		{"github:contents:write", "acme/infra@/leading"},
		{"github:contents:write", "acme/infra@bad.lock"},
		{"github:contents:write", "acme/infra@-x"},
		{"github:contents:write", "acme/infra@--force"},
		{"github:contents:write", "acme/infra@HEAD"},
		{"github:contents:write", "acme/infra@*a"},
		{"github:contents:write", "acme/infra@a*b"},
		{"github:contents:write", "acme/infra@"},
		{"github:contents:write", "acme/infra update"},
		{"github:contents:write", "acme/infra@main update"},
		{"github:contents:write", "acme/infra@main force"},
		{"github:contents:write", "acme/infra@tag:"},
		{"github:contents:write", "acme/infra@tag:v* force"},
		{"github:contents:write", "acme/infra#41"},
		{"github:write", "acme/infra"},
		{"github:pr", "acme/infra"},
		{"github:merge", "acme/infra"},
		{"github:comment", "acme/infra"},
		{"github:issue", "acme/infra"},
		{"github:ci-rerun", "acme/infra"},
		{"github:workflows:write", "acme/infra"},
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
	bareWrite, err := ParsePair("github:contents:write", "acme/infra", nil)
	if err != nil {
		t.Fatalf("ParsePair bare write: %v", err)
	}
	patternWrite, _ := ParsePair("github:contents:write", "acme/infra@agent/abc/* delete", nil)
	branchWrite, _ := ParsePair("github:contents:write", "acme/infra@agent/abc/work", nil)
	branchDel, _ := ParsePair("github:contents:write", "acme/infra@agent/abc/work delete", nil)
	otherBranch, _ := ParsePair("github:contents:write", "acme/infra@main", nil)
	tagWrite, _ := ParsePair("github:contents:write", "acme/infra@tag:v1", nil)
	contentsRead, _ := ParsePair("github:contents:read", "acme/infra", nil)
	prRead, _ := ParsePair("github:pull-requests:read", "acme/infra", nil)
	prWrite, _ := ParsePair("github:pull-requests:write", "acme/infra", nil)

	// Bare github:contents:write covers any branch (@*) and contents:read, never tags or delete.
	if !Covers(bareWrite, branchWrite) || !Covers(bareWrite, otherBranch) || !Covers(bareWrite, contentsRead) {
		t.Fatal("bare contents:write must cover any branch and contents:read")
	}
	if Covers(bareWrite, tagWrite) || Covers(bareWrite, branchDel) {
		t.Fatal("bare contents:write must not cover tags or branch deletes")
	}

	// Pattern covers exact branch and delete, and write implies contents:read,
	// but does not cover unrelated branches, tags, or PR read/write.
	missing := SubtractHeld(
		[]Pair{branchWrite, branchDel, contentsRead, otherBranch, tagWrite, prRead, prWrite},
		[]Pair{patternWrite},
	)
	want := []Pair{otherBranch, tagWrite, prRead, prWrite}
	if len(missing) != len(want) {
		t.Fatalf("SubtractHeld = %v, want %v", missing, want)
	}
	for i := range want {
		if missing[i] != want[i] {
			t.Fatalf("SubtractHeld[%d] = %v, want %v", i, missing[i], want[i])
		}
	}

	// PR write covers PR read, not vice versa.
	if !Covers(prWrite, prRead) {
		t.Fatal("expected github:pull-requests:write to cover github:pull-requests:read")
	}
	if Covers(prRead, prWrite) {
		t.Fatal("github:pull-requests:read must not cover github:pull-requests:write")
	}

	// Tag grant covers tag, contents:read, and options only when held.
	tagPattern, _ := ParsePair("github:contents:write", "acme/infra@tag:v* update", nil)
	tagUpdate, _ := ParsePair("github:contents:write", "acme/infra@tag:v1 update", nil)
	tagDelete, _ := ParsePair("github:contents:write", "acme/infra@tag:v1 delete", nil)
	if !Covers(tagPattern, tagWrite) || !Covers(tagPattern, tagUpdate) || !Covers(tagPattern, contentsRead) {
		t.Fatal("tagPattern should cover exact tag, tag update, and contents:read")
	}
	if Covers(tagPattern, tagDelete) {
		t.Fatal("tagPattern without delete must not cover tag delete")
	}
	if Covers(tagPattern, branchWrite) {
		t.Fatal("tag grant must not cover branch write")
	}
}

func TestTargetRejectsBidiControlFormatAndOversized(t *testing.T) {
	badTargets := []struct {
		name   string
		perm   string
		target string
	}{
		{"invalid UTF-8 in branch", "github:contents:write", "acme/infra@main\xff"},
		{"ASCII control in branch", "github:contents:write", "acme/infra@ma\x01in"},
		{"ASCII space in branch", "github:contents:write", "acme/infra@main extra"},
		{"ZWSP in destination", "token:use", "https://api.open\u200bai.com"},
		{"RLO in destination", "token:use", "https://\u202eapi.openai.com"},
		{"C0 control in box", "ssh:box1:agent", "box1\x00"},
		{"oversized destination", "token:use", "https://" + strings.Repeat("a", MaxTargetLength) + ".example"},
	}
	for _, tc := range badTargets {
		if p, err := ParsePair(tc.perm, tc.target, nil); err == nil {
			t.Errorf("%s: ParsePair(%q, %q) unexpectedly succeeded: %v", tc.name, tc.perm, tc.target, p)
		}
	}

	// Git-valid UTF-8 branch names (including NBSP, ZWJ, and nested names >512 bytes)
	// are accepted by github:contents:write grants using the shared git validator.
	nested601 := strings.Repeat(strings.Repeat("a", 100)+"/", 5) + strings.Repeat("b", 96)
	for _, branch := range []string{"feat/løsning", "release\u00a0", "a\u200db", nested601} {
		p, err := ParsePair("github:contents:write", "acme/infra@"+branch, nil)
		if err != nil {
			t.Errorf("valid git branch %q rejected: %v", branch, err)
			continue
		}
		if p.Target.Branch != branch {
			t.Errorf("ParsePair branch = %q, want %q", p.Target.Branch, branch)
		}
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
	if !Covers(full, sftpPair) || Covers(sftpPair, full) || Covers(execPair, sftpPair) || Covers(sftpPair, execPair) {
		t.Fatal("SSH modes must be independent subsets of the account grant")
	}

	if !Covers(full, execPair) {
		t.Errorf("expected ssh:box1:agent to cover ssh:box1:agent:exec")
	}
	if Covers(execPair, full) {
		t.Errorf("exec-only permission must not cover full ssh permission")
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

func TestSignTagPairAndSeparation(t *testing.T) {
	if err := ValidateScope("sign:tag", nil); err != nil {
		t.Fatalf("ValidateScope(sign:tag): %v", err)
	}
	commitPair, err := ParsePair("sign:commit", "", nil)
	if err != nil {
		t.Fatalf("ParsePair(sign:commit): %v", err)
	}
	tagPair, err := ParsePair("sign:tag", "", nil)
	if err != nil {
		t.Fatalf("ParsePair(sign:tag): %v", err)
	}
	if tagPair.Target.Kind != TargetNone || tagPair.String() != "sign:tag" {
		t.Fatalf("tagPair = %+v (%q)", tagPair, tagPair.String())
	}
	if _, err := ParsePair("sign:tag", "v1.0.0", nil); err == nil {
		t.Fatal("ParsePair(sign:tag, v1.0.0) unexpectedly succeeded")
	}
	if Covers(commitPair, tagPair) {
		t.Fatal("sign:commit must never cover sign:tag")
	}
	if Covers(tagPair, commitPair) {
		t.Fatal("sign:tag must never cover sign:commit")
	}
	if !Covers(tagPair, tagPair) {
		t.Fatal("sign:tag must cover sign:tag")
	}
}
