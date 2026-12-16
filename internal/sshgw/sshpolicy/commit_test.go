package sshpolicy

import (
	"bytes"
	"errors"
	"os/exec"
	"strings"
	"testing"
)

const (
	testAuthorName  = "Example Owner"
	testAuthorEmail = "owner@example.com"
)

func gitCommitFixtures(t *testing.T, objectFormat string) (root, merge, wrongAuthor, wrongCommitter, tag []byte) {
	t.Helper()
	repo := t.TempDir()
	run := func(identityEnv []string, args ...string) []byte {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(cmd.Environ(),
			"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_COUNT=0",
			"GIT_AUTHOR_NAME="+testAuthorName, "GIT_AUTHOR_EMAIL="+testAuthorEmail,
			"GIT_COMMITTER_NAME="+testAuthorName, "GIT_COMMITTER_EMAIL="+testAuthorEmail,
			"GIT_AUTHOR_DATE=@1700000000 +0530", "GIT_COMMITTER_DATE=@1700000001 -0700",
		)
		cmd.Env = append(cmd.Env, identityEnv...)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, errStderr(err))
		}
		return out
	}
	run(nil, "init", "-q", "--object-format="+objectFormat)
	tree := strings.TrimSpace(string(run(nil, "write-tree")))
	commit := func(identityEnv []string, msg string, parents ...string) string {
		t.Helper()
		args := []string{"commit-tree", tree, "-m", msg}
		for _, parent := range parents {
			args = append(args, "-p", parent)
		}
		return strings.TrimSpace(string(run(identityEnv, args...)))
	}
	rootID := commit(nil, "root")
	left := commit(nil, "left", rootID)
	right := commit(nil, "right", rootID)
	mergeID := commit(nil, "merge", left, right)
	wrongAuthorID := commit([]string{"GIT_AUTHOR_NAME=Another Person"}, "wrong author")
	wrongCommitterID := commit([]string{"GIT_COMMITTER_EMAIL=another@example.com"}, "wrong committer")
	run(nil, "tag", "-a", "fixture", "-m", "annotated tag", rootID)
	return run(nil, "cat-file", "commit", rootID),
		run(nil, "cat-file", "commit", mergeID),
		run(nil, "cat-file", "commit", wrongAuthorID),
		run(nil, "cat-file", "commit", wrongCommitterID),
		run(nil, "cat-file", "tag", "fixture")
}

func errStderr(err error) []byte {
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.Stderr
	}
	return nil
}

func TestParseUnsignedCommit(t *testing.T) {
	root, merge, wrongAuthor, wrongCommitter, tag := gitCommitFixtures(t, "sha1")
	root256, merge256, _, _, _ := gitCommitFixtures(t, "sha256")
	mergeHeader := func(line string) []byte {
		return bytes.Replace(merge, []byte("\n\n"), []byte("\n"+line+"\n\n"), 1)
	}
	withParent := func(oid string) []byte {
		return bytes.Replace(root, []byte("\nauthor "), []byte("\nparent "+oid+"\nauthor "), 1)
	}
	tagHeader := "mergetag " + strings.ReplaceAll(strings.TrimSuffix(string(tag), "\n"), "\n", "\n ")
	tests := []struct {
		name    string
		payload []byte
		parents int
		wantErr error
	}{
		{"root", root, 0, nil},
		{"merge", merge, 2, nil},
		{"sha256 root", root256, 0, nil},
		{"sha256 merge", merge256, 2, nil},
		{"empty message", bytes.SplitAfterN(root, []byte("\n\n"), 2)[0], 0, nil},
		{"UTF-8 declaration", mergeHeader("encoding UTF-8"), 2, nil},
		{"header-like message", append(bytes.Clone(root), []byte("gpgsig not a header\n")...), 0, nil},
		{"wrong author", wrongAuthor, 0, ErrCommitIdentityMismatch},
		{"wrong committer", wrongCommitter, 0, ErrCommitIdentityMismatch},
		{"annotated tag", tag, 0, ErrInvalidCommit},
		{"merge tag", mergeHeader(tagHeader), 0, ErrInvalidCommit},
		{"gpgsig", mergeHeader("gpgsig signature\n continuation"), 0, ErrInvalidCommit},
		{"gpgsig-sha256", mergeHeader("gpgsig-sha256 signature"), 0, ErrInvalidCommit},
		{"duplicate author", mergeHeader("author " + testAuthorName + " <" + testAuthorEmail + "> 1700000000 +0000"), 0, ErrInvalidCommit},
		{"duplicate committer", mergeHeader("committer " + testAuthorName + " <" + testAuthorEmail + "> 1700000000 +0000"), 0, ErrInvalidCommit},
		{"duplicate encoding", mergeHeader("encoding UTF-8\nencoding UTF-8"), 0, ErrInvalidCommit},
		{"non UTF-8 encoding", mergeHeader("encoding ISO-8859-1"), 0, ErrInvalidCommit},
		{"unknown header", mergeHeader("unknown value"), 0, ErrInvalidCommit},
		{"unexpected continuation", mergeHeader(" continuation"), 0, ErrInvalidCommit},
		{"mixed object widths", withParent(strings.Repeat("a", 64)), 0, ErrInvalidCommit},
		{"nonhex parent", withParent(strings.Repeat("g", 40)), 0, ErrInvalidCommit},
		{"wrong order", append([]byte("parent "+strings.Repeat("a", 40)+"\n"), root...), 0, ErrInvalidCommit},
		{"bad timestamp", bytes.ReplaceAll(root, []byte("1700000000"), []byte("+1700000000")), 0, ErrInvalidCommit},
		{"max timestamp", bytes.ReplaceAll(root, []byte("1700000000"), []byte("9223372036854775807")), 0, nil},
		{"overflow timestamp", bytes.ReplaceAll(root, []byte("1700000000"), []byte("9223372036854775808")), 0, ErrInvalidCommit},
		{"bad timezone", bytes.ReplaceAll(root, []byte("+0530"), []byte("+2460")), 0, ErrInvalidCommit},
		{"CRLF", bytes.ReplaceAll(root, []byte("\n"), []byte("\r\n")), 0, ErrInvalidCommit},
		{"NUL", append(bytes.Clone(root), 0, '\n'), 0, ErrInvalidCommit},
		{"invalid UTF-8", append(bytes.Clone(root), 0xff, '\n'), 0, ErrInvalidCommit},
		{"trailing data", append(bytes.Clone(root), []byte("incomplete line")...), 0, ErrInvalidCommit},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			count, err := parseCommit(tt.payload, testAuthorName, testAuthorEmail)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("parseCommit error = %v, want %v", err, tt.wantErr)
			}
			if err == nil && count != tt.parents {
				t.Fatalf("parent count = %d, want %d", count, tt.parents)
			}
		})
	}
}

// The identity Baxter advertises and the identity the parser accepts must
// agree: an advertised identity always signs, and a rejected one is never
// advertised.
func TestCommitIdentityValidationMatchesParser(t *testing.T) {
	const pub = "ssh-ed25519 AAAA"
	cases := []struct{ name, email string }{
		{"Example Owner", "owner@example.com"},
		{"Zoë", "zoe@example.com"},
		{"Owner ", "owner@example.com"},
		{" Owner", "owner@example.com"},
		{"Owner", "own er@example.com"},
		{"Owner", " owner@example.com"},
		{"Ow<ner", "owner@example.com"},
		{"Owner", "owner@exa>mple.com"},
		{"Ow\tner", "owner@example.com"},
		{"Owner", "owner\n@example.com"},
		{"", "owner@example.com"},
		{"Owner", ""},
	}
	tree := strings.Repeat("a", 40)
	for _, tc := range cases {
		advertised := NewCommitIdentityCapability(pub, tc.name, tc.email) != nil
		ident := tc.name + " <" + tc.email + "> 1700000000 +0000"
		payload := []byte("tree " + tree + "\nauthor " + ident + "\ncommitter " + ident + "\n\nmsg\n")
		_, err := parseCommit(payload, tc.name, tc.email)
		if advertised != (err == nil) {
			t.Errorf("identity (%q, %q): advertised=%v but parseCommit err=%v", tc.name, tc.email, advertised, err)
		}
	}
	if NewCommitIdentityCapability("", "Owner", "owner@example.com") != nil {
		t.Error("identity advertised without a signing key")
	}
}

func TestSignExitContract(t *testing.T) {
	all := []struct {
		code SignExit
		name string
	}{
		{SignExitOK, "ok"},
		{SignExitRefused, "refused"},
		{SignExitGrantMissing, "grant_missing"},
		{SignExitRateLimited, "rate_limited"},
		{SignExitIdentityMismatch, "identity_mismatch"},
		{SignExitNotConfigured, "not_configured"},
		{SignExitInvalidPayload, "invalid_payload"},
	}
	seen := make(map[SignExit]string, len(all))
	for _, tc := range all {
		if prev, dup := seen[tc.code]; dup {
			t.Fatalf("duplicate SignExit value %d for %q and %q", uint32(tc.code), prev, tc.name)
		}
		seen[tc.code] = tc.name
		if got := tc.code.String(); got != tc.name {
			t.Errorf("SignExit(%d).String() = %q, want %q", uint32(tc.code), got, tc.name)
		}
	}
	if got := SignExit(200).String(); got != "unknown(200)" {
		t.Errorf("SignExit(200).String() = %q, want %q", got, "unknown(200)")
	}
}
