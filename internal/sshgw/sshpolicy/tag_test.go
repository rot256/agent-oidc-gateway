package sshpolicy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func gitTagFixtures(t *testing.T, objectFormat string) (commitTag, treeTag, blobTag, tagTag, wrongTagger, commitObj []byte) {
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
	treeID := strings.TrimSpace(string(run(nil, "write-tree")))
	commitID := strings.TrimSpace(string(run(nil, "commit-tree", treeID, "-m", "root")))
	blobCmd := exec.Command("git", "hash-object", "-w", "--stdin")
	blobCmd.Dir = repo
	blobCmd.Stdin = strings.NewReader("hello\n")
	blobOut, err := blobCmd.Output()
	if err != nil {
		t.Fatalf("git hash-object: %v", err)
	}
	blobID := strings.TrimSpace(string(blobOut))

	run(nil, "tag", "-a", "v1.0.0", "-m", "release v1.0.0", commitID)
	run(nil, "tag", "-a", "tree-tag", "-m", "tags a tree", treeID)
	run(nil, "tag", "-a", "blob-tag", "-m", "tags a blob", blobID)
	commitTagOID := strings.TrimSpace(string(run(nil, "rev-parse", "refs/tags/v1.0.0")))
	run(nil, "tag", "-a", "nested/tag", "-m", "tags another tag", commitTagOID)
	run([]string{"GIT_COMMITTER_NAME=Another Person"}, "tag", "-a", "wrong-tagger", "-m", "wrong tagger", commitID)

	return run(nil, "cat-file", "tag", "v1.0.0"),
		run(nil, "cat-file", "tag", "tree-tag"),
		run(nil, "cat-file", "tag", "blob-tag"),
		run(nil, "cat-file", "tag", "nested/tag"),
		run(nil, "cat-file", "tag", "wrong-tagger"),
		run(nil, "cat-file", "commit", commitID)
}

func TestParseUnsignedTag(t *testing.T) {
	commitTag, treeTag, blobTag, tagTag, wrongTagger, commitObj := gitTagFixtures(t, "sha1")
	commitTag256, _, _, _, _, _ := gitTagFixtures(t, "sha256")
	wrongEmail := bytes.Replace(commitTag, []byte(testAuthorEmail), []byte("other@example.com"), 1)
	withExtraHeader := bytes.Replace(commitTag, []byte("\n\n"), []byte("\nextra header\n\n"), 1)

	headersOnly := bytes.SplitAfterN(commitTag, []byte("\n\n"), 2)[0]
	crlfMessage := append(bytes.Clone(headersOnly), []byte("Release notes\r\n\r\nFirst release\r\n")...)
	latin1Message := append(bytes.Clone(headersOnly), []byte("Release: caf\xe9\n")...)
	withEncodingHeader := bytes.Replace(latin1Message, []byte("\n\n"), []byte("\nencoding ISO-8859-1\n\n"), 1)
	withUTF8EncodingHeader := bytes.Replace(commitTag, []byte("\n\n"), []byte("\nencoding UTF-8\n\n"), 1)
	nulMessage := append(bytes.Clone(headersOnly), 'a', 0, 'b', '\n')

	tests := []struct {
		name     string
		payload  []byte
		wantType string
		wantErr  error
	}{
		{"commit tag", commitTag, "commit", nil},
		{"tree tag", treeTag, "tree", nil},
		{"blob tag", blobTag, "blob", nil},
		{"tag of tag", tagTag, "tag", nil},
		{"sha256 tag", commitTag256, "commit", nil},
		{"empty message", headersOnly, "commit", nil},
		{"CRLF message body", crlfMessage, "commit", nil},
		{"Latin-1 message body", latin1Message, "commit", nil},
		{"Latin-1 with encoding header", withEncodingHeader, "commit", nil},
		{"UTF-8 encoding header", withUTF8EncodingHeader, "commit", nil},
		{"NUL in message body", nulMessage, "commit", nil},
		{"wrong tagger name", wrongTagger, "", ErrTagIdentityMismatch},
		{"wrong tagger email", wrongEmail, "", ErrTagIdentityMismatch},
		{"commit object rejected", commitObj, "", ErrInvalidTag},
		{"garbage rejected", []byte("not a git object\n"), "", ErrInvalidTag},
		{"extra header", withExtraHeader, "", ErrInvalidTag},
		{"duplicate encoding header", bytes.Replace(withEncodingHeader, []byte("\n\n"), []byte("\nencoding UTF-8\n\n"), 1), "", ErrInvalidTag},
		{"invalid encoding header space", bytes.Replace(commitTag, []byte("\n\n"), []byte("\nencoding ISO 8859-1\n\n"), 1), "", ErrInvalidTag},
		{"empty encoding header", bytes.Replace(commitTag, []byte("\n\n"), []byte("\nencoding \n\n"), 1), "", ErrInvalidTag},
		{"presigned ssh signature", append(bytes.Clone(commitTag), []byte("-----BEGIN SSH SIGNATURE-----\nfake\n-----END SSH SIGNATURE-----\n")...), "", ErrInvalidTag},
		{"presigned ssh signature CRLF", append(bytes.Clone(crlfMessage), []byte("-----BEGIN SSH SIGNATURE-----\r\nfake\r\n-----END SSH SIGNATURE-----\r\n")...), "", ErrInvalidTag},
		{"presigned pgp signature", append(bytes.Clone(commitTag), []byte("-----BEGIN PGP SIGNATURE-----\nfake\n-----END PGP SIGNATURE-----\n")...), "", ErrInvalidTag},
		{"presigned x509 signature", append(bytes.Clone(commitTag), []byte("-----BEGIN SIGNED MESSAGE-----\nfake\n")...), "", ErrInvalidTag},
		{"invalid object type", bytes.Replace(commitTag, []byte("type commit\n"), []byte("type bogus\n"), 1), "", ErrInvalidTag},
		{"invalid oid length", bytes.Replace(commitTag, []byte("object "), []byte("object 00"), 1), "", ErrInvalidTag},
		{"invalid tag name space", bytes.Replace(commitTag, []byte("tag v1.0.0\n"), []byte("tag v1 0\n"), 1), "", ErrInvalidTag},
		{"invalid tag name dotdot", bytes.Replace(commitTag, []byte("tag v1.0.0\n"), []byte("tag v1..0\n"), 1), "", ErrInvalidTag},
		{"invalid tag name leading slash", bytes.Replace(commitTag, []byte("tag v1.0.0\n"), []byte("tag /v1.0.0\n"), 1), "", ErrInvalidTag},
		{"invalid tag name lock suffix", bytes.Replace(commitTag, []byte("tag v1.0.0\n"), []byte("tag v1.lock\n"), 1), "", ErrInvalidTag},
		{"empty tag name", bytes.Replace(commitTag, []byte("tag v1.0.0\n"), []byte("tag \n"), 1), "", ErrInvalidTag},
		{"wrong header order", []byte("type commit\nobject " + strings.Repeat("a", 40) + "\ntag v1\ntagger " + testAuthorName + " <" + testAuthorEmail + "> 1700000000 +0000\n\nmsg\n"), "", ErrInvalidTag},
		{"missing tagger", []byte("object " + strings.Repeat("a", 40) + "\ntype commit\ntag v1\n\nmsg\n"), "", ErrInvalidTag},
		{"CRLF in headers", bytes.ReplaceAll(commitTag, []byte("\n"), []byte("\r\n")), "", ErrInvalidTag},
		{"NUL in headers", bytes.Replace(commitTag, []byte("tag v1.0.0\n"), []byte("tag v1\x00.0\n"), 1), "", ErrInvalidTag},
		{"invalid UTF-8 in headers", bytes.Replace(commitTag, []byte("tag v1.0.0\n"), []byte("tag v1\xff\n"), 1), "", ErrInvalidTag},
		{"trailing data without newline", append(bytes.Clone(commitTag), []byte("incomplete")...), "", ErrInvalidTag},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			objType, err := parseTag(tt.payload, testAuthorName, testAuthorEmail)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("parseTag error = %v, want %v", err, tt.wantErr)
			}
			if err == nil && objType != tt.wantType {
				t.Fatalf("objectType = %q, want %q", objType, tt.wantType)
			}
		})
	}
}

func TestSignTagAndCommitSeparation(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}

	commitTag, _, _, _, wrongTagger, commitObj := gitTagFixtures(t, "sha1")

	// SignTag signs valid tag and produces verifiable SSHSIG in "git" namespace.
	signed, err := SignTag(signer, testAuthorName, testAuthorEmail, commitTag)
	if err != nil {
		t.Fatalf("SignTag(valid tag): %v", err)
	}
	if signed.ObjectType != "commit" {
		t.Fatalf("SignedTag.ObjectType = %q, want commit", signed.ObjectType)
	}
	if err := VerifySSHSIG(signer.PublicKey(), "git", commitTag, signed.Signature); err != nil {
		t.Fatalf("VerifySSHSIG(signed tag): %v", err)
	}

	// SignTag refuses commit payload.
	if _, err := SignTag(signer, testAuthorName, testAuthorEmail, commitObj); !errors.Is(err, ErrInvalidTag) {
		t.Fatalf("SignTag(commit) = %v, want ErrInvalidTag", err)
	}
	// SignCommit refuses tag payload.
	if _, err := SignCommit(signer, testAuthorName, testAuthorEmail, commitTag); !errors.Is(err, ErrInvalidCommit) {
		t.Fatalf("SignCommit(tag) = %v, want ErrInvalidCommit", err)
	}
	// SignTag refuses mismatched tagger.
	if _, err := SignTag(signer, testAuthorName, testAuthorEmail, wrongTagger); !errors.Is(err, ErrTagIdentityMismatch) {
		t.Fatalf("SignTag(wrong tagger) = %v, want ErrTagIdentityMismatch", err)
	}
	// ValidateTagStructure / ValidateTagPayload checks.
	name, email, err := ValidateTagStructure(commitTag)
	if err != nil || name != testAuthorName || email != testAuthorEmail {
		t.Fatalf("ValidateTagStructure = (%q, %q, %v)", name, email, err)
	}
	if err := ValidateTagPayload(commitTag, testAuthorName, testAuthorEmail); err != nil {
		t.Fatalf("ValidateTagPayload(valid): %v", err)
	}
	if err := ValidateTagPayload(commitTag, "Other", testAuthorEmail); !errors.Is(err, ErrTagIdentityMismatch) {
		t.Fatalf("ValidateTagPayload(mismatch) = %v, want ErrTagIdentityMismatch", err)
	}
	if err := ValidateTagPayload(commitObj, testAuthorName, testAuthorEmail); !errors.Is(err, ErrInvalidTag) {
		t.Fatalf("ValidateTagPayload(commit) = %v, want ErrInvalidTag", err)
	}
}

func TestSignTagPermissionGrammarAndCapabilities(t *testing.T) {
	if _, err := ParseSignPair(PermSignTag, ""); err != nil {
		t.Fatalf("ParseSignPair(sign:tag, empty): %v", err)
	}
	if _, err := ParseSignPair(PermSignTag, "v1"); err == nil {
		t.Fatal("ParseSignPair(sign:tag, non-empty) unexpectedly succeeded")
	}
	if err := ValidateSignRule(PermSignTag, ""); err != nil {
		t.Fatalf("ValidateSignRule(sign:tag, empty): %v", err)
	}
	if err := ValidateSignRule(PermSignTag, "v1"); err == nil || !strings.Contains(err.Error(), "sign:tag") {
		t.Fatalf("ValidateSignRule(sign:tag, v1) = %v, want error naming sign:tag", err)
	}
	caps := SigningPermissionCapabilities()
	var perms []string
	for _, c := range caps {
		perms = append(perms, c.Permission)
	}
	if !slices.Contains(perms, PermSignCommit) || !slices.Contains(perms, PermSignTag) {
		t.Fatalf("SigningPermissionCapabilities = %v, want both %s and %s", perms, PermSignCommit, PermSignTag)
	}
}
