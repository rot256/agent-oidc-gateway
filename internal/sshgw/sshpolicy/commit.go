package sshpolicy

import (
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/gitident"
)

// ValidateCommitStructure verifies that payload is within MaxSignPayloadBytes
// and matches the narrow unsigned Git commit object grammar, returning its
// parsed author and committer name/email without checking them against a
// specific configured identity.
func ValidateCommitStructure(payload []byte) (authorName, authorEmail, committerName, committerEmail string, err error) {
	if len(payload) > MaxSignPayloadBytes {
		return "", "", "", "", ErrPayloadTooLarge
	}
	_, authorName, authorEmail, committerName, committerEmail, err = parseCommitHeaders(payload)
	return authorName, authorEmail, committerName, committerEmail, err
}

// ValidateCommitPayload verifies that payload is within MaxSignPayloadBytes and
// is an admitted unsigned Git commit object whose author and committer both
// match (name, email).
func ValidateCommitPayload(payload []byte, name, email string) error {
	if len(payload) > MaxSignPayloadBytes {
		return ErrPayloadTooLarge
	}
	_, err := parseCommit(payload, name, email)
	return err
}

// parseCommit accepts a deliberately narrow subset of Git's commit object
// grammar. In particular, it does not skip unfamiliar or multiline headers.
func parseCommit(payload []byte, name, email string) (parentCount int, err error) {
	parentCount, authorName, authorEmail, committerName, committerEmail, err := parseCommitHeaders(payload)
	if err != nil {
		return 0, err
	}
	if authorName != name || authorEmail != email || committerName != name || committerEmail != email {
		return 0, ErrCommitIdentityMismatch
	}
	return parentCount, nil
}

func parseCommitHeaders(payload []byte) (parentCount int, authorName, authorEmail, committerName, committerEmail string, err error) {
	text := string(payload)
	if strings.ContainsAny(text, "\x00\r") || !utf8.ValidString(text) {
		return 0, "", "", "", "", ErrInvalidCommit
	}
	headers, message, ok := strings.Cut(text, "\n\n")
	if !ok || (message != "" && !strings.HasSuffix(message, "\n")) {
		return 0, "", "", "", "", ErrInvalidCommit
	}
	next := func() string {
		line, rest, _ := strings.Cut(headers, "\n")
		headers = rest
		return line
	}

	line := next()
	tree, ok := strings.CutPrefix(line, "tree ")
	width := len(tree)
	if !ok || (width != 40 && width != 64) || !validObjectID(tree, width) {
		return 0, "", "", "", "", ErrInvalidCommit
	}
	for line = next(); strings.HasPrefix(line, "parent "); line = next() {
		parent := line[len("parent "):]
		if !validObjectID(parent, width) {
			return 0, "", "", "", "", ErrInvalidCommit
		}
		parentCount++
	}

	author, ok := strings.CutPrefix(line, "author ")
	if !ok {
		return 0, "", "", "", "", ErrInvalidCommit
	}
	committer, ok := strings.CutPrefix(next(), "committer ")
	if !ok {
		return 0, "", "", "", "", ErrInvalidCommit
	}
	line = next()
	if line == "encoding UTF-8" {
		line = next()
	}
	if line != "" {
		return 0, "", "", "", "", ErrInvalidCommit
	}

	authorName, authorEmail, err = parseCommitIdentity(author)
	if err != nil {
		return 0, "", "", "", "", err
	}
	committerName, committerEmail, err = parseCommitIdentity(committer)
	if err != nil {
		return 0, "", "", "", "", err
	}
	return parentCount, authorName, authorEmail, committerName, committerEmail, nil
}

func validObjectID(oid string, width int) bool {
	if len(oid) != width {
		return false
	}
	for i := range len(oid) {
		c := oid[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func parseCommitIdentity(ident string) (string, string, error) {
	name, rest, ok := strings.Cut(ident, " <")
	if !ok || gitident.ValidName(name) != nil {
		return "", "", ErrInvalidCommit
	}
	email, date, ok := strings.Cut(rest, "> ")
	if !ok || gitident.ValidEmail(email) != nil {
		return "", "", ErrInvalidCommit
	}
	stamp, zone, ok := strings.Cut(date, " ")
	if !ok || stamp == "" || (len(stamp) > 1 && stamp[0] == '0') || !decimal(stamp) {
		return "", "", ErrInvalidCommit
	}
	if _, err := strconv.ParseInt(stamp, 10, 64); err != nil {
		return "", "", ErrInvalidCommit
	}
	if len(zone) != 5 || (zone[0] != '+' && zone[0] != '-') ||
		!decimal(zone[1:]) || zone[1:3] > "23" || zone[3:] > "59" {
		return "", "", ErrInvalidCommit
	}
	return strings.Clone(name), strings.Clone(email), nil
}

func decimal(s string) bool {
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
