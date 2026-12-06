// Package gitident holds the syntax rules for the Git author and committer
// identity the gateway signs commits for (github.identity). Config loading,
// the commit signer and capabilities discovery share it, so the gateway never
// advertises an identity it would refuse to sign.
package gitident

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	// ErrName means the name cannot appear in a signed commit's ident line.
	ErrName = errors.New("name must be non-empty, valid UTF-8, without leading or trailing whitespace, '<', '>' or control characters")
	// ErrEmail means the email cannot appear in a signed commit's ident line.
	ErrEmail = errors.New("email must be non-empty, valid UTF-8, without whitespace, '<', '>' or control characters")
)

// ValidName reports whether name can be the name of a commit ident line
// "<name> <<email>> <time> <zone>" the signer accepts.
func ValidName(name string) error {
	if name == "" || !utf8.ValidString(name) || strings.TrimSpace(name) != name ||
		strings.ContainsAny(name, "<>") || strings.ContainsFunc(name, unicode.IsControl) {
		return ErrName
	}
	return nil
}

// ValidEmail reports whether email can be the email of a commit ident line the
// signer accepts.
func ValidEmail(email string) error {
	if email == "" || !utf8.ValidString(email) || strings.ContainsAny(email, "<>") ||
		strings.ContainsFunc(email, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return ErrEmail
	}
	return nil
}

// Valid reports whether name and email together form an identity the signer
// can ever accept.
func Valid(name, email string) error {
	if err := ValidName(name); err != nil {
		return err
	}
	return ValidEmail(email)
}
