// Package requestid generates and validates short approval request identifiers.
package requestid

import (
	"crypto/rand"
	"encoding/base32"
	"fmt"
	"io"
)

const (
	// Length is the character length of a request ID (40 random bits in base32).
	Length = 8
	// rawBytes is the byte width encoded to Length base32 characters (5 * 8 = 40 bits).
	rawBytes = 5
	// alphabet is the RFC 4648 base32 alphabet in lowercase.
	alphabet = "abcdefghijklmnopqrstuvwxyz234567"
)

var encoding = base32.NewEncoding(alphabet).WithPadding(base32.NoPadding)

// Valid reports whether s is a well-formed request ID: exactly 8 characters
// from the lowercase RFC 4648 base32 alphabet [a-z2-7].
func Valid(s string) bool {
	if len(s) != Length {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '2' && c <= '7')) {
			return false
		}
	}
	return true
}

// Generate returns a random request ID drawn from crypto/rand.
func Generate() (string, error) {
	return GenerateFrom(rand.Reader)
}

// GenerateFrom returns a random request ID drawn from r.
func GenerateFrom(r io.Reader) (string, error) {
	var raw [rawBytes]byte
	if _, err := io.ReadFull(r, raw[:]); err != nil {
		return "", fmt.Errorf("generate request id: %w", err)
	}
	return encoding.EncodeToString(raw[:]), nil
}
