package secretpolicy

import (
	"encoding/hex"
	"errors"
	"fmt"
)

const (
	// OwnRefPrefix is the reference prefix for agent-tokenized secrets.
	OwnRefPrefix = "gwref:own/"
	// DefaultOwnTokenName is used when gw tokenize is called without --name.
	DefaultOwnTokenName = "secret"
	// MaxOwnTokenNameLen is the maximum length of a tokenize --name label.
	MaxOwnTokenNameLen = 40
	// OwnTokenIDBytes is the random byte length of the ID suffix (128 bits).
	OwnTokenIDBytes = 16
	// OwnTokenIDHexLen is the lowercase hex width of the ID suffix.
	OwnTokenIDHexLen = OwnTokenIDBytes * 2
	// MaxOwnTokensPerIdentity caps stored agent-tokenized values per identity.
	MaxOwnTokensPerIdentity = 64
	// MaxOwnTokenValueBytes caps each stored agent-tokenized value (64 KiB).
	MaxOwnTokenValueBytes = MaxRawValueBytes
)

// ValidateOwnTokenName checks that name matches ^[a-z0-9]+(-[a-z0-9]+)*$ and
// is 1..40 ASCII bytes.
func ValidateOwnTokenName(name string) error {
	if len(name) == 0 || len(name) > MaxOwnTokenNameLen {
		return fmt.Errorf("name must be 1..%d ASCII bytes", MaxOwnTokenNameLen)
	}
	prevHyphen := true
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'):
			prevHyphen = false
		case c == '-':
			if prevHyphen {
				return errors.New("invalid name")
			}
			prevHyphen = true
		default:
			return errors.New("invalid name")
		}
	}
	if prevHyphen {
		return errors.New("invalid name")
	}
	return nil
}

// ValidateOwnTokenRef checks that ref has the canonical "<name>-<32 hex>" form
// used after "gwref:own/".
func ValidateOwnTokenRef(ref string) error {
	minLen := 1 + 1 + OwnTokenIDHexLen
	maxLen := MaxOwnTokenNameLen + 1 + OwnTokenIDHexLen
	if len(ref) < minLen || len(ref) > maxLen {
		return errors.New("invalid tokenized secret reference")
	}
	sep := len(ref) - OwnTokenIDHexLen - 1
	if ref[sep] != '-' {
		return errors.New("invalid tokenized secret reference")
	}
	if err := ValidateOwnTokenName(ref[:sep]); err != nil {
		return errors.New("invalid tokenized secret reference")
	}
	id := ref[sep+1:]
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return errors.New("invalid tokenized secret reference")
		}
	}
	if _, err := hex.DecodeString(id); err != nil {
		return errors.New("invalid tokenized secret reference")
	}
	return nil
}
