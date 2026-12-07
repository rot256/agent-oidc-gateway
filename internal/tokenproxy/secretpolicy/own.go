package secretpolicy

import "errors"

const (
	// OwnRefPrefix is the reference prefix for agent-tokenized secrets.
	OwnRefPrefix = "gwref:own/"
	// OwnTokenIDBytes is the random byte length of the reference ID (128 bits).
	OwnTokenIDBytes = 16
	// OwnTokenIDHexLen is the lowercase hex width of the reference ID.
	OwnTokenIDHexLen = OwnTokenIDBytes * 2
	// MaxOwnTokensPerIdentity caps stored agent-tokenized values per identity.
	MaxOwnTokensPerIdentity = 64
	// MaxOwnTokenValueBytes caps each stored agent-tokenized value (64 KiB).
	MaxOwnTokenValueBytes = MaxRawValueBytes
)

// ValidateOwnTokenRef checks that ref is a canonical 32-character lowercase
// hex ID used after "gwref:own/".
func ValidateOwnTokenRef(ref string) error {
	if len(ref) != OwnTokenIDHexLen {
		return errors.New("invalid tokenized secret reference")
	}
	for i := 0; i < len(ref); i++ {
		c := ref[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return errors.New("invalid tokenized secret reference")
		}
	}
	return nil
}
