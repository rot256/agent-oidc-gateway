package secretpolicy

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
	"github.com/rot256/agent-oidc-gateway/internal/termtext"
)

// PermTokenRedeem is the permission to receive the value of a secret stored
// with gw tokenize, through gw run. Its target is the gwref:stored/<id>
// reference.
const PermTokenRedeem = "token:redeem"

// PermTokenDelete is the permission to delete a secret stored with gw
// tokenize. Its target is the gwref:stored/<id> reference. It never allows
// redemption, and token:redeem never allows deletion.
const PermTokenDelete = "token:delete"

// IsStoredPermission reports whether permission targets a stored secret.
func IsStoredPermission(permission string) bool {
	return permission == PermTokenRedeem || permission == PermTokenDelete
}

const (
	// StoredIDBytes is the random byte length of a stored secret's id (128 bits).
	StoredIDBytes = 16
	// StoredIDHexLen is the lowercase hex width of a stored secret's id.
	StoredIDHexLen = StoredIDBytes * 2
	// MaxStoredPerIdentity caps the stored secrets one identity has stored
	// and not yet deleted.
	MaxStoredPerIdentity = 64
	// MaxStoredValueBytes caps each stored value (64 KiB).
	MaxStoredValueBytes = MaxRawValueBytes
	// MaxStoredDescriptionBytes caps a stored secret's description.
	MaxStoredDescriptionBytes = 200
)

// ErrInvalidStoredRef reports a stored secret reference or id that is not
// gwref:stored/ followed by 32 lowercase hex characters.
var ErrInvalidStoredRef = errors.New("invalid stored secret reference")

// ValidateStoredID checks that id is a canonical 32-character lowercase
// hex id, the part of a reference after gwref:stored/.
func ValidateStoredID(id string) error {
	if len(id) != StoredIDHexLen {
		return ErrInvalidStoredRef
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return ErrInvalidStoredRef
		}
	}
	return nil
}

// ParseStoredRef returns the id of a full bxref:stored/<id> (or legacy
// gwref:stored/<id>) reference.
func ParseStoredRef(ref string) (string, error) {
	id, ok := strings.CutPrefix(ref, grantval.StoredRefPrefix)
	if !ok {
		id, ok = strings.CutPrefix(ref, grantval.LegacyStoredRefPrefix)
	}
	if !ok {
		return "", ErrInvalidStoredRef
	}
	if err := ValidateStoredID(id); err != nil {
		return "", err
	}
	return id, nil
}

// ParseStoredTarget parses the target of token:redeem or token:delete: the
// full bxref:stored/<id> (or legacy gwref:stored/<id>) reference, which is the
// only handle a stored secret has.
func ParseStoredTarget(permission, raw string) (grantval.Target, error) {
	id, err := ParseStoredRef(raw)
	if err != nil {
		return grantval.Target{}, fmt.Errorf("%s requires a bxref:stored/<id> reference", permission)
	}
	return grantval.Target{Kind: grantval.TargetStoredSecret, Secret: id}, nil
}

// StoredPair returns the pair of permission on the stored secret id.
func StoredPair(permission, id string) grantval.Pair {
	return grantval.Pair{Permission: permission, Target: grantval.Target{Kind: grantval.TargetStoredSecret, Secret: id}}
}

// DescriptionReason classifies why a stored secret's description was
// refused.
type DescriptionReason string

const (
	DescriptionTooLong      DescriptionReason = "too_long"
	DescriptionInvalidUTF8  DescriptionReason = "invalid_utf8"
	DescriptionNotPrintable DescriptionReason = "not_printable"
	DescriptionPadding      DescriptionReason = "padding"
)

// ErrInvalidDescription is unwrapped by every *DescriptionError.
var ErrInvalidDescription = errors.New("invalid stored secret description")

// DescriptionError describes a refused description without repeating it.
type DescriptionError struct {
	Reason DescriptionReason
}

func (e *DescriptionError) Error() string {
	switch e.Reason {
	case DescriptionTooLong:
		return fmt.Sprintf("the description exceeds %d bytes", MaxStoredDescriptionBytes)
	case DescriptionInvalidUTF8:
		return "the description must be valid UTF-8"
	case DescriptionPadding:
		return fmt.Sprintf("the description must not have leading/trailing spaces or runs of more than %d spaces", termtext.MaxIntentWhitespaceRun)
	default:
		return "the description may contain only printable characters and spaces"
	}
}

func (e *DescriptionError) Unwrap() error { return ErrInvalidDescription }

// ValidateDescription checks an agent-supplied description of a stored
// secret: at most MaxStoredDescriptionBytes of valid UTF-8, printable
// single-line characters and the ASCII space only (rejecting hidden, control,
// format, bidi, tag, unassigned, noncharacter, and Braille-blank runes as in
// intent text, as well as leading/trailing spaces or long whitespace runs).
// The empty description is valid. A description is never a handle and is never
// logged.
func ValidateDescription(s string) error {
	if len(s) > MaxStoredDescriptionBytes {
		return &DescriptionError{Reason: DescriptionTooLong}
	}
	if !utf8.ValidString(s) {
		return &DescriptionError{Reason: DescriptionInvalidUTF8}
	}
	if s == "" {
		return nil
	}
	if termtext.ContainsDisallowedIntentRune(s) {
		return &DescriptionError{Reason: DescriptionNotPrintable}
	}
	wsRun := 0
	for _, r := range s {
		if !unicode.IsPrint(r) || (unicode.IsSpace(r) && r != ' ') {
			return &DescriptionError{Reason: DescriptionNotPrintable}
		}
		if r == ' ' {
			wsRun++
			if wsRun > termtext.MaxIntentWhitespaceRun {
				return &DescriptionError{Reason: DescriptionPadding}
			}
		} else {
			wsRun = 0
		}
	}
	if strings.TrimSpace(s) != s {
		return &DescriptionError{Reason: DescriptionPadding}
	}
	return nil
}
