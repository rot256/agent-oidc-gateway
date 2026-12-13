package sshpolicy

import (
	"bytes"
	"strings"
	"unicode/utf8"
)

// ValidateTagStructure verifies that payload is within MaxSignPayloadBytes and
// matches the unsigned Git annotated tag object grammar, returning its parsed
// tagger name/email without checking them against a specific configured
// identity.
func ValidateTagStructure(payload []byte) (taggerName, taggerEmail string, err error) {
	if len(payload) > MaxSignPayloadBytes {
		return "", "", ErrPayloadTooLarge
	}
	_, taggerName, taggerEmail, err = parseTagHeaders(payload)
	return taggerName, taggerEmail, err
}

// ValidateTagPayload verifies that payload is within MaxSignPayloadBytes and is
// an admitted unsigned Git annotated tag object whose tagger matches
// (name, email).
func ValidateTagPayload(payload []byte, name, email string) error {
	if len(payload) > MaxSignPayloadBytes {
		return ErrPayloadTooLarge
	}
	_, err := parseTag(payload, name, email)
	return err
}

// parseTag validates the strict Git annotated tag headers (object, type, tag,
// tagger, optional encoding), checks the tagger against (name, email), and
// preserves arbitrary unsigned message bytes after the header separator.
func parseTag(payload []byte, name, email string) (objectType string, err error) {
	objectType, taggerName, taggerEmail, err := parseTagHeaders(payload)
	if err != nil {
		return "", err
	}
	if taggerName != name || taggerEmail != email {
		return "", ErrTagIdentityMismatch
	}
	return objectType, nil
}

func parseTagHeaders(payload []byte) (objectType, taggerName, taggerEmail string, err error) {
	headerBytes, message, ok := bytes.Cut(payload, []byte("\n\n"))
	if !ok {
		return "", "", "", ErrInvalidTag
	}
	if bytes.ContainsAny(headerBytes, "\x00\r") || !utf8.Valid(headerBytes) {
		return "", "", "", ErrInvalidTag
	}
	if len(message) != 0 && !bytes.HasSuffix(message, []byte("\n")) {
		return "", "", "", ErrInvalidTag
	}
	if hasTagSignatureMarker(message) {
		return "", "", "", ErrInvalidTag
	}

	headers := string(headerBytes)
	next := func() string {
		line, rest, _ := strings.Cut(headers, "\n")
		headers = rest
		return line
	}

	oid, ok := strings.CutPrefix(next(), "object ")
	if !ok || (len(oid) != 40 && len(oid) != 64) || !validObjectID(oid, len(oid)) {
		return "", "", "", ErrInvalidTag
	}

	objType, ok := strings.CutPrefix(next(), "type ")
	if !ok || !validTagObjectType(objType) {
		return "", "", "", ErrInvalidTag
	}

	tagName, ok := strings.CutPrefix(next(), "tag ")
	if !ok || !validTagName(tagName) {
		return "", "", "", ErrInvalidTag
	}

	tagger, ok := strings.CutPrefix(next(), "tagger ")
	if !ok {
		return "", "", "", ErrInvalidTag
	}

	if headers != "" {
		enc, ok := strings.CutPrefix(next(), "encoding ")
		if !ok || !validTagEncoding(enc) || headers != "" {
			return "", "", "", ErrInvalidTag
		}
	}

	taggerName, taggerEmail, err = parseCommitIdentity(tagger)
	if err != nil {
		return "", "", "", ErrInvalidTag
	}
	return strings.Clone(objType), taggerName, taggerEmail, nil
}

func validTagEncoding(enc string) bool {
	if enc == "" || len(enc) > 64 {
		return false
	}
	for i := range len(enc) {
		c := enc[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			continue
		}
		if i > 0 && (c == '-' || c == '_' || c == '.' || c == '+' || c == ':') {
			continue
		}
		return false
	}
	return true
}

func validTagObjectType(s string) bool {
	switch s {
	case "commit", "tree", "blob", "tag":
		return true
	default:
		return false
	}
}

func validTagName(tag string) bool {
	if tag == "" || tag[0] == '/' || tag[len(tag)-1] == '/' || tag[len(tag)-1] == '.' {
		return false
	}
	for i := range len(tag) {
		c := tag[i]
		if c <= 0x20 || c == 0x7f {
			return false
		}
		switch c {
		case '~', '^', ':', '?', '*', '[', '\\':
			return false
		case '/':
			if i+1 < len(tag) && tag[i+1] == '/' {
				return false
			}
		case '.':
			if i+1 < len(tag) && tag[i+1] == '.' {
				return false
			}
		case '@':
			if i+1 < len(tag) && tag[i+1] == '{' {
				return false
			}
		}
	}
	for seg := range strings.SplitSeq(tag, "/") {
		if strings.HasPrefix(seg, ".") || strings.HasSuffix(seg, ".lock") {
			return false
		}
	}
	return true
}

func hasTagSignatureMarker(message []byte) bool {
	for line := range bytes.SplitSeq(message, []byte("\n")) {
		line = bytes.TrimSuffix(line, []byte("\r"))
		switch string(line) {
		case "-----BEGIN PGP SIGNATURE-----",
			"-----BEGIN PGP MESSAGE-----",
			"-----BEGIN SIGNED MESSAGE-----",
			"-----BEGIN SSH SIGNATURE-----":
			return true
		}
	}
	return false
}
