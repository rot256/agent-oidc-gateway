package sshpolicy

import (
	"bytes"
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
	if bytes.ContainsAny(headerBytes, "\x00\r") {
		return "", "", "", ErrInvalidTag
	}
	if len(message) != 0 && !bytes.HasSuffix(message, []byte("\n")) {
		return "", "", "", ErrInvalidTag
	}
	if hasTagSignatureMarker(message) {
		return "", "", "", ErrInvalidTag
	}

	headers := headerBytes
	next := func() []byte {
		line, rest, _ := bytes.Cut(headers, []byte("\n"))
		headers = rest
		return line
	}

	oid, ok := bytes.CutPrefix(next(), []byte("object "))
	if !ok || (len(oid) != 40 && len(oid) != 64) || !validObjectID(string(oid), len(oid)) {
		return "", "", "", ErrInvalidTag
	}

	objType, ok := bytes.CutPrefix(next(), []byte("type "))
	if !ok || !validTagObjectType(string(objType)) {
		return "", "", "", ErrInvalidTag
	}

	tagName, ok := bytes.CutPrefix(next(), []byte("tag "))
	if !ok || !validTagName(tagName) {
		return "", "", "", ErrInvalidTag
	}

	tagger, ok := bytes.CutPrefix(next(), []byte("tagger "))
	if !ok {
		return "", "", "", ErrInvalidTag
	}

	if len(headers) != 0 {
		enc, ok := bytes.CutPrefix(next(), []byte("encoding "))
		if !ok || !validTagEncoding(enc) || len(headers) != 0 {
			return "", "", "", ErrInvalidTag
		}
	}

	taggerName, taggerEmail, err = parseCommitIdentity(string(tagger))
	if err != nil {
		return "", "", "", ErrInvalidTag
	}
	return string(objType), taggerName, taggerEmail, nil
}

func validTagEncoding(enc []byte) bool {
	if len(enc) == 0 || len(enc) > 64 {
		return false
	}
	for i, c := range enc {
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

// validTagName matches Git's check_refname_format("refs/tags/"+tag, 0) in
// refs.c: tag names are arbitrary byte strings (non-UTF-8 bytes >= 0x80 are
// allowed), excluding ASCII control characters/space/DEL, refspec metacharacters,
// empty or leading-dot or .lock-suffixed path segments, "..", "@{", and a
// trailing ".".
func validTagName(tag []byte) bool {
	if len(tag) == 0 || tag[0] == '/' || tag[len(tag)-1] == '/' || tag[len(tag)-1] == '.' {
		return false
	}
	for i, c := range tag {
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
	for seg := range bytes.SplitSeq(tag, []byte("/")) {
		if len(seg) == 0 || seg[0] == '.' || bytes.HasSuffix(seg, []byte(".lock")) {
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
