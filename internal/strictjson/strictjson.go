// Package strictjson provides strict JSON encoding and decoding built on
// encoding/json/v2 and encoding/json/jsontext defaults. Both helpers reject
// invalid UTF-8, unpaired UTF-16 surrogates, and duplicate object member names
// rather than silently substituting U+FFFD or collapsing duplicates.
package strictjson

import (
	"bytes"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
)

// TrimWhitespace trims only RFC 8259 JSON insignificant whitespace (space,
// horizontal tab, line feed, carriage return) from both ends of raw. Unlike
// bytes.TrimSpace, it preserves Unicode whitespace (such as NBSP) and non-JSON
// ASCII whitespace (such as vertical tab or form feed) so strict decoders
// reject them.
func TrimWhitespace(raw []byte) []byte {
	return bytes.Trim(raw, " \t\n\r")
}

// Marshal encodes in as JSON using encoding/json/v2 defaults while always
// rejecting invalid UTF-8 and duplicate object member names. Callers may
// supply formatting or semantic options such as jsontext.WithIndent or
// jsonv2.Deterministic; strict UTF-8 and duplicate-name rejection are always
// enforced.
func Marshal(in any, opts ...jsonv2.Options) ([]byte, error) {
	all := make([]jsonv2.Options, 0, len(opts)+2)
	all = append(all, opts...)
	all = append(all,
		jsontext.AllowInvalidUTF8(false),
		jsontext.AllowDuplicateNames(false),
	)
	return jsonv2.Marshal(in, all...)
}

// Unmarshal decodes a single JSON value from in into out using encoding/json/v2
// defaults. It always rejects duplicate object member names, invalid UTF-8,
// unpaired UTF-16 surrogates, and trailing data. Unknown object fields are
// accepted and ignored unless the caller passes jsonv2.RejectUnknownMembers(true);
// struct field matching is case-sensitive, so case-mismatched names are treated
// as unknown fields rather than matched.
func Unmarshal(in []byte, out any, opts ...jsonv2.Options) error {
	all := make([]jsonv2.Options, 0, len(opts)+2)
	all = append(all, opts...)
	all = append(all, jsontext.AllowInvalidUTF8(false), jsontext.AllowDuplicateNames(false))
	return jsonv2.Unmarshal(in, out, all...)
}
