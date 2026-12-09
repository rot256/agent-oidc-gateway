// Package strictjson provides strict JSON encoding and decoding built on
// encoding/json/v2 and encoding/json/jsontext defaults. Both helpers reject
// invalid UTF-8, unpaired UTF-16 surrogates, and duplicate object member names
// rather than silently substituting U+FFFD or collapsing duplicates.
package strictjson

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
)

var errInvalidUTF8Cause = func() error {
	_, err := jsonv2.Marshal("\xff", jsontext.AllowInvalidUTF8(false))
	var synErr *jsontext.SyntacticError
	if errors.As(err, &synErr) {
		return synErr.Err
	}
	return nil
}()

// IsInvalidUTF8 reports whether err is a jsontext syntactic error caused by
// invalid UTF-8 bytes, as opposed to duplicate object member names, truncated
// JSON, or other syntactic errors.
func IsInvalidUTF8(err error) bool {
	if errInvalidUTF8Cause == nil {
		return false
	}
	var synErr *jsontext.SyntacticError
	return errors.As(err, &synErr) && errors.Is(synErr, errInvalidUTF8Cause)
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
