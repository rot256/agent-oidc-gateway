// Package strictjson provides strict JSON encoding and decoding built on
// encoding/json/v2 and encoding/json/jsontext. Both helpers reject invalid
// UTF-8, unpaired UTF-16 surrogates, and duplicate object member names rather
// than silently substituting U+FFFD.
package strictjson

import (
	"encoding/json"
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

// Marshal encodes in as JSON while rejecting invalid UTF-8 and duplicate
// object member names. Callers may supply formatting options such as
// jsontext.WithIndent or jsontext.EscapeForHTML; strict UTF-8 and
// duplicate-name rejection are always enforced.
func Marshal(in any, opts ...jsonv2.Options) ([]byte, error) {
	all := make([]jsonv2.Options, 0, len(opts)+4)
	all = append(all,
		json.DefaultOptionsV1(),
		json.ReportErrorsWithLegacySemantics(false),
	)
	all = append(all, opts...)
	all = append(all,
		jsontext.AllowInvalidUTF8(false),
		jsontext.AllowDuplicateNames(false),
	)
	return jsonv2.Marshal(in, all...)
}

// Unmarshal decodes a single JSON value from in into out using strict JSON v2
// rules: invalid UTF-8, unpaired UTF-16 surrogates, duplicate object member
// names, case-mismatched struct fields, and trailing tokens are rejected.
func Unmarshal(in []byte, out any, opts ...jsonv2.Options) error {
	all := make([]jsonv2.Options, 0, len(opts)+2)
	all = append(all, opts...)
	all = append(all, jsontext.AllowInvalidUTF8(false), jsontext.AllowDuplicateNames(false))
	return jsonv2.Unmarshal(in, out, all...)
}
