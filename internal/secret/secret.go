// Package secret provides a self-redacting string type for in-memory credentials.
package secret

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"

	"go.yaml.in/yaml/v3"
)

const redacted = "[REDACTED]"

// String holds a sensitive string value that renders as "[REDACTED]" in fmt,
// slog, JSON, YAML, and text encodings. Code that genuinely needs the raw
// credential must call Reveal explicitly.
//
// The plaintext is stored behind a pointer so fmt prints only a memory address
// even when reached through an unexported struct field where fmt cannot invoke
// value methods. The zero-length func array makes String non-comparable so
// callers use Equal instead of pointer-identity ==.
type String struct {
	_ [0]func()
	v *string
}

// New wraps a plaintext secret string.
func New(s string) String {
	if s == "" {
		return String{}
	}
	v := s
	return String{v: &v}
}

// Reveal returns the underlying plaintext value.
func (s String) Reveal() string {
	if s.v == nil {
		return ""
	}
	return *s.v
}

// IsEmpty reports whether the underlying value is empty.
func (s String) IsEmpty() bool {
	return s.v == nil || *s.v == ""
}

// Len returns the byte length of the underlying value.
func (s String) Len() int {
	if s.v == nil {
		return 0
	}
	return len(*s.v)
}

// Equal reports whether s and other hold the same secret value using a
// constant-time comparison.
func (s String) Equal(other String) bool {
	return subtle.ConstantTimeCompare([]byte(s.Reveal()), []byte(other.Reveal())) == 1
}

func (String) String() string   { return redacted }
func (String) GoString() string { return redacted }

func (String) Format(st fmt.State, verb rune) {
	if verb == 'q' {
		_, _ = io.WriteString(st, `"`+redacted+`"`)
		return
	}
	_, _ = io.WriteString(st, redacted)
}

func (String) LogValue() slog.Value {
	return slog.StringValue(redacted)
}

func (String) MarshalText() ([]byte, error) {
	return []byte(redacted), nil
}

func (s *String) UnmarshalText(text []byte) error {
	*s = New(string(text))
	return nil
}

func (String) MarshalJSON() ([]byte, error) {
	return json.Marshal(redacted)
}

func (s *String) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		*s = String{}
		return nil
	}
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*s = New(raw)
	return nil
}

func (String) MarshalYAML() (any, error) {
	return redacted, nil
}

func (s *String) UnmarshalYAML(value *yaml.Node) error {
	var raw string
	if err := value.Decode(&raw); err != nil {
		return err
	}
	*s = New(raw)
	return nil
}
