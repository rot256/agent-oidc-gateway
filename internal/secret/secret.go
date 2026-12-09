// Package secret provides a self-redacting string type for in-memory credentials.
package secret

import (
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
type String struct {
	v string
}

// New wraps a plaintext secret string.
func New(s string) String {
	return String{v: s}
}

// Reveal returns the underlying plaintext value.
func (s String) Reveal() string {
	return s.v
}

// IsEmpty reports whether the underlying value is empty.
func (s String) IsEmpty() bool {
	return s.v == ""
}

// Len returns the byte length of the underlying value.
func (s String) Len() int {
	return len(s.v)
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
	s.v = string(text)
	return nil
}

func (String) MarshalJSON() ([]byte, error) {
	return json.Marshal(redacted)
}

func (s *String) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		s.v = ""
		return nil
	}
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	s.v = raw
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
	s.v = raw
	return nil
}
