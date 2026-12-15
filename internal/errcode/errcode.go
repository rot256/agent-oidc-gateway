// Package errcode is the registry of error codes Bxtion sends to agents
// in {"error":{"code":...}} bodies and in rejected-pair entries.
//
// A Code exists only as one of the values defined here: the type has no
// exported constructor and string literals do not convert to it, so every
// handler that writes an error code names a value from this file. All lists
// them for the agent skill's drift test.
package errcode

import (
	"encoding/json"
	"fmt"
)

// Code is an error code Bxtion sends to agents.
type Code struct{ name string }

// String returns the code as it appears on the wire.
func (c Code) String() string { return c.name }

// IsZero reports whether c is the empty, unset code.
func (c Code) IsZero() bool { return c.name == "" }

// Parse looks up a registered wire error code by name. It returns the zero
// Code and false for empty or unknown values so clients can decode envelopes
// from newer servers without failing.
func Parse(name string) (Code, bool) {
	for _, k := range registry {
		if k.name == name {
			return k, true
		}
	}
	return Code{}, false
}

// MarshalText encodes the code as its wire name.
func (c Code) MarshalText() ([]byte, error) {
	if c.name == "" {
		return nil, fmt.Errorf("errcode: empty code")
	}
	return []byte(c.name), nil
}

// UnmarshalText decodes a wire name into its registered code.
func (c *Code) UnmarshalText(b []byte) error {
	if parsed, ok := Parse(string(b)); ok {
		*c = parsed
		return nil
	}
	return fmt.Errorf("errcode: unknown code %q", b)
}

// Body returns the JSON error body {"error":{"code":...,"message":...}}
// for handlers that write a fixed error without an encoder of their own.
func Body(c Code, message string) string {
	b, err := json.Marshal(struct {
		Error struct {
			Code    Code   `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}{Error: struct {
		Code    Code   `json:"code"`
		Message string `json:"message"`
	}{c, message}})
	if err != nil {
		panic(err)
	}
	return string(b)
}

var registry []Code

func define(name string) Code {
	c := Code{name}
	registry = append(registry, c)
	return c
}

// All returns the wire name of every code Bxtion can send, in
// definition order.
func All() []string {
	out := make([]string, len(registry))
	for i, c := range registry {
		out[i] = c.name
	}
	return out
}
