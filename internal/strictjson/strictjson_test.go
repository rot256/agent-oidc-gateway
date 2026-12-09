package strictjson

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"testing"
)

func TestMarshalRejectsInvalidUTF8WithSyntacticError(t *testing.T) {
	cases := []struct {
		name string
		in   any
	}{
		{name: "struct_string", in: struct {
			Branch string `json:"branch"`
		}{Branch: "main\xff"}},
		{name: "slice_string", in: []string{"ok", "bad\xfe"}},
		{name: "map_key", in: map[string]string{"bad\xff": "val"}},
		{name: "map_value", in: map[string]string{"k": "bad\xff"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Marshal(tc.in)
			var synErr *jsontext.SyntacticError
			if !errors.As(err, &synErr) {
				t.Fatalf("Marshal(%s) err = %T (%v), want *jsontext.SyntacticError", tc.name, err, err)
			}
		})
	}
}

func TestMarshalSemanticErrorIsNotSyntacticError(t *testing.T) {
	_, err := Marshal(struct {
		Ch chan int `json:"ch"`
	}{Ch: make(chan int)})
	var semErr *jsonv2.SemanticError
	if !errors.As(err, &semErr) {
		t.Fatalf("Marshal(chan) err = %T (%v), want *jsonv2.SemanticError", err, err)
	}
	var synErr *jsontext.SyntacticError
	if errors.As(err, &synErr) {
		t.Fatalf("Marshal(chan) unexpectedly matched *jsontext.SyntacticError: %v", err)
	}
}

func TestUnmarshalRejectsInvalidUTF8AndUnpairedSurrogates(t *testing.T) {
	cases := []struct {
		name string
		raw  []byte
	}{
		{name: "raw_invalid_utf8", raw: []byte("{\"branch\":\"main\xff\"}")},
		{name: "unpaired_high_surrogate", raw: []byte(`{"branch":"\ud800"}`)},
		{name: "unpaired_low_surrogate", raw: []byte(`{"branch":"\udc00"}`)},
		{name: "surrogate_followed_by_ascii", raw: []byte(`{"branch":"\ud800a"}`)},
		{name: "duplicate_key", raw: []byte(`{"branch":"a","branch":"b"}`)},
		{name: "trailing_tokens", raw: []byte(`{"branch":"a"}{"branch":"b"}`)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out struct {
				Branch string `json:"branch"`
			}
			err := Unmarshal(tc.raw, &out)
			var synErr *jsontext.SyntacticError
			if !errors.As(err, &synErr) {
				t.Fatalf("Unmarshal(%s) err = %T (%v), want *jsontext.SyntacticError", tc.name, err, err)
			}
		})
	}

	// Valid surrogate pair still decodes cleanly.
	var valid struct {
		Branch string `json:"branch"`
	}
	if err := Unmarshal([]byte(`{"branch":"feat-\ud83d\ude80"}`), &valid); err != nil {
		t.Fatalf("Unmarshal(valid surrogate pair) = %v", err)
	}
	if valid.Branch != "feat-🚀" {
		t.Fatalf("Branch = %q, want %q", valid.Branch, "feat-🚀")
	}
}

func TestUnmarshalAlwaysEnforcesStrictUTF8EvenIfCallerOverrides(t *testing.T) {
	var out struct {
		Branch string `json:"branch"`
	}
	err := Unmarshal([]byte("{\"branch\":\"main\xff\"}"), &out, jsontext.AllowInvalidUTF8(true))
	var synErr *jsontext.SyntacticError
	if !errors.As(err, &synErr) {
		t.Fatalf("Unmarshal with caller AllowInvalidUTF8(true) err = %v, want *jsontext.SyntacticError", err)
	}
}

func TestIsInvalidUTF8ClassifiesOnlyUTF8Errors(t *testing.T) {
	if errInvalidUTF8Cause == nil {
		t.Fatal("errInvalidUTF8Cause sentinel was not captured from jsontext")
	}

	if _, err := Marshal("bad\xff"); !IsInvalidUTF8(err) {
		t.Fatalf("IsInvalidUTF8(Marshal invalid UTF-8 string) = false, err = %v", err)
	}
	if _, err := Marshal(jsontext.Value("\"bad\xff\"")); !IsInvalidUTF8(err) {
		t.Fatalf("IsInvalidUTF8(Marshal invalid UTF-8 RawMessage) = false, err = %v", err)
	}
	var dst map[string]any
	if err := Unmarshal([]byte("{\"k\":\"bad\xff\"}"), &dst); !IsInvalidUTF8(err) {
		t.Fatalf("IsInvalidUTF8(Unmarshal invalid UTF-8) = false, err = %v", err)
	}

	for _, tc := range []struct {
		name string
		raw  jsontext.Value
	}{
		{name: "duplicate_members", raw: jsontext.Value(`{"a":1,"a":2}`)},
		{name: "truncated_object", raw: jsontext.Value(`{`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Marshal(tc.raw)
			if err == nil {
				t.Fatalf("Marshal(%s) succeeded, want syntactic error", tc.name)
			}
			var synErr *jsontext.SyntacticError
			if !errors.As(err, &synErr) {
				t.Fatalf("Marshal(%s) err = %T (%v), want *jsontext.SyntacticError", tc.name, err, err)
			}
			if IsInvalidUTF8(err) {
				t.Fatalf("IsInvalidUTF8(%s) = true, want false (err=%v)", tc.name, err)
			}
		})
	}
}

func TestMarshalUsesJSONv2Defaults(t *testing.T) {
	emptyStr := ""
	in := struct {
		HTML      string         `json:"html"`
		NilSlice  []string       `json:"nil_slice"`
		NullSlice *[]string      `json:"null_slice"`
		NilMap    map[string]int `json:"nil_map"`
		EmptyBool bool           `json:"empty_bool,omitempty"`
		ZeroBool  bool           `json:"zero_bool,omitzero"`
		EmptyInt  int            `json:"empty_int,omitempty"`
		ZeroInt   int            `json:"zero_int,omitzero"`
		EmptyPtr  *string        `json:"empty_ptr,omitempty"`
		ZeroPtr   *string        `json:"zero_ptr,omitzero"`
		NilPtr    *string        `json:"nil_ptr,omitzero"`
	}{
		HTML:     "<a>&b",
		EmptyPtr: &emptyStr,
		ZeroPtr:  &emptyStr,
	}

	got, err := Marshal(in)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	want := `{"html":"<a>&b","nil_slice":[],"null_slice":null,"nil_map":{},"empty_bool":false,"empty_int":0,"zero_ptr":""}`
	if string(got) != want {
		t.Fatalf("Marshal v2 defaults:\n got: %s\nwant: %s", got, want)
	}

	// Unmarshal ignores unknown and case-mismatched fields by default, and
	// rejects them when RejectUnknownMembers(true) is supplied.
	var dst struct {
		Branch string `json:"branch"`
	}
	if err := Unmarshal([]byte(`{"branch":"main","Branch":"other","extra":1}`), &dst); err != nil {
		t.Fatalf("Unmarshal default unknown/case-mismatch: %v", err)
	}
	if dst.Branch != "main" {
		t.Fatalf("dst.Branch = %q, want %q", dst.Branch, "main")
	}
	if err := Unmarshal([]byte(`{"Branch":"main"}`), &dst, jsonv2.RejectUnknownMembers(true)); err == nil {
		t.Fatal("Unmarshal with RejectUnknownMembers(true) accepted case-mismatched field")
	}
}
