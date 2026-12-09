package secret

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestStringRedactsAcrossFormattersAndEncoders(t *testing.T) {
	const raw = "super-secret-credential-987654"
	s := New(raw)

	type holder struct {
		Name  string `json:"name" yaml:"name"`
		Token String `json:"token" yaml:"token"`
	}
	h := holder{Name: "example", Token: s}

	checks := []struct {
		name string
		out  string
	}{
		{"fmt %s", fmt.Sprintf("%s", s)},
		{"fmt %v", fmt.Sprintf("%v", s)},
		{"fmt %+v", fmt.Sprintf("%+v", s)},
		{"fmt %#v", fmt.Sprintf("%#v", s)},
		{"fmt %q", fmt.Sprintf("%q", s)},
		{"ptr %v", fmt.Sprintf("%v", &s)},
		{"ptr %#v", fmt.Sprintf("%#v", &s)},
		{"struct %v", fmt.Sprintf("%v", h)},
		{"struct %+v", fmt.Sprintf("%+v", h)},
		{"struct %#v", fmt.Sprintf("%#v", h)},
	}

	var jsonOut, textOut bytes.Buffer
	slog.New(slog.NewJSONHandler(&jsonOut, nil)).Info("evt", "secret", s, "holder", h)
	slog.New(slog.NewTextHandler(&textOut, nil)).Info("evt", "secret", s, "holder", h)
	checks = append(checks,
		struct{ name, out string }{"slog json", jsonOut.String()},
		struct{ name, out string }{"slog text", textOut.String()},
	)

	jb, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	checks = append(checks, struct{ name, out string }{"json.Marshal", string(jb)})

	tb, err := s.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	checks = append(checks, struct{ name, out string }{"MarshalText", string(tb)})

	yb, err := yaml.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	checks = append(checks, struct{ name, out string }{"yaml.Marshal", string(yb)})

	for _, tc := range checks {
		if strings.Contains(tc.out, raw) {
			t.Errorf("%s leaked secret value: %q", tc.name, tc.out)
		}
		if !strings.Contains(tc.out, "[REDACTED]") {
			t.Errorf("%s missing [REDACTED]: %q", tc.name, tc.out)
		}
	}

	if s.Reveal() != raw {
		t.Fatalf("Reveal() = %q, want %q", s.Reveal(), raw)
	}
}

func TestStringDecodeRoundTrip(t *testing.T) {
	const raw = "decoded-secret-value"

	var fromJSON struct {
		Token String `json:"token"`
	}
	if err := json.Unmarshal([]byte(`{"token":"`+raw+`"}`), &fromJSON); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if fromJSON.Token.Reveal() != raw {
		t.Fatalf("json Reveal() = %q, want %q", fromJSON.Token.Reveal(), raw)
	}

	var fromYAML struct {
		Token String `yaml:"token"`
	}
	if err := yaml.Unmarshal([]byte("token: "+raw+"\n"), &fromYAML); err != nil {
		t.Fatalf("yaml.Unmarshal: %v", err)
	}
	if fromYAML.Token.Reveal() != raw {
		t.Fatalf("yaml Reveal() = %q, want %q", fromYAML.Token.Reveal(), raw)
	}

	var fromText String
	if err := fromText.UnmarshalText([]byte(raw)); err != nil {
		t.Fatalf("UnmarshalText: %v", err)
	}
	if fromText.Reveal() != raw {
		t.Fatalf("text Reveal() = %q, want %q", fromText.Reveal(), raw)
	}
}

func TestStringUnexportedFieldNeverLeaks(t *testing.T) {
	const raw = "unexported-secret-token-7741"
	rawHexLower := hex.EncodeToString([]byte(raw))
	rawHexUpper := strings.ToUpper(rawHexLower)

	type inner struct {
		tok String
	}
	type outer struct {
		name   string
		in     inner
		direct String
	}
	v := outer{name: "svc", in: inner{tok: New(raw)}, direct: New(raw)}

	var textBuf, jsonBuf bytes.Buffer
	slog.New(slog.NewTextHandler(&textBuf, nil)).Info("evt", "v", v, "in", v.in)
	slog.New(slog.NewJSONHandler(&jsonBuf, nil)).Info("evt", "v", v, "in", v.in)

	format := func(verb string, x any) string { return fmt.Sprintf(verb, x) }
	cases := []struct {
		name string
		out  string
	}{
		{"inner %v", format("%v", v.in)},
		{"inner %+v", format("%+v", v.in)},
		{"inner %#v", format("%#v", v.in)},
		{"inner %x", format("%x", v.in)},
		{"inner %X", format("%X", v.in)},
		{"outer %v", format("%v", v)},
		{"outer %+v", format("%+v", v)},
		{"outer %#v", format("%#v", v)},
		{"outer %x", format("%x", v)},
		{"fmt.Errorf %v", fmt.Errorf("failed: %v", v).Error()},
		{"fmt.Errorf %+v", fmt.Errorf("failed: %+v", v).Error()},
		{"fmt.Errorf %#v", fmt.Errorf("failed: %#v", v).Error()},
		{"slog text", textBuf.String()},
		{"slog json", jsonBuf.String()},
	}

	for _, tc := range cases {
		if strings.Contains(tc.out, raw) {
			t.Errorf("%s leaked raw secret: %q", tc.name, tc.out)
		}
		if strings.Contains(tc.out, rawHexLower) || strings.Contains(tc.out, rawHexUpper) {
			t.Errorf("%s leaked hex-encoded secret: %q", tc.name, tc.out)
		}
	}
}

func TestStringEqualAndZeroValue(t *testing.T) {
	var zero String
	empty := New("")
	a1 := New("alpha")
	a2 := New("alpha")
	b := New("beta")

	if !zero.IsEmpty() || !empty.IsEmpty() {
		t.Fatal("zero and empty must report IsEmpty")
	}
	if zero.Len() != 0 || empty.Len() != 0 || a1.Len() != 5 {
		t.Fatalf("unexpected Len values: zero=%d empty=%d a1=%d", zero.Len(), empty.Len(), a1.Len())
	}
	if !zero.Equal(empty) || !empty.Equal(zero) {
		t.Fatal("zero and New(\"\") must be Equal")
	}
	if !a1.Equal(a2) || !a2.Equal(a1) {
		t.Fatal("separate New(\"alpha\") values must be Equal")
	}
	if a1.Equal(b) || a1.Equal(zero) {
		t.Fatal("distinct secret values must not be Equal")
	}
	if !reflect.DeepEqual(zero, empty) {
		t.Fatal("reflect.DeepEqual(zero, New(\"\")) must be true")
	}
	if !reflect.DeepEqual(a1, a2) {
		t.Fatal("reflect.DeepEqual(New(\"alpha\"), New(\"alpha\")) must be true")
	}
	if reflect.DeepEqual(a1, b) {
		t.Fatal("reflect.DeepEqual(New(\"alpha\"), New(\"beta\")) must be false")
	}
}
