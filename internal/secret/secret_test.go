package secret

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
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
