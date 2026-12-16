package errcode

import (
	"encoding/json"
	"regexp"
	"slices"
	"testing"
)

var wireName = regexp.MustCompile(`^[a-z]+(_[a-z]+)*$`)

func TestRegistryNames(t *testing.T) {
	seen := map[string]bool{}
	for _, name := range All() {
		if !wireName.MatchString(name) {
			t.Errorf("code %q is not lower snake case", name)
		}
		if seen[name] {
			t.Errorf("code %q is defined twice", name)
		}
		seen[name] = true
	}
	if len(seen) == 0 {
		t.Fatal("registry is empty")
	}
}

// codes.go lists the codes sorted by wire name.
func TestRegistrySorted(t *testing.T) {
	names := All()
	if !slices.IsSorted(names) {
		t.Fatalf("codes are not defined in wire-name order: %v", names)
	}
}

func TestTextRoundTrip(t *testing.T) {
	b, err := json.Marshal(struct {
		Code Code `json:"code"`
	}{GrantMissing})
	if err != nil || string(b) != `{"code":"grant_missing"}` {
		t.Fatalf("Marshal = %s, %v", b, err)
	}
	var got struct {
		Code Code `json:"code"`
	}
	if err := json.Unmarshal(b, &got); err != nil || got.Code != GrantMissing {
		t.Fatalf("Unmarshal = %v, %v", got.Code, err)
	}
	if err := json.Unmarshal([]byte(`{"code":"no_such_code"}`), &got); err == nil {
		t.Fatal("Unmarshal accepted an unregistered code")
	}
	if _, err := json.Marshal(struct{ C Code }{}); err == nil {
		t.Fatal("Marshal accepted the zero code")
	}
}

func TestParseAndIsZero(t *testing.T) {
	var zero Code
	if !zero.IsZero() {
		t.Fatal("zero Code.IsZero() = false, want true")
	}
	if GrantMissing.IsZero() {
		t.Fatal("GrantMissing.IsZero() = true, want false")
	}
	for _, name := range All() {
		got, ok := Parse(name)
		if !ok || got.String() != name || got.IsZero() {
			t.Fatalf("Parse(%q) = (%v, %v), want registered code", name, got, ok)
		}
	}
	for _, bad := range []string{"", "no_such_code", "GRANT_MISSING"} {
		if got, ok := Parse(bad); ok || !got.IsZero() {
			t.Fatalf("Parse(%q) = (%v, %v), want (zero, false)", bad, got, ok)
		}
	}
}

func TestBody(t *testing.T) {
	got := Body(Locked, `Baxter is "locked".`)
	want := `{"error":{"code":"locked","message":"Baxter is \"locked\"."}}`
	if got != want {
		t.Fatalf("Body = %s, want %s", got, want)
	}
}
