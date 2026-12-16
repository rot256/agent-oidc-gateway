package auditlog

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var denialCodeName = regexp.MustCompile(`^[a-z][a-z0-9]*(_[a-z0-9]+)*$`)

func TestDenialRegistryNames(t *testing.T) {
	seen := make(map[string]bool)
	for _, name := range AllDenialCodes() {
		if !denialCodeName.MatchString(name) {
			t.Errorf("denial code %q is not lower snake case", name)
		}
		if seen[name] {
			t.Errorf("denial code %q is defined twice", name)
		}
		seen[name] = true
	}
	if len(seen) == 0 {
		t.Fatal("denial registry is empty")
	}
}

func TestDenialRegistrySorted(t *testing.T) {
	names := AllDenialCodes()
	if !slices.IsSorted(names) {
		t.Fatalf("denial codes are not defined in audit-string order: %v", names)
	}
}

func TestDenialCodeLogValueAndJSON(t *testing.T) {
	var zero DenialCode
	if !zero.IsZero() {
		t.Fatal("zero DenialCode.IsZero() = false, want true")
	}
	if DenialAccessDenied.IsZero() {
		t.Fatal("DenialAccessDenied.IsZero() = true, want false")
	}

	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, nil))
	log.Warn("test_denied", "reason", DenialAccessDenied)
	if !strings.Contains(buf.String(), `"reason":"access_denied"`) {
		t.Fatalf("JSON slog output = %s, want \"reason\":\"access_denied\"", buf.String())
	}

	b, err := json.Marshal(struct {
		Reason DenialCode `json:"reason"`
	}{Reason: DenialLabelMismatch})
	if err != nil || string(b) != `{"reason":"label_mismatch"}` {
		t.Fatalf("json.Marshal = (%s, %v), want {\"reason\":\"label_mismatch\"}", b, err)
	}
	if _, err := json.Marshal(struct {
		Reason DenialCode `json:"reason"`
	}{}); err == nil {
		t.Fatal("json.Marshal accepted the zero DenialCode")
	}
}
