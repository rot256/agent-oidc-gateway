package main

import (
	"reflect"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
)

// TestSkillRefusalFields checks that every field Baxter sends in a
// rejected pair or a missing-grant pair is described by what gw prints for
// it in the skill. A new field fails here until the skill and the table
// below describe it.
func TestSkillRefusalFields(t *testing.T) {
	pages := loadSkill(t)
	requests := skillPageNamed(t, pages, "references/requests.md")
	var all strings.Builder
	for _, p := range pages {
		all.WriteString(p.text)
	}
	for _, tc := range []struct {
		typ     reflect.Type
		text    string
		printed map[string]string
	}{
		{reflect.TypeFor[credservice.PairIssue](), requests.text, map[string]string{
			"index":       "pair[<index>]",
			"code":        "(<code>)",
			"message":     "<text>",
			"usage":       "`usage:`",
			"suggestion":  "`suggestion:`",
			"alternative": "`alternative: run: bx add ...`",
			"capability":  "`capability:`",
			"pair":        "`pair:`",
		}},
		{reflect.TypeFor[credservice.GrantNeed](), all.String(), map[string]string{
			"permission":      "run: bx add",
			"target":          "run: bx add",
			"capability":      "`capability:`",
			"source_ip":       "--source-ip '<ip>'",
			"max_redemptions": "--max-redemptions <n>",
			"refused":         "Baxter policy does not allow ...: ask the human",
			"requires_intent": `submit an intent with bx intent "...", wait for approval with bx wait, then retry the operation`,
			"standing":        "(standing access: no bx add needed)",
			"alternative":     "or use ... instead (run: bx add ...)",
		}},
	} {
		for i := range tc.typ.NumField() {
			name, _, _ := strings.Cut(tc.typ.Field(i).Tag.Get("json"), ",")
			want, ok := tc.printed[name]
			if !ok {
				t.Errorf("%s field %q is not described: document what gw prints for it and add it here", tc.typ, name)
				continue
			}
			if !strings.Contains(tc.text, want) {
				t.Errorf("%s field %q: the skill does not show %q", tc.typ, name, want)
			}
		}
	}
	if !strings.Contains(requests.text, "`need`") {
		t.Error("requests.md does not name the need field of a missing grant")
	}
}
