package gwclient

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestPlanRawEnvironment(t *testing.T) {
	const prog = "/bin/prog"
	pin := "gr_" + strings.Repeat("a", 64)
	_, maxStr := platformExecLimits()
	longName := strings.Repeat("X", maxStr-512)
	env := []string{
		"KEY=bxref:raw/deploy-key", "KEY_BX_URL=literal",
		longName + "=bxref:raw/deploy-key#" + pin, "OTHER=prefix bxref:raw/deploy-key",
	}
	argv := []string{prog, "bxref:raw/deploy-key"}
	forward, refs, legacy, err := parseRunReferences(env)
	if err != nil || len(forward) != 0 || len(refs) != 2 || legacy {
		t.Fatal("only whole raw references should enter the raw batch")
	}
	in, err := preflightRawRequest(refs, makeMapGetenv(map[string]string{EnvAllowMissing: "1"}))
	if err != nil {
		t.Fatal(err)
	}
	if err := planRawEnvironment(prog, argv, env, refs, &in); err != nil {
		t.Fatal(err)
	}
	if !in.AllowMissing || !slices.Equal(in.Items, []rawRedeemItem{
		{Secret: "deploy-key", MaxValueBytes: 64 << 10},
		{Secret: "deploy-key", Grant: pin, MaxValueBytes: 510},
	}) {
		t.Fatal("expected one item per variable with the right per-string budget")
	}
	if want, err := remainingExecBytes(prog, argv, []string{"KEY=", "KEY_BX_URL=literal", longName + "=", env[3]}); err != nil ||
		in.AvailableValueBytes != want || strings.Contains(string(in.payload), "KEY") {
		t.Fatal("expected the remaining exec space and no variable names on the wire")
	}
	if !slices.Equal(env, []string{"KEY=", "KEY_BX_URL=literal", longName + "=", "OTHER=prefix bxref:raw/deploy-key"}) {
		t.Fatal("raw sizing altered unrelated variables")
	}
}

func TestInvalidRawReferences(t *testing.T) {
	for _, value := range []string{
		"bxref:raw", "bxref:raw/", "bxref:raw/*", "bxref:raw/key/trailing",
		"bxref:raw/key#", "bxref:raw/key#gr_a", "bxref:raw/key#gr_" + strings.Repeat("A", 64),
		"bxref:raw/key#gr_" + strings.Repeat("a", 64) + "#b",
	} {
		_, _, _, err := parseRunReferences([]string{"VAR=" + value})
		if !errors.Is(err, ErrRunUsage) || !strings.Contains(err.Error(), `"VAR"`) || strings.Contains(err.Error(), "bxref:") {
			t.Errorf("expected a safe usage error for malformed fixture %q", value)
		}
	}
	var env []string
	for i := range maxRawItems + 1 {
		env = append(env, fmt.Sprintf("VAR%d=bxref:raw/%s#gr_%s", i, strings.Repeat("a", 30), strings.Repeat("a", 64)))
	}
	if _, _, _, err := parseRunReferences(env); !errors.Is(err, ErrRunUsage) {
		t.Fatal("expected a usage error above the item limit")
	}
	env = env[:maxRawItems]
	_, refs, _, err := parseRunReferences(env)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := preflightRawRequest(refs, makeMapGetenv(nil)); !errors.Is(err, ErrRunUsage) {
		t.Fatal("expected a usage error above the encoded request limit")
	}
}

func TestDecodeRawValues(t *testing.T) {
	in := rawRedeemRequest{
		Items:               []rawRedeemItem{{MaxValueBytes: 4}, {MaxValueBytes: 6}},
		AvailableValueBytes: 6,
	}
	for _, tc := range []struct {
		name string
		body string
	}{
		{"wrong count", `{"results":[{"index":0,"value":"a"}]}`},
		{"index missing", `{"results":[{"value":"a"},{"index":1,"value":"b"}]}`},
		{"index repeated", `{"results":[{"index":1,"value":"a"},{"index":1,"value":"b"}]}`},
		{"index out of range", `{"results":[{"index":0,"value":"a"},{"index":-1,"value":"b"}]}`},
		{"duplicate field", `{"results":[{"index":0,"value":"a","value":"b"},{"index":1,"value":"c"}]}`},
		{"both value and error", `{"results":[{"index":0,"value":"a","error":{}},{"index":1,"value":"b"}]}`},
		{"value missing", `{"results":[{"index":0},{"index":1,"value":"b"}]}`},
		{"item size", `{"results":[{"index":0,"value":"large"},{"index":1,"value":""}]}`},
		{"total size", `{"results":[{"index":0,"value":"four"},{"index":1,"value":"sixsix"}]}`},
		{"NUL", `{"results":[{"index":0,"value":"\u0000"},{"index":1,"value":"b"}]}`},
		{"invalid Unicode", `{"results":[{"index":0,"value":"\ud800"},{"index":1,"value":"b"}]}`},
		{"trailing data", `{"results":[{"index":0,"value":"a"},{"index":1,"value":"b"}]}{}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if values, err := decodeRawValues(in, []byte(tc.body)); values != nil || !errors.Is(err, errRawReply) {
				t.Fatal("invalid reply produced a partial environment or unsafe error")
			}
		})
	}
	const partial = `{"results":[{"index":1,"error":{"code":"grant_missing","message":"ignored"}},{"index":0,"value":""}]}`
	if _, err := decodeRawValues(in, []byte(partial)); !errors.Is(err, errRawReply) {
		t.Fatal("a missing grant requires allow_missing")
	}
	in.AllowMissing = true
	values, err := decodeRawValues(in, []byte(partial))
	if err != nil || len(values) != 2 || values[0] == nil || *values[0] != "" || values[1] != nil {
		t.Fatal("expected empty and missing to stay distinct, in input order")
	}
	env := []string{"EMPTY=", "OTHER=keep", "UNSET="}
	refs := []rawReference{{runReference: runReference{name: "EMPTY", envIndex: 0}}, {runReference: runReference{name: "UNSET", envIndex: 2}}}
	if got := applyRawValues(env, refs, values); !slices.Equal(got, []string{"EMPTY=", "OTHER=keep"}) {
		t.Fatal("expected a present empty value and an omitted missing variable")
	}
}
