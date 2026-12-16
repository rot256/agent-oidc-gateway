package main

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/docs"
)

// TestLifetimeDocsDescribeRuleLifetimes checks what the skill, bx docs, gw
// add help, the example config and the design doc say about grant
// lifetimes: refresh defaults on only where an idle timeout applies,
// --lifetime is bounded by the pair's maximum (and may exceed the idle
// timeout), an idle timeout reaching the maximum gives a fixed grant, and
// bx caps lists every rule with its own lifetimes. Text is compared with
// line breaks and comment markers folded into single spaces.
func TestLifetimeDocsDescribeRuleLifetimes(t *testing.T) {
	file := func(path string) string {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	topic := func(name string) string {
		b, ok := docs.Topic(name)
		if !ok {
			t.Fatalf("no bx docs topic %q", name)
		}
		return string(b)
	}
	var help bytes.Buffer
	printAddUsage(&help)
	fold := func(s string) string {
		var lines []string
		for line := range strings.Lines(s) {
			lines = append(lines, strings.TrimLeft(strings.TrimSpace(line), "# "))
		}
		return strings.Join(strings.Fields(strings.Join(lines, " ")), " ")
	}
	for _, tc := range []struct {
		name    string
		text    string
		want    []string
		notWant []string
	}{
		{
			name: "skill requests reference",
			text: file(skillDir + "/references/requests.md"),
			want: []string{
				"applies to every entry including any intent",
				"within the entry's maximum lifetime",
				"`bx caps --full` shows",
				"`--refresh[=<bool>]` (rarely needed; applies to every entry; defaults on only where an idle timeout applies)",
				"an idle timeout reaching the maximum makes the grant fixed",
			},
			notWant: []string{"default true", "finite grants extend on use", "`7d`, max 365d)"},
		},
		{
			name:    "bx docs requests",
			text:    topic("requests"),
			want:    []string{"within the pair's maximum lifetime", "A lifetime may be longer than the idle timeout", "makes the grant fixed"},
			notWant: []string{"an idle timeout above the maximum is the maximum"},
		},
		{
			name: "bx add help",
			text: help.String(),
			want: []string{"lifetime for every entry (pairs and any intent)", "within the maximum", "(default: true when an idle timeout applies)"},
		},
		{
			name: "example baxter.yaml",
			text: file("../../examples/baxter.yaml"),
			want: []string{
				"Agents may ask for a lifetime longer than idle (bx add --lifetime) as long as it is within max.",
				"bx caps --full lists the lifetimes of every rule that sets its own, approval-gated or not.",
				"An idle at or above the max that applies makes grants fixed",
				"bx add accepts a --lifetime longer than idle up to max",
			},
			notWant: []string{"an idle above the max is the max", "With only max, grants are fixed to it."},
		},
		{
			name: "design doc",
			text: file("../../docs/design.md"),
			want: []string{
				"An explicit lifetime may be longer than the idle timeout as long as it is within the maximum",
				"every rule whose entry sets its own, approval-gated or approval-free",
				"If the resulting idle timeout reaches the resulting maximum",
			},
			notWant: []string{"the idle timeout is the maximum"},
		},
	} {
		text := fold(tc.text)
		for _, want := range tc.want {
			if !strings.Contains(text, want) {
				t.Errorf("%s lacks %q", tc.name, want)
			}
		}
		for _, stale := range tc.notWant {
			if strings.Contains(text, stale) {
				t.Errorf("%s still says %q", tc.name, stale)
			}
		}
	}
}
