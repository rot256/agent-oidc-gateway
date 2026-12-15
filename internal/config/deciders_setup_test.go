package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSetupDocDecidersSnippetLoads extracts the deciders YAML snippet from
// docs/setup.md, merges its credential-groups:, access:, and deciders: sections
// into the filled example config as instructed, and verifies ParseStrict loads
// the result without error.
func TestSetupDocDecidersSnippetLoads(t *testing.T) {
	rawDoc, err := os.ReadFile(filepath.Join("..", "..", "docs", "setup.md"))
	if err != nil {
		t.Fatalf("read docs/setup.md: %v", err)
	}
	doc := string(rawDoc)
	const heading = "### Operator configuration for automatic deciders (`deciders:`)"
	idx := strings.Index(doc, heading)
	if idx < 0 {
		t.Fatalf("docs/setup.md missing heading %q", heading)
	}
	section := doc[idx:]
	start := strings.Index(section, "```yaml\n")
	if start < 0 {
		t.Fatal("docs/setup.md deciders section missing ```yaml fence")
	}
	section = section[start+len("```yaml\n"):]
	end := strings.Index(section, "\n```")
	if end < 0 {
		t.Fatal("docs/setup.md deciders section missing closing fence")
	}
	snippet := section[:end] + "\n"

	// Split snippet by top-level YAML keys (deciders:, credential-groups:, access:).
	sections := make(map[string]string)
	var curKey string
	var curLines []string
	flush := func() {
		if curKey != "" {
			sections[curKey] = strings.Join(curLines, "\n") + "\n"
		}
	}
	for _, line := range strings.Split(strings.TrimSuffix(snippet, "\n"), "\n") {
		if line != "" && !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "#") && strings.HasSuffix(line, ":") {
			flush()
			curKey = strings.TrimSuffix(line, ":")
			curLines = nil
			continue
		}
		if curKey != "" {
			curLines = append(curLines, line)
		}
	}
	flush()

	for _, required := range []string{"deciders", "credential-groups", "access"} {
		if strings.TrimSpace(sections[required]) == "" {
			t.Fatalf("docs/setup.md deciders snippet missing %s: section", required)
		}
	}

	filled := string(loadFilledExampleGatewayYAML(t))
	filled = strings.Replace(filled, "\ncredential-groups:\n", "\ncredential-groups:\n"+sections["credential-groups"], 1)
	filled = strings.Replace(filled, "\naccess:\n", "\naccess:\n"+sections["access"], 1)
	filled += "\ndeciders:\n" + sections["deciders"]

	if _, err := ParseStrict([]byte(filled)); err != nil {
		t.Fatalf("docs/setup.md deciders snippet failed ParseStrict when merged into example config: %v", err)
	}
}
