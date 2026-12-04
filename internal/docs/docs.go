package docs

import (
	"embed"
	"fmt"
	"slices"
	"strings"
)

//go:embed content/*.md
var contentFS embed.FS

// Topics lists all static documentation topics exposed to agents (§10a).
var Topics = []string{
	"index",
	"setup",
	"tools",
	"permissions",
	"flow",
	"errors",
	"limits",
}

// Instructions returns the static MCP server instructions built into the binary.
func Instructions() string {
	b, err := contentFS.ReadFile("content/instructions.md")
	if err != nil {
		panic("embedded instructions.md missing: " + err.Error())
	}
	return strings.TrimSpace(string(b))
}

// Topic returns the static markdown document for topic (defaults to "index" when empty).
func Topic(topic string) (string, error) {
	t := strings.ToLower(strings.TrimSpace(topic))
	if t == "" {
		t = "index"
	}
	if !slices.Contains(Topics, t) {
		return "", fmt.Errorf("unknown docs topic %q (available: %s)", topic, strings.Join(Topics, ", "))
	}
	b, err := contentFS.ReadFile("content/" + t + ".md")
	if err != nil {
		return "", fmt.Errorf("read embedded docs topic %q: %w", t, err)
	}
	return strings.TrimSpace(string(b)), nil
}
