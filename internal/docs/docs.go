// Package docs serves the gateway's embedded agent documentation.
package docs

import "embed"

//go:embed content/*.md
var content embed.FS

// Topic returns a documented topic and never interprets a topic as a path.
func Topic(name string) ([]byte, bool) {
	switch name {
	case "overview", "enrollment", "requests", "github", "git", "aws", "hcloud", "cloudflare", "raw", "tokenize", "ssh", "bearers", "run", "logs":
		body, err := content.ReadFile("content/" + name + ".md")
		return body, err == nil
	default:
		return nil, false
	}
}
