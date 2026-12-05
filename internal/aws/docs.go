package aws

import (
	_ "embed"
	"fmt"
	"strings"
)

//go:embed agent.md
var agentDocs string

// DocsTopicPrefix prefixes the docs topic name of each AWS template.
const DocsTopicPrefix = "aws:"

func RenderDocs(template TemplateDescription) string {
	return fmt.Sprintf("# AWS template %s\n\n%s\n\nRequest permission `%s` with target `%s` or `%s@<exact-resource-arn>`. The token destination is `%s%s`.\n\n%s",
		template.Name, template.Description, Permission, template.Name, template.Name, Endpoint, template.Name, strings.TrimSpace(agentDocs))
}

// LookupDocs returns the docs topic of the template named name (the part
// after DocsTopicPrefix, matched exactly), if it is among templates.
func LookupDocs(name string, templates []TemplateDescription) (string, bool) {
	for _, template := range templates {
		if template.Name == name {
			return RenderDocs(template), true
		}
	}
	return "", false
}

// DocsTopics returns the "aws:<template>" docs topic names in template order.
func DocsTopics(templates []TemplateDescription) []string {
	var out []string
	for _, template := range templates {
		out = append(out, DocsTopicPrefix+template.Name)
	}
	return out
}

// RenderDocsIndex writes the AWS templates section of the docs index, if
// there are any templates.
func RenderDocsIndex(b *strings.Builder, templates []TemplateDescription) {
	if len(templates) > 0 {
		b.WriteString("\n\n## AWS Templates\n")
		for _, template := range templates {
			fmt.Fprintf(b, "\n- `%s%s`", DocsTopicPrefix, template.Name)
		}
	}
}
