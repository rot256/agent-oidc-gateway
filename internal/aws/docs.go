package aws

import (
	_ "embed"
	"fmt"
	"strings"
)

//go:embed agent.md
var agentDocs string

func RenderDocs(template TemplateDescription) string {
	return fmt.Sprintf("# AWS template %s\n\n%s\n\nRequest permission `%s` with target `%s` or `%s@<exact-resource-arn>`. The token destination is `%s%s`.\n\n%s",
		template.Name, template.Description, Permission, template.Name, template.Name, Endpoint, template.Name, strings.TrimSpace(agentDocs))
}
