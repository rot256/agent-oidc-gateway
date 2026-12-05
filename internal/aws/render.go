package aws

import (
	"fmt"
	"strings"
)

// RenderIssuedToken writes the issued-token line of an AWS gateway token for
// target (the canonical aws:assume target) and its destination.
func RenderIssuedToken(b *strings.Builder, target, destination, token string) {
	fmt.Fprintf(b, "token (%s %s, %s; shown once): %s\n", Permission, target, destination, token)
}

// RenderCapabilities writes the AWS role templates section of the
// capabilities text, if there are any templates. writeDescription writes a
// multi-line description with the given indent.
func RenderCapabilities(b *strings.Builder, templates []TemplateDescription, writeDescription func(b *strings.Builder, desc, indent string)) {
	if len(templates) > 0 {
		b.WriteString("\nAWS role templates:\n")
		for _, template := range templates {
			fmt.Fprintf(b, "  - %s %s (docs: %s%s)\n", Permission, template.Name, DocsTopicPrefix, template.Name)
			writeDescription(b, template.Description, "    ")
		}
	}
}

// Audit event names logged by Handler.
const (
	AuditCredentialsIssued      = "aws_credentials_issued"
	AuditCredentialsUnavailable = "aws_credentials_unavailable"
)

// UILogEvents are the AWS audit event names allowlisted on the status
// page's /log.
var UILogEvents = []string{
	AuditCredentialsIssued,
	AuditCredentialsUnavailable,
}

// ApproveRow returns the approve-page target (the template) and detail (the
// resource ARN, empty if unscoped) of an AWS target.
func ApproveRow(t Target) (target, detail string) {
	return t.Template, t.Resource
}
