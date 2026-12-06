package aws

import (
	"fmt"
	"strings"
)

// RenderIssuedToken writes the issued-token line of an AWS gateway token for
// target (the canonical aws:assume target), its destination, and optional
// agent-reported source IP.
func RenderIssuedToken(b *strings.Builder, target, destination, sourceIP, token string) {
	if sourceIP != "" {
		fmt.Fprintf(b, "token (%s %s, %s, source_ip %s; shown once): %s\n", Permission, target, destination, sourceIP, token)
		return
	}
	fmt.Fprintf(b, "token (%s %s, %s; shown once): %s\n", Permission, target, destination, token)
}

// RenderCapabilities writes the AWS role templates section of the
// capabilities text, if there are any templates. writeDescription writes a
// multi-line description with the given indent.
func RenderCapabilities(b *strings.Builder, templates []TemplateDescription, writeDescription func(b *strings.Builder, desc, indent string)) {
	if len(templates) > 0 {
		b.WriteString("\nAWS role templates:\n")
		for _, template := range templates {
			switch {
			case template.SourceIPFromAgent && len(template.SourceIPs) > 0:
				fmt.Fprintf(b, "  - %s %s (ip-locked, requires source_ip within %s; docs: %s%s)\n",
					Permission, template.Name, strings.Join(template.SourceIPs, ", "), DocsTopicPrefix, template.Name)
			case template.SourceIPFromAgent:
				fmt.Fprintf(b, "  - %s %s (ip-locked, requires source_ip; docs: %s%s)\n",
					Permission, template.Name, DocsTopicPrefix, template.Name)
			case len(template.SourceIPs) > 0:
				fmt.Fprintf(b, "  - %s %s (ip-locked: %s; docs: %s%s)\n",
					Permission, template.Name, strings.Join(template.SourceIPs, ", "), DocsTopicPrefix, template.Name)
			default:
				fmt.Fprintf(b, "  - %s %s (docs: %s%s)\n", Permission, template.Name, DocsTopicPrefix, template.Name)
			}
			if template.CredentialsURI != "" {
				fmt.Fprintf(b, "    AWS_CONTAINER_CREDENTIALS_FULL_URI: %s\n", template.CredentialsURI)
			}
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

// ApproveRow returns the canonical role template and optional resource scope.
func ApproveRow(t Target) string {
	return t.String()
}
