package aws

import (
	_ "embed"
	"fmt"
	"regexp"
	"strings"
)

//go:embed agent.md
var agentDocs string

// DocsTopicPrefix prefixes the docs topic name of each AWS template.
const DocsTopicPrefix = "aws:"

// regionName matches AWS Region identifiers such as us-east-1 or us-gov-west-1.
// Only a matching Region is copied into the shell commands of the docs; any
// other configured text stays out of shell source and leaves <region>.
var regionName = regexp.MustCompile(`^[a-z]{2}(-[a-z0-9]+)+-[0-9]+$`)

func RenderDocs(template TemplateDescription) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# AWS template %s\n\n%s\n\nRequest permission `%s` with target `%s` or `%s@<exact-resource-arn>`. The token `destination` is the path `%s%s` on the agent HTTPS origin.",
		template.Name, template.Description, Permission, template.Name, template.Name, Endpoint, template.Name)
	credentialsURI := template.CredentialsURI
	if credentialsURI == "" {
		credentialsURI = "https://<agent-origin>" + Endpoint + template.Name
	}
	fmt.Fprintf(&b, "\n\nCredentials URI (the `credentials_uri` in `capabilities()`): `%s`", credentialsURI)
	if template.CredentialsURI == "" {
		b.WriteString(" (the operator has not configured `agent.https_origin`; use the HTTPS origin you reach `/mcp` on)")
	}
	b.WriteString(".")
	region := "<region>"
	if len(template.AllowedRegions) > 0 {
		if regionName.MatchString(template.AllowedRegions[0]) {
			region = template.AllowedRegions[0]
		}
		fmt.Fprintf(&b, "\n\nAllowed Regions: `%s`. Calls in other Regions are denied. Set `AWS_REGION` to one of them.", strings.Join(template.AllowedRegions, "`, `"))
	} else {
		b.WriteString("\n\nThis template adds no Region restriction of its own (that does not mean every Region works: the operator's session policy may still limit Regions; see the description above).")
	}
	if strings.TrimSpace(template.Description) == "" {
		b.WriteString("\n\nThe operator has not described what this template may do, and the gateway does not show the underlying policy to agents. Ask the owner which actions and resources it covers before relying on it; calls it does not cover fail with `AccessDenied`.")
	} else {
		b.WriteString("\n\nThe actions and resources the role may use are stated only in the description above, written by the operator; the gateway does not show the underlying policy to agents. Calls it does not cover fail with `AccessDenied`.")
	}
	switch {
	case template.SourceIPFromAgent && len(template.SourceIPs) > 0:
		fmt.Fprintf(&b, "\n\nThis template is source-IP locked (`source_ip_from_agent: true`) with an operator ceiling of `%s`. Pass a single public IPv4 or IPv6 address in the pair's `source_ip` field (no CIDR ranges) that falls within those ranges. Check the IPv4 address AWS sees with `curl -fsS https://checkip.amazonaws.com` (IPv6 and split egress paths can differ). The reported IP is shown to the approver and locked into the vended credentials (`/32` or `/128`); a new IP requires a new request.",
			strings.Join(template.SourceIPs, "`, `"))
	case template.SourceIPFromAgent:
		b.WriteString("\n\nThis template is source-IP locked (`source_ip_from_agent: true`). Pass a single public IPv4 or IPv6 address in the pair's `source_ip` field (no CIDR ranges). Check the IPv4 address AWS sees with `curl -fsS https://checkip.amazonaws.com` (IPv6 and split egress paths can differ). The reported IP is shown to the approver and locked into the vended credentials (`/32` or `/128`); a new IP requires a new request.")
	case len(template.SourceIPs) > 0:
		fmt.Fprintf(&b, "\n\nThis template is source-IP locked to `%s`. Vended credentials only authorize calls from those CIDRs over public AWS endpoints; calls from other IPs or through VPC endpoints (where `aws:SourceIp` is absent) are denied unless made by an AWS service on your behalf (`aws:ViaAWSService`).",
			strings.Join(template.SourceIPs, "`, `"))
	}
	fmt.Fprintf(&b, "\n\n%s", strings.TrimSpace(strings.NewReplacer("{{credentials_uri}}", credentialsURI, "{{region}}", region).Replace(agentDocs)))
	return b.String()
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
