package aws

// Audit event names logged by Vendor.
const (
	AuditCredentialsIssued      = "aws_credentials_issued"
	AuditCredentialsUnavailable = "aws_credentials_unavailable"
)

// UILogFields maps AWS audit event names allowlisted on the status page's /log
// to their safe, non-target UI attributes.
var UILogFields = map[string][]string{
	AuditCredentialsIssued:      {"session", "grant", "expires_at"},
	AuditCredentialsUnavailable: {"session", "grant", "stage"},
}

// ApproveRow returns the canonical role template and optional resource scope.
func ApproveRow(t Target) string {
	return t.String()
}
