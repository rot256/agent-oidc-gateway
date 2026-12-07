package aws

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
