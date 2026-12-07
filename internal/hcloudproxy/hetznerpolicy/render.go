package hetznerpolicy

import "github.com/rot256/agent-oidc-gateway/internal/grants/grantval"

// ApproveRow returns the full project or DNS scope for the approval page.
func ApproveRow(t grantval.Target) string {
	switch t.Kind {
	case grantval.TargetHetznerProject, grantval.TargetHCloudDNS:
		return t.String()
	default:
		return ""
	}
}
