package secretpolicy

import "github.com/rot256/agent-oidc-gateway/internal/grants/grantval"

// UILogEvents are the secret delivery audit event names allowlisted on the
// status page's /log; other proxy events are not shown.
var UILogEvents = []string{
	"raw_redeemed",
	"token_destination_mismatch",
	"token_proxy_denied",
	"token_proxy_panic",
	"token_proxy_request",
}

// PermLabel is the approve-page label of PermTokenUse.
const PermLabel = "api key"

// ApproveRow returns the canonical destination target, including the secret
// name when one was specified.
func ApproveRow(t grantval.Target) string {
	return t.String()
}
