package secretpolicy

// UILogEvents are the secret delivery audit event names allowlisted on the
// status page's /log; other proxy events are not shown.
var UILogEvents = []string{
	"raw_redeemed",
	"token_destination_mismatch",
	"token_proxy_denied",
	"token_proxy_panic",
	"token_proxy_request",
}
